"""Метрики Prometheus: текстовый формат, всё считается по базе в момент запроса, поэтому на любом узле одинаково.

Логинов, адресов и имён сайтов в метках нет. Число входов — за последние 5 минут, а не счётчик: история входов удаляется по сроку хранения,
и убывающий счётчик Prometheus принимал бы за перезапуск.
"""
from __future__ import annotations

import asyncio
import base64
import ssl
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from cryptography import x509
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..models import AdminSession, AuditEvent, AuthRequest, Heartbeat, NotifyOutbox, PushOutbox, Setting, User
from .notify import NO_FACTOR

WINDOW = timedelta(minutes=5)
OUTCOME = {"approved": "accepted", "consumed": "accepted", "allowed": "accepted", "denied": "denied", "expired": "expired", "rejected": "rejected"}
SERVICES = ("radius", "worker", "vpn", "web", "desk")
INTEGRATIONS = {"bot-telegram": "telegram", "bot-max": "max", "bot-express": "express", "mail": "mail", "syslog": "syslog", "sms": "sms"}


class Text:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def add(self, name: str, text: str, samples: list[tuple[dict[str, str], float]]) -> None:
        if not samples:
            return
        self.lines += [f"# HELP mfa_gate_{name} {text}", f"# TYPE mfa_gate_{name} gauge"]
        for labels, value in samples:
            escaped = ",".join('{}="{}"'.format(k, str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")) for k, v in labels.items())
            self.lines.append(f"mfa_gate_{name}{{{escaped}}} {value}" if escaped else f"mfa_gate_{name} {value}")


async def _logins(session: AsyncSession, now: datetime) -> dict[tuple[str, str, str], int]:
    """(исход, способ, канал) → число. Вход в кабинет и панель считается по журналу: код и ключ безопасности запроса в истории не создают."""
    out: dict[tuple[str, str, str], int] = {}
    rows = await session.execute(select(AuthRequest.status, AuthRequest.method, AuthRequest.channel, func.count()).where(
        AuthRequest.created_at > now - timedelta(hours=1), AuthRequest.decided_at > now - WINDOW, AuthRequest.channel.not_in(("portal", "admin")))
        .group_by(AuthRequest.status, AuthRequest.method, AuthRequest.channel))
    method = AuditEvent.details["method"].astext
    events = await session.execute(select(AuditEvent.result, method, AuditEvent.event, func.count()).where(
        AuditEvent.at > now - WINDOW, AuditEvent.event.in_(("portal.login", "portal.mfa", "admin.login", "admin.mfa")))
        .group_by(AuditEvent.result, method, AuditEvent.event))
    found = [(OUTCOME.get(status, status), how, channel, n) for status, how, channel, n in rows]
    found += [("accepted" if result == "ok" else "rejected", how, event.partition(".")[0], n) for result, how, event, n in events]
    for outcome, how, channel, n in found:
        key = (outcome, how or "none", channel)
        out[key] = out.get(key, 0) + n
    return out


async def render(session: AsyncSession) -> str:
    now, text = datetime.now(UTC), Text()
    cfg = settings()
    text.add("build_info", "Версия сервера, который ответил на запрос", [({"version": cfg.version, "node": cfg.node or "primary"}, 1)])

    logins = await _logins(session, now)
    text.add("logins_last_5m", "Завершённые входы за последние 5 минут", [({"outcome": o, "method": m, "channel": c}, n) for (o, m, c), n in sorted(logins.items())]
             or [({"outcome": "accepted", "method": "none", "channel": "none"}, 0)])
    pending = await session.scalar(select(func.count()).select_from(AuthRequest).where(AuthRequest.status == "pending", AuthRequest.expires_at > now))
    text.add("logins_pending", "Входы, которые сейчас ждут ответа сотрудника", [({}, pending)])

    beats = {h.service: h for h in (await session.scalars(select(Heartbeat))).all()}
    expected = {"radius", "worker"} | ({"vpn"} if cfg.vpn_host else set()) | ({"web"} if cfg.web_url else set()) | ({"desk"} if cfg.desktops else set())
    seen = {name for name in beats if name.partition("@")[0] in SERVICES and ("@" in name or name in expected)}
    services = [({"service": s, "node": node or "primary"}, beats.get(name)) for name in sorted(expected | seen) for s, _, node in [name.partition("@")]]
    age = lambda b: max(0.0, (now - b.seen_at).total_seconds())   # noqa: E731
    text.add("service_up", "1 — служба отметилась за последнюю минуту и не сообщает об ошибке", [
        (labels, int(b is not None and age(b) <= 60 and not b.info.get("error"))) for labels, b in services])
    text.add("service_heartbeat_age_seconds", "Сколько секунд назад служба отметилась", [(labels, round(age(b), 1)) for labels, b in services if b is not None])
    text.add("integration_error", "1 — последняя отправка не удалась", [
        ({"name": title}, int(bool(beats[name].info.get("error")))) for name, title in INTEGRATIONS.items() if name in beats])

    queues = {q: (0, 0.0) for q in ("push", "email", "telegram", "max", "express")}
    push = (await session.execute(select(func.count(), func.min(PushOutbox.created_at)).where(PushOutbox.status == "queued"))).one()
    notices = await session.execute(select(NotifyOutbox.channel, func.count(), func.min(NotifyOutbox.created_at)).where(NotifyOutbox.status == "queued")
                                    .group_by(NotifyOutbox.channel))
    for q, n, oldest in [("push", *push), *notices]:
        queues[q] = (n, (now - oldest).total_seconds() if oldest else 0.0)
    text.add("queue_messages", "Сообщений в очереди: push — запросы на телефоны, остальное — уведомления", [({"queue": q}, n) for q, (n, _) in queues.items()])
    text.add("queue_oldest_seconds", "Сколько ждёт самое старое сообщение очереди", [({"queue": q}, round(max(0.0, old), 1)) for q, (_, old) in queues.items()])

    active = select(func.count()).select_from(User).where(User.status == "active")
    text.add("users_active", "Действующие сотрудники", [({}, await session.scalar(active))])
    text.add("users_without_factor", "Действующие сотрудники, которые не подключили ни одного способа подтверждения", [
        ({}, await session.scalar(active.where(*NO_FACTOR)))])
    kinds = dict((await session.execute(select(AdminSession.kind, func.count()).where(AdminSession.mfa_passed, AdminSession.expires_at > now)
                                        .group_by(AdminSession.kind))).all())
    text.add("sessions_open", "Открытые подтверждённые сеансы", [({"kind": k}, kinds.get(k, 0)) for k in sorted({"admin", "portal", *kinds})])

    expiry = await _stored_certificates(session)
    await session.commit()   # проверка адресов по сети — без соединения с базой
    expiry |= await _served_certificates()
    text.add("certificate_expiry_timestamp_seconds", "До какого времени действует сертификат", [({"certificate": k}, int(v)) for k, v in sorted(expiry.items())])
    return "\n".join(text.lines) + "\n"


# ------------------------------------------------------------------------------------------------ сертификаты
async def _stored_certificates(session: AsyncSession) -> dict[str, float]:
    rows = dict((await session.execute(select(Setting.key, Setting.value).where(Setting.key.in_(("sso", "vpn_keys"))))).all())
    out = {}
    if "sso" in rows:
        out["sso_signing"] = x509.load_der_x509_certificate(base64.b64decode(rows["sso"]["cert"])).not_valid_after_utc.timestamp()
    if "vpn_keys" in rows:
        out["vpn_ca"] = x509.load_pem_x509_certificate(rows["vpn_keys"]["ca"].encode()).not_valid_after_utc.timestamp()
    return out


_served: tuple[float, dict[str, float]] = (-3600.0, {})


async def _served_certificates() -> dict[str, float]:
    """Сертификаты собственных адресов, как их видит этот сервер; недоступный отсюда адрес пропускается. Не чаще раза в час."""
    global _served
    if time.monotonic() - _served[0] >= 3600:
        cfg = settings()
        urls = {"portal": cfg.public_url, "device": cfg.device_url, "web": cfg.web_url}
        names = [k for k, url in urls.items() if url.startswith("https://")]
        found = await asyncio.gather(*(_expiry(urls[k]) for k in names))
        _served = (time.monotonic(), {k: v for k, v in zip(names, found, strict=True) if v})
    return _served[1]


async def _expiry(url: str) -> float | None:
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE   # нужен срок и у своего, и у уже просроченного сертификата; данные не передаются
    host = urlsplit(url)
    try:
        async with asyncio.timeout(5):
            _, writer = await asyncio.open_connection(host.hostname, host.port or 443, ssl=context, server_hostname=host.hostname)
            der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
            writer.close()
        return x509.load_der_x509_certificate(der).not_valid_after_utc.timestamp()
    except (OSError, TimeoutError, ValueError):
        return None
