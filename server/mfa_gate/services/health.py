"""Проверки состояния для панели и CLI: каждая — статус, понятное сообщение и что делать."""
from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..models import Device, Heartbeat, LdapDirectory, NotifyOutbox, RadiusClient, Setting
from . import cluster, ldap_proxy, notify, sms
from .messenger import TITLES
from ..security.crypto import box
from .push import build_providers

MIGRATIONS = Path(__file__).resolve().parents[2] / "migrations"


def _check(name: str, status: str, message: str, action: str = "") -> dict:
    return {"name": name, "status": status, "message": message, "action": action}


def migration_head() -> str | None:
    from alembic.config import Config   # noqa: PLC0415
    from alembic.script import ScriptDirectory   # noqa: PLC0415
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS))
    return ScriptDirectory.from_config(cfg).get_current_head()


async def _tcp(host: str, port: int, timeout: float = 2.0) -> str | None:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        writer.close()
        return None
    except (OSError, TimeoutError) as exc:
        return type(exc).__name__


async def checks(session: AsyncSession, untrusted_proxies: list[str] | None = None) -> dict:
    cfg = settings()
    out: list[dict] = []
    started = time.monotonic()
    version = await session.scalar(text("SHOW server_version"))
    out.append(_check("База данных", "ok", f"PostgreSQL {version}, ответ за {int((time.monotonic() - started) * 1000)} мс"))

    current = await session.scalar(text("SELECT version_num FROM alembic_version"))
    head = migration_head()
    out.append(_check("Миграции", "ok" if current == head else "error", f"схема {current}, ожидается {head}",
                      "" if current == head else "Посмотрите журнал: mfagatectl logs migrate; миграции применяются при запуске (mfagatectl install)"))

    try:
        box().decrypt(box().encrypt("probe"))
        if await cluster.key_matches(session) is False:
            out.append(_check("Мастер-ключ", "error", "Ключ не тот, которым зашифрованы данные в базе",
                              "Верните прежний data/secrets/master.key и перезапустите MFA Gate"))
        else:
            out.append(_check("Мастер-ключ", "ok", "Ключ шифрования загружен"))
    except Exception:  # noqa: BLE001
        out.append(_check("Мастер-ключ", "error", "Ключ не задан или повреждён", "Проверьте MFA_GATE_MASTER_KEY_FILE и права на файл"))

    if (skew := await cluster.clock_skew(session)) > cluster.SKEW:
        out.append(_check("Часы сервера", "error", f"расходятся с сервером базы на {skew:.0f} с: сроки кодов и запросов неверны", "Включите синхронизацию времени (NTP)"))

    services = [("radius", "RADIUS-сервер", "./mfagatectl logs radius"), ("worker", "Фоновые задачи и push", "./mfagatectl logs worker")]
    if cfg.vpn_host:
        services.append(("vpn", "VPN-шлюз", "./mfagatectl logs vpn"))
    if cfg.web_url:
        services.append(("web", "Веб-шлюз", "./mfagatectl logs web"))
    if cfg.desktops:
        services.append(("desk", "Рабочие столы в браузере", "./mfagatectl logs desk guacd"))
    if cfg.ldap_proxy:
        services.append(("ldap-proxy", "Посредник LDAP", "./mfagatectl logs ldap-proxy"))
    beats = {h.service: h for h in (await session.scalars(select(Heartbeat))).all()}
    now = datetime.now(UTC)
    nodes = sorted({name.partition("@")[2] for name in beats if "@" in name})
    if nodes:
        services = [(s, f"{label}, основной узел", action) if s in ("radius", "worker") else (s, label, action) for s, label, action in services]
        services += [(f"{s}@{n}", f"{label}, узел {n}", f"{action} на узле {n}. Узел убран насовсем — mfagatectl node leave")
                     for n in nodes
                     for s, label, action in (("radius", "RADIUS-сервер", "./mfagatectl logs radius"), ("worker", "Фоновые задачи и push", "./mfagatectl logs worker"))]
        versions = {b.info["version"] for name, b in beats.items() if name.partition("@")[0] in ("radius", "worker") and b.info.get("version")}
        out.append(_check("Версии узлов", "ok" if len(versions) < 2 else "warning", ", ".join(sorted(versions)),
                          "" if len(versions) < 2 else "Поставьте на оба узла одну версию: mfagatectl update"))
    for service, label, action in services:
        beat = beats.get(service)
        age = (now - beat.seen_at).total_seconds() if beat else None
        if age is None:
            out.append(_check(label, "error", "ни разу не отметился", f"Проверьте контейнер: {action}"))
        elif (beat.info or {}).get("error"):
            out.append(_check(label, "error", f"guacd не отвечает: {beat.info['error']}", f"Проверьте контейнер: {action}"))
        elif age > 60:
            out.append(_check(label, "error", f"последний сигнал {int(age)} с назад", f"Проверьте контейнер: {action}"))
        else:
            info = beat.info or {}
            detail = (f"клиентов {info.get('clients', 0)}, запросов {info.get('requests', 0)}, отброшено {info.get('dropped', 0)}"
                      if service.startswith("radius") else f"подключено: {len(info.get('clients', []))}" if service == "vpn"
                      else f"{cfg.web_url}, сайтов: {info.get('sites', 0)}" if service == "web"
                      else f"открыто сеансов: {info.get('open', 0)}" if service == "desk"
                      else f"программ: {info.get('clients', 0)}, соединений: {info.get('open', 0)}, отклонено: {info.get('dropped', 0)}" if service == "ldap-proxy"
                      else "работает")
            out.append(_check(label, "ok", detail))

    if cfg.ldap_proxy and (row := await session.get(Setting, ldap_proxy.KEY)):
        expires = datetime.fromisoformat(ldap_proxy.describe(row.value)["expires_at"])
        if expires < now + timedelta(days=21):
            out.append(_check("Сертификат посредника LDAP", "error" if expires < now else "warning", f"действует до {expires:%d.%m.%Y}",
                              "Загрузите новый: «Программы по LDAP» → «Сертификат»"))

    for kind in (await session.execute(select(Setting.value).where(Setting.key == "messengers"))).scalar() or {}:
        beat = beats.get(f"bot-{kind}")
        error = "ещё не подключался" if beat is None else beat.info.get("error")
        out.append(_check(f"Бот {TITLES[kind]}", "error" if error else "ok", error or "отвечает",
                          "Проверьте токен в разделе «Telegram и MAX» и доступ сервера к мессенджеру (MFA_GATE_MESSENGER_PROXY)" if error else ""))

    if await sms.enabled(session):
        error = beats["sms"].info.get("error") if "sms" in beats else None
        out.append(_check("Код по SMS", "error" if error else "ok", error or "шлюз принимает сообщения" if "sms" in beats else "ещё ничего не отправляли",
                          "Последнее сообщение не ушло. Проверьте настройки и отправьте проверочное: «Настройки → Код по SMS»" if error else ""))

    mail, syslog = await notify.load(session, notify.Mail), await notify.load(session, notify.Syslog)
    if mail.enabled:
        waiting = await session.scalar(select(func.count()).select_from(NotifyOutbox).where(NotifyOutbox.channel == "email", NotifyOutbox.status == "queued"))
        error = beats["mail"].info.get("error") if "mail" in beats else None
        out.append(_check("Почта", "error" if error else "ok", (error or f"{mail.host}:{mail.port}") + (f"; в очереди писем: {waiting}" if waiting else ""),
                          "Письма уйдут, когда связь восстановится. Настройки: «Уведомления» → «Почта»" if error else ""))
    if syslog.enabled:
        waiting = await notify.syslog_waiting(session)
        error = beats["syslog"].info.get("error") if "syslog" in beats else None
        out.append(_check("Журнал на syslog", "error" if error else "ok",
                          (error or f"{syslog.host}:{syslog.port} ({syslog.transport.upper()})") + (f"; ещё не отправлено событий: {waiting}" if waiting else ""),
                          "События не теряются: их досылка начнётся, когда сервер ответит. Настройки: «Уведомления» → «Журнал на syslog»" if error else ""))

    providers = build_providers()
    no_push = await session.scalar(select(func.count()).select_from(Device).where(Device.status == "active", Device.push_provider == "none"))
    out.append(_check("Доставка push", "ok",
                      (f"провайдеры: {', '.join(providers)}" if providers
                       else "без Google: приложение само держит связь с сервером")
                      + (f"; устройств без push-канала: {no_push}" if no_push else ""),
                      "" if providers else "Чтобы уведомления шли через Google, задайте MFA_GATE_PUSH_FCM_CREDENTIALS_FILE (docs/push.md)"))

    if not cfg.public_url.startswith("https://"):
        out.append(_check("Адрес портала", "warning", f"{cfg.public_url} — без HTTPS пароли можно перехватить в сети",
                          "Включите HTTPS, прежде чем приглашать сотрудников: вики, «HTTPS через reverse proxy»"))
    else:
        out.append(_check("Адрес портала", "ok", cfg.public_url))
    if not cfg.device_url.startswith("https://"):
        out.append(_check("Адрес для телефонов", "warning", f"{cfg.device_url} — без HTTPS",
                          "Телефоны привязываются только после явного подтверждения риска. Опубликуйте /api/device/ наружу "
                          "по HTTPS и задайте MFA_GATE_DEVICE_URL (раздел «Адреса»)"))
    elif cfg.device_url == cfg.public_url.rstrip("/"):
        out.append(_check("Адрес для телефонов", "ok", f"{cfg.device_url} — тот же, что у портала",
                          "Чтобы подтверждать VPN из дома, телефону нужен внешний адрес: задайте MFA_GATE_DEVICE_URL"))
    else:
        out.append(_check("Адрес для телефонов", "ok", cfg.device_url))

    if untrusted_proxies:
        out.append(_check("Reverse proxy", "error", f"заголовки прокси приходят с недоверенных адресов: {', '.join(untrusted_proxies)}",
                          "Если это ваш прокси, добавьте его: MFA_GATE_TRUSTED_PROXIES=auto,<адрес>/32 в deploy/.env и mfagatectl start. "
                          "До этого адреса сотрудников в журнале неверны, а первичная настройка через этот прокси закрыта"))

    clients = await session.scalar(select(func.count()).select_from(RadiusClient).where(RadiusClient.enabled))
    out.append(_check("VPN-шлюзы", "ok", f"подключено: {clients}"))

    for directory in (await session.scalars(select(LdapDirectory).where(LdapDirectory.enabled))).all():
        results = await asyncio.gather(*(_tcp(h, directory.port) for h in directory.hosts))
        down = [f"{h} ({err})" for h, err in zip(directory.hosts, results, strict=True) if err]
        status = "ok" if not down else ("error" if len(down) == len(directory.hosts) else "warning")
        out.append(_check(f"Каталог «{directory.name}»", status,
                          "все контроллеры доступны по TCP" if not down else "недоступны: " + ", ".join(down),
                          "" if not down else "Подробная проверка: «Настройки → Домен (AD)» → «Проверить»"))
        if directory.sync_hours and (directory.sync_result or {}).get("error"):
            out.append(_check(f"Каталог «{directory.name}»: синхронизация", "error", directory.sync_result["error"],
                              "«Настройки → Домен (AD)» → «Синхронизация»"))
        if directory.encryption == "none" or not directory.verify_tls:
            out.append(_check(f"Каталог «{directory.name}»: шифрование", "warning", "пароли идут без проверенного TLS",
                              "Включите LDAPS и проверку сертификата"))

    worst = "error" if any(c["status"] == "error" for c in out) else ("warning" if any(c["status"] == "warning" for c in out) else "ok")
    return {"status": worst, "checks": out, "version": cfg.version, "checked_at": now.isoformat()}
