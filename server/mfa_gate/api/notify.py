"""Раздел «Уведомления»: почта, письма сотрудникам, сообщения администраторам, syslog. Отправляет всё worker (services/notify.py)."""
from __future__ import annotations

import asyncio
import time
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session, sessionmaker
from ..models import Heartbeat, MessengerLink, NotifyOutbox, User
from ..services import events, messenger, notify
from ..services.audit import audit
from ..services.delivery import Mail, Syslog, check_email
from .deps import Principal, allowed, need
from .manage import _dt, permit_reenroll

router = APIRouter(prefix="/api/v1/notifications", tags=["notifications"])
PROBE_SECONDS = 40


def _bad(field: str, code: str, message: str) -> HTTPException:
    return HTTPException(422, {"code": code, "message": message, "fields": [{"field": field, "message": message}]})


# ------------------------------------------------------------------------------------------------- настройки
class MailIn(Mail):
    password: str | None = Field(None, max_length=1024, description="Пусто — оставить прежний; при смене сервера нужен заново")


async def _out(session: AsyncSession) -> dict:
    mail, messages, alerts, syslog = [await notify.load(session, m) for m in (Mail, notify.Messages, notify.Alerts, Syslog)]
    beats = {h.service: h.info.get("error") for h in (await session.scalars(select(Heartbeat).where(Heartbeat.service.in_(("mail", "syslog"))))).all()}
    admins = (await session.scalars(select(User).where(User.admin_role.is_not(None), User.status == "active").order_by(User.login))).all()
    links: dict[uuid.UUID, set[str]] = {}
    for user_id, kind in await session.execute(select(MessengerLink.user_id, MessengerLink.kind).where(MessengerLink.user_id.in_([a.id for a in admins]))):
        links.setdefault(user_id, set()).add(kind)
    recent = (await session.scalars(select(NotifyOutbox).order_by(NotifyOutbox.id.desc()).limit(20))).all()
    queued = await session.scalar(select(func.count()).select_from(NotifyOutbox).where(NotifyOutbox.status == "queued"))
    return {
        "mail": mail.model_dump() | {"has_password": bool(await notify.mail_password(session)), "error": beats.get("mail") if mail.enabled else None},
        "messages": messages.model_dump() | {"subject": messages.subject or notify.INVITE_SUBJECT, "body": messages.body or notify.INVITE_BODY,
                                             "default_subject": notify.INVITE_SUBJECT, "default_body": notify.INVITE_BODY, "placeholders": notify.PLACEHOLDERS},
        "alerts": alerts.model_dump(mode="json") | {"event_titles": notify.ADMIN_EVENTS, "targets": len(await notify.admin_targets(session, alerts))},
        "syslog": syslog.model_dump() | {"error": beats.get("syslog") if syslog.enabled else None,
                                         "waiting": await notify.syslog_waiting(session) if syslog.enabled else 0},
        "admins": [{"id": str(a.id), "login": a.login, "name": a.display_name, "email": a.email, "messengers": sorted(links.get(a.id, ()))} for a in admins],
        "bots": list(await messenger.bots(session)), "queued": queued,
        "recent": [{"id": x.id, "channel": x.channel, "to": x.recipient, "subject": x.subject, "status": x.status, "error": x.error, "attempts": x.attempts,
                    "created_at": _dt(x.created_at), "next_at": _dt(x.next_at) if x.status == "queued" else None} for x in recent]}


@router.get("")
async def get_notifications(_: Principal = Depends(need("system:read")), session: AsyncSession = Depends(get_session)):
    """Настройки уведомлений, состояние отправки и последние сообщения. Пароль почты не возвращается."""
    return await _out(session)


@router.put("/mail")
async def put_mail(body: MailIn, p: Principal = Depends(need("system:write")), session: AsyncSession = Depends(get_session)):
    old, cfg = await notify.load(session, Mail), Mail(**body.model_dump(exclude={"password"}))
    # сохранённый пароль уйдёт на другой узел или менее защищённо: без повторного ввода его мог бы получить любой, кто правит настройки
    moved = any(getattr(old, k) != getattr(cfg, k) for k in ("host", "port", "security", "verify_tls", "ca_cert", "login"))
    if cfg.login and not body.password and moved and await notify.mail_password(session):
        raise _bad("password", "password_required", "Подключение изменено — введите пароль почты заново")
    await notify.save_mail(session, cfg, body.password or None)
    audit(session, "notifications.updated", actor=p.name, target="mail", ip=p.ip, severity="warning", enabled=cfg.enabled, host=cfg.host, port=cfg.port,
          security=cfg.security, verify_tls=cfg.verify_tls, password_changed=bool(body.password))
    await session.commit()
    return await _out(session)


@router.put("/messages")
async def put_messages(body: notify.Messages, p: Principal = Depends(need("system:write")), session: AsyncSession = Depends(get_session)):
    """Приглашение и письма сотрудникам."""
    # стандартный текст не сохраняется: после обновления MFA Gate действует новый
    body.subject = "" if body.subject == notify.INVITE_SUBJECT else body.subject
    body.body = "" if body.body == notify.INVITE_BODY else body.body
    await notify.save(session, body)
    audit(session, "notifications.updated", actor=p.name, target="messages", ip=p.ip, auto_invite=body.auto_invite, security=body.security,
          own_text=bool(body.subject or body.body))
    await session.commit()
    return await _out(session)


@router.put("/alerts")
async def put_alerts(body: notify.Alerts, p: Principal = Depends(need("system:write")), session: AsyncSession = Depends(get_session)):
    """Сообщения администраторам."""
    await notify.save(session, body)
    audit(session, "notifications.updated", actor=p.name, target="alerts", ip=p.ip, severity="warning", **body.model_dump(mode="json"))
    await session.commit()
    return await _out(session)


@router.put("/syslog")
async def put_syslog(body: Syslog, p: Principal = Depends(need("system:write")), session: AsyncSession = Depends(get_session)):
    """Отправка журнала. После включения уходят только новые события."""
    await notify.save(session, body)
    audit(session, "notifications.updated", actor=p.name, target="syslog", ip=p.ip, severity="warning", **body.model_dump(exclude={"ca_cert"}))
    await session.commit()
    return await _out(session)


# --------------------------------------------------------------------------------------------------- проверка
class ProbeIn(BaseModel):
    to: str | None = Field(None, max_length=320, description="mail: кому отправить")


@router.post("/test/{what}")
async def probe(what: Literal["mail", "alerts", "syslog"], body: ProbeIn, p: Principal = Depends(need("system:write")), session: AsyncSession = Depends(get_session)):
    """Проверочная отправка по сохранённым настройкам: отправляет worker, ответ — итог по каждому получателю."""
    text = "Это проверочное сообщение MFA Gate. Если вы его читаете, уведомления доходят."
    if what == "alerts":
        targets = await notify.admin_targets(session, await notify.load(session, notify.Alerts))
        if not targets:
            raise HTTPException(422, {"code": "no_recipients", "message": "Некому отправлять: у выбранных администраторов нет почты и мессенджеров или почта выключена"})
    elif not (await notify.load(session, Mail if what == "mail" else Syslog)).enabled:
        raise HTTPException(422, {"code": "disabled", "message": "Сначала включите отправку и сохраните настройки"})
    elif what == "mail":
        try:
            targets = [("email", check_email(body.to or ""))]
        except ValueError as exc:
            raise _bad("to", "bad_address", str(exc)) from None
    else:
        targets = [("syslog", "syslog")]
    items = [notify.enqueue(session, channel, to, "Проверка уведомлений MFA Gate", text, probe=True) for channel, to in targets]
    audit(session, "notifications.test", actor=p.name, target=what, ip=p.ip, to=body.to)
    await events.notify(session, "outbox")
    await session.commit()
    ids, deadline = [x.id for x in items], time.monotonic() + PROBE_SECONDS
    while True:
        await asyncio.sleep(0.4)
        async with sessionmaker()() as s:
            rows = (await s.scalars(select(NotifyOutbox).where(NotifyOutbox.id.in_(ids)).order_by(NotifyOutbox.id))).all()
            if all(x.status != "queued" for x in rows):
                break
            if time.monotonic() > deadline:   # поздно отправленная проверка только запутает
                await s.execute(update(NotifyOutbox).where(NotifyOutbox.id.in_(ids), NotifyOutbox.status == "queued")
                                .values(status="failed", body="", error="Нет ответа"))
                await s.commit()
                raise HTTPException(504, {"code": "worker_silent", "message": f"Нет итога за {PROBE_SECONDS} секунд. "
                                          "Откройте «Проверку системы»: работают ли фоновые задачи"})
    return {"ok": all(x.status == "sent" for x in rows), "items": [{"channel": x.channel, "to": x.recipient, "ok": x.status == "sent", "error": x.error} for x in rows]}


class PreviewIn(BaseModel):
    subject: str = ""
    body: str = ""
    reenroll: bool = False


@router.post("/preview")
async def preview(body: PreviewIn, p: Principal = Depends(need("system:read"))):
    """Как будет выглядеть приглашение для сотрудника Ивана Петрова."""
    try:
        cfg = notify.Messages(subject=body.subject, body=body.body)
    except ValueError as exc:
        raise HTTPException(422, {"code": "validation", "message": "Проверьте текст письма", "fields": [
            {"field": str(e["loc"][0]), "message": e["msg"]} for e in exc.errors()]}) from None
    subject, text = notify.invitation(cfg, "Иван Петров", "petrov", body.reenroll)
    return {"subject": subject, "text": text}


# ------------------------------------------------------------------------------------------------ приглашения
class InviteIn(BaseModel):
    user_ids: list[uuid.UUID] = Field([], max_length=1000)
    everyone: bool = Field(False, description="Всем действующим сотрудникам без второго фактора")
    expected: int | None = Field(None, description="everyone: число писем, которое подтвердил администратор")
    reenroll: bool = Field(False, description="Разрешить настроить вход заново в течение 24 часов тем, у кого способ уже был; нужно право devices:write")


def _without_factor():
    return select(User).where(User.status == "active", *notify.NO_FACTOR).order_by(User.login)


@router.get("/invites")
async def invite_info(p: Principal = Depends(need("users:read", scoped=True)), session: AsyncSession = Depends(get_session)):
    """Сколько писем уйдёт всем без второго фактора и текст письма для ручной рассылки."""
    users = (await session.scalars(_without_factor().where(*p.only()))).all()
    ready = sum(notify.mailbox(u) is not None for u in users)
    _, letter = notify.invitation(await notify.load(session, notify.Messages), "коллега", "ваш логин")
    return {"mail": (await notify.load(session, Mail)).enabled, "total": len(users), "with_email": ready, "letter": letter}


@router.post("/invites")
async def send_invites(body: InviteIn, p: Principal = Depends(need("users:write", scoped=True)), session: AsyncSession = Depends(get_session)):
    """Ставит приглашения в очередь. Письмо не заменяет пароль: в нём адрес кабинета и, если отмечено, сообщение о разрешении."""
    if body.reenroll and not allowed(p.perms, "devices:write"):
        raise HTTPException(403, {"code": "forbidden", "message": "Разрешить повторную настройку может тот, кто управляет телефонами"})
    if not (await notify.load(session, Mail)).enabled:
        raise HTTPException(409, {"code": "mail_disabled", "message": "Почта не настроена: «Настройки → Уведомления → Почта»"})
    stmt = _without_factor() if body.everyone else select(User).where(User.id.in_(body.user_ids), User.status == "active").order_by(User.login)
    users = (await session.scalars(stmt.where(*p.only()))).all()
    ready = [u for u in users if notify.mailbox(u)]
    if body.everyone and body.expected != len(ready):
        raise HTTPException(409, {"code": "count_changed", "message": f"Число писем изменилось: сейчас {len(ready)}. Проверьте и подтвердите ещё раз"})
    messages, permits, refused = await notify.load(session, notify.Messages), 0, []
    for user in ready:
        permit = body.reenroll and user.mfa_enrolled_at is not None
        if permit and user.admin_role and not allowed(p.perms, "admins:write"):   # как и в карточке: вход администратору открывает только главный
            permit = False
            refused.append(user.login)
        if permit:
            permit_reenroll(session, user, p)
            permits += 1
        notify.invite(session, messages, user, permit)
    if ready:
        audit(session, "notifications.invited", actor=p.name, target=ready[0].login if len(ready) == 1 else f"сотрудников: {len(ready)}", ip=p.ip,
              count=len(ready), permits=permits, users=[u.login for u in ready[:50]])
        await events.notify(session, "outbox")
    await session.commit()
    return {"sent": len(ready), "permits": permits, "without_email": [u.login for u in users if not notify.mailbox(u)][:100],
            "admins_not_permitted": refused}
