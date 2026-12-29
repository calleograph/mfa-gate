"""Device API v1 — контракт описан в docs/protocol/device-api.md."""
from __future__ import annotations

import hmac
import time
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..db import get_session, sessionmaker
from ..models import AuthRequest, Device, OneTimeToken, User
from ..security.crypto import box, load_device_key, new_token, sha256_hex
from ..services import authflow, events, messenger
from ..services.audit import audit
from ..services.push import build_providers
from .deps import asks_number, client_ip, device_auth, enroll_limiter

router = APIRouter(prefix="/api/device/v1", tags=["device"])
RECHECK = 10.0   # страховка на случай потери NOTIFY; чаще нельзя: каждый опрос — запрос к БД на каждый телефон с long-poll


class PushChannel(BaseModel):
    provider: str = Field("none", pattern="^(fcm|hms|unifiedpush|none)$")
    token: str | None = Field(None, max_length=4096)


class EnrollIn(BaseModel):
    token: str = Field(max_length=128)
    device_name: str = Field(min_length=1, max_length=128)
    platform: str = Field("android", max_length=32)
    app_version: str = Field("", max_length=32)
    public_key: str = Field(max_length=512)
    push: PushChannel = PushChannel()


class DecisionIn(BaseModel):
    decision: str = Field(pattern="^(approve|deny)$")
    signature: str = Field(max_length=256)
    number: int | None = Field(None, ge=0, le=99, description="Число с экрана входа, если в запросе number_required")


def push_config() -> dict:
    fcm = build_providers().get("fcm")
    return {"fcm": fcm.client_config() if fcm else None}


def _set_push(device: Device, push: PushChannel) -> None:
    device.push_provider = push.provider if push.token else "none"
    device.push_token_enc = box().encrypt(push.token, aad=b"push:" + str(device.id).encode()) if push.token else None


@router.post("/max", include_in_schema=False)
async def max_webhook(request: Request, background: BackgroundTasks, session: AsyncSession = Depends(get_session)):
    """События бота MAX. Подлинность — секрет, который знает только MAX: он задан при подписке (services/messenger.py)."""
    bot = (await messenger.bots(session)).get("max")
    if bot is None or not hmac.compare_digest(request.headers.get("x-max-bot-api-secret", "").encode(), bot.hook_secret.encode()):
        raise HTTPException(403, {"code": "forbidden", "message": "Неверный секрет"})
    if event := messenger.parse_max(await request.json()):
        text = await messenger.handle(session, bot, event)
        await session.commit()
        background.add_task(messenger.reply, bot, event, text)
    return {"ok": True}


# eXpress (BotX): в настройках бота адрес — <внешний адрес>/api/device/v1/express, CTS сам дописывает /command, /status и /notification/callback
async def _express_bot(request: Request, session: AsyncSession) -> messenger.Bot:
    """Подлинность каждого запроса CTS — JWT, подписанный секретом бота: без верной подписи — 401."""
    bot = (await messenger.bots(session)).get("express")
    if bot is None or not messenger.express_authentic(bot, request.headers.get("authorization", "")):
        raise HTTPException(401, {"code": "forbidden", "message": "Неверная подпись"})
    return bot


@router.post("/express/command", status_code=202, include_in_schema=False)
async def express_command(request: Request, background: BackgroundTasks, session: AsyncSession = Depends(get_session)):
    bot = await _express_bot(request, session)
    if event := messenger.parse_express(bot, await request.json()):
        text = await messenger.handle(session, bot, event)
        await session.commit()
        background.add_task(messenger.reply, bot, event, text)
    return {"result": "accepted"}


@router.get("/express/status", include_in_schema=False)
async def express_status(request: Request, session: AsyncSession = Depends(get_session)):
    await _express_bot(request, session)
    return {"status": "ok", "result": {"enabled": True, "status_message": "MFA Gate", "commands": []}}


@router.post("/express/notification/callback", status_code=202, include_in_schema=False)
async def express_callback(request: Request, session: AsyncSession = Depends(get_session)):
    """Итог доставки от CTS. Нам не нужен: ошибку отправки возвращает сам вызов."""
    await _express_bot(request, session)
    return {"result": "accepted"}


@router.post("/enroll")
async def enroll(body: EnrollIn, request: Request, session: AsyncSession = Depends(get_session)):
    await enroll_limiter.check(session, client_ip(request))
    try:
        load_device_key(body.public_key)
    except ValueError:
        raise HTTPException(400, {"code": "invalid_public_key", "message": "Нужен открытый ключ EC P-256"}) from None
    now = datetime.now(UTC)
    # одноразовость: токен гасится условным UPDATE, второй параллельный запрос получит 410
    token_id = await session.scalar(update(OneTimeToken)
                                    .where(OneTimeToken.token_hash == sha256_hex(body.token), OneTimeToken.purpose == "enroll_device",
                                           OneTimeToken.used_at.is_(None), OneTimeToken.expires_at > now)
                                    .values(used_at=now).returning(OneTimeToken.user_id))
    user = await session.get(User, token_id) if token_id else None
    if user is None or user.status != "active":
        await session.rollback()
        raise HTTPException(410, {"code": "token_expired_or_used", "message": "Ссылка привязки недействительна или уже использована"})
    secret = new_token()
    device = Device(id=uuid.uuid4(), user_id=user.id, name=body.device_name, platform=body.platform, app_version=body.app_version,
                    public_key=body.public_key, secret_hash=sha256_hex(secret), last_seen_at=now, number_match=asks_number(request))
    _set_push(device, body.push)
    session.add(device)
    await authflow.factor_activated(session, user)
    audit(session, "device.enrolled", actor=user.login, target=str(device.id), ip=client_ip(request), device_name=body.device_name,
          push=device.push_provider)
    await session.commit()
    cfg = settings()
    return {"device_id": str(device.id), "device_secret": secret, "user": {"login": user.login, "display_name": user.display_name},
            "server": {"name": cfg.server_name, "url": cfg.device_url}, "poll_interval": 25, "push_config": push_config()}


def _item(req: AuthRequest, with_challenge: bool, hide_login: bool) -> dict:
    return {"id": str(req.id), "login": "" if hide_login else req.login, "resource": req.resource_name, "source_ip": req.source_ip,
            "device": req.device, "location": None,
            "client": req.client_name, "created_at": req.created_at.isoformat(), "expires_at": req.expires_at.isoformat() if req.expires_at else None,
            "challenge": req.challenge if with_challenge and req.status == "pending" else None, "status": req.status,
            "number_required": req.number is not None and req.status == "pending"}   # само число — только на экране входа


async def _pending(device: Device) -> list[dict]:
    async with sessionmaker()() as session:
        rows = (await session.scalars(select(AuthRequest).where(
            AuthRequest.user_id == device.user_id, AuthRequest.status == "pending", AuthRequest.method == "push",
            AuthRequest.expires_at > datetime.now(UTC)).order_by(AuthRequest.created_at))).all()
        hide = await authflow.organization_flag(session, "hide_login")
    return [_item(r, True, hide) for r in rows]


@router.get("/requests")
async def requests(status: str | None = Query(None, pattern="^pending$"), wait: int = Query(0, ge=0, le=30),
                   limit: int = Query(50, ge=1, le=200), device: Device = Depends(device_auth),
                   session: AsyncSession = Depends(get_session)):
    if status == "pending":
        deadline = time.monotonic() + wait
        with events.hub.subscribe(f"user:{device.user_id}") as event:
            while not (items := await _pending(device)) and (left := deadline - time.monotonic()) > 0:
                await events.wait_event(event, min(left, RECHECK if events.hub.connected else 2.0))
                event.clear()
        return {"items": items, "server_time": datetime.now(UTC).isoformat()}
    rows = (await session.scalars(select(AuthRequest).where(AuthRequest.user_id == device.user_id, AuthRequest.method == "push")
                                  .order_by(AuthRequest.created_at.desc()).limit(limit))).all()
    hide = await authflow.organization_flag(session, "hide_login")
    return {"items": [_item(r, False, hide) for r in rows], "server_time": datetime.now(UTC).isoformat()}


@router.get("/requests/{request_id}")
async def request_one(request_id: uuid.UUID, device: Device = Depends(device_auth), session: AsyncSession = Depends(get_session)):
    req = await session.get(AuthRequest, request_id)
    if req is None or req.user_id != device.user_id or req.method != "push":
        raise HTTPException(404, {"code": "not_found", "message": "Запрос не найден"})
    return {**_item(req, True, await authflow.organization_flag(session, "hide_login")), "server_time": datetime.now(UTC).isoformat()}


@router.post("/requests/{request_id}/decision")
async def decision(request_id: uuid.UUID, body: DecisionIn, request: Request, device: Device = Depends(device_auth),
                   session: AsyncSession = Depends(get_session)):
    result = await authflow.decide(session, request_id, device, body.decision, body.signature, body.number)
    await session.commit()
    errors = {"not_found": (404, "Запрос не найден"), "bad_signature": (400, "Подпись не прошла проверку"),
              "already_decided": (409, "По запросу уже принято решение"), "expired": (410, "Время на ответ истекло"),
              "number_required": (422, "Нужно ввести число с экрана входа. Если приложение его не спрашивает, обновите MFA Gate на телефоне"),
              "wrong_number": (422, "Число не совпало. Посмотрите на экран, где вы входите. Если вы сейчас не входите, нажмите «Отклонить»"),
              "number_closed": (422, "Три раза введено не то число, запрос закрыт. Войдите ещё раз")}
    if result in errors:
        code, message = errors[result]
        if result == "wrong_number":
            message += f". Осталось попыток: {authflow.NUMBER_TRIES - (await session.get(AuthRequest, request_id)).number_tries}"
        raise HTTPException(code, {"code": result, "message": message})
    return {"status": result}


@router.put("/push")
async def set_push(body: PushChannel, device: Device = Depends(device_auth), session: AsyncSession = Depends(get_session)):
    _set_push(device, body)
    await session.commit()
    return {"provider": device.push_provider}


@router.get("/config")
async def config(_: Device = Depends(device_auth)):
    return {"push_config": push_config(), "poll_interval": 25}


@router.get("/ping")
async def ping(device: Device = Depends(device_auth)):
    return {"status": device.status}


@router.delete("/self")
async def unbind(request: Request, device: Device = Depends(device_auth), session: AsyncSession = Depends(get_session)):
    device.status, device.push_token_enc = "revoked", None
    if owner := await session.get(User, device.user_id):
        authflow.forget(owner)
    audit(session, "device.unbound", actor=owner.login if owner else "?", target=str(device.id), ip=client_ip(request))
    await session.commit()
    return {"status": "revoked"}
