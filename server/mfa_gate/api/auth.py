"""Вход администратора (второй фактор обязателен всегда, политики его не отменяют) и интеграционный API запросов доступа."""
from __future__ import annotations

import asyncio
import time
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..db import get_session, sessionmaker
from ..models import AdminSession, AuthRequest, Device, MessengerLink, OneTimeToken, Resource, SecurityKey, TotpFactor, User
from ..security import totp
from ..security.crypto import box, hash_password, new_token, sha256_hex, verify_password
from ..services import authflow, proof, sms, webauthn
from ..services.audit import audit
from .deps import SESSION_COOKIE, Principal, admin_session, check_login_rate, client_ip, cookie_secure, device_of, in_networks, need, network_ip, role_of

router = APIRouter(prefix="/api/v1", tags=["auth"])


class LoginIn(BaseModel):
    login: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=1, max_length=1024)


class CodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=64)


async def _me(session: AsyncSession, user: User, row: AdminSession) -> dict:
    label, perms, groups = await role_of(session, user)
    return {"login": user.login, "display_name": user.display_name, "role": user.admin_role, "role_label": label,
            "permissions": sorted(perms), "group_scope": groups is not None, "csrf": row.csrf, "mfa_passed": row.mfa_passed,
            "must_change_password": user.must_change_password, "source": user.source, "portal_url": settings().public_url}


PANEL_METHODS = ("push", "totp", "webauthn")   # мессенджер слабее телефона с ключом: в панель не пускает


async def panel_methods(session: AsyncSession) -> tuple[str, ...]:
    """SMS — только если это отдельно разрешено в её настройках."""
    return (*PANEL_METHODS, "sms") if await sms.for_panel(session) else PANEL_METHODS


async def _pending_session(request: Request, session: AsyncSession) -> tuple[AdminSession, User]:
    found = await admin_session(request, session)
    if found is None:
        raise HTTPException(401, {"code": "unauthenticated", "message": "Сессия истекла, войдите заново"})
    return found


@router.post("/auth/login")
async def login(body: LoginIn, request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    ip = client_ip(request)
    await check_login_rate(session, ip, body.login)
    await proof.guard(session, request, ip, body.login)
    if not in_networks(network_ip(request), settings().admin_networks):   # до проверки пароля: извне его здесь не подобрать
        audit(session, "admin.login", actor=body.login.strip().lower(), ip=ip, result="fail", severity="warning", reason="network")
        await session.commit()
        raise HTTPException(403, {"code": "network", "message": "Панель управления недоступна из вашей сети"})
    user, reason = await authflow.primary(session, body.login, body.password)
    if reason or user is None or not user.admin_role:
        await proof.failed(session, ip, body.login)
        audit(session, "admin.login", actor=body.login.strip().lower(), ip=ip, result="fail", severity="warning",
              reason=reason or "not_admin")
        await session.commit()
        raise HTTPException(401, {"code": "bad_credentials", "message": authflow.GENERIC_PRIMARY})
    token = new_token()
    row = AdminSession(id=sha256_hex(token), user_id=user.id, csrf=new_token(16), ip=ip,
                       expires_at=datetime.now(UTC) + timedelta(minutes=10))   # до прохождения MFA — короткая сессия
    session.add(row)
    methods = await authflow.user_methods(session, user, await panel_methods(session), _rp(request))
    await session.commit()
    response.set_cookie(SESSION_COOKIE, token, httponly=True, secure=cookie_secure(request), samesite="strict", path="/")
    nxt = "password_change" if user.must_change_password else ("mfa" if methods else "totp_setup")
    return {"next": nxt, "methods": methods, "csrf": row.csrf}


def _require_password_changed(user: User) -> None:
    if user.must_change_password:
        raise HTTPException(403, {"code": "password_change_required", "message": "Сначала смените временный пароль"})


class PasswordIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=12, max_length=1024)


@router.post("/auth/password")
async def change_password(body: PasswordIn, request: Request, session: AsyncSession = Depends(get_session)):
    """Смена собственного пароля (локальная учётная запись). До второго фактора — только для временного пароля."""
    row, user = await _pending_session(request, session)
    await check_login_rate(session, client_ip(request), user.login)
    if not row.mfa_passed and not user.must_change_password:
        raise HTTPException(401, {"code": "mfa_required", "message": "Требуется второй фактор"})
    if row.mfa_passed and request.headers.get("x-csrf-token") != row.csrf:
        raise HTTPException(403, {"code": "csrf", "message": "Нет CSRF-токена"})
    if user.source != "local":
        raise HTTPException(422, {"code": "not_local", "message": "Пароль доменной учётной записи меняется в каталоге"})
    if not await asyncio.to_thread(verify_password, body.current_password, user.password_hash):
        await authflow._record_failure(session, user)
        await session.commit()
        raise HTTPException(400, {"code": "bad_password", "message": "Текущий пароль указан неверно"})
    if body.new_password == body.current_password:
        raise HTTPException(422, {"code": "same_password", "message": "Новый пароль должен отличаться от текущего"})
    user.password_hash, user.must_change_password = await asyncio.to_thread(hash_password, body.new_password), False
    authflow.forget(user)
    # остальные сессии этого пользователя закрываются: старый пароль мог быть известен
    await session.execute(delete(AdminSession).where(AdminSession.user_id == user.id, AdminSession.id != row.id))
    audit(session, "admin.password_changed", actor=user.login, ip=client_ip(request), temporary=not row.mfa_passed)
    await session.commit()
    if row.mfa_passed:
        return {"ok": True}
    methods = await authflow.user_methods(session, user, await panel_methods(session), _rp(request))
    return {"next": "mfa" if methods else "totp_setup", "methods": methods, "csrf": row.csrf}


async def _mfa_ok(session: AsyncSession, row: AdminSession, user: User, ip: str, method: str) -> dict:
    row.mfa_passed = True
    row.expires_at = datetime.now(UTC) + timedelta(minutes=settings().admin_session_minutes)
    user.last_login_at, user.failed_attempts, user.locked_until = datetime.now(UTC), 0, None
    audit(session, "admin.login", actor=user.login, ip=ip, method=method)
    await session.commit()
    return await _me(session, user, row)


@router.post("/auth/mfa")
async def mfa(body: CodeIn, request: Request, session: AsyncSession = Depends(get_session)):
    """TOTP-код или аварийный одноразовый код (выдаётся только командой mfagatectl emergency на сервере)."""
    row, user = await _pending_session(request, session)
    await check_login_rate(session, client_ip(request), user.login)
    _require_password_changed(user)
    await check_lock(session, user)
    if await authflow.verify_totp(session, user, body.code):
        return await _mfa_ok(session, row, user, client_ip(request), "totp")
    now = datetime.now(UTC)
    used = await session.scalar(update(OneTimeToken).where(
        OneTimeToken.user_id == user.id, OneTimeToken.purpose == "emergency_admin", OneTimeToken.token_hash == sha256_hex(body.code.strip()),
        OneTimeToken.used_at.is_(None), OneTimeToken.expires_at > now).values(used_at=now).returning(OneTimeToken.id))
    if used:
        audit(session, "admin.emergency_access", actor=user.login, ip=client_ip(request), severity="critical")
        return await _mfa_ok(session, row, user, client_ip(request), "emergency")
    await authflow._record_failure(session, user)
    audit(session, "admin.mfa", actor=user.login, ip=client_ip(request), result="fail", severity="warning")
    await session.commit()
    raise HTTPException(401, {"code": "invalid_otp", "message": "Неверный или уже использованный код"})


async def check_lock(session: AsyncSession, user: User) -> None:
    """До конца транзакции попытки пользователя идут по очереди: иначе код можно перебирать новыми сессиями и параллельными запросами."""
    if await authflow.lock_user(session, user):
        raise HTTPException(401, {"code": "locked", "message": "Слишком много ошибок, вход временно заблокирован"})


async def session_push(session: AsyncSession, row: AdminSession, user: User, ip: str, device: str | None, channel: str, title: str, method: str = "push") -> dict:
    """Запрос на телефон или в мессенджер для входа в панель или портал: один открытый на сессию, повторное нажатие возвращает его же."""
    open_req = await session.scalar(select(AuthRequest).where(
        AuthRequest.session_ref == row.id, AuthRequest.status == "pending", AuthRequest.expires_at > datetime.now(UTC)).limit(1))
    again = method == "sms" and open_req is not None and open_req.created_at < datetime.now(UTC) - timedelta(seconds=sms.RESEND)
    if open_req is not None and (open_req.method != method or again):   # передумали и выбрали другой способ или просят ещё одно SMS
        await authflow.expire(session, open_req.id)
    elif open_req is not None:
        return {"request_id": str(open_req.id), "expires_at": open_req.expires_at.isoformat(), "number": open_req.number}
    if method not in await authflow.user_methods(session, user, (method,)):
        raise HTTPException(400, {"code": "no_factor", "message": {"push": "Нет привязанных устройств", "sms": "Код по SMS для вас недоступен"}
                                  .get(method, "Мессенджер не подключён")})
    if method != "sms" and await authflow.push_flooded(session, user):   # у SMS свои пределы, и об исчерпании ответ не говорит
        raise HTTPException(429, {"code": "push_limited", "message": authflow.REASONS["push_limited"]})
    req = AuthRequest(login=user.login, channel=channel, client_name=title, source_ip=ip, device=device, resource_name=title, status="pending",
                      session_ref=row.id)
    await authflow.ask(session, user, req, method, number=True)
    await session.commit()
    return {"request_id": str(req.id), "expires_at": req.expires_at.isoformat(), "number": req.number}


async def session_push_result(session: AsyncSession, row: AdminSession, user: User, request_id: uuid.UUID, channel: str, wait: int) -> str:
    await session.commit()   # не держать соединение из пула на время ожидания
    req = await authflow.wait_decision(sessionmaker(), request_id, time.monotonic() + wait)
    if req is None or req.user_id != user.id or req.channel != channel or req.session_ref != row.id:
        raise HTTPException(404, {"code": "not_found", "message": "Запрос не найден"})
    if req.status == "approved":
        # одобрение одноразовое: гасим атомарно, повторный опрос (или другая сессия) его не используют
        used = await session.scalar(update(AuthRequest).where(AuthRequest.id == req.id, AuthRequest.status == "approved")
                                    .values(status="consumed").returning(AuthRequest.id))
        return "approved" if used else "consumed"
    return req.status


async def session_sms_answer(session: AsyncSession, row: AdminSession, user: User, request_id: uuid.UUID, channel: str, code: str, ip: str, event: str) -> None:
    """Код из SMS. Неверный, просроченный или чужой запрос — исключение."""
    req = await session.get(AuthRequest, request_id)
    if req is None or req.method != "sms" or req.user_id != user.id or req.channel != channel or req.session_ref != row.id:
        raise HTTPException(404, {"code": "not_found", "message": "Запрос не найден"})
    outcome = await authflow.answer_challenge(session, request_id, code)
    if outcome.status == "accept":
        req.status = "consumed"   # как у push: подтверждение одноразовое
        return
    audit(session, event, actor=user.login, ip=ip, result="fail", severity="warning", method="sms")
    await session.commit()
    if outcome.status == "challenge":
        raise HTTPException(401, {"code": "invalid_otp", "message": "Код не подошёл. Проверьте цифры и введите ещё раз"})
    raise HTTPException(401, {"code": "sms_over", "message": "Этот код больше не действует. Запросите новый"})


def _rp(request: Request) -> str | None:
    return webauthn.rp_id(request.headers.get("host", ""))


class KeyAnswer(BaseModel):
    ticket: str = Field(max_length=64)
    response: dict = Field(description="Ответ navigator.credentials в виде JSON")


async def key_login_begin(session: AsyncSession, row: AdminSession, user: User, request: Request) -> dict:
    try:
        out = await webauthn.login_begin(session, user, row.id, _rp(request) or "")
    except webauthn.KeyRejected:
        raise HTTPException(400, {"code": "no_factor", "message": "Для этого адреса ключ безопасности не подключён"}) from None
    await session.commit()
    return out


async def key_login_finish(session: AsyncSession, row: AdminSession, user: User, body: KeyAnswer, ip: str, event: str) -> None:
    try:
        await webauthn.login_finish(session, user, row.id, body.ticket, body.response)
    except webauthn.KeyRejected:
        audit(session, event, actor=user.login, ip=ip, result="fail", severity="warning", reason="key_rejected")
        await session.commit()
        raise HTTPException(400, {"code": "key_rejected", "message": "Ключ не подошёл. Попробуйте ещё раз или выберите другой способ"}) from None


@router.post("/auth/mfa/key/begin")
async def mfa_key_begin(request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _pending_session(request, session)
    await check_login_rate(session, client_ip(request), user.login)
    _require_password_changed(user)
    await check_lock(session, user)
    return await key_login_begin(session, row, user, request)


@router.post("/auth/mfa/key")
async def mfa_key(body: KeyAnswer, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _pending_session(request, session)
    _require_password_changed(user)
    await check_lock(session, user)
    await key_login_finish(session, row, user, body, client_ip(request), "admin.mfa")
    return await _mfa_ok(session, row, user, client_ip(request), "webauthn")


@router.post("/auth/mfa/push")
async def mfa_push(request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _pending_session(request, session)
    await check_login_rate(session, client_ip(request), user.login)
    _require_password_changed(user)
    await check_lock(session, user)
    return await session_push(session, row, user, client_ip(request), device_of(request), "admin", "Панель управления MFA Gate")


@router.get("/auth/mfa/push/{request_id}")
async def mfa_push_status(request_id: uuid.UUID, request: Request, wait: int = Query(0, ge=0, le=25),
                          session: AsyncSession = Depends(get_session)):
    row, user = await _pending_session(request, session)
    status = await session_push_result(session, row, user, request_id, "admin", wait)
    if status == "approved":
        return {"status": "approved", "me": await _mfa_ok(session, row, user, client_ip(request), "push")}
    return {"status": status}


@router.post("/auth/mfa/sms")
async def mfa_sms(request: Request, session: AsyncSession = Depends(get_session)):
    """Код по SMS для входа в панель; работает, только если это разрешено в настройках SMS."""
    row, user = await _pending_session(request, session)
    await check_login_rate(session, client_ip(request), user.login)
    _require_password_changed(user)
    await check_lock(session, user)
    if not await sms.for_panel(session):
        raise HTTPException(403, {"code": "method_not_allowed", "message": "Вход в панель по SMS не разрешён"})
    return await session_push(session, row, user, client_ip(request), device_of(request), "admin", "Панель управления MFA Gate", "sms")


@router.post("/auth/mfa/sms/{request_id}")
async def mfa_sms_answer(request_id: uuid.UUID, body: CodeIn, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _pending_session(request, session)
    ip = client_ip(request)
    await check_login_rate(session, ip, user.login)
    _require_password_changed(user)
    if not await sms.for_panel(session):   # разрешение могли снять, пока код был в пути
        raise HTTPException(403, {"code": "method_not_allowed", "message": "Вход в панель по SMS не разрешён"})
    await session_sms_answer(session, row, user, request_id, "admin", body.code, ip, "admin.mfa")
    return await _mfa_ok(session, row, user, ip, "sms")


async def _require_no_factor(session: AsyncSession, user: User) -> None:
    """Первичная настройка в сессии «только пароль» допустима, лишь пока у администратора нет НИ ОДНОГО фактора —
    иначе знание пароля позволило бы подменить второй фактор (например, у входящего только через телефон)."""
    # учитываются и отозванные устройства: иначе отвязка телефона по device_secret + пароль открыли бы подмену фактора
    if (await session.scalar(select(TotpFactor.id).where(TotpFactor.user_id == user.id, TotpFactor.status == "active").limit(1))
            or await session.scalar(select(Device.id).where(Device.user_id == user.id).limit(1))
            or await session.scalar(select(SecurityKey.id).where(SecurityKey.user_id == user.id).limit(1))
            or await session.scalar(select(MessengerLink.id).where(MessengerLink.user_id == user.id).limit(1))
            or await authflow.user_methods(session, user, await panel_methods(session))):
        # мессенджер слабее телефона с ключом, поэтому панель его не принимает, а кабинет с ним не даёт добавить более сильный способ
        raise HTTPException(409, {"code": "already_enrolled", "message": "Второй фактор уже подключался — войдите с ним; "
                                  "если подключён только мессенджер, код или телефон выдаст главный администратор; "
                                  "если телефон утерян, нужен аварийный код (mfagatectl emergency) или главный администратор"})


@router.post("/auth/totp-setup")
async def totp_setup(request: Request, session: AsyncSession = Depends(get_session)):
    """Первичное подключение TOTP администратором без факторов. Доступно только в неподтверждённой сессии после пароля."""
    row, user = await _pending_session(request, session)
    _require_password_changed(user)
    await _require_no_factor(session, user)
    issued = await authflow.issue_totp(session, user, "Вход в панель")
    await session.commit()
    return issued


@router.post("/auth/totp-setup/{factor_id}")
async def totp_setup_confirm(factor_id: uuid.UUID, body: CodeIn, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _pending_session(request, session)
    _require_password_changed(user)
    await _require_no_factor(session, user)
    factor = await session.get(TotpFactor, factor_id)
    if factor is None or factor.user_id != user.id or factor.status != "pending":
        raise HTTPException(404, {"code": "not_found", "message": "Фактор не найден"})
    secret = box().decrypt(factor.secret_enc, aad=b"totp:" + str(factor.id).encode())
    step = totp.verify(secret, body.code)
    if step is None:
        raise HTTPException(400, {"code": "invalid_otp", "message": "Код не подошёл — проверьте время на телефоне"})
    factor.status, factor.last_step = "active", step
    await authflow.factor_activated(session, user)
    audit(session, "totp.enrolled", actor=user.login, target=str(factor.id), ip=client_ip(request))
    return await _mfa_ok(session, row, user, client_ip(request), "totp_setup")


@router.get("/auth/me")
async def me(request: Request, session: AsyncSession = Depends(get_session)):
    found = await admin_session(request, session)
    if found is None:
        raise HTTPException(401, {"code": "unauthenticated", "message": "Требуется вход"})
    row, user = found
    return await _me(session, user, row)


@router.post("/auth/logout")
async def logout(request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    found = await admin_session(request, session)
    if found is not None:
        await session.delete(found[0])
        await session.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


# ------------------------------------------------------------------------------------------- интеграционный API
class AccessRequestIn(BaseModel):
    login: str = Field(min_length=1, max_length=255)
    password: str | None = Field(None, max_length=1024, description="Не передавать, если первый фактор проверил шлюз")
    otp: str | None = Field(None, max_length=16)
    resource_id: uuid.UUID | None = None
    source_ip: str | None = Field(None, max_length=64)
    client_name: str | None = Field(None, max_length=255)
    choose: bool = Field(False, description="Приложение умеет спросить: при нескольких способах вернётся status=choice и methods")
    number: bool = Field(False, description="Приложение покажет сотруднику число из поля number ответа: его спросит телефон, если включена сверка числа")


class AnswerIn(BaseModel):
    code: str = Field(min_length=3, max_length=64, description="Код, а при status=choice — ещё и выбранный способ: push, telegram, max или sms")
    number: bool = Field(False, description="То же, что в запросе доступа: приложение покажет число из ответа")


STATUS_MAP = {"approved": "accepted", "allowed": "accepted", "pending": "pending", "denied": "rejected", "rejected": "rejected",
              "expired": "rejected"}


def _ar(req: AuthRequest) -> dict:
    status = STATUS_MAP.get(req.status, "rejected")
    message = authflow.public_message(req.reason) if req.reason else ""
    if status == "pending" and req.method in ("totp", "sms", "choice"):
        status = "choice" if req.method == "choice" else "challenge"
        if req.method == "sms":
            message = sms.WRONG if req.attempts else sms.PROMPT
    return {"id": str(req.id), "status": status, "reason": req.reason, "message": message,
            "method": req.method, "expires_at": req.expires_at.isoformat() if req.expires_at else None,
            "number": req.number if status == "pending" else None}


@router.post("/access-requests", tags=["integration"])
async def create_access_request(body: AccessRequestIn, p: Principal = Depends(need("auth:write")),
                                session: AsyncSession = Depends(get_session)):
    bound = p.api_client.resource_id if p.api_client else None
    if bound and body.resource_id and body.resource_id != bound:
        raise HTTPException(403, {"code": "resource_mismatch", "message": "Ключ привязан к другому ресурсу"})
    resource_id = bound or body.resource_id
    resource = await session.get(Resource, resource_id) if resource_id else None
    if resource_id and resource is None:
        raise HTTPException(404, {"code": "not_found", "message": "Ресурс не найден"})
    outcome = await authflow.begin(session, login=body.login, password=body.password, otp=body.otp, resource=resource, channel="api",
                                   client_name=body.client_name or (p.api_client.name if p.api_client else p.name),
                                   source_ip=body.source_ip, api_client_id=p.api_client.id if p.api_client else None, choose=body.choose, number=body.number)
    await session.commit()
    req = await session.get(AuthRequest, outcome.request_id)
    return _ar(req) | ({"methods": outcome.methods} if outcome.status == "choice" else {})


async def _own(session: AsyncSession, request_id: uuid.UUID, p: Principal) -> AuthRequest:
    req = await session.get(AuthRequest, request_id)
    if req is None or req.channel != "api" or (p.api_client and req.api_client_id != p.api_client.id):
        raise HTTPException(404, {"code": "not_found", "message": "Запрос не найден"})
    return req


@router.get("/access-requests/{request_id}", tags=["integration"])
async def access_request_status(request_id: uuid.UUID, wait: int = Query(0, ge=0, le=30), p: Principal = Depends(need("auth:write")),
                                session: AsyncSession = Depends(get_session)):
    await _own(session, request_id, p)
    await session.commit()   # не держать соединение из пула на время ожидания
    req = await authflow.wait_decision(sessionmaker(), request_id, time.monotonic() + wait)
    return _ar(req)


@router.post("/access-requests/{request_id}/otp", tags=["integration"])
async def access_request_otp(request_id: uuid.UUID, body: AnswerIn, p: Principal = Depends(need("auth:write")),
                             session: AsyncSession = Depends(get_session)):
    await _own(session, request_id, p)
    await authflow.answer_challenge(session, request_id, body.code, body.number)
    await session.commit()
    return _ar(await session.get(AuthRequest, request_id))
