"""Портал сотрудника: вход доменной учётной записью, первичная настройка второго фактора, управление своими факторами.

Вход: пароль → второй фактор (TOTP, push, запасной код). Без единого фактора — мастер настройки, но только при первой
регистрации (или по разрешению администратора), из сетей MFA_GATE_PORTAL_ENROLL_NETWORKS и для групп
MFA_GATE_PORTAL_ENROLL_GROUPS (docs/adr/0017). Добавлять и удалять факторы можно только в сессии, подтверждённой вторым фактором.
"""
from __future__ import annotations

import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..db import get_session
from ..models import AdminSession, AuthRequest, Device, MessengerLink, OneTimeToken, Policy, SecurityKey, SsoApp, TotpFactor, User
from ..security import totp
from ..security.crypto import box, new_token, sha256_hex
from ..services import authflow, desk, messenger, sso, vpn, webauthn, webgate
from ..services.audit import audit
from ..services.policy import DEFAULT_METHODS, METHODS, evaluate
from .auth import CodeIn, KeyAnswer, LoginIn, _rp, check_lock, key_login_begin, key_login_finish, session_push, session_push_result
from .deps import PORTAL_COOKIE, check_login_rate, client_ip, cookie_secure, in_networks, network_ip, portal_session
from .manage import issue_enrollment, vpn_profile_response

router = APIRouter(prefix="/api/v1/portal", tags=["portal"])
TITLE = "Личный кабинет MFA Gate"
PENDING_MINUTES = 15          # сессия до второго фактора (вход или первичная настройка)
BACKUP_CODES = 10
BACKUP_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"   # без похожих символов: 0/o, 1/l/i


def _norm_code(code: str) -> str:
    return "".join(code.lower().split()).replace("-", "")


def _backup_hash(user: User, code: str) -> str:
    return totp.hash_backup(settings().master_key, str(user.id), _norm_code(code))


def new_backup_codes() -> list[str]:
    raw = ("".join(secrets.choice(BACKUP_ALPHABET) for _ in range(10)) for _ in range(BACKUP_CODES))
    return [f"{c[:5]}-{c[5:]}" for c in raw]


async def _methods(session: AsyncSession, user: User) -> list[str]:
    """Способы, которые политика разрешает пользователю вне привязки к ресурсу."""
    policies = (await session.scalars(select(Policy).where(Policy.enabled))).all()
    decision = evaluate(policies, None, await authflow._groups(session, user))
    bots = await messenger.bots(session)
    return [m for m in (decision.methods if decision.action == "mfa" else DEFAULT_METHODS) if m in bots or m not in messenger.TITLES]


async def _factors(session: AsyncSession, user: User) -> dict:
    totps = (await session.scalars(select(TotpFactor).where(TotpFactor.user_id == user.id, TotpFactor.status == "active")
                                   .order_by(TotpFactor.created_at))).all()
    devices = (await session.scalars(select(Device).where(Device.user_id == user.id, Device.status == "active")
                                     .order_by(Device.created_at))).all()
    links = (await session.scalars(select(MessengerLink).where(MessengerLink.user_id == user.id).order_by(MessengerLink.created_at))).all()
    keys = (await session.scalars(select(SecurityKey).where(SecurityKey.user_id == user.id).order_by(SecurityKey.created_at))).all()
    backup = await session.scalar(select(func.count()).select_from(OneTimeToken).where(
        OneTimeToken.user_id == user.id, OneTimeToken.purpose == "backup_code", OneTimeToken.used_at.is_(None)))
    dt = lambda v: v.isoformat() if v else None   # noqa: E731
    return {"totp": [{"id": str(f.id), "name": f.name, "created_at": dt(f.created_at), "last_used_at": dt(f.last_used_at)} for f in totps],
            "devices": [{"id": str(d.id), "name": d.name, "platform": d.platform, "app_version": d.app_version, "push": d.push_provider,
                         "created_at": dt(d.created_at), "last_seen_at": dt(d.last_seen_at)} for d in devices],
            "messengers": [{"id": str(x.id), "kind": x.kind, "name": x.name, "created_at": dt(x.created_at), "last_used_at": dt(x.last_used_at)}
                           for x in links],
            "keys": [{"id": str(k.id), "name": k.name, "host": k.rp_id, "created_at": dt(k.created_at), "last_used_at": dt(k.last_used_at)} for k in keys],
            "backup_codes_left": backup or 0}


async def _enroll_denied(session: AsyncSession, user: User, ip: str) -> str | None:
    """Почему нельзя настроить первый фактор по одному паролю (None — можно). ip — из network_ip()."""
    cfg = settings()
    if user.mfa_enrolled_at is not None:
        permit = await session.scalar(select(OneTimeToken.id).where(
            OneTimeToken.user_id == user.id, OneTimeToken.purpose == "reenroll", OneTimeToken.used_at.is_(None),
            OneTimeToken.expires_at > datetime.now(UTC)).limit(1))
        if permit is None:
            return "reenroll"
    if not in_networks(ip, cfg.portal_enroll_networks):
        return "network" if ip else "proxy"
    allowed = {g.strip().lower() for g in cfg.portal_enroll_groups.split(",") if g.strip()}
    if allowed and not (allowed & await authflow._groups(session, user)):
        return "group"
    return None


async def _state(session: AsyncSession, row: AdminSession, user: User, request: Request) -> dict:
    factors = await _factors(session, user)
    rp = _rp(request)
    login_methods = await authflow.user_methods(session, user, METHODS, rp) + (["backup"] if factors["backup_codes_left"] else [])
    denied = None
    if row.mfa_passed:
        stage = "ready"
    elif login_methods:
        stage = "mfa"
    else:
        denied = await _enroll_denied(session, user, network_ip(request))
        stage = "enroll_denied" if denied else "enroll"
    out = {"login": user.login, "display_name": user.display_name, "source": user.source, "csrf": row.csrf, "stage": stage,
           "login_methods": login_methods, "methods": await _methods(session, user), "enroll_denied": denied,
           "expires_at": row.expires_at.isoformat()}
    if stage in ("ready", "enroll"):
        out["factors"] = factors
    out["vpn"] = vpn.enabled() and row.mfa_passed
    out["keys_here"] = rp is not None   # на этом адресе браузер позволит добавить ключ безопасности
    return out


async def _session(request: Request, session: AsyncSession, *, stages: tuple[str, ...] | None = None) -> tuple[AdminSession, User]:
    found = await portal_session(request, session)
    if found is None:
        raise HTTPException(401, {"code": "unauthenticated", "message": "Сессия истекла, войдите заново"})
    row, user = found
    if request.method != "GET" and request.headers.get("x-csrf-token") != row.csrf:
        raise HTTPException(403, {"code": "csrf", "message": "Нет CSRF-токена"})
    if stages == ("ready",) and not row.mfa_passed:
        raise HTTPException(401, {"code": "mfa_required", "message": "Требуется второй фактор"})
    if stages and "enroll" in stages and not row.mfa_passed:
        state = await _state(session, row, user, request)
        if state["stage"] != "enroll":
            raise HTTPException(403, {"code": "enroll_not_allowed", "message": "Настройка без второго фактора недоступна",
                                      "reason": state["enroll_denied"] or state["stage"]})
    elif row.mfa_passed and row.expires_at - datetime.now(UTC) < timedelta(minutes=settings().admin_session_minutes - 1):
        row.expires_at = datetime.now(UTC) + timedelta(minutes=settings().admin_session_minutes)   # скользящий срок
        await session.commit()
    return row, user


async def _confirmed(session: AsyncSession, row: AdminSession, user: User, request: Request, method: str) -> dict:
    row.mfa_passed, row.method, row.confirmed_at = True, "totp" if method == "totp_setup" else method, datetime.now(UTC)
    row.expires_at = datetime.now(UTC) + timedelta(minutes=settings().admin_session_minutes)
    user.last_login_at, user.failed_attempts, user.locked_until = datetime.now(UTC), 0, None
    audit(session, "portal.login", actor=user.login, ip=client_ip(request), method=method)
    await session.commit()
    return await _state(session, row, user, request)


# ------------------------------------------------------------------------------------------------------- вход
APP_RELEASES = "https://github.com/calleograph/mfa-gate/releases"
APP_FLAVORS = (("gms", "Android с сервисами Google", "Большинство телефонов: уведомление о входе приходит, даже когда приложение закрыто."),
               ("foss", "Android без сервисов Google", "Huawei и телефоны без Google: приложение само держит соединение с сервером."))

DESKTOP_APPS = (("windows", "Windows 10 и 11", "windows.exe"), ("macos-arm64", "macOS: M1 и новее", "macos-arm64.pkg"),
                ("macos-x64", "macOS: Intel", "macos-x64.pkg"), ("linux", "Ubuntu и Debian", "linux-amd64.deb"))


@lru_cache(maxsize=2)
def _app_links(version: str) -> dict:
    base = f"{APP_RELEASES}/download/v{version}"
    items = [{"flavor": flavor, "title": title, "text": text, "url": f"{base}/mfa-gate-authenticator-{version}-{flavor}.apk"}
             for flavor, title, text in APP_FLAVORS]
    for item in items:
        item["qr_svg"] = totp.qr_svg(item["url"])
    desktop = [{"os": os, "title": title, "url": f"{base}/mfa-gate-vpn-{version}-{file}"} for os, title, file in DESKTOP_APPS]
    server = [{"os": os, "url": f"{base}/mfa-gate-login-{version}-{file}"} for os, file in (("linux", "linux-amd64.deb"), ("windows", "windows.exe"))]
    return {"version": version, "android": items, "desktop": desktop, "server": server, "releases": f"{APP_RELEASES}/tag/v{version}"}


@router.get("/app")
async def app_download():
    """Android-приложение той же версии, что и сервер: ссылки на APK и QR-коды для скачивания с экрана компьютера. Без входа."""
    links = _app_links(settings().version)
    # без FCM сборка для Google не покажет запрос при закрытом приложении; foss держит соединение сама и работает на любом телефоне
    return links if settings().push_fcm_credentials_file else {**links, "android": links["android"][1:]}


@router.post("/login")
async def login(body: LoginIn, request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    ip = client_ip(request)
    await check_login_rate(session, ip, body.login)
    user, reason = await authflow.primary(session, body.login, body.password)
    if not reason and user is not None:
        policies = (await session.scalars(select(Policy).where(Policy.enabled))).all()
        if evaluate(policies, None, await authflow._groups(session, user)).action == "deny":
            reason = "policy_deny"
    if not reason and user is not None and user.must_change_password:
        reason = "password_change_required"
    if reason or user is None:
        audit(session, "portal.login", actor=body.login.strip().lower(), ip=ip, result="fail", severity="warning", reason=reason)
        await session.commit()
        message = {"policy_deny": "Вход сюда не разрешён, обратитесь к администратору",
                   "password_change_required": "Сначала смените временный пароль в панели управления"}.get(reason, authflow.GENERIC_PRIMARY)
        raise HTTPException(401, {"code": "bad_credentials", "message": message})
    token = new_token()
    row = AdminSession(id=sha256_hex(token), kind="portal", user_id=user.id, csrf=new_token(16), ip=ip,
                       expires_at=datetime.now(UTC) + timedelta(minutes=PENDING_MINUTES))
    session.add(row)
    await session.flush()
    state = await _state(session, row, user, request)
    if state["stage"] == "enroll_denied":
        audit(session, "portal.enroll_denied", actor=user.login, ip=ip, result="fail", severity="warning", reason=state["enroll_denied"])
    await session.commit()
    response.set_cookie(PORTAL_COOKIE, token, httponly=True, secure=cookie_secure(request), samesite="strict", path="/")
    return state


@router.get("/me")
async def me(request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session)
    return await _state(session, row, user, request)


@router.post("/logout")
async def logout(request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    found = await portal_session(request, session)
    if found is not None:
        await session.execute(delete(AdminSession).where(AdminSession.parent_id == found[0].id))   # и открытые из этого сеанса сайты
        await session.delete(found[0])
        await session.commit()
    response.delete_cookie(PORTAL_COOKIE, path="/")
    return {"ok": True}


class SsoOutIn(BaseModel):
    request: str = Field(max_length=20_000)


@router.post("/sso/logout")
async def sso_logout(body: SsoOutIn, request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    """Сайт попросил закончить и общий сеанс: закрывает кабинет с открытыми из него сайтами и возвращает адрес, куда вернуть браузер."""
    try:
        data = sso.unseal(body.request)
    except sso.SsoError as exc:
        raise _sso_fail(str(exc)) from None
    await logout(request, response, session)
    return {"redirect": data["to"] or None}


@router.post("/mfa")
async def mfa(body: CodeIn, request: Request, session: AsyncSession = Depends(get_session)):
    """Код TOTP или запасной код."""
    ip = client_ip(request)
    row, user = await _session(request, session)
    await check_login_rate(session, ip, user.login)
    await check_lock(session, user)
    if await authflow.verify_totp(session, user, body.code):
        return await _confirmed(session, row, user, request, "totp")
    now = datetime.now(UTC)
    used = await session.scalar(update(OneTimeToken).where(
        OneTimeToken.user_id == user.id, OneTimeToken.purpose == "backup_code", # shortcut: принимаем и sha256 кодов 0.3.0; убрать, когда они выйдут из оборота
        OneTimeToken.token_hash.in_((_backup_hash(user, body.code), sha256_hex(_norm_code(body.code)))),
        OneTimeToken.used_at.is_(None)).values(used_at=now).returning(OneTimeToken.id))
    if used:
        audit(session, "portal.backup_code_used", actor=user.login, ip=ip, severity="warning")
        return await _confirmed(session, row, user, request, "backup_code")
    await authflow._record_failure(session, user)
    audit(session, "portal.mfa", actor=user.login, ip=ip, result="fail", severity="warning")
    await session.commit()
    raise HTTPException(401, {"code": "invalid_otp", "message": "Неверный или уже использованный код"})


@router.post("/mfa/push")
async def mfa_push(request: Request, method: Literal["push", "telegram", "max"] = "push", session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session)
    await check_login_rate(session, client_ip(request), user.login)
    await check_lock(session, user)
    return await session_push(session, row, user, client_ip(request), "portal", TITLE, method)


@router.get("/mfa/push/{request_id}")
async def mfa_push_status(request_id: uuid.UUID, request: Request, wait: int = Query(0, ge=0, le=25),
                          session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session)
    status = await session_push_result(session, row, user, request_id, "portal", wait)
    if status == "approved":
        method = await session.scalar(select(AuthRequest.method).where(AuthRequest.id == request_id))
        return {"status": "approved", "me": await _confirmed(session, row, user, request, method)}
    return {"status": status}


# --------------------------------------------------------------------------------------------- единый вход на сайты
SSO_ERRORS = {"bad_request": "Сайт прислал запрос, который не удалось разобрать.", "expired": "Время на вход вышло. Откройте сайт заново.",
              "unknown_app": "Этот сайт не подключён к MFA Gate или отключён администратором.",
              "no_email": "Сайт узнаёт сотрудников по почте, а у вашей учётной записи она не указана. Обратитесь к администратору."}


def _sso_fail(code: str) -> HTTPException:
    return HTTPException(400, {"code": f"sso_{code}", "message": SSO_ERRORS[code]})


class SsoIn(BaseModel):
    request: str | None = Field(None, max_length=30_000, description="Запрос сайта из адреса страницы")
    app_id: uuid.UUID | None = Field(None, description="Ресурс: вход из кабинета, без запроса сайта (только SAML)")


async def _sso_app(session: AsyncSession, resource_id: str | uuid.UUID | None) -> SsoApp:
    app = await session.scalar(select(SsoApp).where(SsoApp.resource_id == resource_id))
    if app is None or not app.resource.enabled:
        raise _sso_fail("unknown_app")
    return app


@router.get("/sso")
async def sso_info(request: str = Query(max_length=30_000), session: AsyncSession = Depends(get_session)):
    """Название сайта для экрана входа. Без входа: запрос зашифрован сервером, перебрать сайты нельзя."""
    try:
        app = await _sso_app(session, sso.unseal(request)["app"])
    except sso.SsoError as exc:
        raise _sso_fail(str(exc)) from None
    return {"name": app.resource.name}


@router.get("/apps")
async def my_apps(request: Request, session: AsyncSession = Depends(get_session)):
    """Сайты, которые сотруднику разрешены и открываются из кабинета."""
    _, user = await _session(request, session, stages=("ready",))
    policies = (await session.scalars(select(Policy).where(Policy.enabled))).all()
    groups = await authflow._groups(session, user)
    apps = sorted((await session.scalars(select(SsoApp))).all(), key=lambda a: a.resource.name.lower())
    return {"items": [{"id": str(a.resource_id), "name": a.resource.name, "description": a.resource.description, "category": a.category,
                       "kind": a.protocol,
                       "url": webgate.tile_url(a)}
                      for a in apps if a.resource.enabled and (a.launch_url or a.protocol != "oidc") and webgate.visible(a, groups)
                      and (a.protocol != "web" or webgate.enabled()) and (a.protocol not in desk.PROTOCOLS or desk.enabled())
                      and evaluate(policies, a.resource_id, groups).action != "deny"]}


async def _admit(session: AsyncSession, row: AdminSession, user: User, app: SsoApp, ip: str, data: dict,
                 rp: str | None) -> tuple[AuthRequest, dict | None]:
    """Пускают ли правила в ресурс каталога. Второе значение — нужно подтвердить вход ещё раз; запрет — исключение 403."""
    policies = (await session.scalars(select(Policy).where(Policy.enabled))).all()
    groups = await authflow._groups(session, user)
    decision = evaluate(policies, app.resource_id, groups)
    req = AuthRequest(login=user.login, user_id=user.id, channel="sso", client_name=app.resource.name, source_ip=ip, resource_id=app.resource_id,
                      resource_name=app.resource.name, method=row.method, policy_id=decision.policy.id if decision.policy else None,
                      decided_at=datetime.now(UTC))
    if decision.action == "deny" or not webgate.visible(app, groups):
        req.status, req.reason = "rejected", "policy_deny"
        session.add(req)
        audit(session, "sso.login", actor=user.login, target=app.resource.name, ip=ip, result="fail", severity="warning", reason="policy_deny")
        await session.commit()
        raise HTTPException(403, {"code": "policy_deny", "message": f"Вход на «{app.resource.name}» вам не разрешён. Обратитесь к администратору."})
    # сессию подтвердили способом, который этому сайту не подходит (или давно, а сайт просит заново), — подтверждаем ещё раз
    fresh = row.confirmed_at is not None and ("max_age" not in data or row.confirmed_at.timestamp() >= data["at"] - data["max_age"])
    if not fresh or (decision.action == "mfa" and row.method not in decision.methods):
        ways = await authflow.user_methods(session, user, decision.methods, rp)
        if not ways:
            raise HTTPException(403, {"code": "no_factor", "message": f"Для «{app.resource.name}» нужен другой способ входа. "
                                      "Подключите его в личном кабинете или обратитесь к администратору."})
        return req, {"step_up": ways, "name": app.resource.name}
    return req, None


@router.post("/sso")
async def sso_enter(body: SsoIn, request: Request, session: AsyncSession = Depends(get_session)):
    """Решение о входе на сайт: политика сайта, при необходимости повторное подтверждение, затем ответ для браузера."""
    row, user = await _session(request, session, stages=("ready",))
    ip = client_ip(request)
    try:
        data = sso.unseal(body.request) if body.request else {"app": body.app_id}
        app = await _sso_app(session, data["app"])
        if app.protocol != "saml" and not body.request:
            raise sso.SsoError("bad_request")
        target = data.get("to") or app.redirect_uris[0]
        if target not in app.redirect_uris:   # адрес убрали из настроек, пока сотрудник входил
            raise sso.SsoError("bad_request")
        req, step_up = await _admit(session, row, user, app, ip, data, _rp(request))
        if step_up:
            return step_up
        if app.protocol == "saml":
            xml = sso.saml_response(await sso.signer(session), app, user, await sso.user_groups(session, user), target, data.get("request_id"))
            out = {"post": {"url": target, "fields": {"SAMLResponse": xml} | ({"RelayState": data["state"]} if data.get("state") else {})}}
        else:
            code = new_token()
            session.add(OneTimeToken(user_id=user.id, purpose="sso_code", token_hash=sha256_hex(code), created_by=user.login,
                                     expires_at=datetime.now(UTC) + timedelta(seconds=sso.CODE_SECONDS),
                                     data=data | {"auth_time": int(row.confirmed_at.timestamp()), "parent": row.id}))
            out = {"redirect": sso.with_query(webgate.origin(app.client_id) + target, code=code) if app.protocol == "web"
                   else sso.with_query(target, code=code, state=data.get("state"), iss=sso.issuer())}
    except sso.SsoError as exc:
        raise _sso_fail(str(exc)) from None
    req.status, app.last_used_at = "approved", datetime.now(UTC)
    session.add(req)
    audit(session, "sso.login", actor=user.login, target=app.resource.name, ip=ip, method=row.method)
    await session.commit()
    return out | {"name": app.resource.name}


# ------------------------------------------------------------------------------- рабочие столы и терминалы в браузере
class DeskIn(BaseModel):
    login: str = Field("", max_length=255)
    password: str = Field("", max_length=256)
    width: int = Field(1280, ge=200, le=8192)
    height: int = Field(720, ge=200, le=8192)
    dpi: int = Field(96, ge=48, le=384)
    timezone: str = Field("", max_length=64, pattern=r"^[A-Za-z0-9_+/\-]*$")


async def _desk_app(session: AsyncSession, resource_id: uuid.UUID) -> SsoApp:
    app = await _sso_app(session, resource_id)
    if app.protocol not in desk.PROTOCOLS or not desk.enabled():
        raise _sso_fail("unknown_app")
    return app


@router.get("/desk/{resource_id}")
async def desk_info(resource_id: uuid.UUID, request: Request, session: AsyncSession = Depends(get_session)):
    """Что спросить перед подключением. Закрытый для сотрудника ресурс неотличим от несуществующего."""
    _, user = await _session(request, session, stages=("ready",))
    app = await _desk_app(session, resource_id)
    if not webgate.visible(app, await authflow._groups(session, user)):
        raise _sso_fail("unknown_app")
    g = app.gateway
    return {"name": app.resource.name, "description": app.resource.description, "protocol": app.protocol, "ask": g["login_mode"] == "ask",
            "login": user.login if user.source == "ldap" else "", "copy_out": g.get("copy_out", False), "paste_in": g.get("paste_in", False)}


@router.post("/desk/{resource_id}")
async def desk_enter(resource_id: uuid.UUID, body: DeskIn, request: Request, session: AsyncSession = Depends(get_session)):
    """Одноразовый билет для WebSocket: пароль уходит в него зашифрованным и стирается при подключении."""
    row, user = await _session(request, session, stages=("ready",))
    ip = client_ip(request)
    app = await _desk_app(session, resource_id)
    req, step_up = await _admit(session, row, user, app, ip, {}, _rp(request))
    if step_up:
        return step_up
    ticket = new_token()
    given = {"login": body.login.strip(), "password": body.password, "screen": [body.width, body.height, body.dpi], "timezone": body.timezone}
    session.add(OneTimeToken(user_id=user.id, purpose="desk_ticket", token_hash=sha256_hex(ticket), created_by=user.login,
                             expires_at=datetime.now(UTC) + timedelta(seconds=desk.TICKET_SECONDS),
                             data={"app": str(app.resource_id), "parent": row.id, "login_enc": box().encrypt(json.dumps(given), aad=b"desk:ticket")}))
    req.status, app.last_used_at = "approved", datetime.now(UTC)
    session.add(req)
    audit(session, "sso.login", actor=user.login, target=app.resource.name, ip=ip, method=row.method)
    await session.commit()
    return {"ticket": ticket, "name": app.resource.name}


# ------------------------------------------------------------------------------------------------ свои факторы
class KeyIn(KeyAnswer):
    name: str = Field("Ключ безопасности", min_length=1, max_length=128)


class TotpConfirmIn(BaseModel):
    code: str = Field(min_length=6, max_length=8)
    name: str = Field("Приложение-аутентификатор", min_length=1, max_length=128)


@router.post("/mfa/key/begin")
async def mfa_key_begin(request: Request, session: AsyncSession = Depends(get_session)):
    """Вызов для ключа безопасности: его подписывает сам ключ, браузер добавляет адрес страницы."""
    row, user = await _session(request, session)
    await check_login_rate(session, client_ip(request), user.login)
    await check_lock(session, user)
    return await key_login_begin(session, row, user, request)


@router.post("/mfa/key")
async def mfa_key(body: KeyAnswer, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session)
    await check_lock(session, user)
    await key_login_finish(session, row, user, body, client_ip(request), "portal.login")
    return await _confirmed(session, row, user, request, "webauthn")


@router.post("/keys/begin")
async def key_begin(request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready", "enroll"))
    _need_strong(row, user)
    await _need_method(session, user, "webauthn")
    if (rp := _rp(request)) is None:
        raise HTTPException(409, {"code": "keys_need_https", "message": "Ключи безопасности работают только на адресе кабинета с HTTPS"})
    out = await webauthn.register_begin(session, user, row.id, rp)
    await session.commit()
    return out


@router.post("/keys")
async def key_add(body: KeyIn, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready", "enroll"))
    _need_strong(row, user)
    try:
        key = await webauthn.register_finish(session, user, row.id, body.ticket, body.response, body.name.strip())
    except webauthn.KeyRejected:
        await session.commit()
        raise HTTPException(400, {"code": "key_rejected", "message": "Ключ не подключился. Попробуйте ещё раз"}) from None
    await authflow.factor_activated(session, user)
    audit(session, "key.enrolled", actor=user.login, target=key.name, ip=client_ip(request))
    if not row.mfa_passed:   # первый фактор: ключ только что ответил — это и есть второй фактор этой сессии
        return await _confirmed(session, row, user, request, "webauthn")
    await session.commit()
    return await _state(session, row, user, request)


@router.delete("/keys/{key_id}")
async def key_delete(key_id: uuid.UUID, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready",))
    key = await session.get(SecurityKey, key_id)
    if key is None or key.user_id != user.id:
        raise HTTPException(404, {"code": "not_found", "message": "Ключ не найден"})
    await _not_last(session, user)
    await session.delete(key)
    audit(session, "key.revoked", actor=user.login, target=key.name, ip=client_ip(request), severity="warning", via="portal")
    await session.commit()
    return await _state(session, row, user, request)


def _need_strong(row: AdminSession, user: User) -> None:
    """Администратор, вошедший через мессенджер, не может выдать себе способ сильнее: иначе мессенджер открывал бы панель управления."""
    if user.admin_role and row.method in messenger.TITLES:
        raise HTTPException(403, {"code": "weak_session", "message": "Вы вошли через мессенджер. Чтобы добавить этот способ, выйдите и войдите "
                                  "с кодом или телефоном. Если их нет — обратитесь к главному администратору."})


async def _need_method(session: AsyncSession, user: User, method: str) -> None:
    if method not in await _methods(session, user):
        raise HTTPException(403, {"code": "method_not_allowed", "message": "Этот способ запрещён политикой для вашей группы"})


@router.post("/totp")
async def totp_start(request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready", "enroll"))
    _need_strong(row, user)
    await _need_method(session, user, "totp")
    issued = await authflow.issue_totp(session, user, "Приложение-аутентификатор")
    await session.commit()
    return issued


@router.post("/totp/{factor_id}/confirm")
async def totp_confirm(factor_id: uuid.UUID, body: TotpConfirmIn, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready", "enroll"))
    _need_strong(row, user)
    factor = await session.get(TotpFactor, factor_id)
    if factor is None or factor.user_id != user.id or factor.status != "pending":
        raise HTTPException(404, {"code": "not_found", "message": "Настройка не найдена — начните заново"})
    step = totp.verify(box().decrypt(factor.secret_enc, aad=b"totp:" + str(factor.id).encode()), body.code)
    if step is None:
        raise HTTPException(400, {"code": "invalid_otp", "message": "Код не подошёл — проверьте время на телефоне"})
    factor.status, factor.last_step, factor.name = "active", step, body.name
    await authflow.factor_activated(session, user)
    audit(session, "totp.enrolled", actor=user.login, target=str(factor.id), ip=client_ip(request), via="portal")
    if not row.mfa_passed:   # первый фактор: код только что подтверждён — это и есть второй фактор этой сессии
        return await _confirmed(session, row, user, request, "totp_setup")
    await session.commit()
    return await _state(session, row, user, request)


async def _not_last(session: AsyncSession, user: User) -> None:
    f, bots = await _factors(session, user), await messenger.bots(session)
    if len(f["totp"]) + len(f["devices"]) + len(f["keys"]) + sum(x["kind"] in bots for x in f["messengers"]) <= 1:
        raise HTTPException(409, {"code": "last_factor", "message": "Это последний способ входа — сначала подключите другой"})


@router.delete("/totp/{factor_id}")
async def totp_delete(factor_id: uuid.UUID, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready",))
    factor = await session.get(TotpFactor, factor_id)
    if factor is None or factor.user_id != user.id or factor.status != "active":
        raise HTTPException(404, {"code": "not_found", "message": "Способ не найден"})
    await _not_last(session, user)
    await session.delete(factor)
    audit(session, "totp.revoked", actor=user.login, target=str(factor_id), ip=client_ip(request), severity="warning", via="portal")
    await session.commit()
    return await _state(session, row, user, request)


@router.post("/messengers/{kind}/link")
async def messenger_link(kind: Literal["telegram", "max"], request: Request, session: AsyncSession = Depends(get_session)):
    """Ссылка на бота организации: открыв её в мессенджере и нажав «Старт», сотрудник подключает его как второй фактор."""
    row, user = await _session(request, session, stages=("ready", "enroll"))
    await _need_method(session, user, kind)
    url = await messenger.issue_link(session, user, (await messenger.bots(session))[kind], user.login)
    audit(session, "messenger.link_issued", actor=user.login, target=kind, ip=client_ip(request))
    await session.commit()
    return {"url": url, "qr_svg": totp.qr_svg(url), "title": messenger.TITLES[kind], "minutes": messenger.LINK_MINUTES}


@router.delete("/messengers/{link_id}")
async def messenger_delete(link_id: uuid.UUID, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready",))
    link = await session.get(MessengerLink, link_id)
    if link is None or link.user_id != user.id:
        raise HTTPException(404, {"code": "not_found", "message": "Способ не найден"})
    if link.kind in await messenger.bots(session):   # выключенный бот входа уже не даёт — убрать его можно всегда
        await _not_last(session, user)
    await session.delete(link)
    audit(session, "messenger.unlinked", actor=user.login, target=f"{link.kind}:{link.external_id}", ip=client_ip(request), severity="warning")
    await session.commit()
    return await _state(session, row, user, request)


@router.post("/devices/enrollment")
async def device_enrollment(request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready", "enroll"))
    _need_strong(row, user)
    await _need_method(session, user, "push")
    return await issue_enrollment(session, user, user.login, client_ip(request), timedelta(minutes=PENDING_MINUTES))


@router.post("/devices/{device_id}/revoke")
async def device_revoke(device_id: uuid.UUID, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready",))
    device = await session.get(Device, device_id)
    if device is None or device.user_id != user.id or device.status != "active":
        raise HTTPException(404, {"code": "not_found", "message": "Устройство не найдено"})
    await _not_last(session, user)
    device.status, device.push_token_enc = "revoked", None
    audit(session, "device.revoked", actor=user.login, target=str(device.id), ip=client_ip(request), severity="warning", via="portal")
    await session.commit()
    return await _state(session, row, user, request)


@router.post("/backup-codes")
async def backup_codes(request: Request, session: AsyncSession = Depends(get_session)):
    """Новый набор запасных кодов; прежние неиспользованные перестают действовать. Коды показываются один раз."""
    row, user = await _session(request, session, stages=("ready",))
    _need_strong(row, user)
    await session.execute(delete(OneTimeToken).where(OneTimeToken.user_id == user.id, OneTimeToken.purpose == "backup_code"))
    codes = new_backup_codes()
    expires = datetime.now(UTC) + timedelta(days=3650)
    for code in codes:
        session.add(OneTimeToken(user_id=user.id, purpose="backup_code", token_hash=_backup_hash(user, code), expires_at=expires,
                                 created_by=user.login))
    audit(session, "portal.backup_codes_issued", actor=user.login, ip=client_ip(request))
    await session.commit()
    return {"codes": codes}


@router.get("/vpn/profile")
async def vpn_profile(request: Request, session: AsyncSession = Depends(get_session)):
    await _session(request, session, stages=("ready",))
    return await vpn_profile_response(session)


# ------------------------------------------------------------------------------------------ история и сеансы
@router.get("/history")
async def history(request: Request, session: AsyncSession = Depends(get_session)):
    _, user = await _session(request, session, stages=("ready",))
    rows = (await session.scalars(select(AuthRequest).where(AuthRequest.user_id == user.id)
                                  .order_by(AuthRequest.created_at.desc()).limit(50))).all()
    return {"items": [{"id": str(r.id), "at": r.created_at.isoformat(), "resource": r.resource_name, "channel": r.channel,
                       "method": r.method, "status": r.status, "reason": authflow.public_message(r.reason) if r.reason else None,
                       "source_ip": r.source_ip} for r in rows]}


@router.get("/sessions")
async def sessions(request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready",))
    rows = (await session.scalars(select(AdminSession).where(
        AdminSession.user_id == user.id, AdminSession.kind == "portal", AdminSession.mfa_passed,
        AdminSession.expires_at > datetime.now(UTC)).order_by(AdminSession.created_at.desc()))).all()
    return {"items": [{"id": r.id[:16], "ip": r.ip, "created_at": r.created_at.isoformat(), "current": r.id == row.id} for r in rows]}


@router.delete("/sessions/{session_id}")
async def end_session(session_id: str, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready",))
    if len(session_id) != 16 or set(session_id) - set("0123456789abcdef") or row.id.startswith(session_id):
        raise HTTPException(404, {"code": "not_found", "message": "Сеанс не найден"})
    res = await session.execute(delete(AdminSession).where(AdminSession.user_id == user.id, AdminSession.kind == "portal",
                                                           AdminSession.id.startswith(session_id)))
    await session.execute(delete(AdminSession).where(AdminSession.user_id == user.id, AdminSession.parent_id.startswith(session_id)))
    audit(session, "portal.session_closed", actor=user.login, ip=client_ip(request))
    await session.commit()
    if not res.rowcount:
        raise HTTPException(404, {"code": "not_found", "message": "Сеанс не найден"})
    return {"ok": True}
