"""Портал сотрудника: вход доменной учётной записью, первичная настройка второго фактора, управление своими факторами.

Вход: пароль → второй фактор (TOTP, push, запасной код). Без единого фактора — мастер настройки, но только при первой
регистрации (или по разрешению администратора), из сетей MFA_GATE_PORTAL_ENROLL_NETWORKS и для групп
MFA_GATE_PORTAL_ENROLL_GROUPS (docs/adr/0017). Добавлять и удалять факторы можно только в сессии, подтверждённой вторым фактором.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Literal
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..db import get_session, sessionmaker
from ..models import (ActiveSyncDevice, AdminSession, AuthRequest, Device, Group, LdapDirectory, MessengerLink, OneTimeToken, Resource, SecurityKey, SsoApp,
                      TotpFactor, User)
from ..security import totp
from ..security.crypto import box, new_token, sha256_hex
from ..security.secretbox import SecretBoxError
from ..services import authflow, branding, desk, entra, kerberos, ldap, limits, messenger, proof, saml_login, sso, vpn, webauthn, webgate
from ..services.audit import audit
from ..services.policy import DEFAULT_METHODS, METHODS
from .auth import (PANEL_METHODS, CodeIn, KeyAnswer, LoginIn, _rp, check_lock, key_login_begin, key_login_finish, session_push,
                   session_push_result, session_sms_answer)
from .deps import (PORTAL_COOKIE, RateLimiter, check_address_rate, check_login_rate, check_reset_rate, client_ip, cookie_secure, device_of, network_ip, portal_session,
                   reset_code, reset_push)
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


async def _methods(session: AsyncSession, user: User, ip: str) -> list[str]:
    """Способы, которые политика разрешает пользователю вне привязки к ресурсу."""
    decision = (await authflow.rules(session, user, ip))[1](None)
    bots = await messenger.bots(session)
    return [m for m in (decision.methods if decision.action == "mfa" else DEFAULT_METHODS) if m in bots or m not in messenger.TITLES]


async def _login_ways(session: AsyncSession, user: User, request: Request) -> list[str]:
    """Чем сотрудник может подтвердить вход в кабинет. Подключённое годится всегда, SMS — только там, где её разрешило правило."""
    allowed = METHODS if "sms" in await _methods(session, user, network_ip(request)) else [*DEFAULT_METHODS, "express"]
    return await authflow.user_methods(session, user, allowed, _rp(request))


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


async def _password_directory(session: AsyncSession, user: User, setting: Literal["password_change", "password_reset"]) -> LdapDirectory | None:
    """Каталог сотрудника, если смена (или сброс) пароля в нём включена."""
    if user.source != "ldap" or not user.directory_id or not user.external_id:
        return None
    directory = await session.get(LdapDirectory, user.directory_id)
    return directory if directory is not None and directory.enabled and getattr(directory, setting) else None


async def _portal_denied(session: AsyncSession, user: User, request: Request) -> bool:
    return (await authflow.rules(session, user, network_ip(request)))[1](None).action == "deny"


async def _state(session: AsyncSession, row: AdminSession, user: User, request: Request) -> dict:
    rp = _rp(request)
    if row.kind != "portal":   # сначала новый пароль: ни настройки способов входа, ни кабинета до него нет
        ways = await _login_ways(session, user, request) + (["backup"] if (await _factors(session, user))["backup_codes_left"] else [])
        directory = row.mfa_passed and row.kind == "reset" and await _password_directory(session, user, "password_reset")
        return {"login": user.login, "display_name": user.display_name, "csrf": row.csrf, "stage": "password" if row.mfa_passed else "mfa",
                "mode": row.kind, "login_methods": ways, "expires_at": row.expires_at.isoformat(), "unlock": bool(directory and directory.kind == "ad")}
    factors = await _factors(session, user)
    login_methods = await _login_ways(session, user, request) + (["backup"] if factors["backup_codes_left"] else [])
    denied = None
    if row.mfa_passed:
        stage = "ready"
    elif login_methods:
        stage = "mfa"
    else:
        denied = await authflow.enroll_denied(session, user, network_ip(request))
        stage = "enroll_denied" if denied else "enroll"
    out = {"login": user.login, "display_name": user.display_name, "source": user.source, "csrf": row.csrf, "stage": stage,
           "login_methods": login_methods, "methods": await _methods(session, user, network_ip(request)), "enroll_denied": denied,
           "expires_at": row.expires_at.isoformat()}
    if stage in ("ready", "enroll"):
        out["factors"] = factors
    out["vpn"] = vpn.enabled() and row.mfa_passed
    out["keys_here"] = rp is not None   # на этом адресе браузер позволит добавить ключ безопасности
    out["password"] = row.mfa_passed and await _password_directory(session, user, "password_change") is not None
    return out


async def _session(request: Request, session: AsyncSession, *, stages: tuple[str, ...] | None = None,
                   kinds: tuple[str, ...] = ()) -> tuple[AdminSession, User]:
    found = await portal_session(request, session, *kinds)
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
    elif row.kind == "portal" and row.mfa_passed:
        minutes = await _minutes(session, user)
        if abs(row.expires_at - datetime.now(UTC) - timedelta(minutes=minutes)) > timedelta(minutes=1):   # скользящий срок, без записи на каждый запрос
            row.expires_at = datetime.now(UTC) + timedelta(minutes=minutes)
            await session.commit()
    return row, user


async def _confirmed(session: AsyncSession, row: AdminSession, user: User, request: Request, method: str) -> dict:
    ip = client_ip(request)
    row.mfa_passed, row.method, row.confirmed_at = True, "totp" if method == "totp_setup" else method, datetime.now(UTC)
    row.expires_at = datetime.now(UTC) + timedelta(minutes=await _minutes(session, user) if row.kind == "portal" else PENDING_MINUTES)
    user.last_login_at, user.failed_attempts, user.locked_until = datetime.now(UTC), 0, None
    audit(session, "portal.login", actor=user.login, ip=ip, method=method, **({"password_expired": True} if row.kind == "expired" else {}))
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
async def app_download(session: AsyncSession = Depends(get_session)):
    """Android-приложение той же версии, что и сервер: ссылки на APK и QR-коды для скачивания с экрана компьютера; вид страниц входа. Без входа."""
    links = _app_links(settings().version)
    # без FCM сборка для Google не покажет запрос при закрытом приложении; foss держит соединение сама и работает на любом телефоне
    reset = await session.scalar(select(LdapDirectory.id).where(LdapDirectory.enabled, LdapDirectory.password_reset).limit(1))
    krb = await session.scalar(select(LdapDirectory.id).where(LdapDirectory.enabled, LdapDirectory.kerberos).limit(1))
    return {**links, "password_reset": reset is not None, "first_factor": settings().portal_mfa_first, "saml_login": saml_login.enabled(),
            "kerberos": krb is not None, "brand": await branding.public(session)} \
        | ({} if settings().push_fcm_credentials_file else {"android": links["android"][1:]})


ANY_KIND = ("portal", "expired", "reset")


async def _minutes(session: AsyncSession, user: User) -> int:
    """Срок бездействия кабинета: меньший из заданных в группах сотрудника, иначе общий."""
    limited = (await session.scalars(select(Group).where(Group.session_minutes.is_not(None)))).all()
    if limited:
        mine = await sso.user_groups(session, user)
        return min((g.session_minutes for g in limited if g.name in mine), default=settings().admin_session_minutes)
    return settings().admin_session_minutes


def _open(request: Request, response: Response, session: AsyncSession, user: User, kind: str, ip: str) -> AdminSession:
    token = new_token()
    row = AdminSession(id=sha256_hex(token), kind=kind, user_id=user.id, csrf=new_token(16), ip=ip,
                       expires_at=datetime.now(UTC) + timedelta(minutes=PENDING_MINUTES))
    session.add(row)
    response.set_cookie(PORTAL_COOKIE, token, httponly=True, secure=cookie_secure(request), samesite="strict", path="/")
    return row


@router.post("/login")
async def login(body: LoginIn, request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    if settings().portal_mfa_first:   # одинаково для всех логинов: по ответу не понять, есть ли учётная запись и фактор
        raise HTTPException(403, {"code": "mfa_first", "message": FIRST_HINT})
    ip = client_ip(request)
    await check_login_rate(session, ip, body.login)
    await proof.guard(session, request, ip, body.login)
    user, reason = await authflow.primary(session, body.login, body.password)
    kind = "portal"
    if reason == "password_expired" and user is not None and await _password_directory(session, user, "password_change"):
        kind, reason = "expired", None   # пароль верный: после второго фактора сотрудник сменит его здесь
    if not reason and user is not None and await _portal_denied(session, user, request):
        reason = "policy_deny"
    if not reason and user is not None and user.must_change_password:
        reason = "password_change_required"
    if reason or user is None:
        await proof.failed(session, ip, body.login)
        audit(session, "portal.login", actor=body.login.strip().lower(), ip=ip, result="fail", severity="warning", reason=reason)
        await session.commit()
        message = {"policy_deny": "Вход сюда не разрешён, обратитесь к администратору",
                   "password_change_required": "Сначала смените временный пароль в панели управления"}.get(reason, authflow.GENERIC_PRIMARY)
        raise HTTPException(401, {"code": "bad_credentials", "message": message})
    if kind == "expired" and not await _login_ways(session, user, request):
        audit(session, "portal.password_failed", actor=user.login, ip=ip, result="fail", severity="warning", reason="no_factor")
        await session.commit()
        raise HTTPException(403, {"code": "no_factor", "message": "Срок действия пароля истёк. Сменить его здесь может только тот, кто подключил "
                                  "подтверждение входа, а у вас оно не настроено. Смените пароль на рабочем компьютере или обратитесь к администратору."})
    row = _open(request, response, session, user, kind, ip)
    await session.flush()
    state = await _state(session, row, user, request)
    if state["stage"] == "enroll_denied":
        audit(session, "portal.enroll_denied", actor=user.login, ip=ip, result="fail", severity="warning", reason=state["enroll_denied"])
    await session.commit()
    return state


@router.get("/kerberos")
async def kerberos_login(request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    """Вход без пароля с доменного компьютера: браузер присылает билет (Negotiate). Пароль проверил KDC; второй фактор — как при обычном входе."""
    ip = client_ip(request)
    directories = (await session.scalars(select(LdapDirectory).where(LdapDirectory.enabled, LdapDirectory.kerberos))).all()
    if not directories:
        raise HTTPException(404, {"code": "kerberos_off", "message": "Вход по учётной записи Windows не включён"})
    if request.headers.get("sec-fetch-site") == "cross-site":   # чужой сайт не должен входить в кабинет под сотрудником
        raise HTTPException(403, {"code": "cross_site", "message": "Вход со стороннего сайта запрещён"})
    header = request.headers.get("authorization", "")
    if not header.startswith("Negotiate "):
        raise HTTPException(401, {"code": "negotiate", "message": "Браузер не передал билет Windows"}, headers={"WWW-Authenticate": "Negotiate"})
    await check_address_rate(session, ip)   # логин ещё не известен; офис за NAT входит разом
    try:
        token = base64.b64decode(header[len("Negotiate "):].strip(), validate=True)
    except ValueError:
        token = b""
    principal, out, directory = "", b"", None
    for candidate in directories:   # билет проверяет keytab того домена, которому он выдан
        if not candidate.kerberos_keytab_enc:
            continue
        try:
            keytab = base64.b64decode(box().decrypt(candidate.kerberos_keytab_enc, aad=b"krb:" + str(candidate.id).encode()))
            principal, out = await asyncio.to_thread(kerberos.accept, keytab, token)
            directory = candidate
            break
        except (kerberos.KerberosError, SecretBoxError):
            continue
    name, sep, realm = principal.rpartition("@")
    if directory is None or not sep or not name or "/" in name or realm != directory.kerberos_realm:   # чужой realm — отказ
        audit(session, "portal.login", actor=principal or "unknown", ip=ip, method="kerberos", result="fail", severity="warning",
              reason="kerberos_rejected")
        await session.commit()
        raise HTTPException(401, {"code": "kerberos_failed", "message": "Вход по учётной записи Windows не удался"})
    login = name.lower()
    user, reason = await authflow.kerberos_identity(session, directory, login)
    if not reason and user is not None and await _portal_denied(session, user, request):
        reason = "policy_deny"
    if not reason and user is not None and user.must_change_password:
        reason = "password_change_required"
    if reason or user is None:
        audit(session, "portal.login", actor=login, ip=ip, method="kerberos", result="fail", severity="warning", reason=reason or "unknown_user")
        await session.commit()
        raise HTTPException(401, {"code": "kerberos_failed", "message": authflow.public_message(reason) or authflow.GENERIC_PRIMARY})
    row = _open(request, response, session, user, "portal", ip)
    await session.flush()
    state = await _state(session, row, user, request)
    await session.commit()
    if out:   # взаимная проверка: клиент ждёт ответный токен службы
        response.headers["WWW-Authenticate"] = "Negotiate " + base64.b64encode(out).decode("ascii")
    return state


@router.get("/me")
async def me(request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, kinds=ANY_KIND)
    return await _state(session, row, user, request)


@router.post("/logout")
async def logout(request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    found = await portal_session(request, session, *ANY_KIND)
    if found is not None:
        await session.execute(delete(AdminSession).where(AdminSession.parent_id == found[0].id))   # и открытые из этого сеанса сайты
        await session.delete(found[0])
        await session.commit()
    response.delete_cookie(PORTAL_COOKIE, path="/")
    return {"ok": True}


# ------------------------------------------------------------------------------------------------------- вход через внешний SAML
SAML_COOKIE, SAML_PATH = "mfa_gate_saml", "/api/v1/portal/saml"   # cookie браузера, который начал вход: ответ принимается только в нём
SAML_BODY_LIMIT = 200_000


def _saml_redirect(url: str) -> RedirectResponse:
    response = RedirectResponse(url, status_code=303, headers={"Cache-Control": "no-store"})
    response.delete_cookie(SAML_COOKIE, path=SAML_PATH, secure=True, samesite="none")
    return response


async def _saml_refusal(session: AsyncSession, user: User | None, request: Request) -> str | None:
    """Через внешнего поставщика входит только существующий сотрудник: без создания записей, без администраторов панели."""
    if user is None:
        return "unknown_user"
    if user.admin_role:
        return "admin"
    if reason := await authflow.lock_user(session, user):   # заблокирован или отключён
        return reason
    if user.must_change_password:
        return "password_change_required"
    directory = await session.get(LdapDirectory, user.directory_id) if user.directory_id else None
    if user.source == "ldap" and (directory is None or not directory.enabled):
        return "directory_disabled"
    return "policy_deny" if await _portal_denied(session, user, request) else None


@router.get("/saml/login")
async def saml_login_start(request: Request, session: AsyncSession = Depends(get_session)):
    """Вход через внешнего поставщика: браузер уходит к нему. Ответ принимается только в этом браузере (cookie), один раз."""
    if not saml_login.enabled():
        raise HTTPException(404, {"code": "not_found", "message": "Не найдено"})
    await check_address_rate(session, client_ip(request))   # без входа: каждый заход пишет строку в базу
    if not cookie_secure(request):   # cookie для возврата от поставщика (SameSite=None) браузер принимает только по HTTPS
        raise HTTPException(409, {"code": "https_required", "message": "Вход через организацию работает только по HTTPS"})
    request_id, browser = "_" + secrets.token_hex(20), new_token()
    await saml_login.remember(session, request_id, sha256_hex(browser), datetime.now(UTC))
    await session.commit()
    response = RedirectResponse(saml_login.authn_request(request_id), status_code=303, headers={"Cache-Control": "no-store"})
    response.set_cookie(SAML_COOKIE, browser, max_age=saml_login.REQUEST_MINUTES * 60, httponly=True, secure=True, samesite="none", path=SAML_PATH)
    return response


@router.post("/saml/acs")
async def saml_acs(request: Request, session: AsyncSession = Depends(get_session)):
    """Ответ внешнего поставщика (HTTP-POST). Пароль проверил он; дальше — обычный второй фактор. Любой отказ — на главную с пометкой, без подробностей."""
    if not saml_login.enabled():
        raise HTTPException(404, {"code": "not_found", "message": "Не найдено"})
    ip, now, actor = client_ip(request), datetime.now(UTC), "saml"
    try:
        body = await request.body()
        if len(body) > SAML_BODY_LIMIT:
            raise sso.SsoError("too_large")
        value = parse_qs(body.decode("ascii"), keep_blank_values=True).get("SAMLResponse", [""])[0]
        login = saml_login.check(base64.b64decode(re.sub(r"\s", "", value), validate=True), now)
        actor = login.login
        browser = request.cookies.get(SAML_COOKIE, "")
        if not browser or not await saml_login.take_request(session, login.in_response_to, sha256_hex(browser), now):
            raise sso.SsoError("no_request")
        if not await saml_login.take_assertion(session, login, now):
            raise sso.SsoError("replay")
        await session.commit()   # ответ погашен, что бы ни решили дальше: повтор не пройдёт
        await check_login_rate(session, ip, login.login)
        user = await session.scalar(select(User).where(User.login == login.login))
        if reason := await _saml_refusal(session, user, request):
            raise sso.SsoError(reason)
    except (sso.SsoError, ValueError) as exc:   # ValueError — неверный base64 или не ASCII
        await session.rollback()
        audit(session, "portal.saml_failed", actor=actor, ip=ip, result="fail", severity="warning", reason=str(exc))
        await session.commit()
        return _saml_redirect("/?saml=failed")
    response = _saml_redirect("/")
    _open(request, response, session, user, "portal", ip)
    audit(session, "portal.saml_login", actor=user.login, ip=ip, method="saml")
    await session.commit()
    return response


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
    row, user = await _session(request, session, kinds=("portal", "expired"))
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
async def mfa_push(request: Request, method: Literal["push", "telegram", "max", "express"] = "push", session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, kinds=("portal", "expired"))
    await check_login_rate(session, client_ip(request), user.login)
    await check_lock(session, user)
    return await session_push(session, row, user, client_ip(request), device_of(request), "portal", TITLE, method)


@router.get("/mfa/push/{request_id}")
async def mfa_push_status(request_id: uuid.UUID, request: Request, wait: int = Query(0, ge=0, le=25),
                          session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, kinds=("portal", "expired"))
    status = await session_push_result(session, row, user, request_id, "portal", wait)
    if status == "approved":
        method = await session.scalar(select(AuthRequest.method).where(AuthRequest.id == request_id))
        return {"status": "approved", "me": await _confirmed(session, row, user, request, method)}
    return {"status": status}


@router.post("/mfa/sms")
async def mfa_sms(request: Request, session: AsyncSession = Depends(get_session)):
    """Отправляет код по SMS на номер из карточки. Повтор раньше чем через минуту нового сообщения не отправляет."""
    row, user = await _session(request, session, kinds=("portal", "expired"))
    await check_login_rate(session, client_ip(request), user.login)
    await check_lock(session, user)
    # подтверждённому сеансу SMS может понадобиться для сайта, чьё правило её разрешает; решает потом само правило сайта
    if not row.mfa_passed and "sms" not in await _login_ways(session, user, request):
        raise HTTPException(403, {"code": "method_not_allowed", "message": "Код по SMS для вас недоступен"})
    return await session_push(session, row, user, client_ip(request), device_of(request), "portal", TITLE, "sms")


@router.post("/mfa/sms/{request_id}")
async def mfa_sms_answer(request_id: uuid.UUID, body: CodeIn, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, kinds=("portal", "expired"))
    ip = client_ip(request)
    await check_login_rate(session, ip, user.login)
    await session_sms_answer(session, row, user, request_id, "portal", body.code, ip, "portal.mfa")
    return await _confirmed(session, row, user, request, "sms")


# --------------------------------------------------------------------------------------------------- доменный пароль
RESET_TITLE = "Смена забытого пароля"
RESET_FAILED = ("Не удалось подтвердить. Проверьте логин и код. Если всё верно, сбросить пароль этой учётной записи здесь нельзя: "
                "обратитесь к администратору.")


class ResetIn(BaseModel):
    login: str = Field(min_length=1, max_length=255)


class ResetCodeIn(ResetIn):
    code: str = Field(min_length=6, max_length=8, description="Код из приложения; запасной код не подходит")


class ResetWaitIn(BaseModel):
    ticket: str = Field(max_length=2000)
    wait: int = Field(0, ge=0, le=25)


class NewPasswordIn(BaseModel):
    current_password: str | None = Field(None, max_length=1024, description="Не нужен только при сбросе забытого")
    new_password: str = Field(min_length=1, max_length=256)


def _short(login: str) -> str:
    """DOMAIN\\user и user@domain — один человек: предел попыток не обойти, меняя запись логина."""
    try:
        return ldap.parse_login(login)[0].lower()
    except ldap.LdapError:
        return login.strip().lower()


async def _reset_user(session: AsyncSession, login: str, request: Request) -> User | None:
    """Кому можно сбросить пароль без знания старого. Наружу причина отказа не сообщается: по ней узнавали бы логины."""
    user = await authflow.find_user(session, login)
    if user is None or user.admin_role or await authflow.lock_user(session, user) or not await _password_directory(session, user, "password_reset"):
        return None
    return None if await _portal_denied(session, user, request) else user


async def _even(session: AsyncSession, started: float) -> None:
    """Ответ через одинаковое время: иначе по задержке видно, есть ли такой логин."""
    await session.commit()
    await asyncio.sleep(max(0.0, started + 0.7 - time.monotonic()))


async def _reset_confirmed(request: Request, response: Response, session: AsyncSession, user: User, method: str) -> dict:
    ip = client_ip(request)
    row = _open(request, response, session, user, "reset", ip)
    row.mfa_passed, row.method, row.confirmed_at = True, method, datetime.now(UTC)
    audit(session, "portal.password_reset_confirmed", actor=user.login, ip=ip, severity="warning", method=method)
    await session.commit()
    return await _state(session, row, user, request)


@router.post("/password/reset/code")
async def reset_by_code(body: ResetCodeIn, request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    """«Не помню пароль»: логин и код из приложения вместо пароля."""
    started, ip = time.monotonic(), client_ip(request)
    await check_reset_rate(session, reset_code, ip, _short(body.login))
    await proof.guard(session, request, ip, body.login)
    user = await _reset_user(session, body.login, request)
    if user is not None and await authflow.verify_totp(session, user, body.code):
        return await _reset_confirmed(request, response, session, user, "totp")
    if user is not None:
        await authflow._record_failure(session, user)
    await proof.failed(session, ip, body.login)
    audit(session, "portal.password_failed", actor=body.login.strip().lower(), ip=ip, result="fail", severity="warning", reason="reset_not_confirmed")
    await _even(session, started)
    raise HTTPException(401, {"code": "invalid_otp", "message": RESET_FAILED})


@router.post("/password/reset/push")
async def reset_by_push(body: ResetIn, request: Request, session: AsyncSession = Depends(get_session)):
    """Запрос на телефон. Ответ одинаков для любого логина: если подтвердить некому, запрос просто «истечёт»."""
    started, ip = time.monotonic(), client_ip(request)
    await check_reset_rate(session, reset_push, ip, _short(body.login))
    await proof.guard(session, request, ip, body.login)
    user = await _reset_user(session, body.login, request)
    req = AuthRequest(id=uuid.uuid4(), login=body.login.strip().lower(), channel="portal", client_name=RESET_TITLE, resource_name=RESET_TITLE,
                      source_ip=ip, device=device_of(request), status="pending", number=10 + secrets.randbelow(90))
    # пароль заказывают сменить без пароля: число нужно при любой настройке организации, телефону без сверки запрос не отправляется
    if (user is not None and "push" in await authflow.user_methods(session, user, PANEL_METHODS) and not await authflow.push_flooded(session, user)
            and await session.scalar(select(Device.id).where(Device.user_id == user.id, Device.status == "active", Device.number_match).limit(1))):
        req.login = user.login
        await authflow.ask(session, user, req, "push")
    else:
        audit(session, "portal.password_failed", actor=req.login, ip=ip, result="fail", severity="warning", reason="reset_unavailable")
    expires = datetime.now(UTC) + timedelta(seconds=settings().push_timeout)
    ticket = box().encrypt(json.dumps({"id": str(req.id), "exp": int(expires.timestamp())}), aad=b"portal:reset")
    number = req.number   # число есть всегда, и у незнакомого логина тоже: по нему не узнать, есть ли он
    await _even(session, started)
    return {"request_id": ticket, "expires_at": expires.isoformat(), "number": number}


@router.post("/password/reset/wait")
async def reset_wait(body: ResetWaitIn, request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    """Ждёт подтверждения. Отказ на телефоне выглядит как молчание: он выдал бы, что логин существует."""
    try:
        data = json.loads(box().decrypt(body.ticket, aad=b"portal:reset"))
    except Exception:   # noqa: BLE001 — любое искажение: билет не наш
        raise HTTPException(400, {"code": "bad_request", "message": "Запрос не найден, начните заново"}) from None
    end = time.monotonic() + max(0.0, min(body.wait, data["exp"] - time.time()))
    req = await authflow.wait_decision(sessionmaker(), uuid.UUID(data["id"]), end)
    if req is not None and req.status == "approved":
        used = await session.scalar(update(AuthRequest).where(AuthRequest.id == req.id, AuthRequest.status == "approved")
                                    .values(status="consumed").returning(AuthRequest.id))
        user = await _reset_user(session, req.login, request) if used else None
        if user is not None and user.id == req.user_id:
            return {"status": "approved", "me": await _reset_confirmed(request, response, session, user, "push")}
        await session.commit()
    await asyncio.sleep(max(0.0, end - time.monotonic()))
    return {"status": "pending" if time.time() < data["exp"] else "expired"}


PASSWORD_ERRORS = {   # код LdapError → ответ сотруднику
    "invalid_credentials": (400, "bad_password", "Текущий пароль указан неверно"),
    "protected": (403, "protected", "Эта учётная запись под особой защитой домена. Её пароль меняет только администратор домена."),
    "change_denied": (409, "change_denied", "Домен не разрешил MFA Gate сменить пароль: не хватает прав. Сообщите администратору."),
    "account_locked": (403, "account_denied", "Учётная запись заблокирована в домене. Подождите или обратитесь к администратору."),
}


def _password_error(exc: ldap.LdapError) -> HTTPException:
    if exc.code == "password_rejected":
        return HTTPException(422, {"code": exc.code, "message": exc.detail})
    if exc.code in ("unavailable", "tls_error", "config_error"):
        return HTTPException(503, {"code": "directory_unavailable", "message": "Домен сейчас недоступен, пароль не изменён. Повторите позже."})
    status, code, message = PASSWORD_ERRORS.get(exc.code, (403, "account_denied", "Домен не разрешает менять пароль этой учётной записи. Обратитесь к администратору."))
    return HTTPException(status, {"code": code, "message": message})


async def _password_session(request: Request, session: AsyncSession) -> tuple[AdminSession, User, LdapDirectory]:
    row, user = await _session(request, session, stages=("ready",), kinds=ANY_KIND)
    directory = await _password_directory(session, user, "password_reset" if row.kind == "reset" else "password_change")
    if directory is None or (row.kind == "reset" and user.admin_role):
        raise HTTPException(403, {"code": "not_available", "message": "Смена пароля здесь не включена. Обратитесь к администратору."})
    return row, user, directory


@router.post("/password/unlock")
async def password_unlock(request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    """Пароль помнят, но домен заблокировал запись: после подтверждения телефоном или кодом снимается только блокировка."""
    row, user, directory = await _password_session(request, session)
    ip = client_ip(request)
    if row.kind != "reset" or directory.kind != "ad":
        raise HTTPException(403, {"code": "not_available", "message": "Снять блокировку здесь нельзя. Обратитесь к администратору."})
    await check_login_rate(session, ip, user.login)
    await check_lock(session, user)
    await session.commit()
    try:
        await ldap.unlock(directory, user.login, user.external_id)
    except ldap.LdapError as exc:
        audit(session, "portal.password_failed", actor=user.login, ip=ip, result="fail", severity="warning", reason=exc.code, mode="unlock", detail=exc.detail)
        await session.commit()
        raise _password_error(exc) from None
    audit(session, "portal.account_unlocked", actor=user.login, ip=ip, severity="warning", method=row.method)
    await session.delete(row)
    response.delete_cookie(PORTAL_COOKIE, path="/")
    await session.commit()
    return {"ok": True}


@router.get("/password")
async def password_rules(request: Request, session: AsyncSession = Depends(get_session)):
    """Требования домена к новому паролю."""
    row, user, directory = await _password_session(request, session)
    await session.commit()   # пока отвечает каталог, соединение с БД свободно
    try:
        return {"rules": await ldap.password_rules(directory, user.login, user.external_id, reset=row.kind == "reset")}
    except ldap.LdapError as exc:
        raise _password_error(exc) from None


@router.post("/password")
async def password_change(body: NewPasswordIn, request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    """Новый доменный пароль. Свой и истёкший — со старым паролем; забытый — без него, после подтверждения телефоном или кодом."""
    row, user, directory = await _password_session(request, session)
    ip, reset, unlocked = client_ip(request), row.kind == "reset", True
    await check_login_rate(session, ip, user.login)
    await check_lock(session, user)
    if not reset and not body.current_password:
        raise HTTPException(422, {"code": "bad_password", "message": "Введите текущий пароль"})
    if body.new_password == body.current_password:
        raise HTTPException(422, {"code": "password_rejected", "message": "Новый пароль должен отличаться от текущего"})
    await session.commit()
    try:
        if reset:
            unlocked = await ldap.reset_password(directory, user.login, user.external_id, body.new_password)
        else:
            await ldap.change_password(directory, user.login, user.external_id, body.current_password, body.new_password)
    except ldap.LdapError as exc:
        if exc.code == "invalid_credentials":
            await authflow._record_failure(session, user)
        # текст отказа домену пароль не содержит; права и связь — забота администратора, поэтому подробность в журнал
        audit(session, "portal.password_failed", actor=user.login, ip=ip, result="fail", severity="warning", reason=exc.code, mode=row.kind, detail=exc.detail)
        await session.commit()
        raise _password_error(exc) from None
    # прежний пароль мог быть известен постороннему: открытым остаётся только это окно и сайты, открытые из него
    await session.execute(delete(AdminSession).where(AdminSession.user_id == user.id, AdminSession.id != row.id,
                                                     AdminSession.parent_id.is_distinct_from(row.id)))
    audit(session, "portal.password_reset" if reset else "portal.password_changed", actor=user.login, ip=ip, severity="warning" if reset else "info",
          mode=row.kind, method=row.method, unlocked=unlocked)
    authflow.forget(user)
    if reset:   # дальше обычный вход: новый пароль сразу и проверится
        await session.delete(row)
        response.delete_cookie(PORTAL_COOKIE, path="/")
        await session.commit()
        return {"ok": True, "unlocked": unlocked}
    if row.kind == "expired":
        row.kind, row.expires_at = "portal", datetime.now(UTC) + timedelta(minutes=await _minutes(session, user))
    await session.commit()
    return {"ok": True, "me": await _state(session, row, user, request)}


# ------------------------------------------------------------------ вход со вторым фактором до пароля (MFA_GATE_PORTAL_MFA_FIRST)
# Шаги: begin (запрос на телефон с числом или ожидание кода) → wait/code (подтверждение) → password (одна попытка, потом токен удаляется).
# Ответы begin и wait не зависят от того, есть ли учётная запись и фактор. Ошибки фактора до пароля в счётчик блокировки не идут.
FIRST_TITLE = "Вход в личный кабинет"
FIRST_HINT = "Войдите сначала подтверждением: введите логин, затем подтвердите на телефоне или введите код, и только потом пароль."
FIRST_FAILED = "Не удалось подтвердить вход. Проверьте логин и код."
FIRST_MINUTES = 5     # срок токена: и запроса на телефон, и сеанса «только пароль»
first_push = RateLimiter("first-push", 2, 600, "Слишком много запросов. Повторите через 10 минут")
# считаются только неверные коды: 5 с адреса на логин и 30 на логин всего — посторонний с одним адресом вход не закроет
first_code = RateLimiter("first-code", 5, 86400, "Слишком много попыток. Повторите завтра или обратитесь к администратору")
first_code_total = RateLimiter("first-code-all", 30, 86400, "Слишком много попыток. Повторите завтра или обратитесь к администратору")


class FirstIn(BaseModel):
    login: str = Field(min_length=1, max_length=255)


class FirstTicketIn(BaseModel):
    ticket: str = Field(max_length=2000)


class FirstWaitIn(FirstTicketIn):
    wait: int = Field(0, ge=0, le=25)


class FirstCodeIn(FirstTicketIn):
    code: str = Field(min_length=6, max_length=8)


class FirstPasswordIn(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


def _first_on() -> None:
    if not settings().portal_mfa_first:
        raise HTTPException(404, {"code": "not_found", "message": "Не найдено"})


async def _first_user(session: AsyncSession, user_id: uuid.UUID | None, request: Request) -> User | None:
    """Кому можно подтвердить вход до пароля: активная, не заблокированная и не запрещённая политикой учётная запись."""
    user = await session.get(User, user_id) if user_id else None
    if user is None or user.status != "active" or (user.locked_until and user.locked_until > datetime.now(UTC)):
        return None
    return None if await _portal_denied(session, user, request) else user


async def _first_ticket(session: AsyncSession, ticket: str) -> AuthRequest | None:
    """Открытый запрос по билету. Билет зашифрован и привязан к назначению; подделка или чужой билет — None."""
    try:
        req_id = uuid.UUID(json.loads(box().decrypt(ticket, aad=b"portal:first"))["id"])
    except Exception:   # noqa: BLE001 — любое искажение: билет не наш
        return None
    req = await session.get(AuthRequest, req_id)
    if req is None or req.channel != "first" or req.status != "pending" or req.expires_at <= datetime.now(UTC):
        return None
    return req


async def _first_open(request: Request, response: Response, session: AsyncSession, user: User, method: str) -> dict:
    """Фактор подтверждён: сеанс только для ввода пароля. Кабинет он не открывает, /me и разделы его не принимают."""
    ip = client_ip(request)
    row = _open(request, response, session, user, "mfa_first", ip)
    row.mfa_passed, row.method, row.expires_at = True, method, datetime.now(UTC) + timedelta(minutes=FIRST_MINUTES)
    csrf = row.csrf
    audit(session, "portal.first_factor", actor=user.login, ip=ip, method=method)
    await session.commit()
    return {"stage": "password", "login": user.login, "csrf": csrf}


@router.post("/first/begin")
async def first_begin(body: FirstIn, request: Request, session: AsyncSession = Depends(get_session)):
    """Запрос на телефон с числом. Для любого логина ответ один и тот же; на телефон уходит запрос только у активной учётной записи
    с устройством, где включена сверка числа, и не чаще двух раз в 10 минут на логин."""
    _first_on()
    started, ip = time.monotonic(), client_ip(request)
    await check_reset_rate(session, first_push, ip, f"{ip}|{_short(body.login)}")
    found = await authflow.find_user(session, body.login)
    user = await _first_user(session, found.id if found else None, request)
    req = AuthRequest(id=uuid.uuid4(), login=body.login.strip().lower(), channel="first", client_name=FIRST_TITLE, resource_name=FIRST_TITLE,
                      source_ip=ip, status="pending", number=10 + secrets.randbelow(90))
    session.add(req)
    if user is not None:
        req.user_id, req.login = user.id, user.login
        device = await session.scalar(select(Device.id).where(Device.user_id == user.id, Device.status == "active", Device.number_match).limit(1))
        if device is not None and not await authflow.push_flooded(session, user):
            await authflow.ask(session, user, req, "push")
    req.expires_at = datetime.now(UTC) + timedelta(minutes=FIRST_MINUTES)
    ticket = box().encrypt(json.dumps({"id": str(req.id), "exp": int(req.expires_at.timestamp())}), aad=b"portal:first")
    number, expires = req.number, req.expires_at.isoformat()
    await _even(session, started)
    return {"request_id": ticket, "expires_at": expires, "number": number}


@router.post("/first/wait")
async def first_wait(body: FirstWaitIn, request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    """Ждёт подтверждения на телефоне. Для незнакомого логина и для без устройства ответ — то же ожидание, потом «истёк»."""
    try:
        data = json.loads(box().decrypt(body.ticket, aad=b"portal:first"))
    except Exception:   # noqa: BLE001
        raise HTTPException(400, {"code": "bad_request", "message": "Запрос не найден, начните заново"}) from None
    end = time.monotonic() + max(0.0, min(body.wait, data["exp"] - time.time()))
    req = await authflow.wait_decision(sessionmaker(), uuid.UUID(data["id"]), end)
    if req is not None and req.status == "approved":
        used = await session.scalar(update(AuthRequest).where(AuthRequest.id == req.id, AuthRequest.status == "approved")
                                    .values(status="consumed").returning(AuthRequest.id))
        user = await _first_user(session, req.user_id, request) if used else None
        if user is not None:
            return {"status": "approved", "me": await _first_open(request, response, session, user, "push")}
        await session.commit()
    await asyncio.sleep(max(0.0, end - time.monotonic()))
    return {"status": "pending" if time.time() < data["exp"] else "expired"}


@router.post("/first/code")
async def first_code_check(body: FirstCodeIn, request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    """Код из приложения вместо подтверждения на телефоне. Принятый код повторно не подходит (шаг TOTP), неверный счётчик блокировки не трогает."""
    _first_on()
    started, ip = time.monotonic(), client_ip(request)
    req = await _first_ticket(session, body.ticket)
    if req is None:
        await _even(session, started)
        raise HTTPException(401, {"code": "invalid_otp", "message": FIRST_FAILED})
    keys = ((first_code, f"{ip}|{_short(req.login)}"), (first_code_total, _short(req.login)))
    for limiter, key in keys:
        if await limits.count(session, f"{limiter.name}:{key}", limiter.window) >= limiter.limit:
            raise HTTPException(429, {"code": "rate_limited", "message": limiter.message})
    user = await _first_user(session, req.user_id, request)
    if user is not None and await authflow.verify_totp(session, user, body.code):
        used = await session.scalar(update(AuthRequest).where(AuthRequest.id == req.id, AuthRequest.status == "pending")
                                    .values(status="consumed", method="totp", decided_at=datetime.now(UTC)).returning(AuthRequest.id))
        if used:
            return await _first_open(request, response, session, user, "totp")
    for limiter, key in keys:
        await limits.hit(session, f"{limiter.name}:{key}", limiter.window)
    req.attempts += 1   # на один билет — пять неверных кодов; сам вход блокировкой не наказывается
    if req.attempts >= 5:
        req.status = "rejected"
    await _even(session, started)
    raise HTTPException(401, {"code": "invalid_otp", "message": FIRST_FAILED})


@router.post("/first/password")
async def first_password(body: FirstPasswordIn, request: Request, response: Response, session: AsyncSession = Depends(get_session)):
    """Пароль после подтверждения фактора. Одна попытка: токен удаляется до проверки, при любом исходе нужен новый фактор."""
    _first_on()
    found = await portal_session(request, session, "mfa_first")
    if found is None:
        raise HTTPException(401, {"code": "unauthenticated", "message": "Сессия истекла, войдите заново"})
    row, user = found
    if request.headers.get("x-csrf-token") != row.csrf:
        raise HTTPException(403, {"code": "csrf", "message": "Нет CSRF-токена"})
    ip, method = client_ip(request), row.method
    await check_login_rate(session, ip, user.login)
    gone = await session.scalar(delete(AdminSession).where(AdminSession.id == row.id).returning(AdminSession.id))
    await session.commit()
    if gone is None:
        raise HTTPException(401, {"code": "unauthenticated", "message": "Сессия истекла, войдите заново"})
    checked, reason = await authflow.primary(session, user.login, body.password)
    kind = "portal"
    if reason == "password_expired" and checked is not None and await _password_directory(session, checked, "password_change"):
        kind, reason = "expired", None   # как при обычном входе: фактор уже подтверждён, дальше — новый пароль
    if not reason and (checked is None or checked.id != user.id):
        reason = "unknown_user"
    if not reason and await _portal_denied(session, user, request):
        reason = "policy_deny"
    if not reason and user.must_change_password:
        reason = "password_change_required"
    if not reason:
        return await _confirmed(session, _open(request, response, session, user, kind, ip), user, request, method)
    audit(session, "portal.login", actor=user.login, ip=ip, result="fail", severity="warning", reason=reason, method=method)
    await session.commit()
    message = {"password_change_required": "Сначала смените временный пароль в панели управления"}.get(reason, authflow.GENERIC_PRIMARY)
    raise HTTPException(401, {"code": "bad_credentials", "message": message})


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
        data = sso.unseal(request)
        if data.get("eam"):   # Microsoft Entra ID: сайта в каталоге нет, название одно
            return {"name": entra.NAME}
        app = await _sso_app(session, data["app"])
    except sso.SsoError as exc:
        raise _sso_fail(str(exc)) from None
    return {"name": app.resource.name}


@router.get("/apps")
async def my_apps(request: Request, session: AsyncSession = Depends(get_session)):
    """Сайты, которые сотруднику разрешены и открываются из кабинета."""
    _, user = await _session(request, session, stages=("ready",))
    groups, decide = await authflow.rules(session, user, network_ip(request))
    apps = sorted((await session.scalars(select(SsoApp))).all(), key=lambda a: a.resource.name.lower())
    return {"items": [{"id": str(a.resource_id), "name": a.resource.name, "description": a.resource.description, "category": a.category,
                       "kind": a.protocol,
                       "url": webgate.tile_url(a)}
                      for a in apps if a.resource.enabled and (a.launch_url or a.protocol != "oidc") and webgate.visible(a, groups)
                      and (a.protocol != "web" or webgate.enabled()) and (a.protocol not in desk.PROTOCOLS or desk.enabled())
                      and decide(a.resource_id).action != "deny"]}


async def _admit(session: AsyncSession, row: AdminSession, user: User, app: SsoApp, request: Request, data: dict) -> tuple[AuthRequest, dict | None]:
    """Пускают ли правила в ресурс каталога. Второе значение — нужно подтвердить вход ещё раз; запрет — исключение 403."""
    ip = client_ip(request)
    groups, decide = await authflow.rules(session, user, network_ip(request))
    decision = decide(app.resource_id)
    req = AuthRequest(login=user.login, user_id=user.id, channel="sso", client_name=app.resource.name, source_ip=ip, device=device_of(request),
                      resource_id=app.resource_id,
                      resource_name=app.resource.name, method=row.method, policy_id=decision.policy.id if decision.policy else None,
                      decided_at=datetime.now(UTC))
    if decision.action == "deny" or not webgate.visible(app, groups):
        req.status, req.reason = "rejected", "policy_deny"
        session.add(req)
        audit(session, "sso.login", actor=user.login, target=app.resource.name, ip=ip, result="fail", severity="warning", reason="policy_deny")
        await session.commit()
        raise HTTPException(403, {"code": "policy_deny", "message": f"Вход на «{app.resource.name}» вам не разрешён. Обратитесь к администратору."})
    if authflow.requires_both(decision.policy):   # кабинет подтверждает один фактор; правило «код и телефон» здесь не закрыть
        raise HTTPException(403, {"code": "both_required", "message": f"Для «{app.resource.name}» нужны код и подтверждение на телефоне. "
                                  "Войдите на сайт напрямую через VPN или обратитесь к администратору."})
    # сессию подтвердили способом, который этому сайту не подходит (или давно, а сайт просит заново), — подтверждаем ещё раз
    fresh = row.confirmed_at is not None and ("max_age" not in data or row.confirmed_at.timestamp() >= data["at"] - data["max_age"])
    if not fresh or (decision.action == "mfa" and row.method not in decision.methods):
        ways = await authflow.user_methods(session, user, decision.methods, _rp(request))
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
        if data.get("eam"):   # второй фактор подтверждён в кабинете: отдаём id_token форматом form_post
            out = await entra.enter(session, row, user, data)
            audit(session, "sso.login", actor=user.login, target=entra.NAME, ip=ip, method=row.method)
            await session.commit()
            return out | {"name": entra.NAME}
        app = await _sso_app(session, data["app"])
        if app.protocol != "saml" and not body.request:
            raise sso.SsoError("bad_request")
        target = data.get("to") or app.redirect_uris[0]
        if target not in app.redirect_uris:   # адрес убрали из настроек, пока сотрудник входил
            raise sso.SsoError("bad_request")
        req, step_up = await _admit(session, row, user, app, request, data)
        if step_up:
            return step_up
        if app.protocol == "saml":
            xml = sso.saml_response(await sso.signer(session), app, user, await sso.user_groups(session, user), target, data.get("request_id"))
            out = {"post": {"url": target, "fields": {"SAMLResponse": xml} | ({"RelayState": data["state"]} if data.get("state") else {})}}
        else:
            code = new_token()
            session.add(OneTimeToken(user_id=user.id, purpose="sso_code", token_hash=sha256_hex(code), created_by=user.login,
                                     expires_at=datetime.now(UTC) + timedelta(seconds=sso.CODE_SECONDS),
                                     data=data | {"auth_time": int(row.confirmed_at.timestamp()), "parent": row.id, "method": row.method}))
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
    req, step_up = await _admit(session, row, user, app, request, {})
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
    row, user = await _session(request, session, kinds=("portal", "expired"))
    await check_login_rate(session, client_ip(request), user.login)
    await check_lock(session, user)
    return await key_login_begin(session, row, user, request)


@router.post("/mfa/key")
async def mfa_key(body: KeyAnswer, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, kinds=("portal", "expired"))
    await check_lock(session, user)
    await key_login_finish(session, row, user, body, client_ip(request), "portal.login")
    return await _confirmed(session, row, user, request, "webauthn")


@router.post("/keys/begin")
async def key_begin(request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready", "enroll"))
    await _need_strong(session, row, user)
    await _need_method(session, user, "webauthn", network_ip(request))
    if (rp := _rp(request)) is None:
        raise HTTPException(409, {"code": "keys_need_https", "message": "Ключи безопасности работают только на адресе кабинета с HTTPS"})
    out = await webauthn.register_begin(session, user, row.id, rp)
    await session.commit()
    return out


@router.post("/keys")
async def key_add(body: KeyIn, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready", "enroll"))
    await _need_strong(session, row, user)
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
    authflow.forget(user)
    audit(session, "key.revoked", actor=user.login, target=key.name, ip=client_ip(request), severity="warning", via="portal")
    await session.commit()
    return await _state(session, row, user, request)


async def _need_strong(session: AsyncSession, row: AdminSession, user: User) -> None:
    """Администратор, вошедший через мессенджер, не может выдать себе способ сильнее: иначе мессенджер открывал бы панель управления.
    По SMS добавить способ может лишь тот, у кого другого ещё не было: иначе перехваченное сообщение заменило бы телефон с ключом."""
    if row.method == "sms" and (user.admin_role or await authflow.reenroll_closed(session, user)):
        raise HTTPException(403, {"code": "weak_session", "message": "Вы вошли по SMS. Чтобы добавить способ входа, выйдите и войдите тем, который уже "
                                  "подключён. Если его больше нет — обратитесь к администратору."})
    if user.admin_role and row.method in messenger.TITLES:
        raise HTTPException(403, {"code": "weak_session", "message": "Вы вошли через мессенджер. Чтобы добавить этот способ, выйдите и войдите "
                                  "с кодом или телефоном. Если их нет — обратитесь к главному администратору."})


async def _need_method(session: AsyncSession, user: User, method: str, ip: str) -> None:
    if method not in await _methods(session, user, ip):
        raise HTTPException(403, {"code": "method_not_allowed", "message": "Этот способ запрещён политикой для вашей группы"})


@router.post("/totp")
async def totp_start(request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready", "enroll"))
    await _need_strong(session, row, user)
    await _need_method(session, user, "totp", network_ip(request))
    issued = await authflow.issue_totp(session, user, "Приложение-аутентификатор")
    await session.commit()
    return issued


@router.post("/totp/{factor_id}/confirm")
async def totp_confirm(factor_id: uuid.UUID, body: TotpConfirmIn, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready", "enroll"))
    await _need_strong(session, row, user)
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
    authflow.forget(user)
    audit(session, "totp.revoked", actor=user.login, target=str(factor_id), ip=client_ip(request), severity="warning", via="portal")
    await session.commit()
    return await _state(session, row, user, request)


@router.post("/messengers/{kind}/link")
async def messenger_link(kind: Literal["telegram", "max", "express"], request: Request, session: AsyncSession = Depends(get_session)):
    """Ссылка на бота организации: открыв её в мессенджере и нажав «Старт», сотрудник подключает его как второй фактор."""
    row, user = await _session(request, session, stages=("ready", "enroll"))
    if row.method == "sms":
        await _need_strong(session, row, user)
    await _need_method(session, user, kind, network_ip(request))
    url = await messenger.issue_link(session, user, (await messenger.bots(session))[kind], user.login)
    audit(session, "messenger.link_issued", actor=user.login, target=kind, ip=client_ip(request))
    await session.commit()
    return {"url": url, "qr_svg": totp.qr_svg(url), "title": messenger.TITLES[kind], "kind": kind, "minutes": messenger.LINK_MINUTES}


@router.delete("/messengers/{link_id}")
async def messenger_delete(link_id: uuid.UUID, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready",))
    link = await session.get(MessengerLink, link_id)
    if link is None or link.user_id != user.id:
        raise HTTPException(404, {"code": "not_found", "message": "Способ не найден"})
    if link.kind in await messenger.bots(session):   # выключенный бот входа уже не даёт — убрать его можно всегда
        await _not_last(session, user)
    await session.delete(link)
    authflow.forget(user)
    audit(session, "messenger.unlinked", actor=user.login, target=f"{link.kind}:{link.external_id}", ip=client_ip(request), severity="warning")
    await session.commit()
    return await _state(session, row, user, request)


@router.post("/devices/enrollment")
async def device_enrollment(request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready", "enroll"))
    await _need_strong(session, row, user)
    await _need_method(session, user, "push", network_ip(request))
    return await issue_enrollment(session, user, user.login, client_ip(request), timedelta(minutes=PENDING_MINUTES))


@router.post("/devices/{device_id}/revoke")
async def device_revoke(device_id: uuid.UUID, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready",))
    device = await session.get(Device, device_id)
    if device is None or device.user_id != user.id or device.status != "active":
        raise HTTPException(404, {"code": "not_found", "message": "Устройство не найдено"})
    await _not_last(session, user)
    device.status, device.push_token_enc = "revoked", None
    authflow.forget(user)
    audit(session, "device.revoked", actor=user.login, target=str(device.id), ip=client_ip(request), severity="warning", via="portal")
    await session.commit()
    return await _state(session, row, user, request)


@router.get("/activesync")
async def activesync_list(request: Request, session: AsyncSession = Depends(get_session)):
    _, user = await _session(request, session, stages=("ready",))
    rows = (await session.execute(select(ActiveSyncDevice, Resource.name).join(Resource, Resource.id == ActiveSyncDevice.resource_id)
                                  .where(ActiveSyncDevice.user_id == user.id).order_by(ActiveSyncDevice.created_at.desc()))).all()
    return {"items": [webgate.activesync_out(row, name) for row, name in rows]}


@router.post("/activesync/{device_id}/approve")
async def activesync_approve(device_id: uuid.UUID, request: Request, session: AsyncSession = Depends(get_session)):
    row, user = await _session(request, session, stages=("ready",))
    await _need_strong(session, row, user)
    device = await webgate.owned_activesync(session, user, device_id)
    if device is None:
        raise HTTPException(404, {"code": "not_found", "message": "Устройство не найдено"})
    device.approved_at = datetime.now(UTC)
    audit(session, "activesync.approved", actor=user.login, target=str(device.id), ip=client_ip(request), via="portal")
    await session.commit()
    return webgate.activesync_out(device, (await session.get(Resource, device.resource_id)).name)


@router.delete("/activesync/{device_id}")
async def activesync_remove(device_id: uuid.UUID, request: Request, session: AsyncSession = Depends(get_session)):
    """Отказ от ожидающего устройства или отзыв одобренного: запись удаляется, следующий запрос снова даст «ожидает»."""
    row, user = await _session(request, session, stages=("ready",))
    device = await webgate.owned_activesync(session, user, device_id)
    if device is None:
        raise HTTPException(404, {"code": "not_found", "message": "Устройство не найдено"})
    await session.delete(device)
    audit(session, "activesync.removed", actor=user.login, target=str(device_id), ip=client_ip(request), severity="warning", via="portal")
    await session.commit()
    return {"ok": True}


@router.post("/backup-codes")
async def backup_codes(request: Request, session: AsyncSession = Depends(get_session)):
    """Новый набор запасных кодов; прежние неиспользованные перестают действовать. Коды показываются один раз."""
    row, user = await _session(request, session, stages=("ready",))
    await _need_strong(session, row, user)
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
