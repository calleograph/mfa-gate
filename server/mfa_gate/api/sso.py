"""Протоколы единого входа: сюда приходят браузер сотрудника и сервер сайта.

Адреса входа сами никого не впускают: они проверяют запрос сайта и передают его личному кабинету (`/#/sso/…`). Cookie кабинета —
SameSite=Strict, поэтому при переходе с чужого сайта сессию видит только страница кабинета, и решение принимает POST /portal/sso.
"""
from __future__ import annotations

import base64
import hashlib
import re
import ssl
import time
import uuid
from datetime import UTC, datetime
from html import escape
from urllib.parse import parse_qs, unquote

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import EntraEam, OneTimeToken, Resource, SsoApp, User
from ..security.crypto import b64url, same_hash, sha256_hex
from ..services import authflow, entra, sso
from ..services.audit import audit
from ..services.policy import METHODS
from .auth import _rp
from .deps import client_ip, network_ip
from .portal import _open

router = APIRouter(tags=["sso"], include_in_schema=False)
BODY_LIMIT = 200_000


def _to_portal(fragment: str) -> RedirectResponse:
    return RedirectResponse(f"/#/sso/{fragment}", status_code=303, headers={"Cache-Control": "no-store"})


async def _app(session: AsyncSession, protocol: str, client_id: str) -> SsoApp | None:
    return await session.scalar(select(SsoApp).join(Resource, Resource.id == SsoApp.resource_id)
                                .where(SsoApp.client_id == client_id, SsoApp.protocol == protocol, Resource.enabled))


async def _form(request: Request) -> dict[str, str] | None:
    """Тело application/x-www-form-urlencoded; None — слишком большое, не текст или параметр повторён."""
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > BODY_LIMIT:
            return None
    try:
        items = parse_qs(body.decode(), keep_blank_values=True)
    except ValueError:
        return None
    return {k: v[0] for k, v in items.items()} if all(len(v) == 1 for v in items.values()) else None


# ------------------------------------------------------------------------------------------------- OpenID Connect
@router.get("/.well-known/openid-configuration")
async def discovery():
    me = sso.issuer()
    return {
        "issuer": me, "authorization_endpoint": f"{me}/sso/authorize", "token_endpoint": f"{me}/sso/token", "userinfo_endpoint": f"{me}/sso/userinfo",
        "jwks_uri": f"{me}/sso/jwks.json", "end_session_endpoint": f"{me}/sso/logout", "response_types_supported": ["code"], "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code"], "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile", "email", "groups"], "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "name", "preferred_username", "email", "email_verified", "groups"],
        "claims_parameter_supported": False, "request_parameter_supported": False, "request_uri_parameter_supported": False,
    }


@router.get("/sso/jwks.json")
async def jwks(session: AsyncSession = Depends(get_session)):
    return {"keys": [(await sso.signer(session)).jwk()]}


@router.get("/sso/authorize")
@router.post("/sso/authorize")
async def authorize(request: Request, session: AsyncSession = Depends(get_session)):
    q = await _form(request) if request.method == "POST" else dict(request.query_params)
    if q is None:
        return _to_portal("error:bad_request")
    app = await _app(session, "oidc", q.get("client_id", ""))
    if app is None:
        return _to_portal("error:unknown_app")
    target = q.get("redirect_uri", "")
    if target not in app.redirect_uris:   # на незнакомый адрес не возвращаем даже ошибку
        return _to_portal("error:redirect_uri")
    fail = lambda code, text: RedirectResponse(   # noqa: E731
        sso.with_query(target, error=code, error_description=text, state=q.get("state"), iss=sso.issuer()), status_code=303)
    if q.get("response_type") != "code":
        return fail("unsupported_response_type", "only response_type=code")
    if "openid" not in q.get("scope", "").split():
        return fail("invalid_scope", "scope must contain openid")
    challenge = q.get("code_challenge")
    if challenge is not None and (q.get("code_challenge_method") != "S256" or not re.fullmatch(r"[\w-]{43}", challenge, re.ASCII)):
        return fail("invalid_request", "PKCE: only S256")
    if challenge is None and app.secret_hash is None:
        return fail("invalid_request", "PKCE is required")
    if q.get("prompt") == "none":   # вход без участия человека не выполняем
        return fail("login_required", "interactive sign-in is required")
    max_age = 0 if "login" in q.get("prompt", "").split() else q.get("max_age")
    if max_age is not None and not re.fullmatch(r"\d{1,9}", str(max_age), re.ASCII):
        return fail("invalid_request", "max_age")
    if any(len(q.get(k, "")) > 4000 for k in ("state", "nonce", "scope")):
        return fail("invalid_request", "parameter is too long")
    return _to_portal(sso.seal(app, target, state=q.get("state"), nonce=q.get("nonce"), scope=q["scope"], challenge=challenge,
                               max_age=None if max_age is None else int(max_age)))


def _client_auth(request: Request, form: dict[str, str]) -> tuple[str, str | None]:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("basic "):
        try:
            client_id, secret = base64.b64decode(header[6:]).decode().split(":", 1)
            return unquote(client_id), unquote(secret)
        except ValueError:
            return "", None
    return form.get("client_id", ""), form.get("client_secret")


@router.post("/sso/token")
async def token(request: Request, session: AsyncSession = Depends(get_session)):
    def fail(code: str, status: int = 400) -> JSONResponse:
        return JSONResponse({"error": code}, status, headers={"Cache-Control": "no-store"} | ({"WWW-Authenticate": "Basic"} if status == 401 else {}))
    form = await _form(request)
    if form is None:
        return fail("invalid_request")
    client_id, secret = _client_auth(request, form)
    app = await _app(session, "oidc", client_id)
    if app is None or (app.secret_hash and not same_hash(secret or "", app.secret_hash)):
        return fail("invalid_client", 401)
    if form.get("grant_type") != "authorization_code":
        return fail("unsupported_grant_type")
    # код гаснет первым же предъявлением, даже ошибочным: украденный код нельзя пробовать дважды
    row = await session.scalar(update(OneTimeToken).where(
        OneTimeToken.token_hash == sha256_hex(form.get("code", "")), OneTimeToken.purpose == "sso_code", OneTimeToken.used_at.is_(None),
        OneTimeToken.expires_at > datetime.now(UTC)).values(used_at=datetime.now(UTC)).returning(OneTimeToken))
    data = row.data if row else {}
    user = await session.get(User, row.user_id) if row else None
    await session.commit()
    if user is None or user.status != "active" or data["app"] != str(app.resource_id) or form.get("redirect_uri") != data["to"]:
        return fail("invalid_grant")
    verifier = form.get("code_verifier")
    if data.get("challenge") or verifier:
        if not verifier or b64url(bytes.fromhex(sha256_hex(verifier))) != data.get("challenge"):
            return fail("invalid_grant")
    now, me, sign = int(datetime.now(UTC).timestamp()), sso.issuer(), await sso.signer(session)
    base = {"iss": me, "iat": now, "exp": now + sso.TOKEN_SECONDS}
    person = await sso.claims(session, user, data["scope"])
    id_token = sign.jwt(person | base | {"aud": app.client_id, "auth_time": data["auth_time"]} | ({"nonce": data["nonce"]} if "nonce" in data else {}))
    access = sign.jwt(base | {"sub": str(user.id), "aud": f"{me}/sso/userinfo", "client_id": app.client_id, "scope": data["scope"]}, "at+jwt")
    return JSONResponse({"access_token": access, "token_type": "Bearer", "expires_in": sso.TOKEN_SECONDS, "id_token": id_token, "scope": data["scope"]},
                        headers={"Cache-Control": "no-store"})


@router.get("/sso/logout")
@router.post("/sso/logout")
async def end_session(request: Request, session: AsyncSession = Depends(get_session)):
    """Выход с сайта закрывает и кабинет: OpenID Connect RP-Initiated Logout. Возврат — только на адрес того же сайта, что записан в его настройках."""
    q = await _form(request) if request.method == "POST" else dict(request.query_params)
    if q is None:
        return _to_portal("error:bad_request")
    client_id = q.get("client_id") or sso.audience(q.get("id_token_hint", ""))
    app = await _app(session, "oidc", client_id)
    target = q.get("post_logout_redirect_uri", "")
    if app is None or (target and (not sso.http_url(target) or not sso.same_site(target, app)) or len(q.get("state", "")) > 4000):
        return _to_portal("error:unknown_app" if app is None else "error:redirect_uri")
    return _to_portal("out:" + sso.seal(app, sso.with_query(target, state=q.get("state")) if target else ""))


@router.get("/sso/userinfo")
@router.post("/sso/userinfo")
async def userinfo(request: Request, session: AsyncSession = Depends(get_session)):
    header = request.headers.get("authorization", "")
    data = (await sso.signer(session)).verify(header[7:].strip(), "at+jwt") if header.lower().startswith("bearer ") else None
    user = await session.get(User, uuid.UUID(data["sub"])) if data else None
    if user is None or user.status != "active" or await _app(session, "oidc", data["client_id"]) is None:
        return JSONResponse({"error": "invalid_token"}, 401, headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
    return JSONResponse(await sso.claims(session, user, data["scope"]), headers={"Cache-Control": "no-store"})


# ------------------------------------------------------------------------------------------------- Microsoft Entra ID (внешний метод)
ENTRA_JS = 'document.getElementById("f").submit()'
ENTRA_CSP = (f"default-src 'none'; script-src 'sha256-{base64.b64encode(hashlib.sha256(ENTRA_JS.encode()).digest()).decode()}'; "
             f"form-action {entra.ENTRA}")


def _entra_error(state: str | None, code: str) -> HTMLResponse:
    """Отказ возвращаем Entra POST-ом на её адрес, как того требует спецификация; без подходящего адреса отказа нет вовсе."""
    fields = {"error": code, "error_description": "Sign-in was not completed", "state": state}
    inputs = "".join(f'<input type="hidden" name="{escape(k)}" value="{escape(v)}">' for k, v in fields.items() if v)
    page = (f'<!DOCTYPE html><html lang="en"><meta charset="utf-8"><title>MFA Gate</title><form id="f" method="post" action="{entra.REDIRECT}">'
            f'{inputs}<noscript><button type="submit">Continue</button></noscript></form><script>{ENTRA_JS}</script>')
    return HTMLResponse(page, headers={"Content-Security-Policy": ENTRA_CSP, "Cache-Control": "no-store"})


@router.get("/sso/eam/.well-known/openid-configuration")
async def eam_discovery():
    me = sso.issuer()
    return {"issuer": f"{me}/sso/eam", "authorization_endpoint": f"{me}/sso/eam/authorize", "jwks_uri": f"{me}/sso/jwks.json",
            "response_types_supported": ["id_token"], "response_modes_supported": ["form_post"], "grant_types_supported": ["implicit"],
            "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"], "scopes_supported": ["openid"],
            "claim_types_supported": ["normal"]}


@router.post("/sso/eam/authorize")
async def eam_authorize(request: Request, session: AsyncSession = Depends(get_session)):
    """Entra просит второй фактор: проверяем подсказку, сотрудника по claim и открываем кабинет, где он подтвердит код."""
    q = await _form(request)
    cfg = await session.get(EntraEam, 1)
    if q is None or q.get("redirect_uri") != entra.REDIRECT or not entra.enabled(cfg, q.get("client_id", "")):
        return Response("Вход через Microsoft Entra ID не подключён", status_code=400)   # адрес возврата не проверен — отвечать некуда
    state, ip, now = q.get("state"), client_ip(request), time.time()
    if q.get("response_type") != "id_token" or any(len(q.get(k, "")) > 4000 for k in ("state", "nonce", "id_token_hint")):
        return _entra_error(state, "invalid_request")
    try:
        claims = entra.check_hint(q.get("id_token_hint", ""), await entra.keys(cfg.tenant_id), cfg.tenant_id, cfg.client_id, now)
        user = await entra.find_user(session, cfg, claims)
        # без фактора отказ: настроить его здесь значило бы отдать «MFA пройдена» по одному паролю Entra
        if (await authflow.lock_user(session, user) or user.must_change_password
                or (await authflow.rules(session, user, network_ip(request)))[1](None).action == "deny"
                or not await authflow.user_methods(session, user, METHODS, _rp(request))):
            raise entra.EamError("access_denied")
        await entra.spend(session, user, q["id_token_hint"])
    except entra.EamError as exc:
        audit(session, "sso.eam", actor="entra", ip=ip, result="fail", severity="warning", reason=str(exc))
        await session.commit()
        return _entra_error(state, str(exc))
    target = _to_portal(entra.seal({"eam": 1, "uid": str(user.id), "sub": claims["sub"], "client_id": cfg.client_id, "to": entra.REDIRECT,
                                     "state": state, "nonce": q.get("nonce")}))
    _open(request, target, session, user, "portal", ip)   # сеанс кабинета ждёт второй фактор; первого фактора здесь нет
    await session.commit()
    return target


# ------------------------------------------------------------------------------------------------- SAML
@router.get("/sso/saml/metadata")
async def metadata(session: AsyncSession = Depends(get_session)):
    return Response(sso.saml_metadata(await sso.signer(session)), media_type="application/samlmetadata+xml",
                    headers={"Content-Disposition": 'attachment; filename="mfa-gate-metadata.xml"'})


@router.get("/sso/saml/certificate")
async def certificate(session: AsyncSession = Depends(get_session)):
    """Сертификат подписи отдельно: не все сайты умеют читать метаданные."""
    der = (await sso.signer(session)).cert_der
    return Response(ssl.DER_cert_to_PEM_cert(der), media_type="application/x-pem-file",
                    headers={"Content-Disposition": 'attachment; filename="mfa-gate-saml.crt"'})


@router.get("/sso/saml")
@router.post("/sso/saml")
async def saml(request: Request, session: AsyncSession = Depends(get_session)):
    q = await _form(request) if request.method == "POST" else dict(request.query_params)
    try:
        req = sso.parse_request((q or {}).get("SAMLRequest", ""), deflated=request.method == "GET")
    except sso.SsoError as exc:
        return _to_portal(f"error:{exc}")
    app = await _app(session, "saml", req["issuer"])
    if app is None:
        return _to_portal("error:unknown_app")
    target = req["acs"] or app.redirect_uris[0]
    if target not in app.redirect_uris or len(q.get("RelayState", "")) > 4000:
        return _to_portal("error:redirect_uri")
    # shortcut: IsPassive не поддержан — вместо ответа NoPassive сотрудник видит обычный вход; добавить, если встретится такой сайт
    return _to_portal(sso.seal(app, target, state=q.get("RelayState"), request_id=req["id"], max_age=0 if req["force"] else None))


@router.get("/sso/saml/logout")
async def saml_logout(request: Request, session: AsyncSession = Depends(get_session)):
    """Выход, начатый сайтом. Другие сайты SAML мы не обзваниваем: их сеансы закончатся сами."""
    try:
        req = sso.parse_request(request.query_params.get("SAMLRequest", ""), deflated=True, kind="LogoutRequest")
    except sso.SsoError as exc:
        return _to_portal(f"error:{exc}")
    app, state = await _app(session, "saml", req["issuer"]), request.query_params.get("RelayState")
    if app is None:
        return _to_portal("error:unknown_app")
    if len(state or "") > 4000:
        return _to_portal("error:bad_request")
    return _to_portal("out:" + sso.seal(app, sso.logout_response(await sso.signer(session), app, req["id"], state) if app.logout_url else ""))
