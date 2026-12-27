"""Ключи безопасности (WebAuthn): USB-ключ, Windows Hello, Touch ID. Работают там, где вход идёт в браузере: кабинет, сайты и панель.

Ключ привязан браузером к имени сайта, поэтому поддельная страница получить ответ не может. Имя — то, под которым открыт кабинет;
если внутренний и внешний адреса разные, общий ключ для обоих даёт MFA_GATE_KEY_DOMAIN.
"""
from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from fido2.server import Fido2Server
from fido2.webauthn import AttestedCredentialData, AuthenticationResponse, PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity
from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..models import OneTimeToken, SecurityKey, User
from ..security.crypto import new_token, sha256_hex

MINUTES = 5


class KeyRejected(Exception):
    pass


def _origins() -> dict[str, str]:
    """Адреса кабинета, на которых браузер даёт работать с ключами: источник → имя узла."""
    out = {}
    for url in (settings().public_url, settings().web_url):
        u = urlsplit(url)
        if u.hostname and (u.scheme == "https" or u.hostname == "localhost"):
            out[f"{u.scheme}://{u.netloc}".lower()] = u.hostname
    return out


def rp_id(host: str) -> str | None:
    """Имя, к которому привязан ключ, для страницы с этим заголовком Host; None — здесь ключи не работают."""
    name, common = (urlsplit("//" + host).hostname or ""), settings().key_domain
    if name not in _origins().values():
        return None
    return common if common and (name == common or name.endswith("." + common)) else name


def _server(rp: str) -> Fido2Server:
    return Fido2Server(PublicKeyCredentialRpEntity(id=rp, name=settings().server_name), attestation="none", verify_origin=lambda o: o.lower() in _origins())


async def _keys(session: AsyncSession, user: User, rp: str) -> dict[bytes, tuple[SecurityKey, AttestedCredentialData]]:
    rows = (await session.scalars(select(SecurityKey).where(SecurityKey.user_id == user.id, SecurityKey.rp_id == rp))).all()
    known = [(row, AttestedCredentialData(base64.b64decode(row.public_key))) for row in rows]
    return {cred.credential_id: (row, cred) for row, cred in known}


async def _remember(session: AsyncSession, user: User, sid: str, rp: str, kind: str, options, state) -> dict:
    ticket = new_token()
    session.add(OneTimeToken(user_id=user.id, purpose="webauthn", token_hash=sha256_hex(ticket), created_by=user.login,
                             expires_at=datetime.now(UTC) + timedelta(minutes=MINUTES), data={"state": state, "sid": sid, "rp": rp, "kind": kind}))
    return {"ticket": ticket, "options": json.loads(json.dumps(dict(options)["publicKey"], default=dict))}


async def _recall(session: AsyncSession, user: User, sid: str, ticket: str, kind: str) -> dict:
    """Вызов действует один раз и только в том сеансе, которому выдан."""
    row = await session.scalar(update(OneTimeToken).where(
        OneTimeToken.token_hash == sha256_hex(ticket), OneTimeToken.purpose == "webauthn", OneTimeToken.user_id == user.id, OneTimeToken.used_at.is_(None),
        OneTimeToken.expires_at > datetime.now(UTC)).values(used_at=datetime.now(UTC)).returning(OneTimeToken))
    if row is None or row.data["sid"] != sid or row.data["kind"] != kind:
        raise KeyRejected
    return row.data


async def register_begin(session: AsyncSession, user: User, sid: str, rp: str) -> dict:
    known = await _keys(session, user, rp)
    options, state = _server(rp).register_begin(
        PublicKeyCredentialUserEntity(id=user.id.bytes, name=user.login, display_name=user.display_name or user.login),
        credentials=[cred for _, cred in known.values()], resident_key_requirement="discouraged", user_verification="preferred")
    return await _remember(session, user, sid, rp, "register", options, state)


async def register_finish(session: AsyncSession, user: User, sid: str, ticket: str, response: dict, name: str) -> SecurityKey:
    data = await _recall(session, user, sid, ticket, "register")
    try:
        auth = _server(data["rp"]).register_complete(data["state"], response)
    except Exception as exc:   # библиотека разбирает чужие байты: любая ошибка разбора — отказ
        raise KeyRejected from exc
    key = SecurityKey(id=uuid.uuid4(), user_id=user.id, name=name, rp_id=data["rp"], credential_id=sha256_hex(auth.credential_data.credential_id.hex()),
                      public_key=base64.b64encode(bytes(auth.credential_data)).decode(), sign_count=auth.counter)
    session.add(key)
    await session.flush()
    return key


async def login_begin(session: AsyncSession, user: User, sid: str, rp: str) -> dict:
    known = await _keys(session, user, rp)
    if not known:
        raise KeyRejected
    options, state = _server(rp).authenticate_begin([cred for _, cred in known.values()], user_verification="preferred")
    return await _remember(session, user, sid, rp, "login", options, state)


async def login_finish(session: AsyncSession, user: User, sid: str, ticket: str, response: dict) -> None:
    """KeyRejected — ответ не подошёл. Счётчик ключа обязан расти: одинаковый или меньший выдаёт копию ключа."""
    data = await _recall(session, user, sid, ticket, "login")
    known = await _keys(session, user, data["rp"])
    try:
        cred = _server(data["rp"]).authenticate_complete(data["state"], [c for _, c in known.values()], response)
        count = AuthenticationResponse.from_dict(response).response.authenticator_data.counter
    except Exception as exc:   # библиотека разбирает чужие байты: любая ошибка разбора — отказ
        raise KeyRejected from exc
    fresh = or_(SecurityKey.sign_count < count, SecurityKey.sign_count == 0) if count else SecurityKey.sign_count == 0
    done = await session.execute(update(SecurityKey).where(SecurityKey.id == known[cred.credential_id][0].id, fresh)
                                 .values(sign_count=count, last_used_at=datetime.now(UTC)))
    if done.rowcount != 1:
        raise KeyRejected
