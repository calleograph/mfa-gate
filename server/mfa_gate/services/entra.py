"""Microsoft Entra ID как внешний метод второго фактора (External MFA Method Provider).

Справка: learn.microsoft.com, «Microsoft Entra External MFA Method Provider Reference». Entra открывает адрес входа POST-запросом
с подсказкой id_token_hint, подписанной её ключами. Сервер проверяет подсказку по ключам настроенного арендатора, сопоставляет
сотрудника строго по настроенному claim, проводит второй фактор в кабинете и отдаёт id_token через form_post.
"""
from __future__ import annotations

import json
import time
import uuid
from datetime import UTC, datetime, timedelta

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import AdminSession, EntraEam, OneTimeToken, User
from ..security.crypto import b64url, b64url_decode, box, sha256_hex
from . import sso

NAME = "Microsoft Entra ID"
ENTRA = "https://login.microsoftonline.com"
REDIRECT = f"{ENTRA}/common/federation/externalauthprovider"
HINT_SECONDS = 600   # подсказку Entra выпускает «просроченной»; берём свежую, не старше десяти минут
CLOCK_SKEW = 60
TOKEN_SECONDS = 120   # Entra обрывает попытку примерно через пять минут после перенаправления
ACR = "possessionorinherence"
# способы кабинета → amr Entra; первый фактор (пароль Entra) — знание, все эти способы — владение, поэтому тип отличается
AMR = {"totp": "otp", "backup_code": "otp", "sms": "sms", "push": "swk", "telegram": "swk", "max": "swk", "express": "swk", "webauthn": "fido"}
# shortcut: ключи арендатора кэшируются в памяти процесса на час; при нескольких экземплярах каждый запрашивает их сам


class EamError(Exception):
    """Код для Entra (ASCII, как в спецификации) или для журнала."""


def enabled(cfg: EntraEam | None, client_id: str) -> bool:
    return bool(cfg and cfg.enabled and cfg.tenant_id and cfg.client_id and client_id == cfg.client_id)


def issuer() -> str:
    return sso.issuer() + "/sso/eam"


def entra_issuer(tenant: str) -> str:
    return f"{ENTRA}/{tenant}/v2.0"


_cache: dict[str, tuple[float, dict]] = {}


async def keys(tenant: str) -> dict:
    """Публичные ключи Entra арендатора. Адрес ключей берётся из его discovery и должен быть на login.microsoftonline.com."""
    hit = _cache.get(tenant)
    if hit and hit[0] > time.time():
        return hit[1]
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            meta = (await client.get(f"{entra_issuer(tenant)}/.well-known/openid-configuration")).json()
            jwks_uri = meta["jwks_uri"]
            if meta.get("issuer") != entra_issuer(tenant) or not jwks_uri.startswith(f"{ENTRA}/"):
                raise ValueError("metadata")
            jwks = (await client.get(jwks_uri)).json()
        found = {k["kid"]: rsa.RSAPublicNumbers(int.from_bytes(b64url_decode(k["e"]), "big"), int.from_bytes(b64url_decode(k["n"]), "big")).public_key()
                 for k in jwks["keys"] if k.get("kty") == "RSA"}
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        raise EamError("temporarily_unavailable") from exc
    _cache[tenant] = (time.time() + 3600, found)
    return found


def check_hint(token: str, found: dict, tenant: str, client_id: str, now: float) -> dict:
    """Подпись, издатель, арендатор, адресат, свежесть. Сначала подпись: claims из неподписанной части не читаем."""
    try:
        head_b, body_b, sig_b = token.split(".")
        head, claims = json.loads(b64url_decode(head_b)), json.loads(b64url_decode(body_b))
    except (ValueError, TypeError):
        raise EamError("invalid_request") from None
    kid = head.get("kid")
    key = found.get(kid) if isinstance(kid, str) and head.get("alg") == "RS256" else None
    if key is None:
        raise EamError("access_denied")
    try:
        key.verify(b64url_decode(sig_b), f"{head_b}.{body_b}".encode(), padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, ValueError):
        raise EamError("access_denied") from None
    if claims.get("iss") != entra_issuer(tenant) or str(claims.get("tid", "")).lower() != tenant or claims.get("aud") != client_id:
        raise EamError("access_denied")
    iat = claims.get("iat")
    if not isinstance(iat, int | float) or not now - HINT_SECONDS <= iat <= now + CLOCK_SKEW:
        raise EamError("access_denied")
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise EamError("access_denied")
    return claims


def pick(users: list[User], claims: dict, cfg: EntraEam) -> User:
    """Ровно один активный сотрудник с точно совпавшим значением claim. Ничего похожего — отказ."""
    value = claims.get(cfg.match_claim)
    if not isinstance(value, str) or not value or len(users) != 1 or users[0].status != "active":
        raise EamError("access_denied")
    return users[0]


async def find_user(session: AsyncSession, cfg: EntraEam, claims: dict) -> User:
    value = claims.get(cfg.match_claim)
    if not isinstance(value, str) or not value:
        raise EamError("access_denied")
    column = User.login if cfg.match_field == "login" else User.email
    return pick((await session.scalars(select(User).where(column == value).limit(2))).all(), claims, cfg)


async def spend(session: AsyncSession, user: User, token: str) -> None:
    """Подсказка принимается один раз: повтор той же подсказки — отказ."""
    done = await session.scalar(insert(OneTimeToken).values(
        user_id=user.id, purpose="eam_hint", token_hash=sha256_hex(token.rsplit(".", 1)[0]),   # хвост base64 подписи неоднозначен
        created_by="entra",
        expires_at=datetime.now(UTC) + timedelta(seconds=HINT_SECONDS)
    ).on_conflict_do_nothing(index_elements=["token_hash"]).returning(OneTimeToken.id))
    if done is None:
        raise EamError("access_denied")


def seal(data: dict) -> str:
    """Запрос Entra, который браузер проносит через вход в кабинет: зашифрован, подменить нельзя."""
    return b64url(box().encrypt(json.dumps(data | {"at": int(time.time())}), aad=b"sso:request").encode())


async def enter(session: AsyncSession, row: AdminSession, user: User, data: dict) -> dict:
    """После второго фактора в кабинете: id_token для form_post на адрес Entra. Сессия должна принадлежать тому же сотруднику."""
    if user.id != uuid.UUID(data["uid"]) or row.method not in AMR:
        raise sso.SsoError("bad_request")
    now = int(time.time())
    body = {"iss": issuer(), "aud": data["client_id"], "sub": data["sub"], "iat": now, "exp": now + TOKEN_SECONDS, "acr": ACR,
            "amr": [AMR[row.method]]} | ({"nonce": data["nonce"]} if data.get("nonce") else {})
    fields = {"id_token": (await sso.signer(session)).jwt(body)} | ({"state": data["state"]} if data.get("state") else {})
    return {"post": {"url": REDIRECT, "fields": fields}}
