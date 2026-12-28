"""Проверка браузера перед входом без внешних сервисов: после нескольких неудач с адреса или по логину вход требует короткую
задачу SHA-256 в браузере (proof-of-work). Задача подписана сервером, привязана к логину, живёт TTL секунд и принимается один раз.
Выключено по умолчанию: настройка «organization.login_pow» в панели. Существующие лимиты и блокировки не меняются."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from datetime import UTC, datetime

from fastapi import HTTPException, Request
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..models import PowSpent
from ..security.crypto import b64url, b64url_decode, new_token
from . import authflow, limits

WINDOW = 900                  # секунд: окно подсчёта неудач
FAIL_LOGIN, FAIL_IP = 5, 20   # неудач по логину / с адреса в окне — после этого нужна задача
BITS = 18                     # нулевых битов в SHA-256: 2^18 попыток, около секунды-трёх в браузере
TTL = 120                     # секунд на решение задачи


def _key() -> bytes:
    if not settings().master_key:
        raise RuntimeError("MFA_GATE_MASTER_KEY не задан: задачи нельзя подписать")
    return settings().master_key.encode()


def _norm(login: str) -> str:
    return login.strip().lower()


def _who(login: str) -> str:
    return hashlib.sha256(_norm(login).encode()).hexdigest()[:16]


def _sign(body: str) -> str:
    return b64url(hmac.new(_key(), body.encode(), hashlib.sha256).digest())


def _issue(login: str) -> str:
    body = b64url(json.dumps({"i": new_token(12), "e": int(time.time()) + TTL, "b": BITS, "l": _who(login)},
                             separators=(",", ":")).encode())
    return f"{body}.{_sign(body)}"


def _verify(header: str, login: str) -> tuple[str, int] | None:
    """Заголовок «задача|nonce»: подпись, срок, логин и число нулевых битов SHA-256 всей строки. Возвращает (id, срок) или None."""
    challenge, sep, _nonce = header.partition("|")
    body, dot, sig = challenge.partition(".")
    if not sep or not dot or len(header) > 256 or not hmac.compare_digest(sig.encode(), _sign(body).encode()):
        return None
    data = json.loads(b64url_decode(body))
    if data["l"] != _who(login) or data["e"] < time.time():
        return None
    if int.from_bytes(hashlib.sha256(header.encode()).digest(), "big") >> (256 - data["b"]):
        return None
    return data["i"], data["e"]


async def _spend(session: AsyncSession, jti: str, expires: int) -> bool:
    """Погашает задачу; повтор возвращает False. Фиксирует сразу: откат запроса не должен вернуть задачу."""
    stmt = insert(PowSpent).values(id=jti, expires_at=datetime.fromtimestamp(expires, UTC)) \
        .on_conflict_do_nothing(index_elements=["id"]).returning(PowSpent.id)
    ok = (await session.execute(stmt)).scalar() is not None
    await session.commit()
    return ok


async def _failing(session: AsyncSession, ip: str, login: str) -> bool:
    return (await limits.count(session, f"pow-login:{_norm(login)}", WINDOW) >= FAIL_LOGIN
            or await limits.count(session, f"pow-ip:{ip}", WINDOW) >= FAIL_IP)


async def guard(session: AsyncSession, request: Request, ip: str, login: str) -> None:
    """Вызывать после общего предела попыток и до проверки пароля. Без задачи при неудачах — отказ 428 с новой задачей."""
    if not await authflow.organization_flag(session, "login_pow") or not await _failing(session, ip, login):
        return
    checked = _verify(request.headers.get("x-pow", ""), login)
    if checked and await _spend(session, *checked):
        return
    raise HTTPException(428, {"code": "pow_required", "message": "Подтвердите, что вы не робот: страница решит короткую задачу в браузере",
                              "challenge": _issue(login), "bits": BITS})


async def failed(session: AsyncSession, ip: str, login: str) -> None:
    """Неверный логин, пароль или код сброса. Фиксирует вызывающий."""
    await limits.hit(session, f"pow-ip:{ip}", WINDOW)
    await limits.hit(session, f"pow-login:{_norm(login)}", WINDOW)
