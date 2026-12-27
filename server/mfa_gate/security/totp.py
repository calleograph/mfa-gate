"""Одноразовые коды второго фактора (TOTP, RFC 6238): HMAC-SHA1, 6 цифр, шаг 30 с — совместимо с Google/Microsoft Authenticator, FreeOTP, Aegis.

Только стандартная библиотека, кроме QR-картинки (segno, чистый Python). Секрет пользователя хранится зашифрованным (ключ MFA_GATE_MASTER_KEY, AAD привязан к
пользователю), запасные коды — только в виде хэша. Повтор уже принятого кода отклоняется: сохраняется номер последнего принятого шага.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import secrets
import struct
import time
from urllib.parse import quote

STEP_S = 30
DIGITS = 6
WINDOW = 1                       # допускаются соседние шаги (расхождение часов до ±30 с)
HOTP_AHEAD = 20                  # на сколько нажатий токен по счётчику может уйти вперёд
HOTP_FIRST = 1000                # то же при привязке: токен могли проверять на заводе и у поставщика


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def normalize_secret(value: str) -> str:
    """Секрет готового токена в Base32. Поставщики присылают его и шестнадцатеричным; ValueError — ни то ни другое."""
    raw = "".join(value.split()).replace("-", "").rstrip("=")
    try:
        # 40, 64 и 128 знаков 0-9A-F — это SHA-1, SHA-256 и SHA-512 в hex: в Base32 цифр 0, 1, 8 и 9 не бывает
        data = bytes.fromhex(raw) if len(raw) in (40, 64, 128) and all(c in "0123456789abcdefABCDEF" for c in raw) \
            else base64.b32decode(raw + "=" * (-len(raw) % 8), casefold=True)
    except ValueError:
        data = b""
    if not 10 <= len(data) <= 64:
        raise ValueError("Секрет токена — Base32 (буквы A–Z и цифры 2–7) или 40, 64, 128 знаков 0–9, A–F")
    return base64.b32encode(data).decode().rstrip("=")


def _hotp(secret: str, counter: int, digits: int = DIGITS, algorithm: str = "sha1") -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", counter), algorithm).digest()
    off = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 10**digits).zfill(digits)


def code_at(secret: str, at: float | None = None, *, digits: int = DIGITS, period: int = STEP_S, algorithm: str = "sha1") -> str:
    return _hotp(secret, int((time.time() if at is None else at) // period), digits, algorithm)


def verify(secret: str, code: str, last_step: int | None = None, at: float | None = None, *,
           digits: int = DIGITS, period: int = STEP_S, algorithm: str = "sha1") -> int | None:
    """Номер принятого шага или None. Шаг не больше `last_step` (уже использованный) не принимается — защита от повтора перехваченного кода."""
    code = "".join(ch for ch in code if ch.isdigit())
    if len(code) != digits:
        return None
    if period:
        now = int((time.time() if at is None else at) // period)
        steps = range(now - WINDOW, now + WINDOW + 1)
    else:   # HOTP (RFC 4226): шаг — счётчик токена. Кнопку могли нажимать впустую, поэтому смотрим вперёд; у нового токена счётчик неизвестен
        steps = range(HOTP_FIRST) if last_step is None else range(last_step + 1, last_step + 1 + HOTP_AHEAD)
    hit: int | None = None
    for step in steps:          # без раннего выхода: время проверки не зависит от совпадения
        if hmac.compare_digest(_hotp(secret, step, digits, algorithm), code) and (last_step is None or step > last_step):
            hit = step
    return hit


def otpauth_uri(issuer: str, account: str, secret: str) -> str:
    label = quote(f"{issuer}:{account}", safe="")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer, safe='')}&algorithm=SHA1&digits={DIGITS}&period={STEP_S}"


def qr_svg(data: str) -> str:
    import segno  # noqa: PLC0415

    buf = io.BytesIO()
    segno.make(data, error="m").save(buf, kind="svg", scale=5, border=2, xmldecl=False, svgns=True, nl=False, omitsize=True)
    return buf.getvalue().decode("utf-8")


# ----------------------------------------------------------------------------------------------- запасные коды
def hash_backup(master_key_b64: str, user_id: str, code: str) -> str:
    """HMAC-SHA256 нормализованного кода на ключе, производном от мастер-ключа, с привязкой к пользователю: украденная база без
    master.key не позволяет перебирать ~50 бит кода офлайн."""
    pepper = hmac.new(base64.b64decode(master_key_b64), b"mfa-gate-backup-code-v1", hashlib.sha256).digest()
    return hmac.new(pepper, f"{user_id}:{code}".encode(), hashlib.sha256).hexdigest()
