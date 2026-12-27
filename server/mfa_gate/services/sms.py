"""Код по SMS через шлюз организации: MFA Gate выполняет HTTP-запрос, который описал администратор.

SMS слабее остальных способов (номер можно перевыпустить, сообщение — перехватить) и стоит денег, поэтому: способ выключен, пока его не настроят
и не отметят в правиле; номер берётся из карточки или домена, сам сотрудник его не меняет; пределы считаются на человека, номер и адрес, и об
исчерпании посторонний по ответу не узнает. Каждый код отправляется не больше одного раза.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import re
import uuid
from datetime import UTC, datetime
from typing import ClassVar, Literal
from urllib.parse import parse_qsl, urlsplit

import httpx
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..db import sessionmaker
from ..models import AuthRequest, Heartbeat, Setting, User
from ..security.crypto import box
from . import events, limits
from .audit import audit
from .delivery import check_ca, tls_context

log = logging.getLogger("mfa_gate.sms")
TTL = 300              # сколько действует код
ATTEMPTS = 3           # неверных кодов на одно сообщение
RESEND = 60            # раньше новое сообщение не отправляется: повтор ждёт уже отправленное
BURST = 3              # сообщений человеку и на номер за 10 минут
TIMEOUT = 10
BATCH = 20
PROMPT = "Введите код из SMS"
WRONG = "Код не подошёл. Введите код из SMS ещё раз"
AAD = b"sms"
SECRET_NAME = re.compile(r"auth|key|token|secret|pass|cookie|api_?id", re.I)


class SmsError(Exception):
    pass


# --------------------------------------------------------------------------------------------------- настройки
def _pairs(text: str, sep: str, what: str) -> list[tuple[str, str]]:
    out = []
    for line in filter(None, (x.strip() for x in text.splitlines())):
        name, found, value = line.partition(sep)
        if not found or not name.strip():
            raise ValueError(f"{what}: по одному на строку, в виде «имя{sep}значение»")
        out.append((name.strip(), value.strip()))
    return out


def _strings(node, name: str = ""):
    """Все строки JSON вместе с именем поля, в котором они лежат."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _strings(v, k)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v, name)
    elif isinstance(node, str):
        yield name, node


def _fill(node, values: dict[str, str]):
    if isinstance(node, dict):
        return {k: _fill(v, values) for k, v in node.items()}
    if isinstance(node, list):
        return [_fill(v, values) for v in node]
    # одним проходом: подставленное значение само подстановкой не считается
    return re.sub(r"\{(phone|text|secret)\}", lambda m: values[m[1]], node) if isinstance(node, str) else node


class Sms(BaseModel):
    verify_tls: ClassVar[bool] = True   # для tls_context: отключить проверку сертификата нельзя — в запросе ключ шлюза и коды
    enabled: bool = False
    panel: bool = Field(False, description="Пускать по SMS и в панель управления")
    url: str = Field("", max_length=1000)
    method: Literal["POST", "GET", "PUT"] = "POST"
    format: Literal["form", "json"] = "form"
    headers: str = Field("", max_length=4000, description="По одному на строку: Имя: значение")
    body: str = Field("to={phone}\ntext={text}", max_length=8000, description="Форма: имя=значение по строкам. JSON: текст JSON. Подстановки {phone}, {text}, {secret}")
    success_code: int | None = Field(None, ge=200, le=299, description="Пусто — любой код 200–299")
    success_text: str = Field("", max_length=200, description="Ответ шлюза должен содержать эту строку; пусто — не проверять")
    ca_cert: str = Field("", max_length=65536, description="Сертификат своего центра сертификации, PEM")
    person_limit: int = Field(10, ge=1, le=100, description="Сообщений в сутки одному сотруднику и на один номер")
    address_limit: int = Field(100, ge=1, le=10000, description="Сообщений в час по входам с одного адреса")

    @field_validator("url")
    @classmethod
    def _url(cls, v: str) -> str:
        v = v.strip()
        if not v:
            return v
        try:
            parts = urlsplit(v)
            ok = parts.scheme == "https" and parts.hostname and (parts.port or 443) and not parts.username and not parts.fragment
        except ValueError:
            ok = False
        if not ok or re.search(r"[\s{}\x00-\x1f]", v) or not v.isascii():
            raise ValueError("Нужен адрес вида https://sms.example.org/send, без пароля и подстановок: их место в теле и заголовках")
        if any(SECRET_NAME.search(name) for name, _ in parse_qsl(parts.query, keep_blank_values=True)):
            raise ValueError("В адресе похожее на ключ или пароль: его увидит и тот, кому настройки можно только смотреть. "
                             "Впишите ключ в поле «Ключ шлюза» и передайте в теле или заголовке как {secret}")
        return v

    @field_validator("headers")
    @classmethod
    def _headers(cls, v: str) -> str:
        for name, value in _pairs(v, ":", "Заголовки"):
            if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", name) or not value.isascii() or re.search(r"[\x00-\x1f\x7f]", value):
                raise ValueError(f"Заголовок «{name[:64]}»: только латинские буквы, цифры и дефис в имени, без кириллицы в значении")
            if name.lower() in ("host", "content-length", "transfer-encoding", "connection"):
                raise ValueError(f"Заголовок {name} сервер заполняет сам")
            cls._no_plain_secret(name, value)
        return v.strip()

    @field_validator("ca_cert")
    @classmethod
    def _ca(cls, v: str) -> str:
        return check_ca(v)

    @staticmethod
    def _no_plain_secret(name: str, value: str) -> None:
        """Настройки видит и тот, кому можно только смотреть: ключ шлюза в них не должен попадать открытым текстом."""
        if SECRET_NAME.search(name) and "{secret}" not in value:
            raise ValueError(f"«{name[:64]}» похоже на ключ или пароль: впишите его в поле «Ключ шлюза», а здесь поставьте {{secret}}")

    @field_validator("body")
    @classmethod
    def _strip(cls, v: str) -> str:
        return v.strip()

    @model_validator(mode="after")
    def _template(self):
        if self.format == "json":
            if self.method == "GET":
                raise ValueError("В запросе GET тела нет: выберите «Форма», параметры уйдут в адресе")
            try:
                strings = list(_strings(json.loads(self.body)))
            except ValueError:
                raise ValueError("Тело — не JSON. Подстановки пишутся внутри кавычек: {\"to\": \"{phone}\", \"text\": \"{text}\"}") from None
        else:
            strings = _pairs(self.body, "=", "Параметры")
        for name, value in strings:
            self._no_plain_secret(name, value)
        if self.enabled:
            if not self.url:
                raise ValueError("Укажите адрес шлюза")
            everything = " ".join(v for _, v in strings)
            if "{phone}" not in everything or "{text}" not in everything:
                raise ValueError("В теле нужны обе подстановки: {phone} и {text}")
        return self

    def request(self, phone: str, text: str, secret: str) -> dict:
        """Аргументы httpx.request."""
        values = {"phone": phone, "text": text, "secret": secret}
        out: dict = {"method": self.method, "url": self.url, "headers": {k: _fill(v, values) for k, v in _pairs(self.headers, ":", "")}}
        if self.format == "json":
            return out | {"json": _fill(json.loads(self.body), values)}
        fields = {k: _fill(v, values) for k, v in _pairs(self.body, "=", "")}
        if self.method != "GET":
            return out | {"data": fields}
        return out | {"url": str(httpx.URL(self.url).copy_merge_params(fields))}


async def _value(session: AsyncSession) -> dict:
    row = await session.get(Setting, "sms", populate_existing=True)
    return row.value if row else {}


async def load(session: AsyncSession) -> tuple[Sms, str]:
    """Настройки и ключ шлюза."""
    value = await _value(session)
    if not value:
        return Sms(), ""
    data = json.loads(box().decrypt(value["enc"], aad=AAD))
    secret = data.pop("secret")
    return Sms(**data, enabled=value["enabled"], panel=value["panel"]), secret


async def save(session: AsyncSession, cfg: Sms, secret: str) -> None:
    data = cfg.model_dump(exclude={"enabled", "panel"}) | {"secret": secret}
    stmt = insert(Setting).values(key="sms", value={"enabled": cfg.enabled, "panel": cfg.panel, "enc": box().encrypt(json.dumps(data), aad=AAD)})
    await session.execute(stmt.on_conflict_do_update(index_elements=["key"], set_={"value": stmt.excluded.value}))


async def enabled(session: AsyncSession) -> bool:
    return bool((await _value(session)).get("enabled"))


async def for_panel(session: AsyncSession) -> bool:
    value = await _value(session)
    return bool(value.get("enabled") and value.get("panel"))


# --------------------------------------------------------------------------------------------------- код и пределы
def number(phone: str | None) -> str | None:
    """Номер цифрами с кодом страны, без плюса. None — на такой номер отправить нельзя."""
    digits = re.sub(r"[\s().\-\u2010-\u2015\u00a0]", "", phone or "")
    if not re.fullmatch(r"\+?[0-9]{10,15}", digits):   # два номера в поле, добавочный, короткий внутренний
        return None
    if len(digits) == 11 and digits.startswith("8"):   # российская запись «8 9XX…»
        digits = "7" + digits[1:]
    digits = digits.removeprefix("+")
    return digits if len(digits) > 10 else None   # без кода страны непонятно, куда звонить


def numbers(phone: str | None) -> list[str]:
    """Номера из поля карточки: можно несколько через «;» или запятую, код уходит на каждый (не больше трёх)."""
    found = (number(part) for part in re.split(r"[;,]", phone or ""))
    return list(dict.fromkeys(n for n in found if n))[:3]


def code(request_id: uuid.UUID, challenge: str) -> str:
    """Код не хранится: выводится из мастер-ключа и случайного числа запроса."""
    digest = hmac.new(settings().master_key.encode(), f"sms:{request_id}:{challenge}".encode(), hashlib.sha256).digest()
    return f"{int.from_bytes(digest[:8], 'big') % 1_000_000:06}"


def message(digits: str) -> str:
    """Не длиннее 70 знаков: с кириллицей больше — это уже два сообщения и двойная цена."""
    text = f"Код {digits} для входа. Никому его не сообщайте."
    return f"{text} {settings().server_name[:69 - len(text)]}".rstrip()


async def within_limits(session: AsyncSession, user: User, address: str | None) -> bool:
    """Порядок строк постоянный — одновременные входы не блокируют друг друга накрест."""
    cfg, _ = await load(session)
    keys = [(f"sms-10m:u:{user.id}", 600, BURST), (f"sms-day:u:{user.id}", 86400, cfg.person_limit)]
    for n in sorted(numbers(user.phone)):
        keys += [(f"sms-10m:n:{n}", 600, BURST), (f"sms-day:n:{n}", 86400, cfg.person_limit)]
    if address:
        keys.append((f"sms-hour:a:{address}", 3600, cfg.address_limit))
    for key, window, limit in keys:   # дальше первого исчерпанного не считаем: несостоявшееся сообщение не расходует чужой предел
        if await limits.hit(session, key, window) > limit:
            return False
    return True


# --------------------------------------------------------------------------------------------------- отправка
async def send(cfg: Sms, secret: str, phone: str, text: str) -> tuple[int, str]:
    """Один запрос к шлюзу. Возвращает код и начало ответа; неуспех — SmsError. Адрес задаёт администратор (внутренний тоже годится),
    но дальше него запрос не уйдёт: перенаправления не выполняются."""
    try:
        async with asyncio.timeout(TIMEOUT), httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False, trust_env=False, verify=tls_context(cfg)) as http, \
                http.stream(**cfg.request(phone, text, secret)) as resp:
            body = b""
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > 65536:
                    break
    except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
        reason = "сертификату шлюза нельзя доверять или имя не совпало" if "CERTIFICATE_VERIFY" in str(exc) else "нет соединения"
        raise NotSent(f"SMS-шлюз: {reason}") from None
    except (httpx.HTTPError, TimeoutError) as exc:   # в тексте ошибки может быть адрес с ключом
        raise SmsError(f"SMS-шлюз не ответил ({type(exc).__name__})") from None
    answer = body.decode(errors="replace")
    if secret:
        answer = answer.replace(secret, "***")
    answer = re.sub(r"\d{6,}", "***", answer)   # шлюз повторил в ответе номер или код
    answer = " ".join(answer.split())[:200]
    if 300 <= resp.status_code < 400:
        raise SmsError(f"SMS-шлюз перенаправляет на другой адрес (код {resp.status_code}). Укажите конечный адрес")
    if resp.status_code != cfg.success_code if cfg.success_code else not resp.is_success:
        raise SmsError(f"SMS-шлюз ответил кодом {resp.status_code}: {answer}")
    if cfg.success_text and cfg.success_text not in body.decode(errors="replace"):
        raise SmsError(f"В ответе SMS-шлюза нет «{cfg.success_text}»: {answer}")
    return resp.status_code, answer


class NotSent(SmsError):
    """До шлюза запрос не дошёл: повторить можно, второго сообщения не будет."""


async def _deliver_one(cfg: Sms, secret: str, req: AuthRequest, phone: str | None) -> str | None:
    """Текст ошибки или None."""
    if not cfg.enabled or not (targets := numbers(phone)):
        return "способ выключен или номер изменён"
    text = message(code(req.id, req.challenge))
    errors = [await _send_retry(cfg, secret, to, text) for to in targets]
    return None if None in errors else errors[0]   # хотя бы на один номер код ушёл — вход можно закончить


async def _send_retry(cfg: Sms, secret: str, to: str, text: str) -> str | None:
    for attempt in range(3):
        try:
            await send(cfg, secret, to, text)
            return None
        except NotSent as exc:
            if attempt == 2:
                return str(exc)
            await asyncio.sleep(2)
        except SmsError as exc:
            return str(exc)
    return None


async def deliver() -> bool:
    """True — порция была полной: в очереди может быть ещё."""
    async with sessionmaker()() as session:
        rows = (await session.execute(select(AuthRequest, User.phone).join(User, User.id == AuthRequest.user_id).where(
            AuthRequest.status == "pending", AuthRequest.method == "sms", AuthRequest.message_ref.is_(None), AuthRequest.expires_at > datetime.now(UTC))
            .order_by(AuthRequest.created_at).limit(BATCH).with_for_update(of=AuthRequest, skip_locked=True))).all()
        if not rows:
            return False
        cfg, secret = await load(session)
        for req, _ in rows:
            req.message_ref = ""
        await session.commit()   # до отправки: лучше не дошедшее сообщение, чем два оплаченных
        errors = await asyncio.gather(*(_deliver_one(cfg, secret, req, phone) for req, phone in rows), return_exceptions=True)
        for (req, _), error in zip(rows, errors, strict=True):
            if error:
                log.warning("SMS не отправлена: %s", error)
            audit(session, "auth.sms_failed" if error else "auth.sms_sent", actor=req.login, target=req.resource_name, ip=req.source_ip,
                  result="fail" if error else "ok", severity="warning" if error else "info", request_id=str(req.id), **({"error": str(error)} if error else {}))
        await report(session, next((str(e) for e in errors if e), None))
        await session.commit()
        return len(rows) == BATCH


async def report(session: AsyncSession, error: str | None) -> None:
    """Итог последней отправки для «Проверки системы»."""
    stmt = insert(Heartbeat).values(service="sms", seen_at=datetime.now(UTC), info={"error": error})
    await session.execute(stmt.on_conflict_do_update(index_elements=["service"], set_={"seen_at": stmt.excluded.seen_at, "info": stmt.excluded.info}))


async def forever() -> None:
    while True:
        try:
            if await deliver():
                continue
        except Exception:
            log.exception("отправка SMS завершилась ошибкой")
        await events.hub.wait("sms", 2.0)
