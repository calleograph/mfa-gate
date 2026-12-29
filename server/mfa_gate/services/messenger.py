"""Telegram, MAX и eXpress как второй фактор: бот организации присылает запрос с кнопками «Подтвердить» и «Отклонить».

Кто нажал, сообщает сам мессенджер по защищённому соединению с его официальным Bot API; решение принимается только от привязанной учётной
записи и только на свой запрос. Это слабее телефона с MFA Gate (нет ключа и отпечатка), поэтому способ включает администратор.
Telegram опрашивает worker. MAX для рабочей эксплуатации требует Webhook на HTTPS: события приходят на внешний адрес Device API;
без HTTPS работает опрос — только для проверки. eXpress (BotX) только присылает события на HTTPS-адрес: события подписаны
секретом бота (JWT HS256), запросы без верной подписи отклоняются.
"""
from __future__ import annotations

import asyncio
import binascii
import hashlib
import hmac
import json
import logging
import re
import secrets
import ssl
import time
from uuid import UUID
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..db import sessionmaker
from ..models import AuthRequest, Heartbeat, MessengerLink, OneTimeToken, Setting, User
from ..security.crypto import b64url, b64url_decode, box, new_token, sha256_hex
from . import authflow, cluster, events
from .audit import audit

log = logging.getLogger("mfa_gate.messenger")
TITLES = {"telegram": "Telegram", "max": "MAX", "express": "eXpress"}
POLL_SECONDS = 25
LINK_MINUTES = 15
APPROVE, DENY = "✅ Подтвердить", "⛔ Отклонить"


class MessengerError(Exception):
    """final — повторять бесполезно: бот заблокирован или удалён, токен отозван."""

    def __init__(self, message: str, final: bool = False):
        super().__init__(message)
        self.final = final


@dataclass
class Event:
    kind: str           # start | press
    account: str        # кто: учётная запись в мессенджере
    name: str
    data: str           # одноразовый код привязки или данные кнопки
    callback: str = ""
    chat: str = ""      # eXpress: личная переписка, куда отвечать и слать запросы


@dataclass
class Bot:
    """Настройки одного мессенджера с расшифрованным токеном. У eXpress token — секретный ключ бота, username — его bot_id, host — адрес CTS."""
    kind: str
    token: str
    username: str
    host: str = ""

    def link(self, payload: str) -> str:
        if self.kind == "express":   # ссылки на бота у eXpress нет: сотрудник пишет боту команду
            return f"/start {payload}"
        return f"https://t.me/{self.username}?start={payload}" if self.kind == "telegram" else f"https://max.ru/{self.username}?start={payload}"

    @property
    def hook_secret(self) -> str:   # своего хранения не требует: выводится из токена
        return hmac.new(self.token.encode(), b"mfa-gate-webhook", hashlib.sha256).hexdigest()


# ------------------------------------------------------------------------------------------------- настройки
async def bots(session: AsyncSession) -> dict[str, Bot]:
    """Включённые мессенджеры."""
    row = await session.get(Setting, "messengers", populate_existing=True)
    return {kind: Bot(kind, box().decrypt(v["token_enc"], aad=b"messenger:" + kind.encode()), v["username"], v.get("host", ""))
            for kind, v in (row.value if row else {}).items() if kind in TITLES}


async def save(session: AsyncSession, bot: Bot | None, kind: str) -> None:
    row = await session.get(Setting, "messengers", populate_existing=True)
    value = dict(row.value) if row else {}
    value.pop(kind, None)
    if bot:
        value[kind] = {"username": bot.username, "host": bot.host, "token_enc": box().encrypt(bot.token, aad=b"messenger:" + kind.encode())}
    stmt = insert(Setting).values(key="messengers", value=value)
    await session.execute(stmt.on_conflict_do_update(index_elements=["key"], set_={"value": stmt.excluded.value}))


# ------------------------------------------------------------------------------------------------- Bot API
@lru_cache
def _max_tls() -> ssl.SSLContext:
    """Сервер MAX предъявляет сертификат Минцифры; этому корню доверяем только здесь, а не во всей системе."""
    context = ssl.create_default_context()
    context.load_verify_locations(Path(__file__).with_name("russian_trusted_root_ca.pem"))
    return context


def http_client(kind: str, read: float = 10) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=httpx.Timeout(10, read=read), proxy=settings().messenger_proxy or None,
                             verify=_max_tls() if kind == "max" else True)


def _express_base(bot: Bot) -> str:
    return settings().express_api.rstrip("/") or f"https://{bot.host}"


def _express_jwt(bot: Bot) -> str:
    """Токен для вызовов BotX: JWT HS256 (версия 2), подписанный секретом бота: iss — bot_id, aud — адрес CTS."""
    now = int(time.time())
    return _jwt_hs256({"iss": bot.username, "aud": bot.host, "iat": now, "nbf": now, "exp": now + 60, "jti": secrets.token_hex(12), "version": 2}, bot.token)


def _jwt_hs256(claims: dict, key: str) -> str:
    head = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps(claims, separators=(",", ":")).encode())
    return f"{head}.{body}.{b64url(hmac.new(key.encode(), f'{head}.{body}'.encode(), hashlib.sha256).digest())}"


def express_authentic(bot: Bot, authorization: str) -> bool:
    """Запрос пришёл от CTS, который знает секрет бота: подпись, bot_id в iss, адрес CTS в aud и срок. Любая ошибка — отказ."""
    try:
        head, body, sig = authorization.split()[-1].split(".")
        if json.loads(b64url_decode(head)).get("alg") != "HS256":   # «none» и другие алгоритмы не принимаем
            return False
        expected = hmac.new(bot.token.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, b64url_decode(sig)):
            return False
        claims, now = json.loads(b64url_decode(body)), time.time()
        return (claims.get("version") == 2 and str(claims.get("iss", "")).lower() == bot.username.lower() and claims.get("aud") == bot.host
                and isinstance(claims.get("exp"), (int, float)) and now < claims["exp"] + 1 and claims.get("nbf", 0) <= now + 1)
    except (IndexError, ValueError, TypeError, AttributeError, binascii.Error):
        return False


async def _call(http: httpx.AsyncClient, bot: Bot, method: str, path: str, params: dict | None = None, body: dict | None = None,
                auth: bool = True) -> dict:
    cfg = settings()
    telegram = bot.kind == "telegram"
    if bot.kind == "express":
        url, headers = _express_base(bot) + path, ({"Authorization": f"Bearer {_express_jwt(bot)}"} if auth else None)
    else:
        url = f"{cfg.telegram_api.rstrip('/')}/bot{bot.token}/{path}" if telegram else f"{cfg.max_api.rstrip('/')}/{path}"
        headers = None if telegram else {"Authorization": bot.token}
    try:
        resp = await http.request(method, url, params=params, json=body, headers=headers)
        data = resp.json()
    except (httpx.HTTPError, ValueError) as exc:   # текст ошибки httpx содержит адрес, а в нём токен Telegram — наружу только тип
        raise MessengerError(f"{TITLES[bot.kind]} не отвечает ({type(exc).__name__})") from None
    if resp.status_code >= 400 or data.get("ok") is False or data.get("success") in (False, "false") or (bot.kind == "express" and data.get("status") != "ok"):
        reason = str(data.get("description") or data.get("message") or data.get("reason") or resp.status_code)[:200]
        raise MessengerError(f"{TITLES[bot.kind]}: {reason}", final=resp.status_code in (400, 401, 403, 404))
    return data["result"] if telegram and "result" in data else data


async def identify(kind: str, token: str, host: str = "", bot_id: str = "") -> Bot:
    """Проверка токена: имя бота нужно для ссылки привязки. eXpress: секрет проверяется подписью bot_id, которую BotX принимает только от знающего секрет."""
    if kind == "express":
        bot = Bot(kind, token, str(UUID(bot_id)), host)
        signature = hmac.new(token.encode(), bot.username.encode(), hashlib.sha256).hexdigest().upper()
        async with http_client(kind) as http:
            await _call(http, bot, "GET", f"/api/v2/botx/bots/{bot.username}/token", {"signature": signature}, auth=False)
        return bot
    bot = Bot(kind, token, "")
    async with http_client(kind) as http:
        me = await _call(http, bot, "GET", "getMe" if kind == "telegram" else "me")
    if not me.get("username"):
        raise MessengerError("У бота нет имени", final=True)
    bot.username = me["username"]
    return bot


async def send(http: httpx.AsyncClient, bot: Bot, account: str, text: str, buttons: list[tuple[str, str]] = ()) -> str:
    """Возвращает идентификатор сообщения. eXpress: account — адрес личной переписки (group_chat_id)."""
    if bot.kind == "express":
        notification: dict = {"status": "ok", "body": text}
        if buttons:   # кнопка приходит боту командой с data: по ней узнаём решение
            notification["keyboard"] = [[{"command": "/mfa", "label": t, "data": {"v": d}, "opts": {"silent": True}} for t, d in buttons]]
        return (await _call(http, bot, "POST", "/api/v4/botx/notifications/direct", body={"group_chat_id": account, "notification": notification}))["result"]["sync_id"]
    if bot.kind == "telegram":
        body: dict = {"chat_id": int(account), "text": text}
        if buttons:
            body["reply_markup"] = {"inline_keyboard": [[{"text": t, "callback_data": d} for t, d in buttons]]}
        return str((await _call(http, bot, "POST", "sendMessage", body=body))["message_id"])
    body = {"text": text}
    if buttons:
        body["attachments"] = [{"type": "inline_keyboard", "payload": {"buttons": [[{"type": "callback", "text": t, "payload": d} for t, d in buttons]]}}]
    return (await _call(http, bot, "POST", "messages", {"user_id": account}, body))["message"]["body"]["mid"]


async def edit(http: httpx.AsyncClient, bot: Bot, account: str, ref: str, text: str) -> None:
    """Новый текст без кнопок."""
    if bot.kind == "express":
        await _call(http, bot, "POST", "/api/v3/botx/events/edit_event", body={"sync_id": ref, "payload": {"body": text, "keyboard": []}, "opts": {}})
    elif bot.kind == "telegram":
        await _call(http, bot, "POST", "editMessageText", body={"chat_id": int(account), "message_id": int(ref), "text": text})
    else:
        await _call(http, bot, "PUT", "messages", {"message_id": ref}, {"text": text, "attachments": []})


async def acknowledge(http: httpx.AsyncClient, bot: Bot, event: Event, text: str) -> None:
    """Ответ на нажатие: кнопка перестаёт «думать». eXpress такого ответа не имеет: решение видно в самом сообщении."""
    if bot.kind == "express":
        return
    if bot.kind == "telegram":
        await _call(http, bot, "POST", "answerCallbackQuery", body={"callback_query_id": event.callback, "text": text[:190]})
    else:
        await _call(http, bot, "POST", "answers", {"callback_id": event.callback}, {"message": {"text": text, "attachments": []}})


async def poll(http: httpx.AsyncClient, bot: Bot, marker: int | None) -> tuple[list[Event], int | None]:
    if bot.kind == "telegram":
        params = {"timeout": POLL_SECONDS, "allowed_updates": '["message","callback_query"]'} | ({"offset": marker} if marker else {})
        items = await _call(http, bot, "GET", "getUpdates", params)
        return [e for i in items if (e := parse_telegram(i))], (max(i["update_id"] for i in items) + 1 if items else marker)
    data = await _call(http, bot, "GET", "updates", {"timeout": POLL_SECONDS} | ({"marker": marker} if marker else {}))
    return [e for i in data.get("updates", []) if (e := parse_max(i))], data.get("marker", marker)


def _full_name(user: dict) -> str:
    return " ".join(filter(None, (user.get("first_name"), user.get("last_name"))))[:128] or str(user.get("username") or "")


def parse_telegram(item: dict) -> Event | None:
    if (press := item.get("callback_query")) and press.get("data"):
        return Event("press", str(press["from"]["id"]), _full_name(press["from"]), press["data"], press["id"])
    message = item.get("message") or {}
    # только личная переписка: в группе код привязки увидели бы посторонние
    if (message.get("chat") or {}).get("type") == "private" and (message.get("text") or "").startswith("/start"):
        return Event("start", str(message["from"]["id"]), _full_name(message["from"]), message["text"][6:].strip())
    return None


def parse_express(bot: Bot, item: dict) -> Event | None:
    """Команда или нажатие кнопки от BotX. Вызывать только после express_authentic; чужой bot_id или CTS — не события."""
    sender = item.get("from") or {}
    if str(item.get("bot_id", "")).lower() != bot.username.lower() or sender.get("host") != bot.host:
        return None
    huid, name = str(sender.get("user_huid") or ""), str(sender.get("username") or sender.get("user_huid") or "")[:128]
    data = (item.get("command") or {}).get("data") or {}
    if isinstance(data.get("v"), str) and data["v"]:
        return Event("press", huid, name, data["v"])
    # только личная переписка, как у Telegram: в групповом чате код привязки увидели бы посторонние
    body = str((item.get("command") or {}).get("body") or "").strip()
    if sender.get("chat_type") in ("chat", "notes") and body.startswith("/start"):
        return Event("start", huid, name, body[6:].strip(), chat=str(sender.get("group_chat_id") or ""))
    return None


def parse_max(item: dict) -> Event | None:
    if item.get("update_type") == "message_callback":
        press = item["callback"]
        return Event("press", str(press["user"]["user_id"]), _full_name(press["user"]), press.get("payload") or "", press["callback_id"])
    if item.get("update_type") == "bot_started":
        return Event("start", str(item["user"]["user_id"]), _full_name(item["user"]), item.get("payload") or "")
    return None


# ------------------------------------------------------------------------------------------------- привязка
async def issue_link(session: AsyncSession, user: User, bot: Bot, by: str) -> str:
    """Одноразовая ссылка на бота. Прежние неиспользованные ссылки этого мессенджера гаснут. Фиксирует вызывающий."""
    purpose, token = f"link_{bot.kind}", new_token(24)
    await session.execute(update(OneTimeToken).where(OneTimeToken.user_id == user.id, OneTimeToken.purpose == purpose, OneTimeToken.used_at.is_(None))
                          .values(used_at=datetime.now(UTC)))
    session.add(OneTimeToken(user_id=user.id, purpose=purpose, token_hash=sha256_hex(token), created_by=by,
                             expires_at=datetime.now(UTC) + timedelta(minutes=LINK_MINUTES)))
    return bot.link(token)


async def _link(session: AsyncSession, bot: Bot, event: Event) -> str:
    name, now = settings().server_name, datetime.now(UTC)
    if not event.data:
        return f"Это бот «{name}» для подтверждения входа. Чтобы подключить его, откройте личный кабинет и нажмите «Подключить {TITLES[bot.kind]}»."
    user_id = await session.scalar(update(OneTimeToken).where(
        OneTimeToken.token_hash == sha256_hex(event.data), OneTimeToken.purpose == f"link_{bot.kind}", OneTimeToken.used_at.is_(None),
        OneTimeToken.expires_at > now).values(used_at=now).returning(OneTimeToken.user_id))
    user = await session.get(User, user_id) if user_id else None
    if user is None or user.status != "active":
        return "Ссылка устарела или уже использована. Откройте личный кабинет и получите новую."
    added = await session.scalar(insert(MessengerLink).values(user_id=user.id, kind=bot.kind, external_id=event.account, name=event.name,
                                                             chat_id=event.chat or None)
                                 .on_conflict_do_nothing(index_elements=["kind", "external_id"]).returning(MessengerLink.id))
    if added is None:
        owner = await session.scalar(select(MessengerLink.user_id).where(MessengerLink.kind == bot.kind, MessengerLink.external_id == event.account))
        return "Уже подключено." if owner == user.id else "Этот мессенджер уже подключён к другой учётной записи. Сначала отключите его там."
    await authflow.factor_activated(session, user)
    audit(session, "messenger.linked", actor=user.login, target=f"{bot.kind}:{event.account}", severity="warning")
    return f"Готово: {TITLES[bot.kind]} подключён к учётной записи {user.login} («{name}»). Сюда будут приходить запросы на вход."


# ------------------------------------------------------------------------------------------------- вход
def request_text(req: AuthRequest, hide_login: bool = False) -> str:
    where = req.resource_name or req.client_name or settings().server_name
    lines = [f"🔐 Вход: {where}", *([] if hide_login else [f"Учётная запись: {req.login}"])]
    if req.client_name and req.client_name != where:
        lines.append(f"Откуда запрошен: {req.client_name}")
    if req.source_ip and req.source_ip != req.device:   # у RADIUS адрес и есть Calling-Station-Id: строка «Устройство» одна
        lines.append(f"Адрес: {req.source_ip}")
    if req.device:
        lines.append(f"Устройство: {req.device}")
    return "\n".join([*lines, "", "Это вы? Если нет — нажмите «Отклонить» и смените пароль."])


STATUS_TEXT = {"approved": "✅ Вход подтверждён", "consumed": "✅ Вход подтверждён", "denied": "⛔ Вход отклонён. Если это были не вы, смените пароль"}
PRESS_RE = re.compile(r"([ad]):([0-9a-f]{32}):([\w-]{16})")


async def handle(session: AsyncSession, bot: Bot, event: Event) -> str:
    """Событие от мессенджера → текст ответа. Фиксирует вызывающий."""
    if event.kind == "start":
        return await _link(session, bot, event)
    match = PRESS_RE.fullmatch(event.data)
    status = await authflow.decide_messenger(session, match[2], match[3], bot.kind, event.account, match[1] == "a") if match else "not_found"
    return STATUS_TEXT.get(status, "Запрос устарел или уже решён")


async def answer(http: httpx.AsyncClient, bot: Bot, event: Event, text: str) -> None:
    if event.kind == "press":
        await acknowledge(http, bot, event, text)
    else:
        await send(http, bot, event.chat or event.account, text)


BATCH = 20


async def _account(session: AsyncSession, req: AuthRequest) -> str | None:
    """Куда писать: последняя привязка сотрудника."""
    return await session.scalar(select(func.coalesce(MessengerLink.chat_id, MessengerLink.external_id))
                                .where(MessengerLink.user_id == req.user_id, MessengerLink.kind == req.method)
                                .order_by(MessengerLink.created_at.desc()).limit(1))


async def _send_request(http: httpx.AsyncClient, bot: Bot, req: AuthRequest, account: str | None, hide: bool) -> bool:
    """False — отправить нельзя и повторять бесполезно."""
    if account is None:
        return False
    data = f"{req.id.hex}:{req.challenge[:16]}"
    try:
        req.message_ref = await send(http, bot, account, request_text(req, hide), [(APPROVE, "a:" + data), (DENY, "d:" + data)])
    except MessengerError as exc:
        log.warning("запрос не отправлен: %s", exc)
        return not exc.final
    return True


async def _close_request(http: httpx.AsyncClient, bot: Bot, req: AuthRequest, account: str | None, hide: bool) -> None:
    ref, req.message_ref = req.message_ref, ""
    result = STATUS_TEXT.get(req.status, "⌛ Время вышло, вход не состоялся")
    try:
        if account:
            await edit(http, bot, account, ref, request_text(req, hide).partition("\n\n")[0] + "\n\n" + result)
    except MessengerError as exc:   # сообщение удалено или уже такое же
        log.info("сообщение не обновлено: %s", exc)


async def deliver(http: httpx.AsyncClient, bot: Bot) -> bool:
    """Отправляет новые запросы и убирает кнопки у решённых. Параллельно: один медленный ответ не задерживает остальные входы.
    True — порция была полной и ушла: в очереди может быть ещё, ждать события не нужно."""
    async with sessionmaker()() as session:
        fresh = (await session.scalars(select(AuthRequest).where(
            AuthRequest.status == "pending", AuthRequest.method == bot.kind, AuthRequest.message_ref.is_(None),
            AuthRequest.expires_at > datetime.now(UTC)).limit(BATCH).with_for_update(skip_locked=True))).all()
        accounts = [await _account(session, req) for req in fresh]
        hide = await authflow.organization_flag(session, "hide_login")
        sent = await asyncio.gather(*(_send_request(http, bot, req, account, hide) for req, account in zip(fresh, accounts, strict=True)))
        for req, ok in zip(fresh, sent, strict=True):
            if not ok:   # человек заблокировал бота: ждать до конца срока нет смысла
                authflow._finish(session, req, "rejected", "messenger_failed")
                await events.notify(session, f"req:{req.id}")
        await session.commit()
        decided = (await session.scalars(select(AuthRequest).where(
            AuthRequest.message_ref != "", AuthRequest.method == bot.kind, AuthRequest.status != "pending").limit(BATCH)
            .with_for_update(skip_locked=True))).all()
        accounts = [await _account(session, req) for req in decided]
        hide = await authflow.organization_flag(session, "hide_login")
        await asyncio.gather(*(_close_request(http, bot, req, account, hide) for req, account in zip(decided, accounts, strict=True)))
        await session.commit()
        return len(decided) == BATCH or len(fresh) == BATCH and all(req.message_ref or req.status != "pending" for req in fresh)


# ------------------------------------------------------------------------------------------------- фоновая работа (worker)
def webhook_url() -> str | None:
    """MAX принимает только HTTPS на порту 443."""
    base = settings().device_url
    return f"{base}/api/device/v1/max" if base.startswith("https://") and urlsplit(base).port in (None, 443) else None


async def subscribe(http: httpx.AsyncClient, bot: Bot) -> bool:
    """Включает Webhook MAX. False — внешний адрес без HTTPS, остаётся опрос."""
    url = webhook_url()
    for old in (await _call(http, bot, "GET", "subscriptions")).get("subscriptions") or []:
        if old["url"] != url:
            await _call(http, bot, "DELETE", "subscriptions", {"url": old["url"]})
    if url:
        await _call(http, bot, "POST", "subscriptions", body={"url": url, "secret": bot.hook_secret, "update_types": ["bot_started", "message_callback"]})
    return url is not None


async def accept(http: httpx.AsyncClient, bot: Bot, event: Event) -> None:
    async with sessionmaker()() as session:
        text = await handle(session, bot, event)
        await session.commit()
    try:
        await answer(http, bot, event, text)
    except MessengerError as exc:   # решение уже записано, не дошёл только ответ
        log.info("ответ не отправлен: %s", exc)


async def reply(bot: Bot, event: Event, text: str) -> None:
    """Ответ на событие Webhook — после того, как MAX получил свой 200."""
    async with http_client(bot.kind) as http:
        try:
            await answer(http, bot, event, text)
        except MessengerError as exc:
            log.info("ответ не отправлен: %s", exc)


async def _current(kind: str) -> Bot | None:
    async with sessionmaker()() as session:
        return (await bots(session)).get(kind)


async def _report(kind: str, error: str | None, webhook: bool) -> None:
    """Состояние бота для панели."""
    async with sessionmaker()() as session:
        stmt = insert(Heartbeat).values(service=f"bot-{kind}", seen_at=datetime.now(UTC), info={"error": error, "webhook": webhook})
        await session.execute(stmt.on_conflict_do_update(index_elements=["service"], set_={"seen_at": stmt.excluded.seen_at, "info": stmt.excluded.info}))
        await session.commit()


async def _receive(kind: str) -> None:
    """Нажатия и привязки: опрос, а у MAX с HTTPS — Webhook, подписка на который ежечасно подтверждается."""
    async with http_client(kind, read=POLL_SECONDS + 10) as http:
        ready, marker, webhook = "", None, False   # ready — токен бота, для которого приём уже настроен
        leader = cluster.Leader(f"bot-{kind}")   # второй одновременный опрос мессенджер отклоняет
        while True:
            try:
                bot = await _current(kind)
                if bot is None:
                    ready = ""
                    await leader.release()
                    await events.hub.wait("messenger", 10)
                    continue
                if not await leader.held():
                    ready = ""
                    await asyncio.sleep(5)
                    continue
                if ready != bot.token:
                    marker = None
                    if kind == "telegram":   # бот мог раньше работать через Webhook: тогда опрос запрещён
                        await _call(http, bot, "POST", "deleteWebhook")
                    else:
                        webhook = await subscribe(http, bot)
                    ready = bot.token
                await _report(kind, None, webhook)
                if webhook:
                    await asyncio.sleep(60)
                    ready = "" if datetime.now(UTC).minute == 0 else ready
                    continue
                found, marker = await poll(http, bot, marker)
                for event in found:
                    await accept(http, bot, event)
            except MessengerError as exc:
                ready = ""
                log.warning("%s", exc)
                await _report(kind, str(exc), False)
                await leader.release()   # у другого узла связь с мессенджером может быть
                await asyncio.sleep(5)
            except Exception:
                log.exception("приём событий %s завершился ошибкой", TITLES[kind])
                await asyncio.sleep(5)


async def _deliver_forever(kind: str) -> None:
    async with http_client(kind) as http:
        while True:
            try:
                if (bot := await _current(kind)) and await deliver(http, bot):
                    continue
            except Exception:
                log.exception("отправка в %s завершилась ошибкой", TITLES[kind])
            await events.hub.wait("messenger", 2.0)


def start() -> list[asyncio.Task]:
    """eXpress не опрашивается: его события приходят на Device API, работает только отправка запросов."""
    return [asyncio.create_task(job(kind)) for kind in TITLES for job in ((_deliver_forever,) if kind == "express" else (_receive, _deliver_forever))]
