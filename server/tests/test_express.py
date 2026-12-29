"""eXpress (BotX) как второй фактор: подлинность запросов от CTS, разбор событий и обмен с поддельным BotX.

Поддельный BotX сам проверяет JWT бота, как настоящий CTS: неверный токен там тоже даёт отказ.
"""
from __future__ import annotations

import base64
import json
import time

import httpx
import pytest
from fake_bots import EXPRESS, FakeBots

from mfa_gate.config import settings
from mfa_gate.services import messenger
from mfa_gate.services.messenger import Bot, MessengerError

BOT = Bot("express", EXPRESS["token"], EXPRESS["bot_id"], EXPRESS["host"])


@pytest.fixture
def fake(monkeypatch):
    server = FakeBots("127.0.0.1", 0)
    monkeypatch.setattr(settings(), "express_api", f"http://127.0.0.1:{server.server.server_address[1]}/express")
    yield server
    server.server.shutdown()
    server.server.server_close()


def _enc(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _auth(fake: FakeBots, **claims) -> str:
    now = int(time.time())
    base = {"iss": EXPRESS["bot_id"], "aud": EXPRESS["host"], "iat": now, "nbf": now, "exp": now + 60, "version": 2}
    return f"Bearer {fake.express_jwt(base | claims)}"


def test_signed_request_from_cts_is_accepted(fake):
    assert messenger.express_authentic(BOT, _auth(fake))


def test_forged_or_foreign_requests_are_refused(fake):
    now = int(time.time())
    unsigned = f"{_enc(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}.{_enc(json.dumps({'iss': EXPRESS['bot_id'], 'aud': EXPRESS['host'], 'exp': now + 60, 'version': 2}).encode())}."
    head, body, sig = _auth(fake).split()[-1].split(".")
    tampered = f"{head}.{_enc(json.dumps({'iss': EXPRESS['bot_id'], 'aud': EXPRESS['host'], 'exp': now + 9999, 'version': 2}).encode())}.{sig}"
    cases = [
        "",                                                          # без заголовка
        "Bearer not-a-jwt",
        f"Bearer {fake.express_jwt(key='other-secret')}",            # подписано чужим секретом
        f"Bearer {tampered}",                                        # подпись не сходится с содержимым
        f"Bearer {unsigned}",                                        # алгоритм none
        _auth(fake, iss="7d1b6c2e-0000-4000-8000-000000000000"),     # чужой бот
        _auth(fake, aud="cts.example.net"),                          # чужой сервер CTS
        _auth(fake, exp=now - 600),                                  # срок истёк
        _auth(fake, version=1),                                      # старая схема подписи не принимается
    ]
    assert not any(messenger.express_authentic(BOT, case) for case in cases)


def test_events_only_from_personal_chat_of_this_bot(fake):
    start = messenger.parse_express(BOT, fake._express_event(7, "/start code-123", {}))
    assert (start.kind, start.data, start.chat) == ("start", "code-123", fake.chat_of(7))
    press = messenger.parse_express(BOT, fake._express_event(7, "/mfa", {"v": "a:" + "1" * 32 + ":" + "2" * 16}))
    assert press.kind == "press" and press.data.startswith("a:")
    group = fake._express_event(7, "/start code-123", {})
    group["from"]["chat_type"] = "group_chat"
    assert messenger.parse_express(BOT, group) is None, "код привязки в групповом чате не принимаем"
    foreign_bot = fake._express_event(7, "/start code-123", {}) | {"bot_id": "7d1b6c2e-0000-4000-8000-000000000000"}
    assert messenger.parse_express(BOT, foreign_bot) is None
    foreign_cts = fake._express_event(7, "/start code-123", {})
    foreign_cts["from"]["host"] = "cts.example.net"
    assert messenger.parse_express(BOT, foreign_cts) is None


async def test_identify_checks_the_secret(fake):
    bot = await messenger.identify("express", EXPRESS["token"], EXPRESS["host"], EXPRESS["bot_id"])
    assert bot.username == EXPRESS["bot_id"]
    with pytest.raises(MessengerError) as refused:
        await messenger.identify("express", "wrong-secret", EXPRESS["host"], EXPRESS["bot_id"])
    assert refused.value.final


async def test_send_and_edit_through_fake_botx(fake):
    chat = fake.chat_of(7)
    async with httpx.AsyncClient() as http:
        sync = await messenger.send(http, BOT, chat, "Подтвердите вход", [("ok", "a:1"), ("no", "d:1")])
        sent = fake.messages["express"][-1]
        assert (sent["id"], sent["to"], sent["buttons"]) == (sync, chat, ["a:1", "d:1"])
        await messenger.edit(http, BOT, chat, sync, "Вход подтверждён")
        assert (sent["text"], sent["buttons"]) == ("Вход подтверждён", [])
        fake.blocked.add(7)
        with pytest.raises(MessengerError) as gone:
            await messenger.send(http, BOT, chat, "ещё раз")
        assert gone.value.final, "чат закрыт — повторять бесполезно"


async def test_bot_calls_are_refused_with_wrong_key(fake):
    wrong = Bot("express", "wrong-secret", EXPRESS["bot_id"], EXPRESS["host"])
    async with httpx.AsyncClient() as http:
        with pytest.raises(MessengerError):
            await messenger.send(http, wrong, fake.chat_of(7), "текст")
    assert fake.messages["express"] == []


async def test_cts_paths_under_the_bot_address(fake, monkeypatch):
    """CTS дописывает к адресу бота /command, /status и /notification/callback; без подписи — отказ."""
    from mfa_gate.api.app import create_app
    from mfa_gate.db import get_session

    async def bots(_session):
        return {"express": BOT}

    monkeypatch.setattr(messenger, "bots", bots)
    app = create_app()
    app.dependency_overrides[get_session] = lambda: None
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://test") as http:
        base, signed = "/api/device/v1/express", {"Authorization": _auth(fake)}
        status = await http.get(f"{base}/status", params={"bot_id": EXPRESS["bot_id"]}, headers=signed)
        assert status.status_code == 200 and status.json()["result"]["enabled"] is True
        for path, body in (("command", {"bot_id": "чужой"}), ("notification/callback", {"sync_id": "1", "status": "ok"})):
            answer = await http.post(f"{base}/{path}", json=body, headers=signed)
            assert (answer.status_code, answer.json()) == (202, {"result": "accepted"})
            assert (await http.post(f"{base}/{path}", json=body)).status_code == 401
