"""Два узла (api + radius + worker) на одной базе PostgreSQL. Поднимает scripts/e2e.sh; вручную — переменные test_stack.py и
MFA_GATE_TEST_URL2, MFA_GATE_TEST_RADIUS2, MFA_GATE_TEST_PROJECT, MFA_GATE_TEST_PROJECT2; MFA_GATE_TEST_CLIENT_CIDR — сеть, куда входят адреса теста для обоих."""
from __future__ import annotations

import os
import secrets
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from fake_sinks import FakeSms
from test_notify import API, HOST, mailbox_user, smtp, to  # noqa: F401 — smtp: фикстура
from test_policies import _join, _rule
from test_sms import _phone
from test_stack import PUSH_TIMEOUT, RADIUS_ADDR, RUN, _totp_user, bots, ctx, in_thread, radius  # noqa: F401 — ctx, bots: фикстуры

from mfa_gate.radius import packet as rp
from mfa_gate.security import totp

URL2 = os.environ.get("MFA_GATE_TEST_URL2")
pytestmark = [pytest.mark.stack, pytest.mark.skipif(not URL2, reason="нет MFA_GATE_TEST_URL2 — второй узел не поднят")]
PASSWORD = "Correct-Horse-Battery-1"
FIRST, SECOND = os.environ.get("MFA_GATE_TEST_PROJECT"), os.environ.get("MFA_GATE_TEST_PROJECT2")
_host, _, _port = os.environ.get("MFA_GATE_TEST_RADIUS2", "127.0.0.1:1").rpartition(":")
NODES = [RADIUS_ADDR, (_host, int(_port))]


def docker(action: str, project: str, *services: str) -> None:
    subprocess.run(["docker", action, *(f"{project}-{s}-1" for s in services)], check=True, capture_output=True)


@pytest.fixture(scope="module")
def two(ctx):
    """api второго узла; RADIUS обоих уже знает клиента."""
    deadline = time.monotonic() + 40
    while any(radius(f"ghost-{RUN}", "x", ctx.radius_secret, timeout=2, addr=a)[0] is None for a in NODES):
        assert time.monotonic() < deadline, "RADIUS второго узла не подхватил клиента"
    with httpx.Client(base_url=URL2, auth=ctx.api.auth, timeout=40) as api:
        yield api


@pytest.mark.parametrize("at", [0, 1])
def test_approval_on_the_other_node(ctx, two, at):
    name = f"cross-{at}"
    user = ctx.user(name)
    phone = ctx.enroll(name)
    t, box = in_thread(radius, user["login"], PASSWORD, ctx.radius_secret, timeout=PUSH_TIMEOUT + 10, addr=NODES[at])
    item = ctx.pending(phone)[0]
    started = time.monotonic()
    decided = httpx.post(f"{[URL2, str(ctx.api.base_url)][at].rstrip('/')}/api/device/v1/requests/{item['id']}/decision", headers=phone.auth,
                         json={"decision": "approve", "signature": phone.sign(item, "approve")})
    assert ctx.ok(decided)["status"] == "approved"
    t.join()
    assert box["result"][0].code == rp.ACCESS_ACCEPT and time.monotonic() - started < 3


def test_gateway_moves_to_second_node(ctx, two):
    """Шлюз не дождался первого узла и повторил вход на втором: телефон получает один запрос, решение действует для обоих.
    nas — адрес самого шлюза: стенды в разных сетях Docker, и без него для двух узлов это были бы два разных шлюза."""
    user = ctx.user("failover")
    phone = ctx.enroll("failover")
    first = in_thread(radius, user["login"], PASSWORD, ctx.radius_secret, timeout=PUSH_TIMEOUT + 10, addr=NODES[0], nas="192.0.2.50")
    time.sleep(1)
    second = in_thread(radius, user["login"], PASSWORD, ctx.radius_secret, timeout=PUSH_TIMEOUT + 10, addr=NODES[1], nas="192.0.2.50")
    time.sleep(1)
    items = ctx.pending(phone)
    assert len(items) == 1
    ctx.ok(ctx.decide(phone, items[0], "approve"))
    for t, box in (first, second):
        t.join()
        assert box["result"][0].code == rp.ACCESS_ACCEPT


def test_code_is_accepted_once(ctx, two):
    """Код спросил один узел, ответ пришёл сразу на оба: пропускает ровно один."""
    login, secret = _totp_user(ctx, "both")
    pkt, _ = radius(login, PASSWORD, ctx.radius_secret, addr=NODES[0])
    assert pkt.code == rp.ACCESS_CHALLENGE
    code = totp.code_at(secret)
    with ThreadPoolExecutor(2) as pool:
        got = list(pool.map(lambda a: radius(login, code, ctx.radius_secret, state=pkt.get(rp.STATE), addr=a)[0].code, NODES))
    assert sorted(got) == [rp.ACCESS_ACCEPT, rp.ACCESS_REJECT]


def test_limits_are_shared(ctx, two):
    login, secret = _totp_user(ctx, "shared")
    now = time.time()
    bad = next(c for c in ("000000", "111111", "222222", "333333", "444444") if c not in {totp.code_at(secret, now + d * 30) for d in range(-2, 4)})
    body = {"login": login, "password": PASSWORD, "otp": bad, "resource_id": ctx.resource["id"]}
    with ThreadPoolExecutor(20) as pool:
        list(pool.map(lambda i: [ctx.api, two][i % 2].post("/api/v1/access-requests", json=body), range(20)))
    total = {r: ctx.ok(two.get("/api/v1/auth-requests", params={"login": login, "reason": r}))["total"] for r in ("invalid_otp", "locked")}
    assert total == {"invalid_otp": 8, "locked": 12}
    assert [radius(login, PASSWORD, ctx.radius_secret, addr=a)[0].code for a in NODES] == [rp.ACCESS_REJECT] * 2, "блокировка действует на обоих узлах"
    user = ctx.user("flood")
    ctx.enroll("flood")
    with ThreadPoolExecutor(20) as pool:
        sent = list(pool.map(lambda i: [ctx.api, two][i % 2].post("/api/v1/access-requests", json={"login": user["login"], "password": PASSWORD}).json()["status"], range(20)))
    assert sent.count("pending") == 5


def test_nothing_is_sent_twice(ctx, two, smtp, bots):
    """Очереди разбирают оба worker: каждое письмо, сообщение бота и SMS уходит один раз."""
    ctx.ok(ctx.api.put(f"{API}/messages", json={"security": True}))
    people = [mailbox_user(ctx, f"once-{n}") for n in range(6)]
    chats = {}
    for user in people:
        chats[user["id"]] = chat = secrets.randbelow(10**9)
        subprocess.run(["docker", "exec", "-i", f"{SECOND}-api-1", "python", "-c", LINK, user["id"], str(chat)], check=True)
    before = bots.overlaps
    for n, user in enumerate(people):
        ctx.ok([ctx.api, two][n % 2].post("/api/v1/access-requests", json={"login": user["login"], "resource_id": ctx.resource["id"]}))
        ctx.enroll(f"once-{n}")
    for user in people:
        bots.wait("telegram", chats[user["id"]], lambda _m: True)   # не кнопки: через 10 с запрос истечёт, и они исчезнут
    for user in people:
        smtp.wait(to(user["login"], "новый способ"))
    fake = FakeSms(HOST)
    ctx.ok(ctx.api.put("/api/v1/sms", json={"enabled": True, "url": fake.url, "ca_cert": fake.pem, "secret": "x-secret-1", "headers": "X-Key: {secret}"}))
    try:
        with _rule(ctx, methods=["sms"]) as (group, _):
            for n in range(6):
                raw, _digits = _phone()
                user = ctx.user(f"sms-once-{n}", phone=raw)
                _join(ctx, f"sms-once-{n}", group)
                assert radius(user["login"], PASSWORD, ctx.radius_secret, addr=NODES[n % 2])[0].code == rp.ACCESS_CHALLENGE
            time.sleep(12)
        assert len(fake.requests) == 6
    finally:
        ctx.ok(ctx.api.put("/api/v1/sms", json={"enabled": False, "secret": ""}))
        fake.stop()
    for user in people:
        assert sum(m["to"] == chats[user["id"]] for m in bots.messages["telegram"]) == 1
        assert sum(to(user["login"], "новый способ")(m) for m in smtp.items) == 1
    assert bots.overlaps == before, "бота опрашивает только один узел"


LINK = """
import asyncio, sys
from mfa_gate.db import connect
async def main():
    c = await connect()
    await c.execute("INSERT INTO messenger_links (id, user_id, kind, external_id, name) VALUES (gen_random_uuid(), $1::text::uuid, 'telegram', $2, '')", *sys.argv[1:])
asyncio.run(main())
"""


@pytest.mark.parametrize("down", [0, 1])
def test_one_node_stops(ctx, two, bots, down):
    """Остановлен любой из узлов: второй сам продолжает и вход, и доставку, и приём нажатий бота."""
    name, chat = f"alone-{down}", secrets.randbelow(10**9)
    user = ctx.user(name)
    subprocess.run(["docker", "exec", "-i", f"{SECOND}-api-1", "python", "-c", LINK, user["id"], str(chat)], check=True)
    project, api = [FIRST, SECOND][down], [two, ctx.api][down]
    docker("kill", project, "api", "radius", "worker")
    try:
        t, box = in_thread(radius, user["login"], PASSWORD, ctx.radius_secret, timeout=PUSH_TIMEOUT + 10, addr=NODES[1 - down])
        approve = bots.wait("telegram", chat, lambda m: m["buttons"], timeout=10)["buttons"][0]
        bots.press("telegram", chat, approve)
        t.join()
        assert box["result"][0].code == rp.ACCESS_ACCEPT
        deadline, label = time.monotonic() + 90, "RADIUS-сервер, " + ("узел" if down else "основной узел")
        while not any(c["name"].startswith(label) and c["status"] == "error" for c in ctx.ok(api.get("/api/v1/system/diagnostics"))["checks"]):
            assert time.monotonic() < deadline, "«Проверка системы» не заметила остановку узла"
            time.sleep(5)
    finally:
        docker("start", project, "api", "radius", "worker")
    deadline = time.monotonic() + 60
    while True:
        try:
            if httpx.get(f"{[str(ctx.api.base_url), URL2][down].rstrip('/')}/health/ready").status_code == 200:
                break
        except httpx.HTTPError:
            assert time.monotonic() < deadline
        time.sleep(1)
