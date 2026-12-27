"""Пароль проверяет другой RADIUS-сервер: перешифрование и обмен — без стенда; со стендом — настоящий FreeRADIUS: PAP, CHAP, MS-CHAP, MS-CHAPv2 и PEAP.

Запуск: scripts/e2e.sh или test.env стенда и образ mfa-gate-test-tools (tests/radius_fixture/Dockerfile)."""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import secrets
import struct
import subprocess
import time

import pytest
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from test_policies import _exec
from test_stack import RADIUS_ADDR, RUN, URL, _totp_user, ctx, in_thread, radius  # noqa: F401 — ctx: фикстура стенда

from mfa_gate.radius import packet as rp
from mfa_gate.radius import relay
from mfa_gate.security import totp

PROJECT = os.environ.get("MFA_GATE_TEST_PROJECT")
OLD, NEW = (b"upstream-secret", b"A" * 16), (b"gateway-secret", b"B" * 16)
MS = struct.pack("!I", 311)


def vsa(kind: int, value: bytes) -> bytes:
    return bytes((kind, len(value) + 2)) + value


def salted(plain: bytes, secret: bytes, authenticator: bytes, salt: bytes = b"\x80\x01") -> bytes:
    data = bytes((len(plain),)) + plain
    return salt + rp._chain(data + b"\0" * (-len(data) % 16), secret, authenticator + salt, decrypt=False)


def opened(value: bytes, secret: bytes, authenticator: bytes) -> bytes:
    data = rp._chain(value[2:], secret, authenticator + value[:2], decrypt=True)
    return data[1:1 + data[0]]


def keys(attributes, secret: bytes, authenticator: bytes) -> dict[int, bytes]:
    """Ключи Microsoft из ответа в открытом виде."""
    out = {}
    for v in (v[4:] for t, v in attributes if t == 26 and v[:4] == MS):
        out[v[0]] = opened(v[2:v[1]], secret, authenticator) if v[0] in (16, 17) else rp._chain(v[2:v[1]], secret, authenticator, decrypt=True) if v[0] == 12 else v[2:v[1]]
    return out


def test_shared_secret_attributes_are_reencrypted():
    send, receive = secrets.token_bytes(32), secrets.token_bytes(32)
    v1 = rp._chain(b"L" * 8 + b"N" * 16 + b"\0" * 8, *OLD, decrypt=False)
    source = [(26, MS + vsa(17, salted(send, *OLD)) + vsa(16, salted(receive, *OLD, b"\x80\x02"))), (26, MS + vsa(12, v1)), (69, b"\x01" + salted(b"tunnel", *OLD)),
              (26, struct.pack("!I", 14988) + vsa(3, b"full")), (11, b"staff")]
    out = rp.recrypt(source, OLD, NEW)
    both = out[0][1][4:]
    first, second = both[2:both[1]], both[both[1] + 2:]
    assert opened(first, *NEW) == send and opened(second, *NEW) == receive and first[:2] != second[:2] and first[0] & 0x80
    assert rp._chain(out[1][1][6:], *NEW, decrypt=True)[:24] == b"L" * 8 + b"N" * 16
    assert out[2][1][:1] == b"\x01" and opened(out[2][1][1:], *NEW) == b"tunnel"
    assert out[3:] == source[3:], "остальное не меняется"
    for broken in (MS + b"\x10\x01", MS + b"\x10\x30aa", MS + vsa(16, b"\x80\x01short")):
        with pytest.raises(rp.PacketError):
            rp.recrypt([(26, broken)], OLD, NEW)


def test_repeated_step_gets_the_same_answer_under_new_authenticator():
    first, second = (rp.decode(rp.encode_request(i, NEW[0], [(rp.USER_NAME, b"u"), (rp.PROXY_STATE, bytes((i,)))])) for i in (1, 2))
    answer = rp.encode_response(rp.ACCESS_ACCEPT, first, NEW[0], [(26, MS + vsa(17, salted(b"key", NEW[0], first.authenticator)))])
    again = rp.decode(data := rp.readdress(answer, first, second, NEW[0]))
    assert rp.verify_response(data, second.authenticator, NEW[0]) and again.identifier == 2
    assert keys(again.attributes, NEW[0], second.authenticator) == {17: b"key"} and [v for t, v in again.attributes if t == rp.PROXY_STATE] == [b"\x02"]


def test_name_inside_eap_mschap():
    def eap(name: bytes) -> bytes:
        body = b"\x1a\x02\x07" + struct.pack("!H", 54 + len(name)) + b"\x31" + b"r" * 49 + name
        return b"\x02\x09" + struct.pack("!H", 4 + len(body)) + body
    assert rp.eap_mschap_name(eap(b"EXAMPLE\\ivan")) == "EXAMPLE\\ivan" and rp.eap_mschap_name(eap(b"")) == ""
    assert rp.eap_mschap_name(b"\x02\x01\x00\x06\x01u") is None and rp.eap_mschap_name(b"") is None


class Server(asyncio.DatagramProtocol):
    """Вышестоящий сервер: answers — функции пакет → ответ (или None), по одной на полученный пакет."""

    def __init__(self, *answers) -> None:
        self.answers, self.seen = list(answers), []

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data, addr) -> None:
        self.seen.append(data)
        for reply in (self.answers.pop(0)(data) if self.answers else None) or []:
            self.transport.sendto(reply, addr)


async def serve(*answers) -> tuple[Server, int]:
    transport, server = await asyncio.get_running_loop().create_datagram_endpoint(lambda: Server(*answers), local_addr=("127.0.0.1", 0))
    return server, transport.get_extra_info("sockname")[1]


def accept(data: bytes, secret: bytes = OLD[0], attrs=((rp.STATE, b"s" * 16), (11, b"staff"))) -> bytes:
    return rp.encode_response(rp.ACCESS_ACCEPT, rp.decode(data), secret, list(attrs))


def without_ma(data: bytes) -> bytes:
    pkt = rp.decode(data)
    head = struct.pack("!BBH", rp.ACCESS_ACCEPT, pkt.identifier, 20)
    return head + hashlib.md5(head + pkt.authenticator + OLD[0]).digest()


async def test_only_a_signed_answer_counts():
    def forged(data):   # чужой секрет; верный Response Authenticator при испорченном Message-Authenticator; вовсе без него
        good = accept(data)
        body = good[:22] + b"\0" * 16 + good[38:]
        broken = body[:4] + hashlib.md5(body[:4] + data[4:20] + body[20:] + OLD[0]).digest() + body[20:]
        return [accept(data, b"wrong-secret"), broken, without_ma(data), b"\x02", good]
    server, port = await serve(lambda _d: None, forged)
    request = rp.decode(rp.encode_request(9, NEW[0], [(rp.USER_NAME, b"u"), (rp.USER_PASSWORD, b"x"), (rp.PROXY_STATE, b"p"), (rp.CHAP_PASSWORD, b"c" * 17)]))
    up = relay.Upstream(("127.0.0.1",), port, 2, OLD[0])
    reply = await relay.Relay().ask(up, request, "пароль длиннее шестнадцати байт".encode())
    assert server.seen[0] == server.seen[1], "повтор — тем же пакетом"
    sent = rp.decode(server.seen[0])
    assert rp.verify_message_authenticator(server.seen[0], sent, OLD[0]) and sent.get(rp.PROXY_STATE) is None
    assert rp.decrypt_password(sent.get(rp.USER_PASSWORD), OLD[0], sent.authenticator) == "пароль длиннее шестнадцати байт"
    assert sent.get(rp.CHAP_CHALLENGE) == request.authenticator
    assert reply.attributes(request, NEW[0]) == [(11, b"staff"), (rp.STATE, relay.MARK + b"0" + b"s" * 16)]


async def test_backup_server_and_conversation_pinning():
    live, port = await serve(*[lambda d: [accept(d)]] * 3)
    up = relay.Upstream(("127.0.0.2", "127.0.0.1"), port, 1, OLD[0])   # на первом адресе никого
    r = relay.Relay()
    request = rp.Packet(1, 1, b"C" * 16, [(rp.USER_NAME, b"u")])
    assert (await r.ask(up, request, None)).server == 1 and ("127.0.0.2", port) in r.down
    started = time.monotonic()
    assert (await r.ask(up, request, None)).server == 1 and time.monotonic() - started < .5, "молчавший сервер спрашивают последним"
    step = rp.Packet(1, 2, b"D" * 16, [(rp.USER_NAME, b"u"), (rp.STATE, relay.MARK + b"1" + b"native")])
    await r.ask(up, step, None)
    assert rp.decode(live.seen[-1]).get(rp.STATE) == b"native"
    with pytest.raises(relay.Unavailable):   # разговор начал первый сервер: второму его не продолжить
        await r.ask(up, rp.Packet(1, 3, b"E" * 16, [(rp.STATE, relay.MARK + b"0" + b"native")]), None)


# ----------------------------------------------------------------------------------------------------- стенд
stand = [pytest.mark.stack, pytest.mark.skipif(not (URL and PROJECT), reason="нужны стенд и MFA_GATE_TEST_PROJECT (scripts/e2e.sh)")]
PASSWORD = "Upstream-Pässword-1"   # в MFA Gate у сотрудника другой пароль: видно, кто его проверил
SECRET = "upstream-secret-" + RUN
LOGIN, NO_PHONE, STRANGER = f"relay-{RUN}", f"relay-code-{RUN}", f"relay-stranger-{RUN}"


def _md4(data: bytes) -> bytes:
    rot = lambda x, n: ((x << n) | (x & 0xFFFFFFFF) >> (32 - n)) & 0xFFFFFFFF   # noqa: E731
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    rounds = ((lambda x, y, z: (x & y) | (~x & z), 0, range(16), (3, 7, 11, 19)),
              (lambda x, y, z: (x & y) | (x & z) | (y & z), 0x5A827999, (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15), (3, 5, 9, 13)),
              (lambda x, y, z: x ^ y ^ z, 0x6ED9EBA1, (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15), (3, 9, 11, 15)))
    data += b"\x80" + b"\0" * ((55 - len(data)) % 64) + struct.pack("<Q", len(data) * 8)
    for i in range(0, len(data), 64):
        x, (a, b, c, d) = struct.unpack("<16I", data[i:i + 64]), state
        for f, k, order, shifts in rounds:
            for n, j in enumerate(order):
                a, b, c, d = d, rot((a + f(b, c, d) + x[j] + k) & 0xFFFFFFFF, shifts[n % 4]), b, c
        state = [(s + v) & 0xFFFFFFFF for s, v in zip(state, (a, b, c, d), strict=True)]
    return struct.pack("<4I", *state)


def _mschap2(user: str, password: str) -> list[tuple[int, bytes]]:
    challenge, peer = secrets.token_bytes(16), secrets.token_bytes(16)
    digest = hashlib.sha1(peer + challenge + user.encode()).digest()[:8]
    padded = _md4(password.encode("utf-16-le")) + b"\0" * 5
    answer = b""
    for part in (padded[i:i + 7] for i in (0, 7, 14)):
        n = int.from_bytes(part)
        key = bytes(((n >> (49 - 7 * i)) & 0x7F) << 1 for i in range(8))
        answer += Cipher(TripleDES(key * 3), modes.ECB()).encryptor().update(digest)
    return [(rp.USER_NAME, user.encode()), (26, MS + vsa(11, challenge)), (26, MS + vsa(25, b"\0\0" + peer + b"\0" * 8 + answer))]


def _ask(attrs: list[tuple[int, bytes]], ctx, timeout: float = 20) -> tuple[rp.Packet | None, bytes]:
    data = rp.encode_request(secrets.randbelow(256), ctx.radius_secret.encode(), [*attrs, (rp.CALLING_STATION_ID, b"198.51.100.9")])
    pkt, _ = radius("", "", ctx.radius_secret, raw=data, timeout=timeout)
    return pkt, data[4:20]


def _tool(*args: str, stdin: str = "", timeout: int = 60) -> str:
    done = subprocess.run(["docker", "run", "--rm", "-i", "--network", "host", "mfa-gate-test-tools", *args], input=stdin, capture_output=True, text=True, timeout=timeout)
    return done.stdout + done.stderr


@pytest.fixture(scope="module")
def upstream(ctx):
    """FreeRADIUS в сети стенда; тестовый шлюз на время этих проверок переводится на него."""
    name = f"mfa-gate-test-radius-{RUN}"
    # Tunnel-Password и ключи MS-CHAP зашифрованы общим секретом: видно, что шлюз получает их под своим
    users = "".join(f'"{u}" Cleartext-Password := "{PASSWORD}"\n  Filter-Id := "from-upstream", Tunnel-Password:1 := "tunnel-pw"\n\n' for u in (LOGIN, NO_PHONE, STRANGER))
    clients = f'client any {{\n  ipaddr = 0.0.0.0/0\n  secret = "{SECRET}"\n  require_message_authenticator = yes\n}}\n'
    subprocess.run(["docker", "run", "-d", "--name", name, "--network", f"{PROJECT}_backend", "-e", f"USERS={users}", "-e", f"CLIENTS={clients}", "mfa-gate-test-tools", "sh", "-c",
                    'cd /etc/freeradius/3.0 && printf "%s" "$USERS" > mods-config/files/authorize && printf "%s" "$CLIENTS" > clients.conf && exec freeradius -f -l stdout'],
                   check=True, capture_output=True)
    client = {k: ctx.radius_client[k] for k in ("resource_id", "name", "address")}
    ctx.user("relay")
    phone = ctx.enroll("relay")
    try:
        body = {**client, "first_factor": "radius", "upstream": {"host": "192.0.2.1", "backup": name, "timeout": 1, "shared_secret": SECRET}}
        assert ctx.api.put(f"/api/v1/radius-clients/{ctx.radius_client['id']}", json={**body, "upstream": None}).status_code == 422
        saved = ctx.ok(ctx.api.put(f"/api/v1/radius-clients/{ctx.radius_client['id']}", json=body))
        assert SECRET not in str(saved) and saved["upstream"]["backup"] == name
        body["upstream"]["shared_secret"] = None   # прежний остаётся
        ctx.ok(ctx.api.put(f"/api/v1/radius-clients/{ctx.radius_client['id']}", json=body))
        time.sleep(12)
        yield name, phone
    finally:
        print(subprocess.run(["docker", "logs", "--tail", "40", name], capture_output=True, text=True).stdout)
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
        ctx.ok(ctx.api.put(f"/api/v1/radius-clients/{ctx.radius_client['id']}", json=client))
        time.sleep(12)


def _approve(ctx, phone, decision: str = "approve") -> None:
    items = ctx.pending(phone)
    assert len(items) == 1
    ctx.ok(ctx.decide(phone, items[0], decision))


def _last(ctx) -> dict:
    return ctx.ok(ctx.api.get("/api/v1/auth-requests", params={"channel": "radius"}))["items"][0]


class TestStand:
    pytestmark = stand

    def test_pap_password_is_checked_upstream(self, ctx, upstream):
        _, phone = upstream
        t, box = in_thread(radius, LOGIN, PASSWORD, ctx.radius_secret, timeout=20)
        _approve(ctx, phone)
        t.join()
        pkt, sent = box["result"]
        assert pkt.code == rp.ACCESS_ACCEPT and pkt.text(11) == "from-upstream"
        assert opened(pkt.get(rp.TUNNEL_PASSWORD)[1:], ctx.radius_secret.encode(), sent[4:20]) == b"tunnel-pw"
        bad, _ = radius(LOGIN, "Correct-Horse-Battery-1", ctx.radius_secret, timeout=10)   # пароль из MFA Gate здесь не действует
        assert bad.code == rp.ACCESS_REJECT and _last(ctx)["reason"] == "radius_rejected" and ctx.pending(phone, wait=0) == []
        stranger, _ = radius(STRANGER, PASSWORD, ctx.radius_secret, timeout=10)
        assert stranger.code == rp.ACCESS_REJECT and stranger.get(11) is None and _last(ctx)["reason"] == "unknown_user"

    def test_pap_with_code(self, ctx, upstream):
        _, secret = _totp_user(ctx, "relay-code")
        asked, _ = radius(NO_PHONE, PASSWORD, ctx.radius_secret, timeout=10)
        assert asked.code == rp.ACCESS_CHALLENGE and len(asked.get(rp.STATE)) == 16 and asked.get(11) is None
        done, _ = radius(NO_PHONE, totp.code_at(secret), ctx.radius_secret, state=asked.get(rp.STATE))
        assert done.code == rp.ACCESS_ACCEPT and done.text(11) == "from-upstream"
        _exec("postgres", "psql", "-U", "mfagate", "-d", "mfagate", "-qc", "UPDATE totp_factors SET last_step = NULL")
        joined, _ = radius(NO_PHONE, f"{PASSWORD},{totp.code_at(secret)}", ctx.radius_secret, timeout=10)
        assert joined.code == rp.ACCESS_ACCEPT and joined.text(11) == "from-upstream"

    def test_mschapv2_keys_reach_the_gateway(self, ctx, upstream):
        name, phone = upstream
        attrs = _mschap2(LOGIN, PASSWORD)
        t, box = in_thread(_ask, attrs, ctx)
        _approve(ctx, phone)
        t.join()
        pkt, authenticator = box["result"]
        assert pkt.code == rp.ACCESS_ACCEPT
        got = keys(pkt.attributes, ctx.radius_secret.encode(), authenticator)
        assert got[26].startswith(b"\0S=") and len(got[16]) == len(got[17]) == 16
        # те же ключи сервер выдаёт на этот запрос и напрямую
        address = subprocess.run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name], capture_output=True, text=True).stdout.strip()
        import socket
        data = rp.encode_request(1, SECRET.encode(), attrs)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.sendto(data, (address, 1812))
            direct = rp.decode(s.recv(4096))
        assert keys(direct.attributes, SECRET.encode(), data[4:20]) == got
        t, box = in_thread(_ask, _mschap2(LOGIN, PASSWORD), ctx)
        _approve(ctx, phone, "deny")
        t.join()
        denied = box["result"][0]
        assert denied.code == rp.ACCESS_REJECT and not keys(denied.attributes, b"", b""), "ключи без второго фактора не выдаются"
        wrong, _ = _ask(_mschap2(LOGIN, "bad"), ctx)
        assert wrong.code == rp.ACCESS_REJECT and b"E=691" in keys(wrong.attributes, b"", b"")[2]
        nobody, _ = _ask(_mschap2(NO_PHONE, PASSWORD), ctx)
        assert nobody.code == rp.ACCESS_REJECT and _last(ctx)["reason"] == "code_required"

    def test_chap_and_mschapv1_with_radclient(self, ctx, upstream):
        _, phone = upstream
        host, port = RADIUS_ADDR
        for attribute in ("CHAP-Password", "MS-CHAP-Password"):
            t, box = in_thread(_tool, "radclient", "-x", "-r", "1", "-t", "20", f"{host}:{port}", "auth", ctx.radius_secret,
                               stdin=f'User-Name = "{LOGIN}", {attribute} = "{PASSWORD}", Message-Authenticator = 0x00\n')
            _approve(ctx, phone)
            t.join()
            assert "Received Access-Accept" in box["result"] and 'Filter-Id = "from-upstream"' in box["result"], box["result"]
            assert attribute == "CHAP-Password" or re.search(r"MS-CHAP-MPPE-Keys = 0x\w{16}" + _md4(_md4(PASSWORD.encode("utf-16-le"))).hex(), box["result"]), box["result"]

    @pytest.mark.parametrize(("method", "outer", "accepted"), [
        ('eap=PEAP\n phase2="auth=MSCHAPV2"', LOGIN, True), ('eap=TTLS\n phase2="auth=PAP"', LOGIN, True), ("eap=MSCHAPV2", LOGIN, True),
        ('eap=PEAP\n phase2="auth=MSCHAPV2"', LOGIN, False)])
    def test_eap(self, ctx, upstream, method, outer, accepted):
        """eapol_test сверяет ключ из ответа со своим: «MPPE keys OK» — перешифровано верно."""
        _, phone = upstream
        host, port = RADIUS_ADDR
        network = f'network={{\n ssid="t"\n key_mgmt=WPA-EAP\n {method}\n identity="{outer}"\n password="{PASSWORD}"\n}}\n'
        t, box = in_thread(_tool, "sh", "-c", f"cat > /tmp/c && eapol_test -c /tmp/c -a {host} -p {port} -s '{ctx.radius_secret}' -t 25", stdin=network)
        _approve(ctx, phone, "approve" if accepted else "deny")
        t.join()
        out = box["result"]
        if accepted:
            assert out.rstrip().endswith("SUCCESS") and "MPPE keys OK: 1  mismatch: 0" in out, out[-3000:]
        else:
            assert out.rstrip().endswith("FAILURE") and "EAP-Failure" in out.replace("EAP: Received EAP-Failure", "EAP-Failure"), out[-3000:]

    def test_repeated_eap_step_and_foreign_name(self, ctx, upstream):
        """Последний шаг EAP-MD5 шлюз повторил новым пакетом, пока сотрудник доставал телефон: второго запроса и второй проверки пароля нет."""
        _, phone = upstream
        identity = b"\x02\x01" + struct.pack("!H", 5 + len(LOGIN)) + b"\x01" + LOGIN.encode()
        asked, _ = _ask([(rp.USER_NAME, LOGIN.encode()), (rp.EAP_MESSAGE, identity)], ctx)
        assert asked.code == rp.ACCESS_CHALLENGE and asked.eap[4] == 4
        answer = hashlib.md5(asked.eap[1:2] + PASSWORD.encode() + asked.eap[6:6 + asked.eap[5]]).digest()
        step = [(rp.USER_NAME, LOGIN.encode()), (rp.STATE, asked.get(rp.STATE)), (rp.EAP_MESSAGE, b"\x02" + asked.eap[1:2] + b"\x00\x16\x04\x10" + answer)]
        first, box1 = in_thread(_ask, step, ctx)
        time.sleep(1)
        second, box2 = in_thread(_ask, step, ctx)
        time.sleep(1)
        _approve(ctx, phone)
        first.join()
        second.join()
        assert [b["result"][0].code for b in (box1, box2)] == [rp.ACCESS_ACCEPT] * 2 and box2["result"][0].eap[0] == 3
        body = b"\x1a\x02\x07" + struct.pack("!H", 54 + len(NO_PHONE)) + b"\x31" + b"r" * 49 + NO_PHONE.encode()
        foreign, _ = _ask([(rp.USER_NAME, LOGIN.encode()), (rp.EAP_MESSAGE, b"\x02\x09" + struct.pack("!H", 4 + len(body)) + body)], ctx)
        assert foreign.code == rp.ACCESS_REJECT and foreign.eap == b"\x04\x09\x00\x04" and _last(ctx)["reason"] == "radius_identity"

    def test_silent_upstream_is_a_refusal(self, ctx, upstream):
        name, phone = upstream
        subprocess.run(["docker", "stop", "-t", "1", name], check=True, capture_output=True)
        pkt, _ = radius(LOGIN, PASSWORD, ctx.radius_secret, timeout=10)
        assert pkt.code == rp.ACCESS_REJECT and _last(ctx)["reason"] == "radius_unavailable" and ctx.pending(phone, wait=0) == []
