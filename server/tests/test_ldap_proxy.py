"""Посредник LDAP: разбор BER — без стенда; со стендом — ldapsearch и ldapwhoami через посредник к настоящим OpenLDAP и Samba AD.

Запуск: scripts/e2e.sh или вручную: test.env стенда с включённым `ldap-proxy on`, MFA_GATE_TEST_LDAP_PROXY=<порт LDAPS>:<порт LDAP>, переменные каталогов
(MFA_GATE_LDAP_KEEP у tests/ldap_fixture/run.sh, MFA_GATE_SAMBA_KEEP у samba.sh), образ mfa-gate-test-tools (tests/radius_fixture/Dockerfile)."""
from __future__ import annotations

import asyncio
import datetime as dt
import os
import random
import socket
import ssl
import subprocess
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from test_policies import _exec, _rule
from test_stack import CIDR, RUN, URL, Ctx, in_thread

from mfa_gate.ldap_proxy import ber
from mfa_gate.security import totp
from mfa_gate.services import ldap_proxy

PROXY = os.environ.get("MFA_GATE_TEST_LDAP_PROXY")
TLS_PORT, PLAIN_PORT = map(int, (PROXY or "0:0").split(":"))
stack = [pytest.mark.stack, pytest.mark.skipif(not (URL and PROXY), reason="нужен стенд с ldap-proxy on и каталоги (scripts/e2e.sh)")]


# --------------------------------------------------------------------------------------------------- разбор
def feed(data: bytes, limit: int = 1000):
    async def run():
        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()
        return await ber.read(reader, limit)
    return asyncio.run(run())


def test_messages_round_trip():
    raw = ber.bind_request(300, "uid=иван,dc=example,dc=org", b"p" * 200)
    message = feed(raw)
    assert (message.id, message.op, message.raw, message.controls) == (300, ber.BIND, raw, b"")
    bind = ber.parse_bind(message.body)
    assert (bind.name, bind.simple, bind.password) == ("uid=иван,dc=example,dc=org", True, b"p" * 200)
    # длинная форма длины, как у клиентов Windows: 30 84 00 00 00 …
    body = raw[3:]
    assert feed(b"\x30\x84" + len(body).to_bytes(4) + body).id == 300
    sasl = ber.encode(ber.INTEGER, b"\x03") + ber.encode(ber.OCTETS) + ber.encode(0xA3, ber.encode(ber.OCTETS, b"GSSAPI"))
    assert ber.parse_bind(sasl) == ber.Bind("", False, b"")
    assert ber.result_code(feed(ber.result(7, ber.BIND, 49, "нет"))) == 49
    base = lambda dn, scope: ber.encode(ber.OCTETS, dn) + ber.encode(ber.ENUM, scope) + b"\x0a\x01\x00"   # noqa: E731
    assert ber.is_root_dse(base(b"", b"\0")) and not ber.is_root_dse(base(b"dc=org", b"\0")) and not ber.is_root_dse(base(b"", b"\2"))
    assert feed(b"") is None


@pytest.mark.parametrize("data", [
    b"\x30", b"GET / HTTP/1.1\r\n\r\n", b"\x30\x80\x02\x01\x01\x00\x00", b"\x30\x85\x00\x00\x00\x00\x01\x00", b"\x30\x84\xff\xff\xff\xff",
    b"\x30\x05\x02\x01\x01", b"\x30\x03\x02\x01\x01", b"\x30\x06\x02\x01\x01\x60\x05\x00", b"\x30\x05\x02\x01\xff\x42\x00", b"\x30\x05\x02\x01\x01\x7f\x00",
    b"\x30\x07\x02\x01\x01\x42\x00\x04\x00", b"\x30\x04\x02\x00\x42\x00", b"\x30\x09\x02\x05\x01\x01\x01\x01\x01\x42\x00", b"\x30\x82\x04\x00" + b"\0" * 1024])
def test_garbage_is_refused(data):
    with pytest.raises(ber.BerError):
        feed(data)


def test_random_damage_never_escapes_the_parser():
    rng, good = random.Random(7), ber.bind_request(5, "cn=a,dc=example,dc=org", b"secret")
    for _ in range(20000):
        raw = bytearray(good)
        for _ in range(rng.randint(1, 4)):
            raw[rng.randrange(len(raw))] = rng.randrange(256)
        try:
            message = feed(bytes(raw[:rng.randint(0, len(raw))]) if rng.random() < .3 else bytes(raw)) if _ < 2000 else ber.parse(bytes(raw))
            if message is not None:
                for parse in (ber.parse_bind, ber.extended_name, ber.is_root_dse):
                    try:
                        parse(message.body)
                    except ber.BerError:
                        pass
        except ber.BerError:
            pass


def _rsa_pair(host: str, days: int = 30, key=None) -> tuple[str, str]:
    key, now = key or rsa.generate_private_key(65537, 2048), dt.datetime.now(dt.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(5)
            .not_valid_before(now - dt.timedelta(days=60)).not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False).sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode(), ldap_proxy._pem(key)


def test_certificate_is_checked_before_saving():
    cert, key = _rsa_pair("ldap.example.org")
    chain, private = ldap_proxy.check("комментарий\n" + cert + cert, key)
    assert chain == cert + cert and private == key
    own = ldap_proxy._self_signed("192.0.2.5")
    assert ldap_proxy.check(*own) == own and ldap_proxy.describe({"certificate": own[0], "own": False})["names"] == ["192.0.2.5"]
    locked = serialization.load_pem_private_key(key.encode(), None).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"x")).decode()
    for args, field in (((cert, own[1]), "key"), ((cert, "мусор"), "key"), ((cert, locked), "key"), ((key, key), "certificate"), (_rsa_pair("a", days=-1), "certificate")):
        with pytest.raises(ldap_proxy.CertificateError) as err:
            ldap_proxy.check(*args)
        assert err.value.field == field


# ----------------------------------------------------------------------------------------------------- стенд
DIRECTORIES = {}
if where := os.environ.get("MFA_GATE_TEST_OPENLDAP"):
    DIRECTORIES["openldap"] = {
        "body": {"kind": "openldap", "hosts": [where.split(":")[0]], "port": int(where.split(":")[1]), "verify_tls": False, "bind_dn": "cn=readonly,dc=example,dc=org",
                 "bind_password": os.environ["MFA_GATE_TEST_OPENLDAP_BIND_PASSWORD"], "base_dn": "dc=example,dc=org", "user_filter": "(objectClass=inetOrgPerson)",
                 "login_attribute": "uid", "id_attribute": "entryUUID", "name_attribute": "cn"},
        "service": "cn=readonly,dc=example,dc=org", "service_password": os.environ["MFA_GATE_TEST_OPENLDAP_BIND_PASSWORD"], "listed": "cn=readonly, dc=example,dc=org",
        "password": os.environ["MFA_GATE_TEST_OPENLDAP_USER_PASSWORD"], "attribute": "uid",
        "names": ["uid=alice,ou=people,dc=example,dc=org", "alice"], "whoami": "dn:uid=alice,ou=people,dc=example,dc=org"}
if where := os.environ.get("MFA_GATE_TEST_AD_HOST"):
    DIRECTORIES["ad"] = {
        "body": {"hosts": [where], "port": int(os.environ["MFA_GATE_TEST_AD_LDAPS"]), "verify_tls": False, "timeout": 10, "bind_dn": "svc-mfa@example.org",
                 "bind_password": os.environ["MFA_GATE_TEST_AD_BIND_PASSWORD"], "base_dn": "DC=example,DC=org"},
        # в списке — логин, программа присылает UPN: запись находится в домене
        "service": "svc-read@example.org", "service_password": os.environ["MFA_GATE_TEST_AD_BIND_PASSWORD"], "listed": "svc-read",
        "password": os.environ["MFA_GATE_TEST_AD_USER_PASSWORD"], "attribute": "sAMAccountName",
        "names": ["CN=alice Example,OU=Staff,DC=example,DC=org", "alice@example.org", "EXAMPLE\\alice"], "whoami": ""}


class Program:
    """Программа с настоящими ldapsearch и ldapwhoami."""

    def __init__(self, ctx: Ctx, kind: str) -> None:
        self.ctx, self.d = ctx, DIRECTORIES[kind]
        if kind == "ad":   # test_directory меняет пароль alice на том же контроллере
            subprocess.run(["docker", "exec", os.environ["MFA_GATE_TEST_AD_CONTAINER"], "samba-tool", "user", "setpassword", "alice", f"--newpassword={self.d['password']}"],
                           check=True, capture_output=True)
        self.directory = ctx.ok(ctx.api.post("/api/v1/ldap", json={"name": f"proxy-{kind}-{RUN}", **self.d["body"]}), 201)["id"]
        self.body = {"name": f"app-{kind}-{RUN}", "addresses": [CIDR], "directory_id": self.directory, "service_accounts": [self.d["listed"]]}
        self.id = ctx.ok(ctx.api.post("/api/v1/ldap-proxy", json=self.body), 201)["id"]
        self.tools = subprocess.run(["docker", "run", "-d", "--rm", "--network", "host", "mfa-gate-test-tools", "sleep", "3600"],
                                    capture_output=True, text=True, check=True).stdout.strip()
        self.trust()
        self.secret = ""

    def close(self) -> None:
        subprocess.run(["docker", "rm", "-f", self.tools], capture_output=True, check=False)
        self.ctx.ok(self.ctx.api.delete(f"/api/v1/ldap-proxy/{self.id}"), 204)
        self.ctx.ok(self.ctx.api.delete(f"/api/v1/ldap/{self.directory}"), 204)

    def trust(self) -> None:
        pem = self.ctx.ok(self.ctx.api.get("/api/v1/ldap-proxy"))["certificate"]["pem"]
        subprocess.run(["docker", "exec", "-i", self.tools, "sh", "-c", "cat > /tmp/ca.pem"], input=pem, text=True, check=True)

    def run(self, tool: str, *args: str, url: str = f"ldaps://127.0.0.1:{TLS_PORT}", timeout: int = 40) -> subprocess.CompletedProcess:
        return subprocess.run(["docker", "exec", "-e", "LDAPTLS_CACERT=/tmp/ca.pem", self.tools, tool, "-H", url, *args], capture_output=True, text=True, timeout=timeout)

    def whoami(self, name: str, password: str, *args: str, **kw) -> subprocess.CompletedProcess:
        if not self.d["whoami"]:   # Samba не знает «Who am I?»: вход проверяет чтение корня каталога
            return self.run("ldapsearch", "-x", "-LLL", "-D", name, "-w", password, "-s", "base", "-b", self.d["body"]["base_dn"], *args, "(objectClass=*)", "1.1", **kw)
        return self.run("ldapwhoami", "-x", "-D", name, "-w", password, *args, **kw)

    def ready(self) -> None:
        for _ in range(25):
            if self.whoami(self.d["service"], self.d["service_password"]).returncode == 0:
                return
            time.sleep(1)
        pytest.fail("посредник не подхватил программу за 25 с: " + self.whoami(self.d["service"], self.d["service_password"]).stderr)

    def configure(self, **kw) -> None:
        self.ctx.ok(self.ctx.api.put(f"/api/v1/ldap-proxy/{self.id}", json={**self.body, **kw}))
        time.sleep(11)

    def person(self) -> dict:
        return next(u for u in self.ctx.ok(self.ctx.api.get("/api/v1/users", params={"q": "alice"}))["items"] if u["login"] == "alice")

    def code(self) -> str:
        if not self.secret:
            uid = self.person()["id"]
            issued = self.ctx.ok(self.ctx.api.post(f"/api/v1/users/{uid}/totp"))
            self.ctx.ok(self.ctx.api.post(f"/api/v1/users/{uid}/totp/{issued['factor_id']}/confirm", json={"code": totp.code_at(issued["secret"], time.time() - 30)}))
            self.secret = issued["secret"]
        _sql("UPDATE totp_factors SET last_step = NULL")
        return totp.code_at(self.secret)

    def last(self) -> dict:
        return self.ctx.ok(self.ctx.api.get("/api/v1/auth-requests", params={"channel": "ldap"}))["items"][0]


def _sql(query: str) -> None:
    _exec("postgres", "psql", "-U", "mfagate", "-d", "mfagate", "-qc", query)


@pytest.fixture(scope="module", params=list(DIRECTORIES) or ["нет"])
def app(request) -> Program:
    _sql("DELETE FROM users WHERE login IN ('alice', 'bob') AND source = 'ldap'")
    _sql("DELETE FROM audit_events WHERE event = 'ldap_proxy.refused'")
    p = Program(Ctx(), request.param)
    try:
        p.ready()
        yield p
    finally:
        p.close()


def refused(ctx: Ctx) -> set[str]:
    return {e["details"].get("reason") for e in ctx.ok(ctx.api.get("/api/v1/audit", params={"event": "ldap_proxy.refused", "size": 100}))["items"]}


class TestStand:
    pytestmark = stack

    def test_service_account_searches_without_second_factor(self, app):
        base = app.d["body"]["base_dn"]
        found = app.run("ldapsearch", "-x", "-LLL", "-D", app.d["service"], "-w", app.d["service_password"], "-b", base, "-E", "pr=2/noprompt", f"({app.d['attribute']}=a*)", app.d["attribute"])
        assert found.returncode == 0 and f"{app.d['attribute']}: alice" in found.stdout, found.stderr
        assert app.whoami(app.d["service"], "неверный").returncode == 49
        root = app.run("ldapsearch", "-x", "-LLL", "-D", app.d["service"], "-w", app.d["service_password"], "-s", "base", "-b", "", "supportedLDAPVersion")
        assert "supportedLDAPVersion: 3" in root.stdout

    def test_employee_needs_a_factor_and_a_code_goes_with_the_password(self, app):
        name = app.d["names"][0]
        bad = app.whoami(name, "не тот пароль")
        assert bad.returncode == 49 and app.last()["reason"] in ("ldap_password", "unknown_user")
        assert app.whoami(name, app.d["password"]).returncode == 49 and app.last()["reason"] == "no_factor"
        code = app.code()
        assert app.whoami(name, app.d["password"]).returncode == 49 and app.last()["reason"] == "code_required"
        for name in app.d["names"]:
            good = app.whoami(name, f"{app.d['password']},{app.code()}")
            assert good.returncode == 0 and app.d["whoami"].lower() in good.stdout.lower(), good.stderr
            last = app.last()
            assert (last["login"], last["method"], last["source_ip"], last["client"]) == ("alice", "totp", None, app.body["name"])
        assert app.whoami(name, f"{app.d['password']},{code}").returncode == 49 and app.last()["reason"] == "invalid_otp"
        assert app.whoami("nobody", "x").returncode == 49 and app.last()["reason"] == "unknown_user"

    def test_start_tls_and_plain_text(self, app):
        plain = f"ldap://127.0.0.1:{PLAIN_PORT}"
        assert app.whoami(app.d["service"], app.d["service_password"], "-ZZ", url=plain).returncode == 0
        assert app.whoami(app.d["service"], app.d["service_password"], url=plain).returncode == 13
        app.configure(allow_plain=True)
        assert app.whoami(app.d["service"], app.d["service_password"], url=plain).returncode == 0
        app.configure()
        # открытые данные вслед за StartTLS не должны попасть в зашифрованный поток
        s = socket.create_connection(("127.0.0.1", PLAIN_PORT), timeout=10)
        start = ber.encode(ber.SEQUENCE, ber.encode(ber.INTEGER, b"\x01"), ber.encode(ber.EXTENDED, ber.encode(0x80, ber.START_TLS)))
        s.sendall(start + ber.bind_request(2, app.d["service"], b"x"))
        assert ber.DISCONNECTION in _drain(s)

    def test_refusals_are_honest_and_logged(self, app):
        anonymous = app.run("ldapsearch", "-x", "-b", app.d["body"]["base_dn"])
        assert anonymous.returncode == 48
        with _tls() as s:   # без bind: корневая запись видна, остальное нет
            assert ber.result_code(_ask(s, _search(1, b"", 0))) == 0
            assert ber.result_code(_ask(s, _search(2, app.d["body"]["base_dn"].encode(), 2))) == 50
            sasl = ber.encode(ber.INTEGER, b"\x03") + ber.encode(ber.OCTETS) + ber.encode(0xA3, ber.encode(ber.OCTETS, b"GSS-SPNEGO"))
            assert ber.result_code(_ask(s, ber.encode(ber.SEQUENCE, ber.encode(ber.INTEGER, b"\x03"), ber.encode(ber.BIND, sasl)))) == 7
            assert ber.result_code(_ask(s, ber.bind_request(4, "alice", b""))) == 53
        with _tls() as s:
            s.sendall(b"GET / HTTP/1.1\r\n\r\n")
            assert ber.DISCONNECTION in _drain(s)
        with _tls() as s:   # больше предела до входа
            s.sendall(b"\x30\x84\x00\x10\x00\x00")
            assert ber.DISCONNECTION in _drain(s)
        assert {"anonymous", "not_authenticated", "sasl", "empty_password", "malformed", "not_encrypted"} <= refused(app.ctx)

    def test_identity_does_not_survive_a_failed_bind(self, app):
        with _tls() as s:
            assert ber.result_code(_ask(s, ber.bind_request(1, app.d["service"], app.d["service_password"].encode()))) == 0
            assert ber.result_code(_ask(s, _search(2, app.d["body"]["base_dn"].encode(), 0))) == 0
            assert ber.result_code(_ask(s, ber.bind_request(3, app.d["service"], b"bad"))) == 49
            assert ber.result_code(_ask(s, _search(4, app.d["body"]["base_dn"].encode(), 0))) == 50

    def test_push_remember_and_abandoned_request(self, app):
        ctx, name = app.ctx, app.d["names"][0]
        ctx.users["alice"] = app.person()
        phone = ctx.enroll("alice")
        t, box = in_thread(app.whoami, name, app.d["password"])
        item = ctx.pending(phone)[0]
        assert item["resource"] == app.body["name"]
        ctx.ok(ctx.decide(phone, item, "approve"))
        t.join()
        assert box["result"].returncode == 0, box["result"].stderr
        t, box = in_thread(app.whoami, name, app.d["password"])
        ctx.ok(ctx.decide(phone, ctx.pending(phone)[0], "deny"))
        t.join()
        assert box["result"].returncode == 49 and app.last()["reason"] == "push_denied"
        # программа не дождалась и отключилась: запрос с телефона исчезает
        s = _tls()
        s.sendall(ber.bind_request(1, name, app.d["password"].encode()))
        assert ctx.pending(phone)
        s.close()
        time.sleep(1.5)
        assert ctx.pending(phone, wait=0) == [] and app.last()["status"] == "expired"
        with _rule(ctx, remember_hours=1) as (group, _):
            ctx.ok(ctx.api.patch(f"/api/v1/users/{ctx.users['alice']['id']}", json={"group_ids": [group]}))
            for _ in range(4):   # прошлое подтверждение ещё действует
                assert app.whoami(name, app.d["password"]).returncode == 0
                assert app.last()["reason"] == "remembered"
            code = app.code()
            assert [app.whoami(name, f"{app.d['password']},{code}").returncode for _ in range(2)] == [0, 0]
        assert ctx.pending(phone, wait=0) == []
        # без «не спрашивать повторно» поток запросов упирается в общий предел
        _sql("UPDATE auth_requests SET created_at = created_at - interval '1 hour'")
        for _ in range(5):
            s = _tls()
            s.sendall(ber.bind_request(1, name, app.d["password"].encode()))
            assert ctx.pending(phone)
            s.close()
            time.sleep(1)
        assert app.whoami(name, app.d["password"]).returncode == 49 and app.last()["reason"] == "push_limited"
        ctx.ok(ctx.api.post(f"/api/v1/devices/{phone.device_id}/revoke"))

    def test_rules_apply(self, app):
        ctx = app.ctx
        for body, code in (({"action": "deny"}, 49), ({"action": "allow"}, 0), ({"action": "allow", "networks": ["0.0.0.0/0"]}, 49)):   # адрес сотрудника неизвестен
            with _rule(ctx, **body) as (group, _):
                ctx.ok(ctx.api.patch(f"/api/v1/users/{app.person()['id']}", json={"group_ids": [group]}))
                assert app.whoami(app.d["names"][0], app.d["password"]).returncode == code, body

    def test_unknown_address_and_disabled_program(self, app):
        with _tls() as s:
            assert ber.result_code(_ask(s, ber.bind_request(1, app.d["service"], app.d["service_password"].encode()))) == 0
            app.configure(enabled=False)
            time.sleep(10)
            assert _drain(s) == b"", "открытое соединение выключенной программы закрывается"
        assert app.whoami(app.d["service"], app.d["service_password"]).returncode in (254, 255)
        app.configure(addresses=["192.0.2.77"])
        assert app.whoami(app.d["service"], app.d["service_password"]).returncode in (254, 255)
        assert "unknown_address" in refused(app.ctx)
        app.configure()

    def test_own_certificate_replaces_the_first_one(self, app):
        ctx, (cert, key) = app.ctx, _rsa_pair("ldap.example.org")
        assert ctx.api.put("/api/v1/ldap-proxy/certificate", json={"certificate": cert, "key": "x"}).status_code == 422
        assert ctx.ok(ctx.api.put("/api/v1/ldap-proxy/certificate", json={"certificate": cert, "key": key}))["own"]
        assert "PRIVATE" not in ctx.api.get("/api/v1/ldap-proxy").text
        time.sleep(11)
        with _tls() as s:
            assert ssl.DER_cert_to_PEM_cert(s.getpeercert(True)) == cert
        ctx.ok(ctx.api.delete("/api/v1/ldap-proxy/certificate"))
        time.sleep(11)
        app.trust()
        assert app.whoami(app.d["service"], app.d["service_password"]).returncode == 0

    def test_form_checks(self, app):
        ctx = app.ctx
        for bad in ({"addresses": []}, {"addresses": ["сервер"]}, {"addresses": [CIDR], "name": "другая"}):
            assert ctx.api.post("/api/v1/ldap-proxy", json={**app.body, **bad}).status_code == 422, bad
        assert any(c["id"] == "ldap-proxy" for c in ctx.ok(ctx.api.get("/api/v1/system/publication"))["components"])
        checks = {c["name"]: c for c in ctx.ok(ctx.api.get("/api/v1/system/diagnostics"))["checks"]}
        assert checks["Посредник LDAP"]["status"] == "ok"


def _tls() -> ssl.SSLSocket:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    return context.wrap_socket(socket.create_connection(("127.0.0.1", TLS_PORT), timeout=20))


def _drain(s: socket.socket) -> bytes:
    out = b""
    try:
        while part := s.recv(65536):
            out += part
    except (ConnectionError, ssl.SSLError):
        pass
    return out


def _search(number: int, base: bytes, scope: int) -> bytes:
    body = (ber.encode(ber.OCTETS, base), ber.encode(ber.ENUM, bytes((scope,))), ber.encode(ber.ENUM, b"\0"), ber.encode(ber.INTEGER, b"\0"), ber.encode(ber.INTEGER, b"\0"),
            b"\x01\x01\x00", ber.encode(0x87, b"objectClass"), ber.encode(ber.SEQUENCE, ber.encode(ber.OCTETS, b"1.1")))
    return ber.encode(ber.SEQUENCE, ber.encode(ber.INTEGER, bytes((number,))), ber.encode(ber.SEARCH, *body))


def _ask(s: socket.socket, request: bytes) -> ber.Message:
    """Последнее сообщение ответа: записи и ссылки пропускаются."""
    s.sendall(request)
    data = b""
    while True:
        data += (part := s.recv(65536))
        assert part, "соединение закрыто"
        while data:
            try:
                _, _, stop = ber.tlv(data, 0, len(data))
            except ber.BerError:
                break
            message, data = ber.parse(data[:stop]), data[stop:]
            if message.op not in (0x64, 0x73):
                return message
