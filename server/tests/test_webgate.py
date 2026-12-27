"""Веб-шлюз. Без стенда — проверка адресов и настроек; со стендом — весь путь через настоящий Caddy к поддельному внутреннему сайту.

Запуск: scripts/e2e.sh или вручную на стенде с включённым веб-шлюзом: переменные test_stack.py,
MFA_GATE_TEST_WEB — адрес:порт шлюза, MFA_GATE_TEST_WEB_HOST — имя кабинета, MFA_GATE_TEST_INNER — адрес этого компьютера для контейнеров.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import ssl
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.utils import websafe_encode
from test_stack import RUN, URL, Ctx, Portal, _signed_in, ctx  # noqa: F401 — ctx: фикстура стенда

from mfa_gate.security import totp
from mfa_gate.services import webgate

WEB = os.environ.get("MFA_GATE_TEST_WEB")
GATE = os.environ.get("MFA_GATE_TEST_WEB_HOST", "gate.e2e.invalid")


@pytest.mark.parametrize("bad", ["ftp://a.example.org", "https://a.example.org/owa", "a.example.org", "http://127.0.0.1", "http://169.254.169.254", "http://[::1]",
                                 "https://u:p@a.example.org", "http://a.example.org:99999", "http://a b", "http://", "http://0.0.0.0:80", "http://a.example.org?x"])
def test_upstream_rejected(bad):
    with pytest.raises(ValueError):
        webgate.check_upstream(bad)


def test_upstream_normalized():
    assert webgate.check_upstream(" https://mail.example.org:8443/ ") == "https://mail.example.org:8443"
    assert webgate.check_upstream("http://[2001:db8::1]:80") == "http://[2001:db8::1]:80"


def test_config_behind_proxy_and_restricted_paths(monkeypatch):
    monkeypatch.setattr(webgate, "settings", lambda: SimpleNamespace(web_url="https://gate.example.org", web_tls="off", desktops=False))
    app = SimpleNamespace(client_id="mail.example.org", resource_id=uuid.uuid4(), gateway={"upstream": "https://192.0.2.10", "paths": ["/owa/*"]})
    routes = webgate.caddy_config([app])["apps"]["http"]["servers"]["web"]["routes"]
    assert routes[0]["match"] == [{"header": {"X-Forwarded-For": None}}]   # прокси без адреса клиента не пропускается
    assert all(re.match(webgate.ESCAPES, u) for u in ("/owa/..;/ecp", "/owa/%2e%2e;x/ecp", "/owa/..\\ecp", "/owa/..%5Cecp"))
    assert not any(re.match(webgate.ESCAPES, u) for u in ("/owa/a;b", "/owa/file..txt", "/owa/?next=..;/x"))


# ------------------------------------------------------------------------------------------------------------- стенд
class Inner(ThreadingHTTPServer):
    """Внутренний сайт: возвращает, что до него дошло. /redirect отправляет на внутреннее имя, /ws — WebSocket с эхом."""
    daemon_threads = True

    def __init__(self, host: str) -> None:
        inner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _serve(self) -> None:
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                if self.headers.get("upgrade") == "websocket":
                    accept = base64.b64encode(hashlib.sha1((self.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
                    self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
                    self.wfile.write(self.connection.recv(100))
                    self.close_connection = True
                    return
                data = json.dumps({"path": self.path, "method": self.command, "headers": [[k.lower(), v] for k, v in self.headers.items()], "size": len(body)}).encode()
                self.send_response(302 if self.path == "/redirect" else 200)
                if self.path == "/redirect":
                    self.send_header("location", f"http://{inner.address}/next?x=1")
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _serve

            def log_message(self, *_args) -> None:
                pass

        super().__init__((host, 0), Handler)
        self.address = f"{host}:{self.server_port}"
        threading.Thread(target=self.serve_forever, daemon=True).start()


class Browser:
    """Браузер вне сети компании: имена сайтов ведут на веб-шлюз, cookie — у каждого имени свои."""

    def __init__(self) -> None:
        self.c = httpx.Client(verify=False, timeout=30)
        self.jar: dict[str, dict[str, str]] = {}

    def go(self, host: str, path: str, method: str = "GET", *, page: bool = True, headers: dict | None = None, **kw) -> httpx.Response:
        own = self.jar.setdefault(host, {})
        head = {"Host": host, "Accept": "text/html" if page else "application/json", "Cookie": "; ".join(f"{k}={v}" for k, v in own.items())} | (headers or {})
        # target — путь как есть: сам httpx сокращает «..»
        r = self.c.request(method, f"https://{WEB}", headers=head, extensions={"sni_hostname": host, "target": path.encode()}, follow_redirects=False, **kw)
        for line in r.headers.get_list("set-cookie"):
            name, _, value = line.split(";")[0].partition("=")
            own.pop(name, None) if "Max-Age=0" in line else own.__setitem__(name, value)
        self.c.cookies.clear()
        return r


@pytest.fixture(scope="module")
def inner() -> Inner:
    return Inner(os.environ["MFA_GATE_TEST_INNER"])


def _publish(ctx: Ctx, host: str, upstream: str, status: int = 201, gateway: dict | None = None, **sso) -> dict:
    body = {"name": f"Сайт {host}", "kind": "app", "sso": {"protocol": "web", "client_id": host, "gateway": {"upstream": upstream} | (gateway or {})} | sso}
    return ctx.ok(ctx.api.post("/api/v1/resources", json=body), status)


def _wait(b: Browser, host: str) -> httpx.Response:
    """Шлюз забирает настройки раз в несколько секунд; до этого у имени нет ни сертификата, ни сайта."""
    deadline = time.monotonic() + 40
    while True:
        try:
            r = b.go(host, "/")
            if r.status_code != 404:
                return r
        except httpx.TransportError:
            pass
        assert time.monotonic() < deadline, f"{host} не появился на шлюзе"
        time.sleep(1)


def _enter(b: Browser, portal: Portal, host: str, path: str = "/") -> httpx.Response:
    """Открыть страницу, пройти кабинет, вернуться на неё же."""
    first = b.go(host, path)
    assert first.status_code == 303, first.text
    blob = first.headers["location"].partition("/#/sso/")[2]
    r = portal.post("/sso", {"request": blob})
    assert r.status_code == 200, r.text
    to = httpx.URL(r.json()["redirect"])
    assert to.host == host
    return b.go(host, to.raw_path.decode())


@pytest.mark.stack
@pytest.mark.skipif(not (URL and WEB), reason="стенд с веб-шлюзом не поднят")
class TestGateway:
    def test_site_opens_only_after_sign_in(self, ctx, inner):
        host = f"wiki-{RUN}.e2e.invalid"
        _publish(ctx, host, f"http://{inner.address}", gateway={"send_user": True}, category="Документы")
        b = Browser()
        first = _wait(b, host)
        assert first.status_code == 303 and first.headers["location"].startswith(f"https://{GATE}")
        assert b.go(host, "/api/data", page=False).status_code == 401, "фоновый запрос получает 401, а не страницу входа"
        portal, _ = _signed_in(ctx, "web-ann")
        tile = next(a for a in ctx.ok(portal.get("/apps"))["items"] if a["name"].endswith(host))
        assert tile["category"] == "Документы" and tile["url"].startswith(f"https://{host}")

        back = _enter(b, portal, host, "/docs?id=1&next=%2Fa")
        assert back.status_code == 303 and httpx.URL(back.headers["location"]).raw_path == b"/docs?id=1&next=%2Fa"
        seen = b.go(host, "/docs?id=1&next=%2Fa", headers={
            "X-Remote-User": "root", "X_Remote_User": "root", "X-Remote_User": "root", "X-Remote-Groups": "admins", "X-Forwarded-For": "10.0.0.1"})
        got = seen.json()
        head = dict(got["headers"])
        assert got["path"] == "/docs?id=1&next=%2Fa"
        assert head["x-remote-user"] == f"web-ann-{RUN}" and head["x-remote-email"] == f"web-ann-{RUN}@example.org"
        assert "x-remote-groups" not in head and not [k for k, _ in got["headers"] if "_" in k], "присланное снаружи имя до сайта не доходит"
        assert head["x-forwarded-for"] != "10.0.0.1" and head["x-forwarded-host"].startswith(host)
        assert "mfa_gate" not in head.get("cookie", ""), "пропуск шлюза сайту не виден"

        big = b.go(host, "/upload", "POST", content=b"x" * 3_000_000)
        assert big.json()["size"] == 3_000_000
        moved = b.go(host, "/redirect")
        assert moved.headers["location"].startswith(f"https://{host}") and moved.headers["location"].endswith("/next?x=1"), "внутреннее имя заменено внешним"

        # выход из кабинета закрывает и сайт (решение хранится до 10 с)
        ctx.ok(portal.post("/logout"))
        time.sleep(webgate.CACHE_SECONDS + 1)
        assert b.go(host, "/docs").status_code == 303
        assert any((r["resource"] or "").endswith(host) and r["status"] == "approved" for r in ctx.ok(ctx.api.get("/api/v1/auth-requests", params={"q": f"web-ann-{RUN}"}))["items"])

    def test_groups_decide_who_sees_and_enters(self, ctx, inner):
        host = f"buh-{RUN}.e2e.invalid"
        group = ctx.ok(ctx.api.post("/api/v1/groups", json={"name": f"Бухгалтерия {RUN}"}), 201)
        _publish(ctx, host, f"http://{inner.address}", groups=[group["name"]])
        b = Browser()
        _wait(b, host)
        portal, _ = _signed_in(ctx, "web-boris")
        listed = lambda: [a["name"] for a in ctx.ok(portal.get("/apps"))["items"]]   # noqa: E731
        assert f"Сайт {host}" not in listed()
        blob = b.go(host, "/").headers["location"].partition("/#/sso/")[2]
        assert portal.post("/sso", {"request": blob}).status_code == 403, "адрес знает, но группа не та"
        assert ctx.api.delete(f"/api/v1/groups/{group['id']}").status_code == 409, "группа нужна сайту"
        user = ctx.users["web-boris"]["id"]
        ctx.ok(ctx.api.patch(f"/api/v1/users/{user}", json={"group_ids": [group["id"]]}))
        assert f"Сайт {host}" in listed()
        # переименование группы не закрывает и не открывает сайт
        ctx.ok(ctx.api.put(f"/api/v1/groups/{group['id']}", json={"name": f"Финансы {RUN}"}))
        _enter(b, portal, host)
        assert b.go(host, "/x").status_code == 200
        ctx.ok(ctx.api.patch(f"/api/v1/users/{user}", json={"group_ids": []}))
        time.sleep(webgate.CACHE_SECONDS + 1)
        assert b.go(host, "/x").status_code == 303, "убрали из группы — открытый сайт закрывается"

    def test_rules_are_checked_on_open_site(self, ctx, inner):
        """Адрес и время проверяются не только при входе: правило закрывает уже открытый сайт, а другой способ спрашивается заново."""
        host = f"rules-{RUN}.e2e.invalid"
        site = _publish(ctx, host, f"http://{inner.address}")
        b = Browser()
        _wait(b, host)
        portal, _ = _signed_in(ctx, "web-rules")
        _enter(b, portal, host)
        assert b.go(host, "/x").status_code == 200
        body = {"name": f"web {RUN}", "priority": 1, "resource_ids": [site["id"]]}
        rule = ctx.ok(ctx.api.post("/api/v1/policies", json={**body, "action": "deny", "networks": ["203.0.113.0/24"]}), 201)
        url = f"/api/v1/policies/{rule['id']}"
        try:
            for change, code in (({"action": "deny", "networks": ["203.0.113.0/24"]}, 200), ({"action": "deny", "networks": ["0.0.0.0/0"]}, 303),
                                 ({"methods": ["totp"]}, 200), ({"methods": ["push"]}, 303)):
                ctx.ok(ctx.api.put(url, json={**body, **change}))
                time.sleep(webgate.CACHE_SECONDS + 1)
                assert b.go(host, "/x").status_code == code, change
        finally:
            ctx.ok(ctx.api.delete(url), 204)

    def test_foreign_code_and_foreign_site(self, ctx, inner):
        one, two = f"one-{RUN}.e2e.invalid", f"two-{RUN}.e2e.invalid"
        for host in (one, two):
            _publish(ctx, host, f"http://{inner.address}")
        b = Browser()
        for host in (one, two):
            _wait(b, host)
        portal, _ = _signed_in(ctx, "web-vera")
        blob = b.go(one, "/").headers["location"].partition("/#/sso/")[2]
        path = httpx.URL(ctx.ok(portal.post("/sso", {"request": blob}))["redirect"]).raw_path.decode()
        victim = Browser()
        assert victim.go(one, path).status_code == 303 and "__Host-mfa_gate_site" not in victim.jar[one], "код из чужой ссылки не впускает под чужим именем"
        assert b.go(one, path).status_code == 303 and "__Host-mfa_gate_site" not in b.jar[one], "код гаснет и после чужой попытки"
        _enter(b, portal, one)
        assert b.go(one, "/x").status_code == 200
        b.jar[two] = dict(b.jar[one])
        assert b.go(two, "/x").status_code == 303, "пропуск одного сайта не открывает другой"
        out = b.go(one, "/.mfa-gate/logout")
        assert out.headers["location"] == f"https://{GATE.split(':')[0]}" + (f":{GATE.split(':')[1]}" if ":" in GATE else "") + "/"
        assert b.go(one, "/x").status_code == 303

    def test_paths(self, ctx, inner):
        host = f"mail-{RUN}.e2e.invalid"
        _publish(ctx, host, f"http://{inner.address}", gateway={"paths": ["/owa/*"], "open_paths": ["/hook/*"]}, launch_url="/owa/")
        b = Browser()
        _wait(b, host)
        assert b.go(host, "/hook/new?u=https%3A%2F%2Fa//b", "POST", page=False).json()["path"].startswith("/hook/new"), "открытый раздел — без входа"
        for path in ("/hook/..%2fowa/", "/hook/%2e%2e/owa/", "/hook/..;/owa/", "/hook/..%5cowa/", "/hook//../owa/", "/hook/../owa/", "/HOOK/../owa/", "/hook/%252e%252e/owa/"):
            r = b.go(host, path, page=False)
            assert r.status_code in (400, 401), f"{path} → {r.status_code}: через открытый раздел нельзя выйти в закрытый"
        portal, _ = _signed_in(ctx, "web-gleb")
        _enter(b, portal, host, "/owa/")
        assert b.go(host, "/owa/").status_code == 200
        for path in ("/ecp/", "/", "/owa/../ecp/", "/owa/..%2fecp/"):
            assert b.go(host, path).status_code == 404, path

    def test_websocket(self, ctx, inner):
        host = f"ws-{RUN}.e2e.invalid"
        _publish(ctx, host, f"http://{inner.address}")
        b = Browser()
        _wait(b, host)

        def handshake(cookie: str) -> bytes:
            tls = ssl.create_default_context()
            tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE
            address, port = WEB.rsplit(":", 1)
            with tls.wrap_socket(socket.create_connection((address, int(port)), timeout=10), server_hostname=host) as s:
                s.sendall(f"GET /ws HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                          f"Sec-WebSocket-Key: {base64.b64encode(bytes(16)).decode()}\r\nCookie: {cookie}\r\n\r\n".encode())
                got = s.recv(4000)
                if b" 101 " in got:
                    s.sendall(b"ping-frame")
                    got += s.recv(100)
                return got
        assert b" 401 " in handshake("")
        portal, _ = _signed_in(ctx, "web-dina")
        _enter(b, portal, host)
        assert handshake("; ".join(f"{k}={v}" for k, v in b.jar[host].items())).endswith(b"ping-frame")

    def test_portal_from_outside(self, ctx):
        """Из интернета открывается кабинет, но не панель, не REST API и не служебные адреса."""
        b = Browser()
        host = GATE.split(":")[0]
        for path, code in (("/", 200), ("/assets/js/portal.js", 200), ("/api/v1/portal/me", 401), ("/admin/", 404), ("/api/v1/users", 404), ("/api/v1/auth/login", 404),
                           ("/api/docs", 404), ("/gate/config", 404), ("/gate/check", 404), ("/health/ready", 404), ("//gate/config", 404), ("/assets/../gate/config", 404)):
            assert b.go(host, path, page=False).status_code == code, path
        assert httpx.get(URL + "/gate/config").status_code == 404, "служебные адреса закрыты и на обычном порту"
        # пришедший снаружи не выдаёт себя за внутреннего: первая настройка второго фактора из интернета закрыта
        ctx.user("web-outsider")
        r = b.go(host, "/api/v1/portal/login", "POST", page=False, json={"login": f"web-outsider-{RUN}", "password": "Correct-Horse-Battery-1"},
                 headers={"X-Forwarded-For": "10.1.1.1", "Forwarded": "for=10.1.1.1"})
        assert r.status_code == 200
        own = [a for a in ctx.ok(ctx.api.get("/api/v1/audit", params={"event": "portal."}))["items"] if a["actor"] == f"web-outsider-{RUN}"]
        assert all(a["ip"] != "10.1.1.1" for a in own)

    def test_settings_checked(self, ctx):
        for kw, field in (({"gateway": {"paths": ["owa"]}}, "раздел"), ({"gateway": {"open_paths": ["/*"]}}, "весь сайт"), ({"launch_url": "//evil.example.org"}, "Начальная"),
                          ({"gateway": {"ca_cert": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}}, "сертификат"), ({"gateway": {"session_hours": 0}}, "")):
            r = _publish(ctx, f"bad-{RUN}.e2e.invalid", "http://192.0.2.1", 422, **kw)
            assert field in json.dumps(r, ensure_ascii=False)
        _publish(ctx, "https://x", "http://192.0.2.1", 422)
        _publish(ctx, GATE.split(":")[0], "http://192.0.2.1", 409)


class SoftKey:
    """Ключ безопасности в программе: отвечает так, как ответил бы браузер на указанном адресе."""

    def __init__(self) -> None:
        self.key, self.id, self.count = ec.generate_private_key(ec.SECP256R1()), os.urandom(32), 0

    def _answer(self, begin: dict, kind: str, origin: str, rp: str, extra: bytes = b"", flags: int = 0x01) -> dict:
        client = json.dumps({"type": f"webauthn.{kind}", "challenge": begin["options"]["challenge"], "origin": origin, "crossOrigin": False}).encode()
        data = hashlib.sha256(rp.encode()).digest() + bytes([flags]) + self.count.to_bytes(4, "big") + extra
        body = {"clientDataJSON": websafe_encode(client)}
        if kind == "create":
            body["attestationObject"] = websafe_encode(cbor.encode({"fmt": "none", "attStmt": {}, "authData": data}))
        else:
            sign = self.key.sign(data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
            body |= {"authenticatorData": websafe_encode(data), "signature": websafe_encode(sign)}
        ident = websafe_encode(self.id)
        return {"ticket": begin["ticket"], "response": {"id": ident, "rawId": ident, "type": "public-key", "clientExtensionResults": {}, "response": body}}

    def create(self, begin: dict, origin: str, rp: str) -> dict:
        n = self.key.public_key().public_numbers()
        public = {1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")}
        return self._answer(begin, "create", origin, rp, bytes(16) + len(self.id).to_bytes(2, "big") + self.id + cbor.encode(public), 0x41)

    def get(self, begin: dict, origin: str, rp: str, step: int = 1) -> dict:
        self.count += step
        return self._answer(begin, "get", origin, rp)


@pytest.mark.stack
@pytest.mark.skipif(not (URL and WEB), reason="стенд с веб-шлюзом не поднят")
def test_security_key(ctx):
    """Ключ подключают в кабинете и входят с ним; чужая страница, чужой сеанс, повтор и копия ключа отвергаются."""
    host = GATE.split(":")[0]
    origin, login = f"https://{GATE}", {"login": f"key-olga-{RUN}", "password": "Correct-Horse-Battery-1"}
    _, secret = _signed_in(ctx, "key-olga")
    key = SoftKey()

    def enter() -> tuple:
        b = Browser()
        _wait(b, host)
        me = ctx.ok(b.go(host, "/api/v1/portal/login", "POST", page=False, json=login))
        return (lambda path, body=None, method="POST": b.go(host, "/api/v1/portal" + path, method, page=False, headers={"X-CSRF-Token": me["csrf"]}, json=body or {})), me

    call, me = enter()
    assert "webauthn" not in me["login_methods"] and call("/keys/begin").status_code in (401, 403), "пароля мало, чтобы добавить ключ"
    ctx.ok(call("/mfa", {"code": totp.code_at(secret, time.time() + 30)}))
    begin = ctx.ok(call("/keys/begin"))
    assert call("/keys", key.create(begin, "https://evil.example.org", host)).status_code == 400
    assert call("/keys", key.create(begin, origin, host)).status_code == 400, "вызов гаснет после первого ответа"
    state = ctx.ok(call("/keys", key.create(ctx.ok(call("/keys/begin")), origin, host) | {"name": "USB"}))
    assert [k["name"] for k in state["factors"]["keys"]] == ["USB"]

    call, me = enter()
    assert "webauthn" in me["login_methods"]
    begin = ctx.ok(call("/mfa/key/begin"))
    other, _ = enter()
    assert other("/mfa/key", key.get(begin, origin, host)).status_code == 400, "ответ из другого сеанса"
    assert call("/mfa/key", key.get(ctx.ok(call("/mfa/key/begin")), origin, "evil.example.org")).status_code == 400
    assert ctx.ok(call("/mfa/key", key.get(ctx.ok(call("/mfa/key/begin")), origin, host)))["stage"] == "ready"
    copy, _ = enter()
    assert copy("/mfa/key", key.get(ctx.ok(copy("/mfa/key/begin")), origin, host, step=0)).status_code == 400, "счётчик не вырос — это копия"
    uid = ctx.users["key-olga"]["id"]
    kid = ctx.ok(ctx.api.get(f"/api/v1/users/{uid}"))["key_list"][0]["id"]
    ctx.ok(ctx.api.delete(f"/api/v1/users/{uid}/keys/{kid}"), 204)
    assert "webauthn" not in enter()[1]["login_methods"]
