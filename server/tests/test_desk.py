"""Рабочие столы в браузере: язык guacd и параметры — без стенда; со стендом — настоящий сервер SSH через Caddy, службу desk и guacd.

Запуск: scripts/e2e.sh или вручную: переменные test_webgate.py и MFA_GATE_TEST_DESK_PROJECT — имя compose-проекта с включённым `desktops on`.
"""
from __future__ import annotations

import base64
import json
import os
import socket
import ssl
import subprocess
import time
import types
import uuid

import pytest
from test_stack import RUN, URL, _signed_in, ctx  # noqa: F401 — ctx: фикстура стенда
from test_webgate import GATE, WEB, Browser, _wait
from websockets.sync.client import connect

from mfa_gate.security.secretbox import SecretBox
from mfa_gate.services import desk

PROJECT = os.environ.get("MFA_GATE_TEST_DESK_PROJECT")


def test_guacd_language():
    text = desk.encode("connect", "", "Привет, мир; 1.2", "😀")
    assert text == "7.connect,0.,16.Привет, мир; 1.2,1.😀;"
    assert desk.decode(text + "4.sync") == (["connect", "", "Привет, мир; 1.2", "😀"], "4.sync")
    for cut in range(len(text)):
        assert desk.decode(text[:cut]) is None, "неполная инструкция ждёт продолжения"
    with pytest.raises(ValueError):
        desk.decode("HTTP/1.1 400 Bad Request\r\n")


def _app(protocol: str, **g):
    return types.SimpleNamespace(protocol=protocol, resource_id=uuid.uuid4(), gateway={"host": "pc.example.org", "port": 1, "login_mode": "ask"} | g)


def test_connection_settings(monkeypatch):
    box = SecretBox(base64.b64encode(bytes(32)).decode())
    monkeypatch.setattr(desk, "box", lambda: box)
    screen = (800, 600, 96)
    rdp = desk.params(_app("rdp", domain="CORP"), "ivanov", "p,;1", screen)
    assert (rdp["username"], rdp["domain"], rdp["password"]) == ("ivanov", "CORP", "p,;1")
    assert (rdp["disable-copy"], rdp["disable-paste"]) == ("true", "true"), "без разрешения буфер обмена закрыт в обе стороны"
    assert desk.params(_app("rdp", domain="CORP"), "LAB\\ivanov", "x", screen)["domain"] == "LAB"
    assert desk.params(_app("rdp", domain="CORP"), "ivanov@example.org", "x", screen)["domain"] == ""
    pinned = desk.params(_app("rdp", fingerprint="sha256:AA"), "i", "x", screen)
    assert pinned["ignore-cert"] == "" and pinned["cert-fingerprints"] == "sha256:AA"
    app = _app("ssh", login_mode="saved", username="deploy")
    app.gateway["secret_enc"] = box.encrypt("-----BEGIN OPENSSH " + "PRIVATE KEY-----\nx", aad=desk.aad(app))
    ssh = desk.params(app, "root", "чужой", screen)
    assert ssh["username"] == "deploy" and ssh["password"] == "" and "PRIVATE KEY" in ssh["private-key"], "имя и пароль сотрудника при сохранённой записи не действуют"


def docker(*args: str) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


@pytest.fixture(scope="module")
def sshd():
    name = f"{PROJECT}-sshd-{RUN}"
    docker("run", "-d", "--name", name, "--network", f"{PROJECT}_desk", "alpine:3", "sh", "-c",
           "apk add -q openssh-server && ssh-keygen -A >/dev/null && adduser -D worker && echo 'worker:Desk-Pass-1' | chpasswd && exec /usr/sbin/sshd -D -e")
    for _ in range(60):
        if "listening" in subprocess.run(["docker", "logs", name], capture_output=True, text=True, check=False).stderr:
            break
        time.sleep(0.5)
    yield name
    docker("rm", "-f", name)


@pytest.mark.stack
@pytest.mark.skipif(not (URL and WEB and PROJECT), reason="стенд с рабочими столами не поднят")
class TestDesk:
    def _portal(self, name: str):
        """Сотрудник, вошедший в кабинет через веб-шлюз: билет действует только там."""
        ctx_, b = self.ctx, Browser()
        _, secret = _signed_in(ctx_, name)
        from mfa_gate.security import totp
        host = GATE.split(":")[0]
        _wait(b, host)
        me = b.go(host, "/api/v1/portal/login", "POST", page=False, json={"login": f"{name}-{RUN}", "password": "Correct-Horse-Battery-1"}).json()
        head = {"X-CSRF-Token": me["csrf"]}
        ctx_.ok(b.go(host, "/api/v1/portal/mfa", "POST", page=False, headers=head, json={"code": totp.code_at(secret, time.time() + 30)}))
        return b, host, head

    def _ws(self, b: Browser, host: str, ticket: str, origin: str | None = None):
        tls = ssl.create_default_context()
        tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE
        address, port = WEB.rsplit(":", 1)
        return connect(f"wss://{GATE}/desk/ws?ticket={ticket}", ssl=tls, server_hostname=host, sock=socket.create_connection((address, int(port)), 10), subprotocols=["guacamole"],
                       origin=origin or f"https://{GATE}", additional_headers={"Cookie": "; ".join(f"{k}={v}" for k, v in b.jar[host].items())}, max_size=None)

    def test_ssh_in_browser(self, ctx, sshd):
        self.ctx = ctx
        body = {"name": f"Сервер {RUN}", "kind": "server", "sso": {"protocol": "ssh", "desk": {"host": sshd, "copy_out": True}}}
        res = ctx.ok(ctx.api.post("/api/v1/resources", json=body), 201)
        assert res["sso"]["desk"]["port"] == 22 and "secret" not in {k for k in res["sso"]["desk"]} and "secret_enc" not in json.dumps(res)
        b, host, head = self._portal("desk-ivan")
        call = lambda path, **kw: b.go(host, "/api/v1/portal" + path, page=False, headers=head, **kw)   # noqa: E731
        tile = next(a for a in ctx.ok(call("/apps"))["items"] if a["name"] == body["name"])
        assert tile["kind"] == "ssh" and tile["url"].endswith(f"/#/desk/{res['id']}")
        assert ctx.ok(call(f"/desk/{res['id']}"))["ask"] is True
        ticket = lambda: ctx.ok(call(f"/desk/{res['id']}", method="POST", json={"login": "worker", "password": "Desk-Pass-1", "width": 900, "height": 500}))["ticket"]   # noqa: E731

        with pytest.raises(Exception, match="403"):   # чужая страница
            self._ws(b, host, ticket(), origin="https://evil.example.org")
        stranger = Browser()
        stranger.jar[host] = {}
        t = ticket()
        with self._ws(stranger, host, t) as ws, pytest.raises(Exception, match="771"):   # билет без сеанса кабинета
            ws.recv(timeout=10)
        with self._ws(b, host, t) as ws, pytest.raises(Exception, match="771"):   # и второй раз он не годится
            ws.recv(timeout=10)

        with self._ws(b, host, ticket()) as ws:
            seen = self._until(ws, lambda s: ".sync," in s)
            assert ".img," in seen or ".size," in seen, seen[:300]
            ws.send("0.,4.ping,3.123;")
            assert "0.,4.ping,3.123;" in self._until(ws, lambda s: "4.ping" in s)
            shell = time.monotonic() + 3   # ввод до приглашения оболочки теряется
            self._until(ws, lambda s: time.monotonic() > shell)
            for ch in "touch /tmp/through-gate; exit\r":
                key = str(65293 if ch == "\r" else ord(ch))
                ws.send(desk.encode("key", key, "1") + desk.encode("key", key, "0"))
            self._until(ws, lambda s: ".disconnect;" in s, seconds=20)
        assert docker("exec", sshd, "ls", "/tmp/through-gate")
        self._closed(ctx, body["name"], "desk-ivan")

        # администратор видит открытый сеанс и закрывает его
        with self._ws(b, host, ticket()) as ws:
            self._until(ws, lambda s: ".sync," in s)
            row = next(x for x in ctx.ok(ctx.api.get("/api/v1/gateway"))["items"] if x["resource"] == body["name"])
            assert row["kind"] == "ssh" and row["login"].startswith("desk-ivan")
            assert ctx.api.delete(f"/api/v1/gateway/sessions/{row['id']}").status_code == 204
            with pytest.raises(Exception, match="771"):
                self._until(ws, lambda s: False, seconds=25)

        # отзыв доступа закрывает уже открытый сеанс
        with self._ws(b, host, ticket()) as ws:
            self._until(ws, lambda s: ".sync," in s)
            ctx.ok(ctx.api.patch(f"/api/v1/users/{ctx.users['desk-ivan']['id']}", json={"status": "disabled"}))
            with pytest.raises(Exception, match="771"):
                self._until(ws, lambda s: False, seconds=25)

    @staticmethod
    def _until(ws, ready, seconds: float = 15) -> str:
        text, deadline = "", time.monotonic() + seconds
        while not ready(text):
            assert time.monotonic() < deadline, text[-300:]
            got = ws.recv(timeout=seconds)
            text += got
            # браузер подтверждает каждый кадр, иначе guacd перестаёт рисовать
            for part in got.split(";"):
                if part.startswith("4.sync,"):
                    ws.send(desk.encode("sync", part.split(",")[1].split(".", 1)[1]))
        return text

    @staticmethod
    def _closed(ctx, target: str, login: str) -> None:
        for _ in range(20):
            events = [e["event"] for e in ctx.ok(ctx.api.get("/api/v1/audit", params={"event": "desk."}))["items"] if e["target"] == target and e["actor"] == f"{login}-{RUN}"]
            if "desk.closed" in events:
                return
            time.sleep(0.5)
        pytest.fail(f"закрытие не записано: {events}")

    def test_saved_password_does_not_follow_new_address(self, ctx):
        one = {"host": "pc-1.example.org", "login_mode": "saved", "username": "kiosk", "secret": "Saved-Pass-1"}
        body = lambda **kw: {"name": f"ПК {RUN}", "kind": "server", "sso": {"protocol": "rdp", "desk": one | kw}}   # noqa: E731
        res = ctx.ok(ctx.api.post("/api/v1/resources", json=body()), 201)
        assert res["sso"]["desk"]["has_secret"] and "Saved-Pass-1" not in json.dumps(res)
        url = f"/api/v1/resources/{res['id']}"
        ctx.ok(ctx.api.put(url, json=body(secret=None, copy_out=True)))
        ctx.ok(ctx.api.put(url, json=body(secret=None, host="evil.example.org")), 422)
        for host in ("localhost", "127.0.0.1", "postgres", "a b", "x;y"):
            ctx.ok(ctx.api.post("/api/v1/resources", json=body(host=host)), 422)


def test_desk_settings_accept_what_admins_paste():
    """Отпечаток из openssl и вывод ssh-keyscan приводятся к тому виду, который понимает служба рабочих столов."""
    from mfa_gate.api.manage import DeskSettings

    pc = DeskSettings(host="pc.example.org", fingerprint="SHA256 Fingerprint=" + ":".join(["AB"] * 32),
                      host_key="# comment\n192.0.2.5 ssh-ed25519 AAAAed\n192.0.2.5 ssh-rsa AAAArsa\n192.0.2.5 ecdsa-sha2-nistp256 AAAAec\n")
    assert pc.fingerprint == "sha256:" + ":".join(["AB"] * 32) and pc.host_key == "pc.example.org ecdsa-sha2-nistp256 AAAAec"
    assert DeskSettings(host="pc.example.org", host_key=pc.host_key).host_key == pc.host_key
    assert DeskSettings(host="pc.example.org", fingerprint="cd" * 20).fingerprint == "sha1:" + ":".join(["cd"] * 20)
    for bad in ({"fingerprint": "sha256:AA"}, {"host_key": "ssh-ed25519 AAAA"}):
        with pytest.raises(ValueError):
            DeskSettings(host="pc.example.org", **bad)
