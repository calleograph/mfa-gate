"""Встроенный VPN-шлюз на настоящем клиенте OpenVPN в контейнере: клиентом управляем через management-интерфейс, как это делает OpenVPN GUI.

Запуск: scripts/e2e.sh или вручную на стенде с включённым VPN: переменные test_stack.py и MFA_GATE_TEST_VPN_PROJECT — имя compose-проекта.
"""
from __future__ import annotations

import base64
import os
import re
import secrets
import socket
import subprocess
import time

import pytest
from test_stack import CIDR, PUSH_TIMEOUT, URL, Ctx, ctx  # noqa: F401 — ctx: фикстура стенда

from mfa_gate.security import totp

PROJECT = os.environ.get("MFA_GATE_TEST_VPN_PROJECT")
pytestmark = [pytest.mark.stack, pytest.mark.skipif(not (URL and PROJECT), reason="нет MFA_GATE_TEST_VPN_PROJECT — стенд с VPN не поднят")]
PASSWORD = "Correct-Horse-Battery-1"
TARGET = "198.51.100.10"    # «внутренний сервер компании»
HIDDEN = "203.0.113.10"     # адрес вне разрешённых сетей
assert CIDR


def docker(*args: str, check: bool = True, stdin: str | None = None) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, input=stdin, check=False)
    assert not check or done.returncode == 0, f"docker {args[0]}: {done.stderr}"
    return done.stdout.strip()


def container_ip(name: str, network: str = "access") -> str:
    return docker("inspect", "-f", f'{{{{(index .NetworkSettings.Networks "{PROJECT}_{network}").IPAddress}}}}', name)


class VpnClient:
    def __init__(self, image: str, server: str, profile: str) -> None:
        self.name = f"{PROJECT}-client-{secrets.token_hex(3)}"
        config = re.sub(r"^remote .* (\d+)$", rf"remote {server} \1", profile, flags=re.MULTILINE)
        docker("run", "-d", "-i", "--name", self.name, "--network", f"{PROJECT}_access", "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun",
               "--user", "0:0", "--entrypoint", "sh", image, "-c", "cat > /tmp/p.ovpn; exec sleep 600")
        docker("exec", "-i", self.name, "sh", "-c", "cat > /tmp/p.ovpn", stdin=config)
        docker("exec", "-d", self.name, "sh", "-c", "openvpn --config /tmp/p.ovpn --management 0.0.0.0 7505 --management-query-passwords "
               "--management-hold --connect-retry 1 1 > /tmp/log 2>&1")
        self.log: list[str] = []
        deadline = time.monotonic() + 10
        while True:
            try:
                self.sock = socket.create_connection((container_ip(self.name), 7505), timeout=5)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)
        self.buf = b""
        self.send("state on")
        self.send("hold release")

    def send(self, line: str) -> None:
        self.sock.sendall(line.encode() + b"\n")

    def expect(self, pattern: str, timeout: float = 25) -> re.Match:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            while b"\n" in self.buf:
                raw, self.buf = self.buf.split(b"\n", 1)
                line = raw.decode(errors="replace").strip()
                self.log.append(line)
                if line.startswith(">HOLD"):
                    self.send("hold release")
                if found := re.search(pattern, line):
                    return found
            self.sock.settimeout(max(deadline - time.monotonic(), 0.1))
            try:
                chunk = self.sock.recv(4096)
            except TimeoutError:
                break
            assert chunk, f"клиент завершился: {self.output()}"
            self.buf += chunk
        raise AssertionError(f"нет {pattern!r} за {timeout} с: {self.log[-8:]}\n{self.output()}")

    def output(self) -> str:
        return docker("exec", self.name, "tail", "-n", "25", "/tmp/log", check=False)

    def credentials(self, login: str, password: str) -> None:
        self.expect("PASSWORD:Need 'Auth' username/password")
        self.send(f'username "Auth" "{login}"')
        self.send(f'password "Auth" "{password}"')

    def failure(self) -> str:
        return self.expect(r"PASSWORD:Verification Failed: 'Auth'(?: \['(.*)'\])?").group(1) or ""

    def connected(self) -> str:
        return self.expect(r">STATE:\d+,CONNECTED,SUCCESS,([\d.]+)").group(1)

    def reaches(self, address: str) -> bool:
        return docker("exec", self.name, "python", "-c", f"import socket; socket.create_connection(('{address}', 8000), 3); print('ok')", check=False) == "ok"

    def close(self) -> None:
        self.sock.close()
        docker("rm", "-f", self.name, check=False)


@pytest.fixture(scope="module")
def net(ctx: Ctx):  # noqa: F811
    """Настройки шлюза и «сервер компании» за ним."""
    vpn = docker("ps", "-q", "-f", f"label=com.docker.compose.project={PROJECT}", "-f", "label=com.docker.compose.service=vpn")
    image = docker("inspect", "-f", "{{.Config.Image}}", vpn)
    target = f"{PROJECT}-target"
    docker("rm", "-f", target, check=False)
    docker("run", "-d", "--name", target, "--network", f"{PROJECT}_access", "--cap-add", "NET_ADMIN", "--user", "0:0", "--entrypoint", "sh", image, "-c",
           f"ip addr add {TARGET}/32 dev lo; ip addr add {HIDDEN}/32 dev lo; exec python -m http.server 8000 --bind 0.0.0.0 --directory /usr/share/doc")
    for address in (TARGET, HIDDEN):
        docker("exec", vpn, "ip", "route", "replace", address, "via", container_ip(target))
    ctx.ok(ctx.api.put("/api/v1/vpn", json={"networks": ["198.51.100.0/24"], "dns": ["198.51.100.53"], "domain": "corp.example.org", "pool": "10.92.0.0/24"}))
    deadline = time.monotonic() + 30
    while "10.92.0.1/24" not in docker("exec", vpn, "ip", "-4", "addr", "show", "tun0", check=False):
        assert time.monotonic() < deadline, "новые настройки не применились"
        time.sleep(0.3)
    profile = ctx.api.get("/api/v1/vpn/profile").text
    clients: list[VpnClient] = []

    def start() -> VpnClient:
        clients.append(VpnClient(image, container_ip(vpn), profile))
        return clients[-1]
    start.vpn = vpn
    yield start
    for client in clients:
        client.close()
    docker("rm", "-f", target, check=False)


def totp_user(ctx: Ctx, name: str) -> tuple[str, bytes]:  # noqa: F811
    user = ctx.user(name)
    issued = ctx.ok(ctx.api.post(f"/api/v1/users/{user['id']}/totp"))
    secret = issued["secret"]
    ctx.ok(ctx.api.post(f"/api/v1/users/{user['id']}/totp/{issued['factor_id']}/confirm", json={"code": totp.code_at(secret, time.time() - 30)}))
    return user["login"], secret


def answer(client: VpnClient, login: str, challenge: str, code: str) -> None:
    kind, flags, state, user, text = challenge.split(":", 4)
    assert (kind, flags) == ("CRV1", "R,E") and base64.b64decode(user).decode() == login and "код" in text
    client.credentials(login, f"CRV1::{state}::{code}")


def test_password_then_code_in_separate_step(ctx, net):  # noqa: F811
    login, secret = totp_user(ctx, "vpn-totp")
    client = net()
    client.credentials(login, "wrong-password")
    assert "CRV1" not in client.failure(), "без верного пароля код не спрашивается"
    client.credentials(login, PASSWORD)
    answer(client, login, client.failure(), "000000")
    assert "код" in client.failure()
    client.credentials(login, PASSWORD)
    answer(client, login, client.failure(), totp.code_at(secret))
    assert client.connected().startswith("10.92.0.")
    assert client.reaches(TARGET), "разрешённая сеть доступна"
    docker("exec", client.name, "ip", "route", "add", HIDDEN, "dev", "tun0")   # сотрудник сам дописал маршрут
    assert not client.reaches(HIDDEN), "остальные сети закрывает шлюз"
    db = container_ip(docker("ps", "-q", "-f", f"label=com.docker.compose.project={PROJECT}", "-f", "label=com.docker.compose.service=postgres"), "backend")
    docker("exec", client.name, "ip", "route", "replace", db, "dev", "tun0")
    probe = f"import socket; socket.create_connection(('{db}', 5432), 3); print('ok')"
    assert docker("exec", client.name, "python", "-c", probe, check=False) != "ok", "база данных закрыта"

    # обрыв связи: клиент возвращается по токену, без пароля и кода
    client.send("signal SIGUSR1")
    client.connected()

    deadline = time.monotonic() + 20   # список обновляется раз в 15 секунд
    while True:
        state = ctx.ok(ctx.api.get("/api/v1/vpn"))
        if login in [c["login"] for c in state["clients"]]:
            break
        assert state["running"] and time.monotonic() < deadline, state
        time.sleep(1)
    ctx.ok(ctx.api.patch(f"/api/v1/users/{ctx.users['vpn-totp']['id']}", json={"status": "disabled"}))
    client.expect("EXITING|RECONNECTING|Verification Failed", timeout=25)
    assert not client.reaches(TARGET), "отключённый сотрудник теряет доступ"
    history = ctx.ok(ctx.api.get("/api/v1/auth-requests", params={"login": login}))["items"]
    assert {r["channel"] for r in history} == {"vpn"} and "approved" in {r["status"] for r in history}


def test_push(ctx, net):  # noqa: F811
    login = ctx.user("vpn-push")["login"]
    phone = ctx.enroll("vpn-push")
    client = net()
    client.credentials(login, PASSWORD)
    item = ctx.pending(phone)[0]
    assert item["resource"] == "VPN MFA Gate"
    ctx.ok(ctx.decide(phone, item, "deny"))
    assert "отклонил" in client.failure()
    client.credentials(login, PASSWORD)
    item = ctx.pending(phone)[0]
    time.sleep(min(PUSH_TIMEOUT / 2, 12))   # клиент ждёт, пока сотрудник достаёт телефон
    ctx.ok(ctx.decide(phone, item, "approve"))
    client.connected()
    assert client.reaches(TARGET)


def test_choice_between_phone_and_code(ctx, net):  # noqa: F811
    login, secret = totp_user(ctx, "vpn-both")
    phone = ctx.enroll("vpn-both")
    client = net()
    client.credentials(login, PASSWORD)
    challenge = client.failure()
    assert challenge.split(":")[2].endswith(".push,totp") and ctx.pending(phone, wait=0) == [], "без выбора на телефон ничего не уходит"
    answer(client, login, challenge, "push")
    ctx.ok(ctx.decide(phone, ctx.pending(phone)[0], "approve"))
    client.connected()
    other = net()
    other.credentials(login, PASSWORD)
    answer(other, login, other.failure(), totp.code_at(secret))
    other.connected()


def test_policy_and_settings_validation(ctx, net):  # noqa: F811
    login, _ = totp_user(ctx, "vpn-denied")
    resource = next(r for r in ctx.ok(ctx.api.get("/api/v1/resources"))["items"] if r["name"] == "VPN MFA Gate")
    group = ctx.ok(ctx.api.post("/api/v1/groups", json={"name": f"vpn-denied-{secrets.token_hex(3)}"}), 201)
    ctx.ok(ctx.api.patch(f"/api/v1/users/{ctx.users['vpn-denied']['id']}", json={"group_ids": [group["id"]]}))
    ctx.ok(ctx.api.post("/api/v1/policies", json={"name": group["name"], "priority": 5, "action": "deny", "resource_ids": [resource["id"]],
                                                  "groups": [group["name"]]}), 201)
    client = net()
    client.credentials(login, PASSWORD)
    assert "CRV1" not in client.failure()
    for bad in ({"networks": ["10.0.0.0/8\"\npush x"]}, {"dns": ["dns.example.org"]}, {"domain": "a b"}, {"pool": "100.64.0.0/22"}, {"session_hours": 0},
                {"pool": "10.92.0.0/24", "networks": ["10.92.0.0/25"]}):
        assert ctx.api.put("/api/v1/vpn", json=bad).status_code == 422, bad
