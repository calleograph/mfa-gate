"""Вход по SSH со вторым фактором: установленный пакет mfa-gate-login, настоящий sshd этой машины и настоящий сервер MFA Gate.

Запуск от root на отдельной машине (меняет /etc/pam.d/sshd и sshd): стенд `scripts/e2e.sh --stand`, переменные из его test.env, пакет установлен.
"""
from __future__ import annotations

import os
import pty
import re
import secrets
import select
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "server"), str(ROOT / "server/tests")]
import test_stack as t  # noqa: E402

from mfa_gate.security import totp  # noqa: E402

LOCAL = "Local-" + secrets.token_hex(6)
GATE = "Correct-Horse-Battery-1"


def sh(*cmd: str, stdin: str | None = None, ok: bool = True) -> str:
    done = subprocess.run(cmd, capture_output=True, text=True, input=stdin, check=False)
    assert not ok or done.returncode == 0, f"{cmd}: {done.stdout}{done.stderr}"
    return done.stdout + done.stderr


class Ssh:
    """Человек за терминалом: ждёт вопрос, печатает ответ."""

    def __init__(self, user: str, *options: str) -> None:
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execvp("ssh", ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                              "-o", "NumberOfPasswordPrompts=1", *options, f"{user}@127.0.0.1", "echo ВОШЁЛ"])
        self.text = ""

    def expect(self, pattern: str, timeout: float = 40) -> str:
        deadline = time.monotonic() + timeout
        while not (found := re.search(pattern, self.text, re.IGNORECASE)):
            assert select.select([self.fd], [], [], max(deadline - time.monotonic(), 0))[0], f"нет {pattern!r}: {self.text!r}"
            try:
                chunk = os.read(self.fd, 4096)
            except OSError:
                chunk = b""
            assert chunk, f"ssh завершился без {pattern!r}: {self.text!r}"
            self.text += chunk.decode(errors="replace")
        seen, self.text = self.text[:found.end()], self.text[found.end():]
        return seen

    def type(self, line: str) -> None:
        os.write(self.fd, line.encode() + b"\n")


def setup(*args: str) -> None:
    sh("mfa-gate-login", "setup", "--url", os.environ["MFA_GATE_TEST_URL"], "--key", key, *args, stdin="")


ctx = t.Ctx()
issued = ctx.ok(ctx.api.post("/api/v1/api-clients", json={"name": f"ssh-{t.RUN}", "scopes": ["auth:write"]}), 201)
key = f"{issued['key_id']}:{issued['secret']}"
user = ctx.user("ssh")
login = user["login"]
phone = ctx.enroll("ssh")
code = ctx.ok(ctx.api.post(f"/api/v1/users/{user['id']}/totp"))
ctx.ok(ctx.api.post(f"/api/v1/users/{user['id']}/totp/{code['factor_id']}/confirm", json={"code": totp.code_at(code["secret"], time.time() - 30)}))
pam = Path("/etc/pam.d/sshd").read_text()
sh("useradd", "-m", "-s", "/bin/bash", login)
sh("chpasswd", stdin=f"{login}:{LOCAL}\n")
work = Path(f"/tmp/ssh-check-{t.RUN}")
try:
    bad = subprocess.run(["mfa-gate-login", "setup", "--url", os.environ["MFA_GATE_TEST_URL"], "--key", "tf_x:y"], capture_output=True, text=True, stdin=subprocess.DEVNULL, check=False)
    assert bad.returncode and Path("/etc/pam.d/sshd").read_text() == pam, "с неверным ключом вход не меняется"
    setup()

    s = Ssh(login)
    s.expect("password: ")
    s.type(LOCAL)
    s.expect("1 — запрос на телефон.*код из приложения: ")
    s.type("000000")
    s.expect("Код не подошёл")
    s.expect("код из приложения: ")
    s.type(totp.code_at(code["secret"]))
    s.expect("ВОШЁЛ")
    print("код: вошёл, со второй попытки")

    s = Ssh(login)
    s.expect("password: ")
    s.type(LOCAL)
    s.expect("код из приложения: ")
    s.type("1")
    item = ctx.pending(phone)[0]
    assert item["source_ip"] == "127.0.0.1", item
    ctx.ok(ctx.decide(phone, item, "approve"))
    s.expect("ВОШЁЛ")
    print("телефон: вошёл")

    s = Ssh(login)
    s.expect("password: ")
    s.type("wrong")
    s.expect("Permission denied")
    s = Ssh(login)
    s.expect("password: ")
    s.type(LOCAL)
    s.expect("код из приложения: ")
    s.type("1")
    ctx.ok(ctx.decide(phone, ctx.pending(phone)[0], "deny"))
    s.expect("отклон")
    s.expect("Permission denied")
    assert "Permission denied" in sh("sshpass", "-p", LOCAL, "ssh", "-o", "StrictHostKeyChecking=no", "-o", "PreferredAuthentications=password",
                                     f"{login}@127.0.0.1", "true", ok=False), "обычный пароль в обход второго фактора"
    print("неверный пароль, отказ на телефоне и обход паролем: не пускает")

    work.mkdir()
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(work / "k"))
    home = Path(f"/home/{login}/.ssh")
    home.mkdir(mode=0o700)
    (home / "authorized_keys").write_text((work / "k.pub").read_text())
    sh("chown", "-R", f"{login}:", str(home))
    ident = ("-i", str(work / "k"), "-o", "IdentitiesOnly=yes")
    assert "ВОШЁЛ" in Ssh(login, *ident).expect("ВОШЁЛ")
    setup("--keys", "mfa")
    s = Ssh(login, *ident)
    assert "password" not in s.expect("код из приложения: "), "после ключа пароль не спрашивается"
    s.type("1")
    ctx.ok(ctx.decide(phone, ctx.pending(phone)[0], "approve"))
    s.expect("ВОШЁЛ")
    print("ключ: по умолчанию как раньше, с --keys mfa — второй фактор")

    setup("--keys", "skip", "--password", "mfa-gate")
    s = Ssh(login, "-o", "PubkeyAuthentication=no")
    s.expect("password: ")
    s.type(GATE)
    s.expect("код из приложения: ")
    s.type("1")
    ctx.ok(ctx.decide(phone, ctx.pending(phone)[0], "approve"))
    s.expect("ВОШЁЛ")
    s = Ssh(login, "-o", "PubkeyAuthentication=no")
    s.expect("password: ")
    s.type(LOCAL)
    s.expect("Permission denied")
    print("пароль проверяет MFA Gate: вошёл, местный пароль не подходит")

    setup("--password", "local", "--skip-users", login)
    s = Ssh(login, "-o", "PubkeyAuthentication=no")
    s.expect("password: ")
    s.type(LOCAL)
    s.expect("ВОШЁЛ")
    setup("--skip-users", "")
    conf = Path("/etc/mfa-gate/login.conf")
    assert conf.stat().st_mode & 0o777 == 0o600
    right = conf.read_text()
    for mode, outcome in (("deny", "Permission denied"), ("allow", "ВОШЁЛ")):
        conf.write_text(right.replace(os.environ["MFA_GATE_TEST_URL"], "http://127.0.0.1:9").replace("unavailable = deny", f"unavailable = {mode}"))
        s = Ssh(login, "-o", "PubkeyAuthentication=no")
        s.expect("password: ")
        s.type(LOCAL)
        s.expect(outcome)
    conf.write_text(right)
    print("запасная учётная запись и недоступный сервер: по настройке")
finally:
    sh("mfa-gate-login", "remove", ok=False)
    sh("userdel", "-r", login, ok=False)
    sh("rm", "-rf", str(work))
assert Path("/etc/pam.d/sshd").read_text() == pam, "после remove файл прежний"
print("убрано, вход как раньше")
