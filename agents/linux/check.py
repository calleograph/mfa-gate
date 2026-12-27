"""Вход со вторым фактором: установленный пакет mfa-gate-login, настоящие sshd, sudo, su и login и настоящий сервер MFA Gate.

Запуск от root на отдельной машине (меняет /etc/pam.d и sshd): стенд `scripts/e2e.sh --stand`, переменные из его test.env, пакет установлен.
MFA_GATE_TEST_CONTAINER=имя — то же внутри контейнера с systemd (MFA_GATE_TEST_URL должен открываться и из него): так проверяются другие дистрибутивы.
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


BOX = os.environ.get("MFA_GATE_TEST_CONTAINER")


def sh(*cmd: str, stdin: str | None = None, ok: bool = True) -> str:
    done = subprocess.run([*(("docker", "exec", "-i", "-e", "LANG=C.UTF-8", BOX) if BOX else ()), *cmd], capture_output=True, text=True, input=stdin, check=False)
    assert not ok or done.returncode == 0, f"{cmd}: {done.stdout}{done.stderr}"
    return done.stdout + done.stderr


def read(path: str) -> str:
    return sh("cat", path)


def write(path: str, text: str) -> None:
    sh("tee", path, stdin=text)


class Term:
    """Человек за терминалом: ждёт вопрос, печатает ответ."""

    def __init__(self, *cmd: str) -> None:
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            cmd = (*(("docker", "exec", "-it", "-e", "LANG=C.UTF-8", BOX) if BOX else ()), *cmd)
            os.execvp(cmd[0], cmd)
        self.text = ""

    def expect(self, pattern: str, timeout: float = 40) -> str:
        deadline = time.monotonic() + timeout
        while not (found := re.search(pattern, self.text, re.IGNORECASE)):
            assert select.select([self.fd], [], [], max(deadline - time.monotonic(), 0))[0], f"нет {pattern!r}: {self.text!r}"
            try:
                chunk = os.read(self.fd, 4096)
            except OSError:
                chunk = b""
            assert chunk, f"программа завершилась без {pattern!r}: {self.text!r}"
            self.text += chunk.decode(errors="replace")
        seen, self.text = self.text[:found.end()], self.text[found.end():]
        return seen

    def type(self, line: str) -> None:
        os.write(self.fd, line.encode() + b"\n")


def Ssh(user: str, *options: str) -> Term:
    return Term("ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                "-o", "NumberOfPasswordPrompts=1", *options, f"{user}@127.0.0.1", "echo ВОШЁЛ")


def as_user(name: str, *cmd: str) -> Term:
    return Term("runuser", "-u", name, "--", *cmd)


def pam_files() -> str:
    return sh("sh", "-c", "cd /etc/pam.d && stat -c '%n %a %U:%G' * && sha256sum *; "
              "sha256sum /etc/ssh/sshd_config /etc/openssh/sshd_config 2>/dev/null; ls /etc/ssh/sshd_config.d /etc/openssh/sshd_config.d 2>/dev/null; true")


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
pam = pam_files()
sh("useradd", "-m", "-s", "/bin/bash", login)
sh("chpasswd", stdin=f"{login}:{LOCAL}\n")
work = f"/tmp/ssh-check-{t.RUN}"
other = "mfa-other"
sh("useradd", "-m", "-s", "/bin/bash", other)
sh("chpasswd", stdin=f"{other}:{LOCAL}\n")
write("/etc/sudoers.d/mfa-check", f"{login} ALL=(ALL) ALL\n{login} ALL=(ALL) NOPASSWD: /usr/bin/id\n")
try:
    bad = sh("mfa-gate-login", "setup", "--url", os.environ["MFA_GATE_TEST_URL"], "--key", "tf_x:y", stdin="", ok=False)
    assert "не принял ключ" in bad and pam_files() == pam, "с неверным ключом вход не меняется"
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
    s.expect("Permission denied")   # причину отказа показывают не все версии sshd
    assert "Permission denied" in sh("ssh", "-o", "StrictHostKeyChecking=no", "-o", "PreferredAuthentications=password",
                                     f"{login}@127.0.0.1", "true", ok=False), "обычный пароль в обход второго фактора"
    print("неверный пароль, отказ на телефоне и обход паролем: не пускает")

    sh("mkdir", work)
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{work}/k")
    sh("sh", "-c", f"install -d -m700 -o {login} ~{login}/.ssh && install -m600 -o {login} {work}/k.pub ~{login}/.ssh/authorized_keys")
    ident = ("-i", f"{work}/k", "-o", "IdentitiesOnly=yes")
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
    conf = "/etc/mfa-gate/login.conf"
    assert sh("stat", "-c", "%a", conf).strip() == "600"
    right = read(conf)
    down = right.replace(os.environ["MFA_GATE_TEST_URL"], "http://127.0.0.1:9")
    for mode, outcome in (("deny", "Permission denied"), ("allow", "ВОШЁЛ")):
        write(conf, down.replace("unavailable = deny", f"unavailable = {mode}"))
        s = Ssh(login, "-o", "PubkeyAuthentication=no")
        s.expect("password: ")
        s.type(LOCAL)
        s.expect(outcome)
    write(conf, right)
    print("запасная учётная запись и недоступный сервер: по настройке")

    def confirm(s: Term, decision: str = "approve") -> None:
        s.expect("код из приложения: ")
        s.type("1")
        ctx.ok(ctx.decide(phone, ctx.pending(phone)[0], decision))

    setup("--skip-networks", "127.0.0.0/8")
    s = Ssh(login, "-o", "PubkeyAuthentication=no")
    s.expect("password: ")
    s.type(LOCAL)
    s.expect("ВОШЁЛ")
    setup("--skip-networks", "198.51.100.0/24", "--url", f"http://127.0.0.1:9,{os.environ['MFA_GATE_TEST_URL']}")
    s = Ssh(login, "-o", "PubkeyAuthentication=no")
    s.expect("password: ")
    s.type(LOCAL)
    confirm(s)
    s.expect("ВОШЁЛ")
    print("доверенная сеть и запасной адрес MFA Gate: по настройке")

    setup("--services", "sudo,su,console")
    assert "mfa_gate" not in read("/etc/pam.d/sshd"), "новый набор служб заменяет прежний"
    setup("--services", "ssh,sudo,su,console")
    assert "Второй фактор включён" in sh("mfa-gate-login", "test")
    ways = {"sudo": lambda: as_user(login, "sudo", "-k", "echo", "ВОШЁЛ"), "su": lambda: as_user(login, "su", other, "-c", "echo ВОШЁЛ"),
            "login": lambda: Term("sh", "-c", f"echo 'echo ВОШЁЛ; exit' > ~{login}/.bash_profile; exec login {login}")}
    for name, start in ways.items():
        s = start()
        s.expect("(password|пароль).*: ")
        s.type(LOCAL)
        confirm(s)
        s.expect("ВОШЁЛ")
        s = start()
        s.expect("(password|пароль).*: ")
        s.type(LOCAL)
        confirm(s, "deny")
        s.expect("отклон")
        assert "ВОШЁЛ" not in s.text
        os.close(s.fd)
        s = start()
        s.expect("(password|пароль).*: ")
        s.type("wrong")
        said = s.expect("try again|failure|incorrect|попробуйте", 20)
        assert "код из приложения" not in said and not ctx.pending(phone, wait=1), f"{name}: неверный пароль не должен беспокоить телефон"
        os.close(s.fd)
        write(conf, read(conf).replace("url = ", "url = http://127.0.0.1:9\n#"))
        s = start()
        s.expect("(password|пароль).*: ")
        s.type(LOCAL)
        s.expect("не отвечает")
        os.close(s.fd)
        write(conf, read(conf).replace("unavailable = deny", "unavailable = allow"))
        s = start()
        s.expect("(password|пароль).*: ")
        s.type(LOCAL)
        s.expect("ВОШЁЛ")
        setup("--unavailable", "deny", "--url", os.environ["MFA_GATE_TEST_URL"])
        print(f"{name}: пускает после подтверждения; отказ, неверный пароль и недоступный сервер — нет")

    s = as_user(login, "sh", "-c", "sudo true && sudo echo ВОШЁЛ")
    s.expect("(password|пароль).*: ")
    s.type(LOCAL)
    confirm(s)
    assert "код" not in s.expect("ВОШЁЛ"), "повторный sudo в течение timestamp_timeout"
    sh("runuser", "-u", login, "--", "sudo", "-kn", "/usr/bin/id")
    s = as_user(other, "su", login, "-c", "echo ВОШЁЛ")
    s.expect("(password|пароль).*: ")
    s.type(LOCAL)
    s.expect("Неверный логин или пароль|отклон|запрещ")
    sh("groupadd", "mfa-spare")
    sh("usermod", "-aG", "mfa-spare", other)
    setup("--skip-groups", "mfa-spare")
    s = as_user(other, "su", login, "-c", "echo ВОШЁЛ")
    s.expect("(password|пароль).*: ")
    s.type(LOCAL)
    s.expect("ВОШЁЛ")
    sh("su", login, "-c", "true")
    print("sudo: повтор и NOPASSWD без вопроса; su: отвечает тот, кто запустил; группа исключений и root — без второго фактора")

    # экраны входа без самих экранов: настоящие файлы PAM этих программ, вопросы и ответы — через pamtester
    screens = [x for x in ("gdm-password", "lightdm", "sddm", "fly-dm", "xrdp-sesman")
               if "есть" in sh("sh", "-c", f"command -v pamtester >/dev/null && [ -e /etc/pam.d/{x} ] && echo есть", ok=False)]
    if screens:
        setup("--services", ",".join(sorted({"xrdp" if x == "xrdp-sesman" else "desktop" for x in screens})))
    guest, guest_phone = ctx.user("screen")["login"], ctx.enroll("screen")   # своя запись: число неподтверждённых запросов ограничено
    sh("useradd", "-m", "-s", "/bin/bash", guest)
    sh("chpasswd", stdin=f"{guest}:{LOCAL}\n")
    for name in screens:
        for typed, decision, outcome in ((LOCAL, "approve", "successfully"), (LOCAL, "deny", "failure"), ("wrong", None, "failure")):
            s = Term("pamtester", name, guest, "authenticate")
            s.expect("(password|пароль).*: ")
            s.type(typed)
            if decision:
                ctx.ok(ctx.decide(guest_phone, ctx.pending(guest_phone)[0], decision))
            s.expect(outcome)
        assert not ctx.pending(guest_phone, wait=1), f"{name}: неверный пароль не должен беспокоить телефон"
    sh("userdel", "-r", guest, ok=False)
    print("графический вход и xrdp:", ", ".join(screens) or "нет в этой системе")

    setup("--services", "ssh,sudo")
    text = read("/etc/pam.d/sudo")
    write("/etc/pam.d/sudo", "\n".join(line for line in text.split("\n") if "mfa_gate" not in line))
    assert "не включён в /etc/pam.d/sudo" in sh("mfa-gate-login", "test", ok=False), "test замечает пропавшие строки"
    write("/etc/pam.d/sudo", text)
finally:
    sh("mfa-gate-login", "remove", ok=False)
    for name in (login, other):
        sh("userdel", "-r", name, ok=False)
    sh("groupdel", "mfa-spare", ok=False)
    sh("rm", "-rf", work, "/etc/sudoers.d/mfa-check")
assert pam_files() == pam, "после remove файл прежний"
print("убрано, вход как раньше")
