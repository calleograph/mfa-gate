"""Настоящее подключение установленной программы в Windows: сервер OpenVPN на этой же машине спрашивает второй фактор так же, как MFA Gate.

Проверяется то, чего нет в других системах: драйвер адаптера, маршруты и DNS. Запускается в CI из check.ps1 от администратора.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

if len(sys.argv) > 2 and sys.argv[1] == "verify":   # вызов из OpenVPN-сервера: файл с логином и паролем
    login, password = Path(sys.argv[2]).read_text(encoding="utf-8").splitlines()[:2]
    if password == "CRV1::abc.push,totp::123456":
        sys.exit(0)
    reason = "CRV1:R,E:abc.push,totp:dXNlcg==:Введите код" if password == "password" else "Неверный логин или пароль"
    Path(os.environ["auth_failed_reason_file"]).write_text(reason, encoding="utf-8")
    sys.exit(1)

BIN = Path(os.environ["ProgramFiles"]) / "OpenVPN/bin"
OPENSSL = Path(os.environ["ProgramFiles"]) / "Git/usr/bin/openssl.exe"
W = Path(tempfile.mkdtemp(prefix="mfagate"))


def run(*args) -> str:
    done = subprocess.run([str(a) for a in args], capture_output=True, text=True, errors="replace")
    assert done.returncode == 0, f"{args}: {done.stdout}{done.stderr}"
    return done.stdout


(W / "ext").write_text("extendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n")
run(OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", W / "ca.key", "-out", W / "ca.crt", "-subj", "/CN=test-ca", "-days", "2")
run(OPENSSL, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", W / "s.key", "-out", W / "s.csr", "-subj", "/CN=mfa-gate-vpn")
run(OPENSSL, "x509", "-req", "-in", W / "s.csr", "-CA", W / "ca.crt", "-CAkey", W / "ca.key", "-CAcreateserial", "-out", W / "s.crt", "-days", "2", "-extfile", W / "ext")
run(BIN / "openvpn.exe", "--genkey", "tls-crypt", W / "tc.key")
run(BIN / "tapctl.exe", "create", "--name", "server", "--hwid", "root\\tap0901")
p = lambda f: '"' + str(f).replace("\\", "\\\\") + '"'  # noqa: E731
(W / "server.ovpn").write_text("\n".join([
    "port 1194", "proto udp4", "dev tun", "dev-node server", "disable-dco", "topology subnet", "server 10.92.0.0 255.255.255.0", "verify-client-cert none",
    "username-as-common-name", f"ca {p(W / 'ca.crt')}", f"cert {p(W / 's.crt')}", f"key {p(W / 's.key')}", f"tls-crypt {p(W / 'tc.key')}", "dh none",
    "script-security 2", f"auth-user-pass-verify {p(W / 'verify.cmd')} via-file", 'push "route 198.51.100.0 255.255.255.0"', 'push "dhcp-option DNS 198.51.100.53"',
    'push "dhcp-option DOMAIN corp.example.org"', "keepalive 10 60", "verb 3"]), encoding="utf-8")
(W / "verify.cmd").write_text(f'@"{sys.executable}" "{Path(__file__).resolve()}" verify %1\n')
log = (W / "server.log").open("w")
server = subprocess.Popen([str(BIN / "openvpn.exe"), "--config", str(W / "server.ovpn")], stdout=log, stderr=log)
try:
    for _ in range(40):
        if "Initialization Sequence Completed" in (W / "server.log").read_text(errors="replace"):
            break
        assert server.poll() is None, "сервер не запустился"
        time.sleep(1)
    profile = "remote 127.0.0.1 1194\nproto udp\nverify-x509-name mfa-gate-vpn name\n<ca>\n" + (W / "ca.crt").read_text().strip() + "\n</ca>\n<tls-crypt>\n" + "\n".join(
        x for x in (W / "tc.key").read_text().splitlines() if not x.startswith("#")) + "\n</tls-crypt>\n"
    pipe = open(r"\\.\pipe\mfa-gate-vpn", "r+b", buffering=0)

    def send(**m):
        pipe.write(json.dumps(m).encode() + b"\n")

    def until(state):
        line = b""
        while True:
            c = pipe.read(1)
            if c != b"\n":
                line += c
                continue
            m, line = json.loads(line), b""
            if m["type"] == "log":
                print("\n".join(m["lines"]))
                if state == "log":
                    return m
                continue
            print(m)
            if m["state"] == state:
                return m
            assert not m.get("error"), m

    until("disconnected")
    send(cmd="connect", profile="1", config=profile, login="user", password="password")
    assert until("challenge")["methods"] == ["push", "totp"]
    send(cmd="answer", value="123456")
    try:
        assert until("connected")["ip"].startswith("10.92.0.")
    except AssertionError:
        send(cmd="log")
        until("log")
        raise
    assert "198.51.100.0" in run("route", "print", "-4"), "маршрут в сеть компании"
    dns = run("powershell", "-NoProfile", "-Command", "(Get-DnsClientServerAddress).ServerAddresses; (Get-DnsClientNrptPolicy).NameServers")
    assert "198.51.100.53" in dns, f"DNS компании: {dns}"
    send(cmd="disconnect")
    until("disconnected")
    pipe.close()
    assert "198.51.100.0" not in run("route", "print", "-4"), "маршрут убран"
    print("подключение, маршрут и DNS в порядке")
finally:
    server.terminate()
    log.close()
    print((W / "server.log").read_text(errors="replace")[-3000:])
