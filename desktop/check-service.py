"""Проверка установленной службы: принимает окно, отклоняет чужой профиль, запускает настоящий OpenVPN и останавливает его.

Запускается в CI на чистой системе после установки пакета; сервера VPN там нет, поэтому подключение доходит до обмена с адресом-заглушкой."""
import json
import socket
import subprocess
import sys
import time

PATH = "/var/run/mfa-gate-vpn/service" if sys.platform == "darwin" else "/run/mfa-gate-vpn/service"
s = socket.socket(socket.AF_UNIX)
s.settimeout(20)
s.connect(PATH)
f = s.makefile("rw", encoding="utf-8")


def send(**m):
    f.write(json.dumps(m) + "\n")
    f.flush()


def until(test):
    while True:
        m = json.loads(f.readline())
        print(m)
        if test(m):
            return m


ca = subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "/dev/null", "-subj", "/CN=test"],
                    capture_output=True, text=True, check=True).stdout.strip()
key = "\n".join(["-----BEGIN OpenVPN Static key V1-----", *["0123456789abcdef" * 2] * 16, "-----END OpenVPN Static key V1-----"])
profile = f"remote 127.0.0.1 9\nproto udp\nverify-x509-name mfa-gate-vpn name\n<ca>\n{ca}\n</ca>\n<tls-crypt>\n{key}\n</tls-crypt>\n"

assert until(lambda m: True)["state"] == "disconnected"
send(cmd="connect", profile="1", config="remote --up\n", login="user", password="x")
assert "не профиль" in until(lambda m: m["state"] == "disconnected")["error"]
send(cmd="connect", profile="1", config=profile, login="user", password="x")
until(lambda m: m["state"] == "connecting")
time.sleep(3)
send(cmd="log")
log = until(lambda m: m["type"] == "log")["lines"]
assert any("UDPv4 link remote" in line or "UDP link remote" in line for line in log), log
send(cmd="disconnect")
until(lambda m: m["type"] == "status" and m["state"] == "disconnected")
print("служба в порядке")
