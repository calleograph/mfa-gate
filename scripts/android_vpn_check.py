"""Встроенный VPN приложения на эмуляторе Android: настоящий сервер MFA Gate, вход через интерфейс, оба вторых фактора.

Запуск: .github/workflows/android-vpn.yml. Нужны: стенд `scripts/e2e.sh --stand` с `mfagatectl vpn on 10.0.2.2` (так эмулятор видит компьютер),
переменные из его test.env, установленный отладочный APK foss. Снимки экранов складываются в каталог из первого аргумента.
"""
from __future__ import annotations

import re
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "server"), str(ROOT / "server/tests")]
import test_stack as t  # noqa: E402
import test_vpn as v  # noqa: E402

from mfa_gate.security import totp  # noqa: E402

APP = "io.github.calleograph.mfagate"
OUT = Path(sys.argv[1])
OUT.mkdir(parents=True, exist_ok=True)


def adb(*args: str, stdin: str | None = None, check: bool = True) -> str:
    done = subprocess.run(["adb", *args], capture_output=True, text=True, input=stdin, timeout=60, check=False)
    assert not check or done.returncode == 0, f"adb {args}: {done.stdout}{done.stderr}"
    return done.stdout


def nodes() -> list[dict]:
    adb("shell", "uiautomator dump /sdcard/ui.xml", check=False)
    raw = adb("shell", "cat /sdcard/ui.xml", check=False)
    try:
        return [n.attrib for n in ET.fromstring(raw[raw.index("<?xml"):]).iter("node")]
    except (ET.ParseError, ValueError):
        return []


def find(pattern: str, timeout: float = 30, cls: str = "") -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        seen = nodes()
        for n in seen:
            if re.search(pattern, f"{n['text']}|{n['content-desc']}") and n["class"].endswith(cls):
                return n
        time.sleep(0.5)
    shot("сбой")
    raise AssertionError(f"на экране нет {pattern!r}: {[n['text'] for n in seen if n['text']]}")


def tap(n: dict) -> None:
    x1, y1, x2, y2 = map(int, re.findall(r"\d+", n["bounds"]))
    adb("shell", f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")


def type_into(index: int, text: str) -> None:
    find("", cls="EditText")
    tap([n for n in nodes() if n["class"].endswith("EditText")][index])
    adb("shell", f"input text '{text}'")
    adb("shell", "input keyevent 111")   # закрыть клавиатуру


def shot(name: str) -> None:
    with (OUT / f"{name}.png").open("wb") as f:
        subprocess.run(["adb", "exec-out", "screencap", "-p"], stdout=f, timeout=30, check=True)


def reaches() -> bool:
    return "HTTP/1" in adb("shell", f"printf 'GET / HTTP/1.0\\r\\n\\r\\n' | nc -w 3 {v.TARGET} 8000", check=False)


def login(user: str) -> None:
    find("Подключиться")
    if user not in find("", cls="EditText")["text"]:   # логин прошлого входа приложение помнит
        type_into(0, user)
    type_into(1, v.PASSWORD)
    tap(find("^Подключиться"))


ctx = t.Ctx()
net = v.net.__wrapped__(ctx)
next(net)   # сеть 198.51.100.0/24 и «сервер компании» за шлюзом
user, secret = v.totp_user(ctx, "android")
phone = ctx.enroll("android")
profile = ctx.api.get("/api/v1/vpn/profile").text
escaped = profile.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\n", "&#10;")
prefs = f"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map><string name=\"profile\">{escaped}</string></map>"
adb("shell", f"run-as {APP} mkdir -p shared_prefs")
adb("shell", f"run-as {APP} sh -c 'cat > shared_prefs/vpn.xml'", stdin=prefs)
adb("shell", f"run-as {APP} sh -c 'cat > shared_prefs/mfagate.xml'", stdin="<map><boolean name=\"onboarded\" value=\"true\" /></map>")
adb("shell", f"pm grant {APP} android.permission.POST_NOTIFICATIONS", check=False)

assert not reaches(), "без VPN закрытая сеть недоступна"
adb("shell", f"am start -W -n {APP}/.MainActivity")
tap(find("^VPN"))
find("Не подключено")
shot("1-вход")
login(user)
tap(find("^(OK|ОК)", 20))   # системный вопрос Android «Разрешить подключение?»
find("Подтвердите, что это вы")
shot("2-выбор")
tap(find("Ввести код"))
type_into(0, totp.code_at(secret))
shot("3-код")
tap(find("^Подтвердить"))
find("Подключено")
shot("4-подключено")
assert reaches(), "через VPN закрытая сеть доступна"
print("код: подключено, сеть доступна")

tap(find("Отключиться"))
find("Не подключено")
assert not reaches(), "после отключения сеть закрыта"
login(user)
find("Подтвердите, что это вы")


def approve() -> None:
    ctx.ok(ctx.decide(phone, ctx.pending(phone)[0], "approve"))


threading.Timer(3, approve).start()
tap(find("Запрос в приложении"))
find("Подтвердите вход")
shot("5-телефон")
find("Подключено")
assert reaches()
print("телефон: подключено, сеть доступна")

adb("shell", "svc wifi disable")   # сеть сменилась: приложение переподключается по токену, без пароля и кода
time.sleep(4)
adb("shell", "svc wifi enable")
deadline = time.monotonic() + 40
while not reaches():
    assert time.monotonic() < deadline, "после смены сети VPN не восстановился"
    time.sleep(1)
print("смена сети: VPN восстановился")

ctx.ok(ctx.api.patch(f"/api/v1/users/{ctx.users['android']['id']}", json={"status": "disabled"}))
find("Не подключено", 60)
shot("6-отключён")
assert not reaches()
print("отключённый сотрудник теряет доступ")
