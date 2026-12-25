"""Приложение на эмуляторе Android с настоящим сервером MFA Gate, всё через интерфейс: привязка телефона, подтверждение и отказ с PIN,
коды, затем встроенный VPN с обоими вторыми факторами.

Запуск: .github/workflows/android-vpn.yml. Нужны: стенд `scripts/e2e.sh --stand` с `mfagatectl vpn on 10.0.2.2` (так эмулятор видит компьютер),
переменные из его test.env, установленный отладочный APK foss. Снимки экранов складываются в каталог из первого аргумента.
"""
from __future__ import annotations

import base64
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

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
            if any(re.search(pattern, n[k]) for k in ("text", "content-desc")) and n["class"].endswith(cls):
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
    for i in range(0, len(text), 50):   # одной командой конец длинной ссылки теряется
        adb("shell", f"input text '{text[i:i + 50]}'")
    for _ in range(40):   # длинная ссылка печатается ещё несколько секунд после команды
        shown = [n for n in nodes() if n["class"].endswith("EditText")][index]["text"]
        if text in shown or shown.count("•") == len(text):
            break
    else:
        raise AssertionError(f"в поле {index} не допечатался текст")
    for _ in range(5):   # клавиатура закрывает кнопки; «Назад» без неё увёл бы с экрана
        time.sleep(0.5)
        if "mInputShown=true" not in adb("shell", "dumpsys input_method"):
            break
        adb("shell", "input keyevent 4")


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


def night(on: bool) -> None:
    adb("shell", f"cmd uimode night {'yes' if on else 'no'}")
    time.sleep(2)


def confirm_pin() -> None:
    """Системное окно Android: подпись решения разрешает PIN телефона."""
    find("", 20, cls="EditText")   # подписи у поля нет, а на снимке окно чёрное: система его защищает
    adb("shell", f"input text {PIN}")
    adb("shell", "input keyevent 66")


def unlock() -> None:
    """Медленный эмулятор успевает заблокироваться сразу после установки PIN."""
    for _ in range(10):
        if "isKeyguardShowing=false" in adb("shell", "dumpsys window"):
            return
        adb("shell", "input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")
        time.sleep(2)
        adb("shell", f"input text {PIN}; input keyevent 66")
        time.sleep(2)
    raise AssertionError("телефон не разблокировался")


PIN = "2580"
ctx = t.Ctx()

# --- телефон: привязка по ссылке, подтверждение, отказ
adb("shell", f"locksettings set-pin {PIN}", check=False)   # ключ подписи создаётся только при блокировке экрана
adb("shell", "svc power stayon true")
unlock()
adb("shell", f"pm grant {APP} android.permission.POST_NOTIFICATIONS", check=False)
person = ctx.user("ivanov", display_name="Иванов Пётр")
link = urlparse(ctx.ok(ctx.api.post(f"/api/v1/users/{person['id']}/enrollment"))["uri"])
query = {k: x[0] for k, x in parse_qs(link.query).items() if k in ("v", "url", "token")}
query["url"] = base64.urlsafe_b64encode(f"http://10.0.2.2:{urlparse(t.URL).port}".encode()).decode().rstrip("=")
adb("shell", f"am start -W -n {APP}/.MainActivity")
find("Сканировать QR-код")
shot("app-1-начало")
tap(find("Вставить ссылку вручную"))
type_into(0, link._replace(query=urlencode(query)).geturl())
tap(find("^Продолжить"))
find("Проверьте сервер")
tap(find("Понимаю риск"))
shot("app-2-привязка")
tap(find("^Привязать$"))
find("Телефон привязан")
shot("app-3-привязан")
tap(find("^Готово"))
find("Нет запросов")
shot("app-4-ожидание")

portal = t.Portal()
assert portal.login(person["login"])["stage"] == "mfa"
for button, outcome, status in (("Отклонить", "Вход отклонён", "denied"), ("Подтвердить", "Вход подтверждён", "approved")):
    asked = ctx.ok(portal.post("/mfa/push"))["request_id"]
    tap(find("Личный кабинет"))
    find("Это вы входите")
    shot("app-5-запрос")
    if status == "approved":
        night(True)
        shot("app-5-запрос-тёмная")
        night(False)
    tap(find(f"^{button}$"))
    confirm_pin()
    find(outcome)
    shot(f"app-6-{status}")
    got = ctx.ok(portal.get(f"/mfa/push/{asked}", wait=5))["status"]
    assert got == status, f"сервер ответил {got}, ждали {status}"
    tap(find("^Готово"))
print("телефон: привязка, отказ и подтверждение с PIN")

tap(find("^Коды$"))
tap(find("^Добавить код$"))
type_into(0, "Portal")
type_into(1, "ivanov")
type_into(2, "JBSWY3DPEHPK3PXP")
adb("shell", "input swipe 500 1800 500 300")
tap(find("^Сохранить"))
shown = find(r"^\d{3} \d{3}$")["text"].replace(" ", "")
assert shown in {totp.code_at("JBSWY3DPEHPK3PXP", time.time() - back) for back in (0, 30)}, "код совпадает с сервером"
time.sleep(3)   # всплывающее «Добавлено»
shot("app-7-коды")
for name in ("Серверы", "Настройки"):
    tap(find(f"^{name}$"))
    time.sleep(1)
    shot(f"app-8-{name}")
night(True)
shot("app-9-тёмная")
night(False)
adb("shell", f"am force-stop {APP}")

# --- VPN
net = v.net.__wrapped__(ctx)
next(net)   # сеть 198.51.100.0/24 и «сервер компании» за шлюзом
user, secret = v.totp_user(ctx, "android")
phone = ctx.enroll("android")
profile = ctx.api.get("/api/v1/vpn/profile").text
escaped = profile.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\n", "&#10;")
prefs = f"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map><string name=\"profile\">{escaped}</string></map>"
adb("shell", f"run-as {APP} mkdir -p shared_prefs")
adb("shell", f"run-as {APP} sh -c 'cat > shared_prefs/vpn.xml'", stdin=prefs)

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
tap(find("Запрос в приложении"))
item = ctx.pending(phone)[0]
shot("5-телефон")
ctx.ok(ctx.decide(phone, item, "approve"))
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
