"""Почта ActiveSync через веб-шлюз (services/webgate.py). Без стенда: разбор запросов, маршрут Caddy и решение с поддельной базой.

Настоящий Exchange и настоящий Caddy здесь не участвуют: проверяется то, что шлюз решает и что отдаёт Caddy.
"""
from __future__ import annotations

import base64
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import quote, unquote

import pytest

from mfa_gate.models import ActiveSyncDevice
from mfa_gate.services import authflow, webgate

PASSWORD = "s3cret-pass"


def basic(login: str, password: str = PASSWORD) -> str:
    return "Basic " + base64.b64encode(f"{login}:{password}".encode()).decode()


def as_base64(device: str) -> str:
    """Запрос ActiveSync в виде base64: версия, команда, язык, длина DeviceId, DeviceId, длина ключа, тип устройства."""
    blob = bytes([14, 0x09, 0x04, 0x09, len(device)]) + device.encode() + bytes([0, 6]) + b"iPhone"
    return base64.b64encode(blob).decode()


def test_basic_login_without_password():
    assert webgate.basic_login(basic("ivan")) == "ivan"
    assert webgate.basic_login(basic("EXAMPLE\\ivan")) == "EXAMPLE\\ivan"
    assert webgate.basic_login("Bearer abc") is None
    assert webgate.basic_login("Basic !!!") is None
    assert webgate.basic_login("Basic " + base64.b64encode(b"nocolon").decode()) is None
    assert webgate.basic_login("") is None


def device_of(uri):
    request = webgate.activesync_request(uri)
    return request[0] if request else None


def test_device_from_plain_query_and_base64():
    dev = "A1B2C3D4E5F60718293A4B5C6D7E8F90"
    assert device_of(f"/Microsoft-Server-ActiveSync?Cmd=Sync&User=ivan&DeviceId={dev}&DeviceType=iPhone") == dev
    raw = as_base64(dev)
    assert device_of(f"/Microsoft-Server-ActiveSync?{quote(raw, safe='')}") == dev
    assert device_of(f"/Microsoft-Server-ActiveSync?{raw}") == dev


def test_device_missing_or_forged_is_none():
    assert device_of("/Microsoft-Server-ActiveSync") is None                      # без строки запроса
    assert device_of("/Microsoft-Server-ActiveSync?Cmd=Sync&User=ivan") is None
    assert device_of("/Microsoft-Server-ActiveSync?DeviceId=a&DeviceId=b") is None   # два значения — отказ
    assert device_of("/Microsoft-Server-ActiveSync?DeviceId=a&deviceid=b") is None   # регистр не спасает
    assert device_of("/Microsoft-Server-ActiveSync?DeviceId=" + "x" * 65) is None
    assert device_of("/Microsoft-Server-ActiveSync?DeviceId=a%20b") is None
    assert device_of("/Microsoft-Server-ActiveSync?" + base64.b64encode(b"\x0e\x09\x00\x00\x09ab").decode()) is None   # длина больше данных
    assert device_of("/Microsoft-Server-ActiveSync?%%%") is None


def test_user_parameter_is_read_and_duplicates_refused():
    assert webgate.activesync_request("/x?Cmd=Sync&User=ivan&DeviceId=d1") == ("d1", "ivan")
    assert webgate.activesync_request("/x?Cmd=Sync&User=ivan&User=bob&DeviceId=d1") is None
    assert webgate.activesync_request("/x?Cmd=Sync&USER=ivan&DeviceId=d1&user=bob") is None
    assert webgate.activesync_request("/x?Cmd=Sync&DeviceId=d1&deviceId=d2") is None


class FakeSession:
    """Ответы на запросы по порядку: приложение, строка устройства."""
    def __init__(self, *answers):
        self.answers = list(answers)
        self.added: list = []
        self.commits = 0

    async def scalar(self, _stmt):
        return self.answers.pop(0)

    def add(self, obj):
        self.added.append(obj)

    async def commit(self):
        self.commits += 1


def site(enabled=True, flag=True):
    return SimpleNamespace(resource_id=uuid.uuid4(), client_id="mail.example.org", groups=[], gateway={"activesync": flag},
                           resource=SimpleNamespace(enabled=enabled, name="Почта"))


@pytest.fixture
def world(monkeypatch):
    """Сотрудник ivan активен и видит сайт; лимиты настраиваются в тесте через counts."""
    user = SimpleNamespace(id=uuid.uuid4(), login="ivan", status="active", email="ivan@example.org", must_change_password=False, directory_id=None)
    counts = {"user": 1, "ip": 1}

    async def find_user(_session, login):
        return user if login == "ivan" else None

    async def rules(_session, _user, _ip):
        return set(), lambda _rid: SimpleNamespace(action="allow", policy=None)

    async def hit(_session, key, _window):
        return counts["user"] if key.startswith("activesync:user:") else counts["ip"]

    monkeypatch.setattr(authflow, "find_user", find_user)
    monkeypatch.setattr(authflow, "rules", rules)
    monkeypatch.setattr(authflow, "requires_both", lambda _p: False)
    monkeypatch.setattr(webgate.limits, "hit", hit)

    async def lock_user(_session, found):
        return "locked" if getattr(found, "locked", False) else None if found.status == "active" else "user_disabled"

    async def trim(_session, _user, _ip):
        return None

    monkeypatch.setattr(authflow, "lock_user", lock_user)
    monkeypatch.setattr(webgate, "_trim_pending", trim)
    return SimpleNamespace(user=user, counts=counts)


DEV = "DEV0000000000000000000000000001"
URI = f"/Microsoft-Server-ActiveSync?Cmd=Sync&User=ivan&DeviceId={DEV}"


async def check(session, app, uri=URI, auth=None):
    return await webgate.check_activesync(session, str(app.resource_id), uri, basic("ivan") if auth is None else auth, "198.51.100.7")


async def test_approved_device_passes(world):
    app = site()
    row = ActiveSyncDevice(device_id=DEV, approved_at=datetime.now(UTC))
    status, _, _ = await check(FakeSession(app, row), app)
    assert status == 200


async def test_unknown_device_is_pending_and_refused(world):
    app = site()
    s = FakeSession(app, None)
    status, _, body = await check(s, app)
    assert status == 403 and body == webgate.AS_DENIED
    assert len(s.added) == 2 and isinstance(s.added[0], ActiveSyncDevice)   # запись «ожидает»; второе — журнал
    assert s.added[0].approved_at is None and s.added[0].device_id == DEV and s.added[0].user_id == world.user.id
    assert s.commits == 1


async def test_repeat_of_pending_device_creates_nothing(world):
    app = site()
    pending = ActiveSyncDevice(device_id=DEV)
    s = FakeSession(app, pending)
    status, _, _ = await check(s, app)
    assert status == 403 and s.added == []


async def test_limits_stop_new_records(world):
    app = site()
    world.counts["user"] = webgate.AS_NEW_PER_USER + 1   # сотрудника завалили новыми устройствами
    s = FakeSession(app, None)
    status, _, _ = await check(s, app)
    assert status == 403 and s.added == [] and s.commits == 1   # попытка засчитана, записи нет

    world.counts.update(user=1, ip=webgate.AS_NEW_PER_IP + 1)   # и с одного адреса
    s = FakeSession(app, None)
    assert (await check(s, app))[0] == 403 and s.added == []


async def test_unknown_login_creates_nothing(world):
    app = site()
    s = FakeSession(app)   # строку устройства не ищем: сотрудника нет
    status, _, _ = await check(s, app, auth=basic("nobody"))
    assert status == 403 and s.added == []


async def test_other_employees_device_does_not_pass(world):
    """Чужая строка не выбирается: запрос по (сотрудник из Basic, DeviceId), поэтому ответ — «ожидает» для себя."""
    app = site()
    s = FakeSession(app, None)
    status, _, _ = await check(s, app)
    assert status == 403 and s.added[0].user_id == world.user.id


async def test_disabled_flag_or_resource_is_not_found(world):
    assert (await check(FakeSession(site(flag=False)), site(flag=False)))[0] == 404
    app = site(enabled=False)
    assert (await check(FakeSession(app), app))[0] == 404


async def test_no_basic_challenges_and_options_rules(world):
    app = site()
    status, headers, _ = await check(FakeSession(app), app, auth="")
    assert status == 401 and ("www-authenticate", 'Basic realm="MFA Gate"') in headers
    assert (await check(FakeSession(app), app, uri="/Microsoft-Server-ActiveSync"))[0] == 403   # POST без DeviceId

async def test_user_parameter_must_match_basic_login(world):
    app = site()
    world.counts.update(user=1, ip=1)
    s = FakeSession(app, ActiveSyncDevice(device_id=DEV, approved_at=datetime.now(UTC)))
    status, _, _ = await check(s, app, uri=URI + "&User=bob")   # Exchange открыл бы чужой ящик по делегированию
    assert status == 403 and s.added == []

async def test_duplicate_device_parameter_refused(world):
    app = site()
    s = FakeSession(app, ActiveSyncDevice(device_id=DEV, approved_at=datetime.now(UTC)))
    status, _, _ = await check(s, app, uri=URI + "&DeviceId=OTHER")
    assert status == 403 and s.added == []


async def test_password_is_never_stored(world):
    app = site()
    s = FakeSession(app, None)
    await check(s, app)
    everything = repr([vars(o) for o in s.added])
    assert PASSWORD not in everything


async def test_staff_gets_notice_about_new_device():
    from mfa_gate.services import notify
    from mfa_gate.models import AuditEvent
    e = AuditEvent(event="activesync.pending", actor="ivan", target="Почта", ip="198.51.100.7", details={"device": DEV}, result="ok",
                   at=datetime.now(UTC))
    subject, body = notify.staff_text(e)
    assert "почтовое устройство" in subject.lower() and DEV in body and "Почта" in body


# ------------------------------------------------------------------------------------------- маршрут Caddy
def test_caddy_route_only_when_enabled(monkeypatch):
    monkeypatch.setattr(webgate, "settings", lambda: SimpleNamespace(web_url="https://gate.example.org", web_tls="off", desktops=False))
    on = SimpleNamespace(client_id="mail.example.org", resource_id=uuid.uuid4(), groups=[], gateway={"upstream": "https://192.0.2.10", "activesync": True})
    off = SimpleNamespace(client_id="wiki.example.org", resource_id=uuid.uuid4(), groups=[], gateway={"upstream": "https://192.0.2.11"})
    routes = webgate.caddy_config([on, off])["apps"]["http"]["servers"]["web"]["routes"]
    def site_routes(host):
        return next(r for r in routes if r.get("match") and r["match"][0].get("host") == [host])["handle"][0]["routes"]
    sub_on, sub_off = site_routes("mail.example.org"), site_routes("wiki.example.org")
    as_route = next(r for r in sub_on if r.get("match") and r["match"][0].get("path") == [webgate.AS_PATH] and not any("method" in m for m in r["match"]))
    assert as_route["match"][0]["path"] == [webgate.AS_PATH] and as_route["terminal"]
    ask = as_route["handle"][1]
    assert ask["rewrite"]["uri"] == "/gate/check-activesync"
    assert ask["headers"]["request"]["set"]["X-Gate-Auth"] == ["{http.request.header.Authorization}"]
    assert ask["headers"]["request"]["delete"].count("Authorization") == 1
    assert webgate.AS_PATH not in str(sub_off)
    # неоднозначные адреса в ActiveSync не пускаем мимо общей проверки
    assert {"vars_regexp": {"{http.request.orig_uri}": {"pattern": webgate.AMBIGUOUS}}} in as_route["match"][0]["not"]


def test_options_answered_by_gateway_only(monkeypatch):
    """OPTIONS не уходит на Exchange: ни с паролем, ни без него (иначе Basic-пароль подбирается из интернета)."""
    monkeypatch.setattr(webgate, "settings", lambda: SimpleNamespace(web_url="https://gate.example.org", web_tls="off", desktops=False))
    app = SimpleNamespace(client_id="mail.example.org", resource_id=uuid.uuid4(), groups=[], gateway={"upstream": "https://192.0.2.10", "activesync": True})
    routes = webgate.caddy_config([app])["apps"]["http"]["servers"]["web"]["routes"]
    sub = next(r for r in routes if r.get("match") and r["match"][0].get("host") == ["mail.example.org"])["handle"][0]["routes"]
    options = next(r for r in sub if {"method": ["OPTIONS"]} in r["match"])
    assert options["handle"][0]["handler"] == "static_response" and options["terminal"]
    assert "MS-ASProtocolVersions" in options["handle"][0]["headers"] and "MS-ASProtocolCommands" in options["handle"][0]["headers"]
    assert sub.index(options) < sub.index(next(r for r in sub if r.get("match") and r["match"][0].get("path") == [webgate.AS_PATH] and not any("method" in m for m in r["match"])))
    # все методы, кроме OPTIONS, на Exchange попадают только через проверку пары
    auth = next(r for r in sub if r.get("match") and r["match"][0].get("path") == [webgate.AS_PATH] and not any("method" in m for m in r["match"]))
    assert auth["handle"][1]["rewrite"]["uri"] == "/gate/check-activesync"


@pytest.mark.parametrize("path", ["/Microsoft-Server-ActiveSync/", "/Microsoft-Server-ActiveSync/..;/x", "/Microsoft-Server-ActiveSync%2fx",
                                  "/Microsoft-Server-ActiveSync%2e%2e/x", "//Microsoft-Server-ActiveSync", "/Microsoft-Server-ActiveSync;x"])
def test_path_variants_do_not_reach_the_activesync_route(path):
    """Варианты пути: точное совпадение не срабатывает, а если Caddy декодирует его в нужный путь — исключение по сырому адресу."""
    routed = unquote(path.partition("?")[0]) == webgate.AS_PATH
    assert not routed or re.search(webgate.AMBIGUOUS, path), path


def test_encoded_activesync_path_still_goes_through_device_gate():
    """%53 вместо «S» Caddy декодирует в тот же путь: маршрут один и тот же, поэтому проверка пары там же."""
    assert unquote("/Microsoft-Server-Active%53ync") == webgate.AS_PATH
    assert not re.search(webgate.AMBIGUOUS, "/Microsoft-Server-Active%53ync")


def test_autodiscover_has_no_activesync_route(monkeypatch):
    """Autodiscover не входит в режим ActiveSync: его путь не совпадает с маршрутом Exchange и остаётся за входом в кабинет."""
    monkeypatch.setattr(webgate, "settings", lambda: SimpleNamespace(web_url="https://gate.example.org", web_tls="off", desktops=False))
    app = SimpleNamespace(client_id="mail.example.org", resource_id=uuid.uuid4(), groups=[], gateway={"upstream": "https://192.0.2.10", "activesync": True})
    sub = next(r for r in webgate.caddy_config([app])["apps"]["http"]["servers"]["web"]["routes"] if r.get("match") and r["match"][0].get("host") == ["mail.example.org"])["handle"][0]["routes"]
    assert all(r.get("match") is None or "/autodiscover" not in json.dumps(r["match"]).lower() for r in sub)


@pytest.mark.parametrize("change,login", [({"locked": True}, "ivan"), ({"must_change_password": True}, "ivan"), ({}, "OTHER\\ivan"), ({}, "ivan@example.net")])
async def test_locked_or_foreign_login_is_refused(world, change, login):
    """Блокировка и смена пароля закрывают почту; чужой домен в логине не сводится к сотруднику."""
    for key, value in change.items():
        setattr(world.user, key, value)
    app = SimpleNamespace(resource_id=uuid.uuid4(), groups=[], gateway={"activesync": True}, resource=SimpleNamespace(enabled=True, name="Почта"))
    status, _, _ = await webgate.check_activesync(FakeSession(app, SimpleNamespace(approved_at=1)), str(app.resource_id),
                                                  "/Microsoft-Server-ActiveSync?Cmd=Sync&DeviceId=ABC123", basic(login), "198.51.100.7")
    assert status == 403


def test_stranger_cannot_push_out_the_employees_waiting_phone():
    now = datetime.now(UTC)

    def row(ip, minutes):
        return SimpleNamespace(source_ip=ip, created_at=now - timedelta(minutes=minutes))

    phone = row("192.0.2.1", 30)
    flood = [row("198.51.100.7", i) for i in range(10)]
    dropped = webgate.stale_pending([phone, *flood], "198.51.100.7", now)
    assert phone not in dropped and len(flood) - len([r for r in dropped if r in flood]) == webgate.AS_PENDING - 1
    many = [row(f"203.0.113.{a}", i) for a in range(1, 6) for i in range(5)]   # переполнение с пяти адресов
    assert phone not in webgate.stale_pending([phone, *many], "203.0.113.200", now)
    old = row("192.0.2.2", 60 * 25)
    assert webgate.stale_pending([old], "192.0.2.1", now) == [old]


async def test_windows_short_domain_name(world):
    directory = SimpleNamespace(base_dn="DC=corp,DC=example,DC=org", netbios="")
    world.user.directory_id = uuid.uuid4()

    class Session:
        async def get(self, _model, _id):
            return directory

    assert await webgate._same_account(Session(), world.user, "CORP\\ivan")
    assert not await webgate._same_account(Session(), world.user, "OFFICE\\ivan")
    directory.netbios = "OFFICE"
    assert await webgate._same_account(Session(), world.user, "OFFICE\\ivan")
