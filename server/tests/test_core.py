"""Логика без БД: политики, маскирование журнала, подпись устройства, шифрование с AAD."""
import asyncio
import base64
import os
import subprocess
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from mfa_gate.models import Group, Policy, User
from mfa_gate.security import crypto, totp
from mfa_gate.security.secretbox import SecretBox, SecretBoxError
from mfa_gate.services.audit import scrub
from mfa_gate.services.policy import effective_groups, evaluate, requires_both

R1, R2 = uuid.uuid4(), uuid.uuid4()


def policy(**kw) -> Policy:
    base = {"id": uuid.uuid4(), "name": "p", "priority": 100, "enabled": True, "resource_ids": [], "groups": [], "exclude_groups": [],
            "action": "mfa", "methods": ["push", "totp"], "on_unavailable": "deny"}
    return Policy(**{**base, **kw})


MONDAY = datetime(2026, 12, 28, 12, 0)


def verdict(rules, resource_id, groups, ip=None, at=MONDAY):
    return evaluate(rules, resource_id, groups, ip, at)


def test_no_policy_means_mfa_required():
    d = verdict([], R1, {"staff"})
    assert d.action == "mfa" and d.methods == ["push", "telegram", "max", "totp", "webauthn"] and d.on_unavailable == "deny"


def test_first_match_by_priority_and_scope():
    deny_r2 = policy(priority=1, resource_ids=[str(R2)], action="deny")
    allow_admins = policy(priority=5, groups=["Admins"], action="allow")
    totp_all = policy(priority=10, methods=["totp"])
    rules = [totp_all, allow_admins, deny_r2]
    assert verdict(rules, R2, set()).action == "deny"
    assert verdict(rules, R1, {"admins"}).action == "allow"          # группы без учёта регистра
    assert verdict(rules, R1, {"staff"}).methods == ["totp"]
    assert verdict([policy(enabled=False, action="deny")], R1, set()).action == "mfa"


def test_exclude_groups_and_unknown_methods():
    rule = policy(groups=["vpn"], exclude_groups=["contractors"], action="allow")
    assert verdict([rule], R1, {"vpn"}).action == "allow"
    assert verdict([rule], R1, {"vpn", "contractors"}).action == "mfa"
    assert verdict([policy(methods=["fax"])], R1, set()).methods == ["push", "telegram", "max", "totp", "webauthn"], "SMS сама не появляется"
    assert verdict([policy(methods=["sms"])], R1, set()).methods == ["sms"]


OFFICE, HOME = "192.0.2.10", "198.51.100.7"


def test_networks_known_address():
    office = policy(priority=1, networks=["192.0.2.0/24", "2001:db8::/32"], action="allow")
    for ip, action in ((OFFICE, "allow"), ("::ffff:192.0.2.10", "allow"), ("2001:db8::5", "allow"), (HOME, "mfa"), ("203.0.113.1", "mfa")):
        assert verdict([office], R1, set(), ip).action == action, ip


@pytest.mark.parametrize("unknown", [None, "", "aa-bb-cc-dd-ee-ff", "79990000000", "198.51.100.7:500"])
def test_networks_unknown_address_takes_the_stricter_decision(unknown):
    net = {"priority": 1, "networks": ["192.0.2.0/24"]}
    allow_all, deny_all = policy(priority=9, action="allow"), policy(priority=9, action="deny")
    for rules, action in (([policy(**net, action="allow")], "mfa"), ([policy(**net, action="deny")], "deny"), ([policy(**net, action="deny"), allow_all], "deny"),
                          ([policy(**net), allow_all], "mfa"), ([policy(**net), deny_all], "deny"), ([policy(**net, action="allow"), deny_all], "deny"), ([allow_all], "allow")):
        assert verdict(rules, R1, set(), unknown).action == action, [(r.action, r.networks) for r in rules]
    # из двух правил со вторым фактором — то, где способов меньше и нет входа по одному паролю
    only_code = policy(**net, methods=["totp"])
    assert verdict([only_code, policy(priority=9)], R1, set(), unknown).methods == ["totp"]
    assert verdict([policy(**net), policy(priority=9, on_unavailable="allow")], R1, set(), unknown).on_unavailable == "deny"
    # правило, которое не подошло и без адреса, ничего не меняет
    assert verdict([policy(**net, action="deny", groups=["other"]), allow_all], R1, set(), unknown).action == "allow"


def test_device_names_compare_without_case_and_separators():
    from mfa_gate.services.policy import norm_device
    assert len({norm_device(x) for x in ("AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff", "aabb.ccdd.eeff", " aabbccddeeff ")}) == 1
    assert norm_device("Ivan-Laptop") == "ivan-laptop" and norm_device("ivan-laptop") != norm_device("ivanlaptop")


@pytest.mark.parametrize("unknown", [None, "", "  "])
def test_devices_unknown_takes_the_stricter_decision(unknown):
    dev = {"priority": 1, "devices": ["aa-bb-cc-dd-ee-ff"]}
    allow_all, deny_all = policy(priority=9, action="allow"), policy(priority=9, action="deny")
    for rules, action in (([policy(**dev, action="allow")], "mfa"), ([policy(**dev, action="deny")], "deny"), ([policy(**dev), allow_all], "mfa"),
                          ([policy(**dev), deny_all], "deny"), ([allow_all], "allow")):
        assert evaluate(rules, R1, set(), None, MONDAY, unknown).action == action, [(r.action, r.devices) for r in rules]
    assert evaluate([policy(**dev), policy(priority=9, on_unavailable="allow")], R1, set(), None, MONDAY, unknown).on_unavailable == "deny"


def test_devices_known_match_and_mismatch():
    dev = {"priority": 1, "devices": ["AA-BB-CC-DD-EE-FF"]}
    allow = policy(**dev, action="allow")
    assert evaluate([allow], R1, set(), None, MONDAY, "aabbccddeeff").action == "allow"
    assert evaluate([allow], R1, set(), None, MONDAY, "AA:BB:CC:DD:EE:FF").action == "allow"
    assert evaluate([allow], R1, set(), None, MONDAY, "11-22-33-44-55-66").action == "mfa", "другое устройство — правило не подходит"
    # правило про устройство не мешает правилу без условий, если устройство другое, и срабатывает с известным адресом
    deny_for_device = policy(**dev, action="deny")
    assert evaluate([deny_for_device, policy(priority=9, action="allow")], R1, set(), OFFICE, MONDAY, "11-22-33-44-55-66").action == "allow"
    assert evaluate([policy(priority=1, networks=["192.0.2.0/24"], devices=["aa-bb-cc-dd-ee-ff"], action="allow")], R1, set(), OFFICE, MONDAY,
                    "aa-bb-cc-dd-ee-ff").action == "allow"
    assert evaluate([policy(priority=1, networks=["192.0.2.0/24"], devices=["aa-bb-cc-dd-ee-ff"], action="allow")], R1, set(), HOME, MONDAY,
                    "aa-bb-cc-dd-ee-ff").action == "mfa", "адрес вне сети"

def test_days_and_hours():
    at = lambda day, clock: datetime.fromisoformat(f"2026-12-{day}T{clock}")   # noqa: E731 — 28 декабря 2026 года — понедельник
    work = policy(action="allow", weekdays=[1, 2, 3, 4, 5], time_from="09:00", time_to="18:00")
    for day, clock, ok in ((28, "08:59:59", False), (28, "09:00", True), (28, "17:59:59", True), (28, "18:00", False), (27, "12:00", False)):
        assert (verdict([work], R1, set(), at=at(day, clock)).action == "allow") is ok, (day, clock)
    night = policy(action="allow", weekdays=[1], time_from="22:00", time_to="06:00")   # ночь с понедельника на вторник
    for day, clock, ok in ((28, "05:59", False), (28, "21:59", False), (28, "22:00", True), (29, "00:00", True), (29, "05:59", True), (29, "06:00", False), (29, "22:00", False)):
        assert (verdict([night], R1, set(), at=at(day, clock)).action == "allow") is ok, (day, clock)
    evening = policy(action="allow", time_from="18:00", time_to="00:00")
    assert verdict([evening], R1, set(), at=at(28, "23:59")).action == "allow" and verdict([evening], R1, set(), at=at(29, "00:00")).action == "mfa"
    weekend = policy(action="deny", weekdays=[6, 7])
    assert verdict([weekend], R1, set(), at=at(27, "00:00")).action == "deny" and verdict([weekend], R1, set(), at=at(28, "00:00")).action == "mfa"


def test_policy_form_checks_conditions():
    from pydantic import ValidationError

    from mfa_gate.api.manage import PolicyIn
    ok = PolicyIn(name="n", networks=["192.0.2.7/24", "192.0.2.0/24", " "], weekdays=[5, 1, 5], time_from="22:00", time_to="06:00", remember_hours=8)
    assert ok.networks == ["192.0.2.0/24"] and ok.weekdays == [1, 5]
    assert PolicyIn(name="n", time_from="", time_to="").time_from is None
    for bad in ({"networks": ["office"]}, {"weekdays": [0]}, {"time_from": "9:00", "time_to": "18:00"}, {"time_from": "09:00"}, {"time_to": "09:00"},
                {"time_from": "09:00", "time_to": "09:00"}, {"time_from": "24:00", "time_to": "09:00"}, {"remember_hours": -1}, {"remember_hours": 721}):
        with pytest.raises(ValidationError):
            PolicyIn(name="n", **bad)


def test_code_and_phone_rule_is_stricter_when_address_unknown():
    both = policy(priority=1, networks=["192.0.2.0/24"], require_both=True)
    plain = policy(priority=9)
    assert requires_both(verdict([both, plain], R1, set(), None).policy), "адрес неизвестен — более строгий вариант"
    assert requires_both(verdict([both, plain], R1, set(), "192.0.2.7").policy)
    assert not requires_both(verdict([both, plain], R1, set(), "203.0.113.5").policy), "адрес вне сети — правило не подходит"
    assert not requires_both(policy(action="allow", require_both=True)), "только у правила с вторым фактором"


def test_code_and_phone_rule_needs_both_methods():
    from pydantic import ValidationError

    from mfa_gate.api.manage import PolicyIn
    assert PolicyIn(name="n", require_both=True).require_both
    with pytest.raises(ValidationError):
        PolicyIn(name="n", require_both=True, methods=["push", "telegram"])


def test_directory_password_change_time():
    from types import SimpleNamespace

    from mfa_gate.services.ldap import password_changed_at
    ad, openldap = SimpleNamespace(kind="ad"), SimpleNamespace(kind="openldap")
    entry = lambda name, value: {"raw_attributes": {name: [value]}}   # noqa: E731
    assert password_changed_at(ad, entry("pwdLastSet", b"133485408000000000")) == datetime(2024, 1, 1, tzinfo=UTC)
    assert password_changed_at(openldap, entry("pwdChangedTime", b"20261227120000Z")) == datetime(2026, 12, 27, 12, tzinfo=UTC)
    for cfg, e in ((ad, {}), (ad, entry("pwdLastSet", b"0")), (ad, entry("pwdLastSet", b"x")), (ad, entry("pwdLastSet", b"9" * 30)), (openldap, entry("pwdChangedTime", b"?"))):
        assert password_changed_at(cfg, e) is None


def test_user_csv_plan():
    from mfa_gate.api import user_csv
    from mfa_gate.api.manage import csv_cell
    groups = [Group(name="Бухгалтерия"), Group(name="VPN", directory_group="CN=VPN,DC=example,DC=org")]
    users = {u.login: u for u in (User(login="anna", source="local", status="active", display_name="Анна", email=None, phone=None, groups=[groups[0]]),
                                  User(login="boris", source="ldap", status="active", display_name="Борис", groups=[]),
                                  User(login="root", source="local", status="active", display_name="", admin_role="superadmin", groups=[]))}

    def plan(text, admins=False):
        return user_csv.plan(user_csv.parse(text)[0], users, groups, admins)
    good = plan("\ufefflogin;display_name;phone;groups;password\nNew;Новый;'+7 900;бухгалтерия|cn=vpn, dc=example,dc=org;Correct-Horse-1\nanna;;;VPN;\nboris;;;VPN;\nroot;;;;\n")
    assert [(r.line, r.login, r.action) for r in good] == [(2, "new", "create"), (3, "anna", "update"), (4, "boris", "update"), (5, "root", "same")]
    assert good[0].changes == {"display_name": [None, "Новый"], "phone": [None, "+7 900"], "groups": [None, ["VPN", "Бухгалтерия"]]}
    assert good[1].changes == {"groups": [["Бухгалтерия"], ["VPN"]]}, "пустая ячейка ничего не меняет"
    assert "Correct-Horse-1" not in repr(good[0])
    for line, part in (("new,,,", "пароль"), ("new,,,short", "12 символов"), ("a b,,,Correct-Horse-1", "логин"), (",x,,", "Нет логина"), ("anna,,Нет такой,", "Нет такой"),
                       ("boris,Другое имя,,", "каталога"), ("root,Имя,,", "главный администратор")):
        row = plan("login,display_name,groups,password\n" + line + "\n")[0]
        assert row.action == "error" and any(part in e for e in row.errors), (line, row.errors)
    assert plan("login,status\nroot,disabled\n", admins=True)[0].action == "error" and plan("login,status\nanna,off\n")[0].action == "error"
    assert plan("login,source,password\nnew,ldap,\n")[0].action == "error"
    assert [r.action for r in plan("login\tdisplay_name\nanna\tА\nANNA\tБ\n")] == ["update", "error"], "повтор логина"
    for bad in ("", "anna;Анна\n", "login;login\na;b\n", "login\na;b\n", 'login\n"a\n', "login\n" + "\n".join(f"u{i}" for i in range(501))):
        with pytest.raises(ValueError):
            user_csv.parse(bad)
    assert [csv_cell(v) for v in ("=1+1", "+7", "-1", "@x", "\t=1", "a=1", "", None, 5)] == ["'=1+1", "'+7", "'-1", "'@x", "'\t=1", "a=1", "", None, 5]


def test_effective_groups_maps_directory_groups():
    local = [Group(name="Local")]
    mapped = [Group(name="VPN users", directory_group="CN=VPN,OU=Groups,DC=corp,DC=example,DC=org"), Group(name="Other", directory_group="x")]
    names = effective_groups(local, ["CN=VPN,OU=Groups,DC=corp,DC=example,DC=org", "VPN"], mapped)
    assert names == {"local", "vpn users", "cn=vpn,ou=groups,dc=corp,dc=example,dc=org", "vpn"}


def test_scrub_hides_secret_like_keys_recursively():
    out = scrub({"login": "a", "password": "p", "nested": {"api_secret": "s", "items": [{"otp": "1"}]}, "challenge": "c", "reason": "r"})
    assert out == {"login": "a", "password": "***", "nested": {"api_secret": "***", "items": [{"otp": "***"}]}, "challenge": "***", "reason": "r"}


def _device():
    key = ec.generate_private_key(ec.SECP256R1())
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return key, crypto.b64url(spki)


def test_decision_signature_roundtrip_and_tamper():
    key, pub = _device()
    msg = crypto.decision_message("req", "dev", "chal", "approve")
    sig = crypto.b64url(key.sign(msg, ec.ECDSA(hashes.SHA256())))
    assert crypto.verify_decision(pub, msg, sig)
    assert not crypto.verify_decision(pub, crypto.decision_message("req", "dev", "chal", "deny"), sig)
    assert not crypto.verify_decision(pub, msg, crypto.b64url(b"\x30\x00"))
    _, other = _device()
    assert not crypto.verify_decision(other, msg, sig)


def test_only_p256_device_keys_accepted():
    rsa_spki = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(ValueError):
        crypto.load_device_key(crypto.b64url(rsa_spki))
    p384 = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(ValueError):
        crypto.load_device_key(crypto.b64url(p384))


def test_secretbox_aad_binds_ciphertext_to_record():
    box = SecretBox(base64.b64encode(os.urandom(32)).decode())
    token = box.encrypt("JBSWY3DPEHPK3PXP", aad=b"totp:1")
    assert box.decrypt(token, aad=b"totp:1") == "JBSWY3DPEHPK3PXP"
    with pytest.raises(SecretBoxError):
        box.decrypt(token, aad=b"totp:2")
    with pytest.raises(SecretBoxError):
        SecretBox(base64.b64encode(os.urandom(16)).decode())


def test_token_hash_compare():
    token = crypto.new_token()
    assert crypto.same_hash(token, crypto.sha256_hex(token)) and not crypto.same_hash(token + "x", crypto.sha256_hex(token))
    assert crypto.verify_password("pw-123456789012", crypto.hash_password("pw-123456789012"))
    assert not crypto.verify_password("pw", None)


async def test_unifiedpush_rejects_bad_and_foreign_urls():
    import httpx

    from mfa_gate.services.push import PushError, UnifiedPushProvider
    provider = UnifiedPushProvider({"push.example.org"})
    async with httpx.AsyncClient() as http:
        for url in ("https://push.example.org:abc/x", "http://push.example.org/x", "https://internal.example.org/x", "https://push.example.org/\x00"):
            with pytest.raises(PushError) as err:
                await provider.send(http, url, "r", "d")
            assert err.value.invalid_token


def test_env_example_is_valid_shell():
    """deploy/.env.example читают и docker compose, и bash (install.sh, mfagatectl): значения с пробелами — только в кавычках."""
    from pathlib import Path
    env = Path(__file__).resolve().parents[2] / "deploy" / ".env.example"
    res = subprocess.run(["bash", "-c", f'set -euo pipefail; set -a; . "{env}"; echo "$MFA_GATE_SERVER_NAME"'], capture_output=True, text=True)
    assert res.returncode == 0 and res.stderr == "", res.stderr
    assert res.stdout.strip() == "MFA Gate"


def test_default_gateway_from_proc_route():
    from mfa_gate.api.deps import default_gateway
    table = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
             "eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
             "eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n")
    assert default_gateway(table) == "172.18.0.1"
    assert default_gateway(table.splitlines()[0]) is None


def test_compose_database_url_matches_postgres_service():
    """Строка подключения приложения и учётная запись сервиса postgres в compose.yml должны совпадать."""
    import re
    from pathlib import Path
    compose = (Path(__file__).resolve().parents[2] / "deploy" / "compose.yml").read_text()
    user, db = re.search(r"postgresql\+asyncpg://([^:]+):\$\{POSTGRES_PASSWORD:\?\}@postgres:5432/(\w+)", compose).groups()
    assert f"POSTGRES_USER: {user}" in compose and f"POSTGRES_DB: {db}" in compose


def test_publication_map_and_proxy_snippets():
    from mfa_gate.config import Settings
    from mfa_gate.services import publication

    cfg = Settings(public_url="https://mfa.example.org", device_url="https://auth.example.org", published_http="0.0.0.0:8080",
                   published_radius="0.0.0.0:1812", push_timeout=45)
    d = publication.build(cfg, [("gw", "192.0.2.10", "gateway")], [("AD", ["dc1.example.org"], 636, "ldaps")], ["fcm"])
    by = {c["id"]: c for c in d["components"]}
    assert by["device"]["address"] == "https://auth.example.org/api/device/v1/" and by["admin"]["address"].endswith("/admin/")
    assert "gw (192.0.2.10)" in by["radius"]["access"] and by["push"]["address"].startswith("fcm.googleapis.com:443")
    assert d["gateway_timeout"] == 60 and any("шлюз" in w for w in d["warnings"])
    # внешний сервер прокси отдаёт только Device API, upstream — loopback вместо 0.0.0.0
    assert "server_name auth.example.org" in d["nginx"] and "location / { return 404; }" in d["nginx"] and "127.0.0.1:8080" in d["nginx"]
    assert "handle /api/device/*" in d["caddy"] and "remote_ip private_ranges" in d["caddy"] and "deny all;" in d["nginx"]
    same = publication.build(Settings(public_url="http://192.0.2.5:8080"), [], [], [])
    assert "auth.example.org" not in same["nginx"] and any("MFA_GATE_DEVICE_URL" in w for w in same["warnings"])


def test_internal_port_hides_portal_from_phone_port(monkeypatch):
    import asyncio

    import httpx
    from mfa_gate.api import app as api
    from mfa_gate.config import Settings
    from mfa_gate.services import publication

    cfg = Settings(public_url="http://192.0.2.5:8443", device_url="http://192.0.2.5:8080", published_http="0.0.0.0:8080", published_internal="0.0.0.0:8443")

    def codes(cfg, port, headers=None):
        monkeypatch.setattr(api, "settings", lambda: cfg)
        app = api.create_app()

        async def run():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url=f"http://api:{port}", headers=headers) as c:
                return [(await c.get(p)).status_code for p in ("/", "/admin/", "/api/v1/auth/me/x", "/assets/css/app.css", "/health/live", "/api/device/v1/none")]
        return asyncio.run(run())

    assert codes(cfg, 8081)[:2] == [200, 200] and codes(cfg, 8081)[3:5] == [200, 200]
    for headers in ({}, {"Host": "192.0.2.5:8443"}, {"Host": "api:8081", "X-Forwarded-Port": "8081"}):   # заголовки не открывают кабинет
        assert codes(cfg, 8080, headers) == [404, 404, 404, 404, 200, 404]
    assert codes(Settings(public_url="http://192.0.2.5:8080"), 8080)[:2] == [200, 200]   # выключен — как раньше
    by = {c["id"]: c["upstream"] for c in publication.build(cfg, [], [], [])["components"]}
    assert by["portal"] == by["admin"] == by["api"] == "127.0.0.1:8443" and by["device"] == "127.0.0.1:8080"


def test_portal_enroll_networks_and_backup_codes():
    from mfa_gate.api import deps, portal

    assert deps.in_networks("10.1.2.3", "10.0.0.0/8,192.168.0.0/16")
    assert not deps.in_networks("203.0.113.9", "10.0.0.0/8")
    assert deps.in_networks("203.0.113.9", "")          # пусто — без ограничения
    assert not deps.in_networks("not-an-ip", "10.0.0.0/8")
    codes = portal.new_backup_codes()
    assert len(set(codes)) == 10 and all(len(c) == 11 and c[5] == "-" for c in codes)
    assert portal._norm_code(" ABCDE-fghjk ") == "abcdefghjk"
    key, other = "A" * 43 + "=", "B" * 43 + "="
    h = totp.hash_backup(key, "u1", "abcdefghjk")
    assert len(h) == 64 and h != totp.hash_backup(other, "u1", "abcdefghjk") != totp.hash_backup(key, "u2", "abcdefghjk")


def test_settings_device_url_defaults_to_public():
    from mfa_gate.config import Settings

    assert Settings(public_url="http://192.0.2.5:8080/").device_url == "http://192.0.2.5:8080"
    assert Settings(public_url="http://a", device_url="https://auth.example.org/").device_url == "https://auth.example.org"


async def test_trusted_identity_refreshes_from_directory(monkeypatch):
    """Пароль проверил шлюз: свежие данные из каталога; исключённый из каталога не проходит по старой записи; недоступный — по сохранённой."""
    from types import SimpleNamespace

    from mfa_gate.models import User
    from mfa_gate.services import authflow
    from mfa_gate.services import ldap as ldap_service

    d1 = SimpleNamespace(id=uuid.uuid4(), name="corp")
    stored = User(login="ivanov", source="ldap", directory_id=d1.id, groups=[])
    session = SimpleNamespace(scalars=None)

    async def scalars(_q):
        return SimpleNamespace(all=lambda: [d1])
    session.scalars = scalars

    async def commit():
        return None
    session.commit = commit

    async def provision(_s, _d, found):
        return User(login=found.login, source="ldap", directory_id=d1.id, groups=[])
    monkeypatch.setattr(authflow, "_provision", provision)

    def run(user, result):
        async def find_user(_s, _login):
            return user

        async def lookup(_d, _login, check=False):
            assert check
            if isinstance(result, Exception):
                raise result
            return result
        monkeypatch.setattr(authflow, "find_user", find_user)
        monkeypatch.setattr(ldap_service, "lookup", lookup)
        return authflow.trusted_identity(session, "ivanov")

    fresh = SimpleNamespace(login="ivanov")
    user, reason = await run(None, fresh)                                     # новый сотрудник заводится сам
    assert reason is None and user.login == "ivanov"
    assert (await run(stored, None))[1] == "directory_denied"                 # свой каталог: записи больше нет
    assert (await run(stored, ldap_service.LdapError("not_allowed_group")))[1] == "directory_denied"
    assert (await run(stored, ldap_service.LdapError("unavailable"))) == (stored, "directory_unavailable")   # не по устаревшей записи
    assert (await run(stored, ldap_service.LdapError("config_error"))) == (stored, None)   # без сервисной записи — по сохранённой
    assert (await run(None, None)) == (None, "unknown_user")
    assert (await run(None, ldap_service.LdapError("unavailable"))) == (None, "directory_unavailable")
    local = User(login="ivanov", source="local", groups=[])
    assert (await run(local, AssertionError("каталог не спрашивается"))) == (local, None)


async def test_provision_conflict_and_rename():
    """Чужая запись с тем же логином не достаётся доменному пользователю; переименованный в AD сохраняет запись и получает новый логин."""
    from types import SimpleNamespace

    from mfa_gate.models import User
    from mfa_gate.services import authflow

    corp = SimpleNamespace(id=uuid.uuid4(), name="corp")
    changed_at = datetime(2026, 12, 1, tzinfo=UTC)

    async def provision(login, *answers):
        events, queue = [], list(answers)

        async def scalar(_q):
            return queue.pop(0)

        async def flush():
            return None
        session = SimpleNamespace(scalar=scalar, flush=flush, add=events.append)
        found = SimpleNamespace(login=login, external_id="guid-1", display_name="", email=None, phone=None, groups=[], password_changed_at=changed_at,
                                radius=[], radius_skipped=[])
        return await authflow._provision(session, corp, found), [(e.event, e.result) for e in events if hasattr(e, "event")]

    def user(**kw):
        return User(**{"login": "ivanov", "source": "ldap", "directory_id": corp.id, "external_id": "guid-1", "groups": [], **kw})

    for foreign in (user(source="local", directory_id=None, external_id=None, admin_role="superadmin"), user(external_id="guid-2"),
                    user(directory_id=uuid.uuid4())):
        assert await provision("Ivanov", None, foreign) == (None, [("auth.identity_conflict", "fail")])
    same = user()
    assert await provision("Ivanov", same) == (same, []) and same.remember_from == changed_at, "сменённый в домене пароль прерывает «не спрашивать повторно»"
    same.remember_from = changed_at + timedelta(days=1)
    await provision("Ivanov", same)
    assert same.remember_from == changed_at + timedelta(days=1), "более поздний отзыв фактора остаётся в силе"
    assert await provision("Petrov", same, None) == (same, [("user.renamed", "ok")]) and same.login == "petrov"
    assert await provision("Sidorov", same, uuid.uuid4()) == (same, [("user.renamed", "fail")]) and same.login == "petrov"


async def test_wrong_password_under_alias_counts_for_the_same_user(monkeypatch):
    """Вход под UPN, не совпадающим с логином: ошибка пароля идёт в счётчик той же записи."""
    from types import SimpleNamespace

    from mfa_gate.models import User
    from mfa_gate.services import authflow
    from mfa_gate.services import ldap as ldap_service

    corp, owner, counted = SimpleNamespace(id=uuid.uuid4(), name="corp"), User(login="ivanov", source="ldap"), []

    async def nothing(*_a, **_k):
        return None

    async def scalars(_q):
        return SimpleNamespace(all=lambda: [corp])

    async def scalar(_q):
        return owner

    async def authenticate(*_a):
        exc = ldap_service.LdapError("invalid_credentials")
        exc.external_id = "guid-1"
        raise exc

    async def failure(_s, user):
        counted.append(user)
    monkeypatch.setattr(authflow, "find_user", nothing)
    monkeypatch.setattr(authflow, "_record_failure", failure)
    monkeypatch.setattr(ldap_service, "authenticate", authenticate)
    session = SimpleNamespace(scalars=scalars, scalar=scalar, commit=nothing)
    assert await authflow.primary(session, "ivan.ivanov@example.org", "x") == (owner, "ldap_password") and counted == [owner]


def test_group_dn_is_compared_the_same_way_everywhere():
    from mfa_gate.services.ldap import group_allowed
    directory, spaced = ["CN=Blocked,OU=Groups,DC=example,DC=org"], "cn=blocked, ou=Groups, dc=example, dc=org"
    assert group_allowed(directory, [spaced])
    groups = effective_groups([], directory, [Group(name="Запрет", directory_group=spaced)])
    assert "запрет" in groups and verdict([policy(groups=[spaced], action="deny")], R1, groups).action == "deny"


def test_portal_app_links_match_server_version():
    from mfa_gate.api import portal

    class NoRows:
        async def scalar(self, _stmt):
            return None

        async def get(self, *_a, **_kw):
            return None

    d = portal._app_links("9.8.7")
    assert [i["flavor"] for i in d["android"]] == ["gms", "foss"]
    assert d["android"][0]["url"].endswith("/download/v9.8.7/mfa-gate-authenticator-9.8.7-gms.apk") and "<svg" in d["android"][1]["qr_svg"]
    assert [i["flavor"] for i in asyncio.run(portal.app_download(NoRows()))["android"]] == ["foss"]   # FCM в тестах не настроен


def test_untrusted_proxy_address_is_not_taken_for_company_network(monkeypatch):
    """Прокси не в MFA_GATE_TRUSTED_PROXIES: его внутренний адрес не должен открывать первичную настройку запросам из интернета."""
    import ipaddress

    from starlette.requests import Request

    from mfa_gate.api import deps

    def req(peer: str, **headers) -> Request:
        return Request({"type": "http", "method": "GET", "path": "/", "scheme": "http", "query_string": b"", "client": (peer, 1),
                        "headers": [(k.replace("_", "-").encode(), v.encode()) for k, v in headers.items()]})

    monkeypatch.setattr(deps, "_trusted", lambda: [ipaddress.ip_network("192.0.2.1/32")])
    monkeypatch.setattr(deps, "untrusted_proxies", set())
    lan = "10.0.0.0/8"
    assert deps.in_networks(deps.network_ip(req("10.0.0.7")), lan)                                      # сотрудник напрямую
    assert not deps.in_networks(deps.network_ip(req("10.0.0.5", x_forwarded_for="203.0.113.9")), lan)   # прокси без доверия
    assert deps.untrusted_proxies == {"10.0.0.5"}                                                       # и он виден в диагностике
    assert not deps.in_networks(deps.network_ip(req("10.0.0.5", x_real_ip="203.0.113.9")), lan)
    assert not deps.in_networks(deps.network_ip(req("192.0.2.1", x_forwarded_for="203.0.113.9")), lan)  # доверенный: адрес клиента
    assert deps.in_networks(deps.network_ip(req("192.0.2.1", x_forwarded_for="10.0.0.7")), lan)
    assert deps.client_ip(req("192.0.2.1", x_forwarded_for="мусор".encode().hex())) == "192.0.2.1"
    assert deps.is_https(req("192.0.2.1", x_forwarded_proto="https")) and not deps.is_https(req("10.0.0.5", x_forwarded_proto="https"))


def test_radius_port_is_same_inside_and_outside_container():
    """Подтверждение push позже 30 с: conntrack уже забыл запрос, и ответ уходит с порта контейнера — он обязан совпасть с опубликованным."""
    compose = Path(__file__).resolve().parents[2] / "deploy" / "compose.yml"
    if not compose.exists():
        pytest.skip("нет каталога deploy рядом с тестами")
    assert "${MFA_GATE_RADIUS_PORT:?}:${MFA_GATE_RADIUS_PORT:?}/udp" in compose.read_text()


async def test_impossible_login_is_unknown_not_a_crash():
    from mfa_gate.services import authflow
    for login in ("ivan@", "\\", "a\\b\\c", "a\0b"):
        assert await authflow.find_user(None, login) is None


async def test_messenger_session_does_not_give_admin_a_stronger_factor():
    from types import SimpleNamespace as Row

    from fastapi import HTTPException

    from mfa_gate.api.portal import _need_strong
    for role, method in ((None, "telegram"), ("admin", "totp"), ("admin", "push"), ("admin", None)):
        await _need_strong(None, Row(method=method), Row(admin_role=role))
    await _need_strong(None, Row(method="sms"), Row(admin_role=None, mfa_enrolled_at=None))   # первый настоящий способ
    for kind in ("telegram", "max", "sms"):
        with pytest.raises(HTTPException):
            await _need_strong(None, Row(method=kind), Row(admin_role="auditor"))


def test_tls_help_tells_what_to_do():
    from mfa_gate.services.ldap import tls_help
    assert "корневой сертификат домена" in tls_help("[SSL: CERTIFICATE_VERIFY_FAILED] unable to get local issuer certificate")
    assert "другое имя" in tls_help("certificate verify failed: IP address mismatch, certificate is not valid for '192.0.2.1'")
    assert tls_help("wrong version number") == "wrong version number"


def test_hardware_token_vectors():
    """Контрольные значения RFC 6238: восемь цифр, SHA-1 и SHA-256."""
    sha1 = totp.normalize_secret("3132333435363738393031323334353637383930")
    assert sha1 == totp.normalize_secret("GEZD GNBV-GY3TQOJQGEZDGNBVGY3TQOJQ")
    assert totp.code_at(sha1, 59, digits=8) == "94287082"
    assert totp.code_at(totp.normalize_secret((b"1234567890" * 3 + b"12").hex()), 1111111109, digits=8, algorithm="sha256") == "68084774"
    assert totp.verify(sha1, totp.code_at(sha1, 600, period=60), at=655, period=60) == 10
    assert totp.verify(sha1, totp.code_at(sha1, 600, digits=8), at=600) is None, "код другой длины не подходит"
    for bad in ("", "short", "0189", "A" * 200):
        with pytest.raises(ValueError):
            totp.normalize_secret(bad)


@pytest.mark.parametrize("state,code", [("Authenticated", 0), ("Invalid", 1), ("Expired", 1), ("AuthenticatedEmptyUser", 1)])
def test_openvpn_script_token_states(state, code, tmp_path):
    """Смена ключей OpenVPN: вместо пароля приходит токен, и в MFA Gate он уходить не должен."""
    script = Path(__file__).resolve().parents[2] / "integrations" / "openvpn" / "mfa-gate-openvpn.sh"
    env = {"PATH": os.environ["PATH"], "session_state": state, "MFA_GATE_OPENVPN_CONF": str(tmp_path / "none")}
    assert subprocess.run(["bash", str(script), "creds"], env=env, timeout=10).returncode == code


def test_hotp_token_by_counter():
    """RFC 4226, приложение D. У нового токена счётчик неизвестен; дальше — только вперёд и не дальше 20 нажатий."""
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp.verify(secret, "755224", period=0) == 0 and totp.verify(secret, "520489", period=0) == 9
    assert totp.verify(secret, "287082", 0, period=0) == 1
    assert totp.verify(secret, "287082", 1, period=0) is None, "принятый код второй раз не проходит"
    far = totp._hotp(secret, 40)
    assert totp.verify(secret, far, 9, period=0) is None and totp.verify(secret, far, 20, period=0) == 40


def test_messenger_text_without_login():
    from mfa_gate.models import AuthRequest
    from mfa_gate.services import messenger

    req = AuthRequest(login="i.petrov", client_name="VPN", resource_name="VPN", source_ip="192.0.2.5")
    assert "i.petrov" in messenger.request_text(req)
    hidden = messenger.request_text(req, hide_login=True)
    assert "i.petrov" not in hidden and "192.0.2.5" in hidden and "Вход: VPN" in hidden


def test_eap_tunnel_needs_the_inner_name_from_the_server():
    from mfa_gate.radius.server import _eap_login

    peap, mschap = b"\x02\x01\x00\x06\x19\x00", b"\x02\x01\x00\x06\x1a\x03"
    assert _eap_login(peap, "victim", "anyone") == "victim" and _eap_login(peap, None, "anyone") is None
    assert _eap_login(b"\x02\x01\x00\x06\x15\x00", "", "anyone") is None, "TTLS"
    assert _eap_login(mschap, None, "i.petrov") == "i.petrov", "без туннеля имя проверено раньше"


def test_radius_clients_behind_one_address_differ_by_nas_identifier():
    import ipaddress
    from types import SimpleNamespace

    from mfa_gate.radius.server import RadiusProtocol

    def client(net, nas):
        return SimpleNamespace(network=ipaddress.ip_network(net), row=SimpleNamespace(nas_identifier=nas))

    office, branch, rest, wide = client("192.0.2.1/32", "office"), client("192.0.2.1/32", "branch"), client("192.0.2.1/32", None), client("192.0.2.0/24", "x")
    server = SimpleNamespace(clients=[office, branch, rest, wide])

    def pick(ip, nas):
        return RadiusProtocol._client_for(server, ip, nas)

    assert pick("192.0.2.1", "branch") is branch and pick("192.0.2.1", "office") is office
    assert pick("192.0.2.1", "other") is rest and pick("192.0.2.1", None) is rest
    assert pick("192.0.2.9", "branch") is wide and pick("198.51.100.1", "branch") is None
    server.clients = [office, branch]
    assert pick("192.0.2.1", "other") is office, "не совпал ни один — отброс с записью в лог делает _process"


async def test_reject_delay_pauses_only_the_reject():
    """reject_delay: отказ уходит после паузы; другой пакет клиента не ждёт её, повтор во время паузы не даёт второго отказа."""
    import asyncio
    import ipaddress
    import time
    import uuid
    from types import SimpleNamespace

    from mfa_gate.radius import packet as rp
    from mfa_gate.radius import server as srv

    secret = b"s" * 16
    row = SimpleNamespace(id=uuid.uuid4(), name="gw", nas_identifier=None, reject_delay=1, first_factor="mfa_gate")
    proto = srv.RadiusProtocol()
    sent: list[tuple[float, int]] = []
    proto.transport = SimpleNamespace(sendto=lambda data, addr: sent.append((time.monotonic(), data[0])))
    proto.clients = [srv.Client(ipaddress.ip_network("192.0.2.1/32"), row, secret, None)]
    proto.loaded_at = time.monotonic()   # список клиентов не перечитывать из БД

    async def process(pkt, client, addr):
        return rp.encode_response(rp.ACCESS_REJECT if pkt.identifier == 1 else rp.ACCESS_ACCEPT, pkt, secret, [])
    proto._process = process
    addr = ("192.0.2.1", 1812)
    reject = rp.encode_request(1, secret, [(rp.USER_NAME, b"a"), (rp.USER_PASSWORD, b"x")], authenticator=b"r" * 16)
    accept = rp.encode_request(2, secret, [(rp.USER_NAME, b"b"), (rp.USER_PASSWORD, b"x")], authenticator=b"a" * 16)

    t0 = time.monotonic()
    first = asyncio.create_task(proto._handle(reject, addr))
    await asyncio.sleep(0.05)
    await proto._handle(accept, addr)
    await proto._handle(reject, addr)   # повтор во время паузы
    await first
    assert [code for _, code in sent] == [rp.ACCESS_ACCEPT, rp.ACCESS_REJECT], "принятие ушло раньше отказа, повтор не дал второго ответа"
    assert sent[0][0] - t0 < 0.9, "другой пакет не должен ждать паузу"
    assert sent[1][0] - t0 >= 1.0, "отказ уходит после паузы"
