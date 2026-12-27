"""Логика без БД: политики, маскирование журнала, подпись устройства, шифрование с AAD."""
import asyncio
import base64
import os
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from mfa_gate.models import Group, Policy
from mfa_gate.security import crypto, totp
from mfa_gate.security.secretbox import SecretBox, SecretBoxError
from mfa_gate.services.audit import scrub
from mfa_gate.services.policy import effective_groups, evaluate

R1, R2 = uuid.uuid4(), uuid.uuid4()


def policy(**kw) -> Policy:
    base = {"id": uuid.uuid4(), "name": "p", "priority": 100, "enabled": True, "resource_ids": [], "groups": [], "exclude_groups": [],
            "action": "mfa", "methods": ["push", "totp"], "on_unavailable": "deny"}
    return Policy(**{**base, **kw})


def test_no_policy_means_mfa_required():
    d = evaluate([], R1, {"staff"})
    assert d.action == "mfa" and d.methods == ["push", "telegram", "max", "totp", "webauthn"] and d.on_unavailable == "deny"


def test_first_match_by_priority_and_scope():
    deny_r2 = policy(priority=1, resource_ids=[str(R2)], action="deny")
    allow_admins = policy(priority=5, groups=["Admins"], action="allow")
    totp_all = policy(priority=10, methods=["totp"])
    rules = [totp_all, allow_admins, deny_r2]
    assert evaluate(rules, R2, set()).action == "deny"
    assert evaluate(rules, R1, {"admins"}).action == "allow"          # группы без учёта регистра
    assert evaluate(rules, R1, {"staff"}).methods == ["totp"]
    assert evaluate([policy(enabled=False, action="deny")], R1, set()).action == "mfa"


def test_exclude_groups_and_unknown_methods():
    rule = policy(groups=["vpn"], exclude_groups=["contractors"], action="allow")
    assert evaluate([rule], R1, {"vpn"}).action == "allow"
    assert evaluate([rule], R1, {"vpn", "contractors"}).action == "mfa"
    assert evaluate([policy(methods=["sms"])], R1, set()).methods == ["push", "telegram", "max", "totp", "webauthn"]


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
    import subprocess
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
    user, db = re.search(r"postgresql\+asyncpg://([^:]+):\$\{POSTGRES_PASSWORD:\?\}@postgres:5432/(\S+)", compose).groups()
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

    async def provision(login, *answers):
        events, queue = [], list(answers)

        async def scalar(_q):
            return queue.pop(0)

        async def flush():
            return None
        session = SimpleNamespace(scalar=scalar, flush=flush, add=events.append)
        found = SimpleNamespace(login=login, external_id="guid-1", display_name="", email=None, phone=None, groups=[])
        return await authflow._provision(session, corp, found), [(e.event, e.result) for e in events if hasattr(e, "event")]

    def user(**kw):
        return User(**{"login": "ivanov", "source": "ldap", "directory_id": corp.id, "external_id": "guid-1", "groups": [], **kw})

    for foreign in (user(source="local", directory_id=None, external_id=None, admin_role="superadmin"), user(external_id="guid-2"),
                    user(directory_id=uuid.uuid4())):
        assert await provision("Ivanov", None, foreign) == (None, [("auth.identity_conflict", "fail")])
    same = user()
    assert await provision("Ivanov", same) == (same, [])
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
    assert "запрет" in groups and evaluate([policy(groups=[spaced], action="deny")], R1, groups).action == "deny"


def test_portal_app_links_match_server_version():
    from mfa_gate.api import portal
    d = portal._app_links("9.8.7")
    assert [i["flavor"] for i in d["android"]] == ["gms", "foss"]
    assert d["android"][0]["url"].endswith("/download/v9.8.7/mfa-gate-authenticator-9.8.7-gms.apk") and "<svg" in d["android"][1]["qr_svg"]
    assert [i["flavor"] for i in asyncio.run(portal.app_download())["android"]] == ["foss"]   # FCM в тестах не настроен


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


def test_messenger_session_does_not_give_admin_a_stronger_factor():
    from types import SimpleNamespace as Row

    from fastapi import HTTPException

    from mfa_gate.api.portal import _need_strong
    for role, method in ((None, "telegram"), ("admin", "totp"), ("admin", "push"), ("admin", None)):
        _need_strong(Row(method=method), Row(admin_role=role))
    for kind in ("telegram", "max"):
        with pytest.raises(HTTPException):
            _need_strong(Row(method=kind), Row(admin_role="auditor"))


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
