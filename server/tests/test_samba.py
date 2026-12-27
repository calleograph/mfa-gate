"""Пароль и состав групп на настоящем контроллере Active Directory (Samba): tests/ldap_fixture/samba.sh.

Сценарии идут по порядку и меняют каталог: у каждого своя запись."""
from __future__ import annotations

import os

import pytest

from mfa_gate.models import LdapDirectory
from mfa_gate.services import ldap as L
from test_ldap import make_dir as _make_dir, master_key  # noqa: F401 — фикстура

PORT = os.environ.get("MFA_GATE_TEST_AD_LDAPS")
pytestmark = [pytest.mark.samba, pytest.mark.skipif(not PORT, reason="нет MFA_GATE_TEST_AD_LDAPS: запустите tests/ldap_fixture/samba.sh")]
SVC_PW, PW = os.environ.get("MFA_GATE_TEST_AD_BIND_PASSWORD", ""), os.environ.get("MFA_GATE_TEST_AD_USER_PASSWORD", "")
NEW = "Другой-пароль-2026"


def make_dir(**kw) -> LdapDirectory:
    base = {"kind": "ad", "hosts": [os.environ["MFA_GATE_TEST_AD_HOST"]], "port": int(PORT), "encryption": "ldaps", "verify_tls": False,
            "bind_dn": "svc-mfa@example.org", "base_dn": "DC=example,DC=org", "user_filter": "(&(objectClass=user)(objectCategory=person))",
            "login_attribute": "sAMAccountName", "id_attribute": "objectGUID", "timeout": 10}
    return _make_dir(bind_password=SVC_PW, **{**base, **kw})


async def ident(login: str) -> str:
    return (await L.lookup(make_dir(), login)).external_id


async def refused(call) -> L.LdapError:
    with pytest.raises(L.LdapError) as e:
        await call
    assert PW not in str(e.value) and NEW not in str(e.value) and SVC_PW not in str(e.value)
    return e.value


async def test_change_own_password():
    who = await ident("alice")
    assert (await refused(L.change_password(make_dir(), "alice", who, "Wrong-" + PW, NEW))).code == "invalid_credentials"
    for bad, word in (("Aa1", "короткий"), ("простойпароль", "простой")):
        exc = await refused(L.change_password(make_dir(), "alice", who, PW, bad))
        assert exc.code == "password_rejected" and word in exc.detail
    await L.change_password(make_dir(), "alice", who, PW, NEW)
    assert (await L.authenticate(make_dir(), "alice", NEW)).external_id == who
    exc = await refused(L.change_password(make_dir(), "alice", who, NEW, PW))
    assert exc.code == "password_rejected" and "раньше" in exc.detail
    # без сервисной записи — тоже от имени самого сотрудника
    await L.change_password(make_dir(bind_dn=""), "alice", who, NEW, NEW + "-второй")
    assert (await L.authenticate(make_dir(), "alice", NEW + "-второй")).login == "alice"


async def test_must_change_password_at_first_logon():
    """Запись «сменить при первом входе»: неверный пароль ничего не раскрывает, верный — называет сотрудника; смена без прав сброса."""
    who = await ident("dave")
    assert (await refused(L.authenticate(make_dir(), "dave", "Wrong-" + PW))).code == "invalid_credentials"
    exc = await refused(L.authenticate(make_dir(), "dave", PW))
    assert exc.code == "must_change_password" and exc.user.external_id == who and "vpn-users" in exc.user.groups
    assert (await refused(L.authenticate(make_dir(allowed_groups=["office"]), "dave", PW))).code == "not_allowed_group"
    reader = make_dir(bind_dn="svc-read@example.org")
    assert (await refused(L.change_password(reader, "dave", who, "Wrong-" + PW, NEW))).code == "invalid_credentials"
    await L.change_password(reader, "dave", who, PW, NEW)
    assert (await L.authenticate(make_dir(), "dave", NEW)).login == "dave"


async def test_reset_and_unlock():
    who = await ident("bob")
    for _ in range(4):
        await refused(L.authenticate(make_dir(), "bob", "Wrong-" + PW))
    assert (await refused(L.authenticate(make_dir(), "bob", PW))).code == "account_locked"
    assert (await refused(L.reset_password(make_dir(bind_dn="svc-read@example.org"), "bob", who, NEW))).code == "change_denied"
    assert "короткий" in (await refused(L.reset_password(make_dir(), "bob", who, "Aa1"))).detail
    assert await L.reset_password(make_dir(), "bob", who, NEW) is True
    assert (await L.authenticate(make_dir(), "bob", NEW)).login == "bob"


async def test_reset_is_refused_for_protected_disabled_and_other_person():
    assert (await refused(L.reset_password(make_dir(), "carol", await ident("carol"), NEW))).code == "protected"
    assert (await refused(L.password_rules(make_dir(), "carol", await ident("carol"), reset=True))).code == "protected"
    assert (await refused(L.reset_password(make_dir(), "administrator", await ident("administrator"), NEW))).code == "protected"
    assert (await refused(L.reset_password(make_dir(), "erin", await ident("erin"), NEW))).code == "account_disabled"
    assert (await refused(L.reset_password(make_dir(), "frank", await ident("bob"), NEW))).code == "not_found"   # логин достался другому
    assert (await refused(L.reset_password(make_dir(allowed_groups=["vpn-users"]), "frank", await ident("frank"), NEW))).code == "not_allowed_group"
    assert (await L.authenticate(make_dir(), "frank", PW)).login == "frank"


async def test_unlock_keeps_password():
    who = await ident("frank")
    for _ in range(4):
        await refused(L.authenticate(make_dir(), "frank", "Wrong-" + PW))
    assert (await refused(L.authenticate(make_dir(), "frank", PW))).code == "account_locked"
    assert (await refused(L.unlock(make_dir(bind_dn="svc-read@example.org"), "frank", who))).code == "change_denied"
    await L.unlock(make_dir(), "frank", who)
    assert (await L.authenticate(make_dir(), "frank", PW)).login == "frank"
    assert (await refused(L.unlock(make_dir(), "carol", await ident("carol")))).code == "protected"


async def test_rules_and_starttls():
    who = await ident("frank")
    lines = await L.password_rules(make_dir(), "frank", who)
    assert any("7 символов" in x for x in lines) and any("последние 3" in x for x in lines) and any("трёх видов" in x for x in lines)
    assert not any("прежними" in x for x in await L.password_rules(make_dir(), "frank", who, reset=True))
    plain = {"port": int(os.environ["MFA_GATE_TEST_AD_LDAP"])}
    assert (await refused(L.change_password(make_dir(**plain, encryption="none"), "frank", who, PW, NEW))).code == "config_error"
    await L.change_password(make_dir(**plain, encryption="starttls"), "frank", who, PW, NEW)
    assert (await L.authenticate(make_dir(), "frank", NEW)).login == "frank"


async def test_members_nested_and_disabled(monkeypatch):
    found = {u.login: on for u, on in await L.members(make_dir(), ["vpn-users"])}
    assert found == {"alice": True, "carol": True, "dave": True, "erin": False}
    users = {u.login: u for u, _ in await L.members(make_dir(), ["CN=vpn-users,CN=Users,DC=example,DC=org", "office"])}
    assert set(users) == {"alice", "bob", "carol", "dave", "erin"} and {"engineers", "vpn-users"} <= set(users["alice"].groups)
    assert {u.login for u, _ in await L.members(make_dir(nested_groups=False), ["vpn-users"])} == {"dave", "erin"}
    exc = await refused(L.members(make_dir(), ["vpn-users", "нет-такой"]))
    assert exc.code == "config_error" and "нет-такой" in exc.detail
