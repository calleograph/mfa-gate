"""Вход в кабинет по Kerberos: отказы и удачный путь без сети; настоящий билет — на контроллере Samba (метка samba, tests/ldap_fixture/samba.sh)."""
from __future__ import annotations

import base64
import os
import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from starlette.requests import Request
from starlette.responses import Response

from mfa_gate.api import portal
from mfa_gate.models import LdapDirectory, User
from mfa_gate.services import authflow, kerberos
from mfa_gate.services import ldap as ldap_service

REALM = "EXAMPLE.ORG"


def request(auth: str | None = "Negotiate " + base64.b64encode(b"ticket").decode(), site: str | None = None) -> Request:
    headers = []
    if auth is not None:
        headers.append((b"authorization", auth.encode()))
    if site is not None:
        headers.append((b"sec-fetch-site", site.encode()))
    return Request({"type": "http", "method": "GET", "path": "/api/v1/portal/kerberos", "headers": headers, "query_string": b"",
                    "client": ("192.0.2.7", 40000), "server": ("example.org", 443), "scheme": "https"})


class FakeSession:
    def __init__(self, directories):
        self.directories = directories

    async def scalars(self, _query):
        return SimpleNamespace(all=lambda: self.directories)

    async def commit(self):
        return None

    async def flush(self):
        return None


@pytest.fixture
def world(monkeypatch):
    """Один домен с keytab; accept, поиск сотрудника и остальное подменяются по сценарию теста."""
    directory = LdapDirectory(id=uuid.uuid4(), name="corp", kerberos=True, kerberos_realm=REALM, kerberos_keytab_enc="sealed")
    state = {"principal": f"alice@{REALM}", "out": b"", "fail": False, "identity": (User(login="alice", source="ldap"), None), "denied": False}

    def accept(keytab, token):
        assert keytab == b"KEYTAB" and token == b"ticket"
        if state["fail"]:
            raise kerberos.KerberosError("replay")
        return state["principal"], state["out"]

    async def identity(_session, _directory, login):
        state["login"] = login
        return state["identity"]

    async def denied(_session, _user, _request):
        return state["denied"]

    async def fake_state(_session, row, user, _request):
        return {"login": user.login, "stage": "mfa", "mfa_passed": row.mfa_passed}

    audits = []
    monkeypatch.setattr(portal, "box", lambda: SimpleNamespace(decrypt=lambda token, aad: base64.b64encode(b"KEYTAB").decode()))
    monkeypatch.setattr(kerberos, "accept", accept)
    monkeypatch.setattr(authflow, "kerberos_identity", identity)
    monkeypatch.setattr(portal, "_portal_denied", denied)
    monkeypatch.setattr(portal, "_state", fake_state)
    monkeypatch.setattr(portal, "check_address_rate", lambda *_a: _noop())
    monkeypatch.setattr(portal, "audit", lambda _s, event, **kw: audits.append((event, kw)))
    monkeypatch.setattr(portal, "_open", lambda _req, _resp, _s, user, kind, ip: SimpleNamespace(mfa_passed=False, user=user, kind=kind))
    return SimpleNamespace(directory=directory, state=state, audits=audits)


async def _noop():
    return None


async def call(world, *, directories=None, **kw):
    session = FakeSession([world.directory] if directories is None else directories)
    response = Response()
    result = await portal.kerberos_login(request(**kw), response, session)
    return result, response


async def refused(world, code: int = 401, **kw) -> HTTPException:
    with pytest.raises(HTTPException) as exc:
        await call(world, **kw)
    assert exc.value.status_code == code
    return exc.value


async def test_off_when_no_directory_has_kerberos(world):
    assert (await refused(world, 404, directories=[])).detail["code"] == "kerberos_off"


async def test_challenge_without_ticket(world):
    exc = await refused(world, auth=None)
    assert exc.headers == {"WWW-Authenticate": "Negotiate"}


async def test_cross_site_is_refused(world):
    assert (await refused(world, 403, site="cross-site")).detail["code"] == "cross_site"


async def test_forged_or_replayed_ticket_is_refused(world):
    world.state["fail"] = True
    exc = await refused(world)
    assert exc.status_code == 401 and world.state.get("login") is None, "без принятого билета сотрудника не ищем"


async def test_other_realm_is_refused(world):
    """Билет из чужой области отклоняется, даже если ключ служебного keytab подошёл."""
    world.state["principal"] = "alice@OTHER.EXAMPLE.ORG"
    await refused(world)
    assert "login" not in world.state


async def test_service_principal_is_refused(world):
    world.state["principal"] = f"HTTP/app.example.org@{REALM}"
    await refused(world)
    assert "login" not in world.state


async def test_employee_outside_directory_is_refused(world):
    world.state["identity"] = (None, "unknown_user")
    assert (await refused(world)).detail["code"] == "kerberos_failed"
    assert world.audits[-1][0] == "portal.login" and world.audits[-1][1]["method"] == "kerberos" and world.audits[-1][1]["result"] == "fail"


async def test_locked_or_policy_denied_is_refused(world):
    world.state["identity"] = (User(login="alice", source="ldap"), "locked")
    await refused(world)
    world.state["identity"] = (User(login="alice", source="ldap"), None)
    world.state["denied"] = True
    await refused(world)


async def test_success_leaves_second_factor_to_do(world):
    """Билет заменяет только пароль: после входа сессия ждёт второй фактор, но уже выдана."""
    world.state["out"] = b"server-token"
    result, response = await call(world)
    assert result == {"login": "alice", "stage": "mfa", "mfa_passed": False}
    assert world.state["login"] == "alice"
    assert response.headers["WWW-Authenticate"] == "Negotiate " + base64.b64encode(b"server-token").decode()


def test_keytab_that_does_not_fit_is_not_saved():
    pytest.importorskip("gssapi")
    with pytest.raises(kerberos.KerberosError):
        kerberos.check_keytab(b"not a keytab at all")


async def test_identity_checks_directory_and_fails_closed(monkeypatch):
    """Поиск по каталогу домена: отсутствующий сотрудник, недоступный каталог и отключённый — отказ, остальное — по записи каталога."""
    directory = SimpleNamespace(id=uuid.uuid4(), name="corp")
    session = SimpleNamespace(commit=_noop)
    created = User(login="alice", source="ldap", groups=[])

    async def provision(_s, _d, found):
        return created if found else None

    async def lock(_s, user):
        return "user_disabled" if user.login == "off" else None

    monkeypatch.setattr(authflow, "_provision", provision)
    monkeypatch.setattr(authflow, "lock_user", lock)

    def run(result):
        async def lookup(_d, _login, check=False):
            assert check, "как при входе: отключённый и не из своих групп — отказ"
            if isinstance(result, Exception):
                raise result
            return result
        monkeypatch.setattr(ldap_service, "lookup", lookup)
        return authflow.kerberos_identity(session, directory, "alice")

    assert await run(SimpleNamespace(login="alice")) == (created, None)
    assert await run(None) == (None, "unknown_user")
    assert await run(ldap_service.LdapError("not_found")) == (None, "unknown_user")
    assert await run(ldap_service.LdapError("config_error")) == (None, "directory_unavailable")
    assert await run(ldap_service.LdapError("unavailable")) == (None, "directory_unavailable")
    assert await run(ldap_service.LdapError("not_allowed_group")) == (None, "directory_denied")


# --------------------------------------------------------------------------- настоящий билет (Samba)
KEYTAB = os.environ.get("MFA_GATE_TEST_AD_KEYTAB")
KDC = os.environ.get("MFA_GATE_TEST_AD_KDC")
samba = pytest.mark.samba
needs_dc = pytest.mark.skipif(not (KEYTAB and KDC), reason="нет MFA_GATE_TEST_AD_KEYTAB: запустите tests/ldap_fixture/samba.sh")


@samba
@needs_dc
def test_real_ticket_from_samba_kdc(tmp_path, monkeypatch):
    """Настоящий билет kim из KDC контроллера: принципал по realm, повтор и чужой keytab — отказ."""
    from gssapi import Name, NameType, Credentials, MechType, SecurityContext
    from gssapi.raw import ext_password

    conf = tmp_path / "krb5.conf"
    conf.write_text(f"[libdefaults]\ndefault_realm = {REALM}\ndns_lookup_kdc = false\ndns_canonicalize_hostname = false\nrdns = false\n"
                    f"udp_preference_limit = 1\n[realms]\n{REALM} = {{\n  kdc = 127.0.0.1:{KDC}\n}}\n")
    monkeypatch.setenv("KRB5_CONFIG", str(conf))
    password = os.environ["MFA_GATE_TEST_AD_USER_PASSWORD"]
    client = ext_password.acquire_cred_with_password(Name(f"kim@{REALM}", NameType.user), password.encode(), usage="initiate")[0]
    ctx = SecurityContext(name=Name("HTTP@app.example.org", NameType.hostbased_service), creds=Credentials(base=client), usage="initiate",
                          mech=MechType.kerberos)
    ticket = ctx.step()
    with open(KEYTAB, "rb") as f:
        keytab = f.read()
    principal, _out = kerberos.accept(keytab, ticket)
    assert principal == f"kim@{REALM}"
    with pytest.raises(kerberos.KerberosError):
        kerberos.accept(keytab, ticket)   # повтор того же билета
    with pytest.raises(kerberos.KerberosError):
        kerberos.accept(b"\x05\x02\x00\x00\x00", ticket)
