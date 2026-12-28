"""Вход в кабинет через внешний SAML-поставщик: разбор и проверка ответа (без БД) и сквозной путь с базой (MFA_GATE_TEST_DB).

Ответы подписывает тестовый поставщик (своя пара ключей); проверка — signxml с закреплённым сертификатом.
"""
import base64
import os
import re
import uuid
import zlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import parse_qs, quote, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import httpx
from lxml import etree
from signxml import XMLSigner, methods
from sqlalchemy import select

from mfa_gate import db as db_mod
from mfa_gate.api import portal
from mfa_gate.api.app import create_app
from mfa_gate.config import settings
from mfa_gate.security.crypto import sha256_hex
from mfa_gate.services import authflow, saml_login, sso

SP = "https://gate.example.org"
ACS = SP + "/api/v1/portal/saml/acs"
IDP = "https://idp.example.org/metadata"
SSO_URL = "https://idp.example.org/sso"
SAML_NS = {"saml": sso.SAML, "samlp": sso.SAMLP, "ds": sso.DS}
EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"


def _pair(name="idp.example.org"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30)).sign(key, hashes.SHA256()))
    return key, cert


def _fresh() -> str:
    """ID утверждения, которого в базе ещё нет: база тестов общая между запусками."""
    return "_" + uuid.uuid4().hex


def _ts(delta: timedelta) -> str:
    return (datetime.now(UTC) + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture
def cfg(monkeypatch):
    """Настройки поставщика в тесте; сертификат поставщика — тот, которым подписывает тест."""
    key, cert = _pair()
    values = {"public_url": SP, "portal_saml_idp_entity_id": IDP, "portal_saml_idp_sso_url": SSO_URL,
              "portal_saml_idp_cert": base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode(), "portal_saml_login_attribute": ""}
    for name, value in values.items():
        monkeypatch.setattr(settings(), name, value)
    saml_login._idp_cert.cache_clear()
    return SimpleNamespace(key=key, cert=cert, values=values)


def _assertion(request_id="_req1", **over) -> str:
    f = {"issuer": IDP, "audience": SP, "recipient": ACS, "not_after": _ts(timedelta(minutes=5)), "not_before": _ts(timedelta(minutes=-2)),
         "login": "i.petrov", "in_response_to": request_id, "status": "urn:oasis:names:tc:SAML:2.0:status:Success", "destination": ACS,
         "aid": "_a1", "resp_issuer": IDP, "name_id_format": "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified", "attrs": ""}
    f |= over
    cond_not_before = f' NotBefore="{f["not_before"]}"' if f["not_before"] else ""
    reply = f' InResponseTo="{f["in_response_to"]}"' if f["in_response_to"] else ""
    return (f'<samlp:Response xmlns:samlp="{sso.SAMLP}" xmlns:saml="{sso.SAML}" ID="_resp1" Version="2.0" IssueInstant="{_ts(timedelta())}" '
            f'Destination="{f["destination"]}"{reply}>'
            f'<saml:Issuer>{f["resp_issuer"]}</saml:Issuer><samlp:Status><samlp:StatusCode Value="{f["status"]}"/></samlp:Status>'
            f'<saml:Assertion ID="{f["aid"]}" Version="2.0" IssueInstant="{_ts(timedelta())}"><saml:Issuer>{f["issuer"]}</saml:Issuer>'
            f'<saml:Subject><saml:NameID Format="{f["name_id_format"]}">{f["login"]}</saml:NameID>'
            f'<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData{reply} '
            f'NotOnOrAfter="{f["not_after"]}" Recipient="{f["recipient"]}"/></saml:SubjectConfirmation></saml:Subject>'
            f'<saml:Conditions{cond_not_before} NotOnOrAfter="{f["not_after"]}"><saml:AudienceRestriction><saml:Audience>{f["audience"]}</saml:Audience>'
            f'</saml:AudienceRestriction></saml:Conditions>{f["attrs"]}</saml:Assertion></samlp:Response>')


def _sign(xml: str, cfg, key=None, cert=None, algorithm="rsa-sha256") -> bytes:
    root = etree.fromstring(xml.encode())
    assertion = root.find(f"{{{sso.SAML}}}Assertion")
    signer = XMLSigner(method=methods.enveloped, signature_algorithm=algorithm, digest_algorithm="sha256", c14n_algorithm=EXC_C14N)
    key = key or cfg.key
    cert = cert or cfg.cert
    signed = signer.sign(assertion, key=key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
                         cert=[cert.public_bytes(serialization.Encoding.PEM)])
    root.replace(assertion, signed)   # подпись возвращает новый элемент
    return etree.tostring(root)


def _good(cfg, **over) -> bytes:
    return _sign(_assertion(**over), cfg)



def _check(raw: bytes):
    return saml_login.check(raw, datetime.now(UTC))


def test_valid_response_gives_login(cfg):
    login = _check(_good(cfg))
    assert login.login == "i.petrov" and login.in_response_to == "_req1"
    assert login.until > datetime.now(UTC)


def test_login_attribute_mode(cfg, monkeypatch):
    attr = ('<saml:AttributeStatement><saml:Attribute Name="sAMAccountName"><saml:AttributeValue>Petrov.I</saml:AttributeValue>'
            '</saml:Attribute></saml:AttributeStatement>')
    monkeypatch.setattr(settings(), "portal_saml_login_attribute", "sAMAccountName")
    assert _check(_good(cfg, attrs=attr)).login == "petrov.i"
    two = attr.replace("</saml:Attribute>", "<saml:AttributeValue>x</saml:AttributeValue></saml:Attribute>")
    with pytest.raises(sso.SsoError) as exc:
        _check(_good(cfg, attrs=two))
    assert str(exc.value) == "login"


@pytest.mark.parametrize("case, code", [
    ("tampered", "signature"),              # подпись не сходится: логин подменён после подписи
    ("unsigned", "signature"),              # утверждение без подписи
    ("other_key", "signature"),             # подписано ключом, которого мы не знаем
    ("sha1", "signature"),                  # алгоритм SHA-1 не принимается
    ("two_signatures", "signature"),        # вторая подпись могла бы сослаться на чужой элемент
    ("wrap_unsigned_first", "wrapped"),     # поддельное утверждение перед подписанным
    ("wrap_moved", "wrapped"),              # подписанное утверждение спрятано в чужом элементе
    ("duplicate_id", "wrapped"),            # второй элемент с ID утверждения
    ("encrypted", "wrapped"),               # зашифрованное утверждение не принимаем
    ("issuer", "issuer"),                   # Issuer утверждения — не наш поставщик
    ("audience", "audience"),               # утверждение выдано для другого сайта
    ("recipient", "recipient"),             # ответ адресован не на наш ACS
    ("no_in_response_to", "recipient"),     # непрошенный ответ (без связи с нашим запросом)
    ("other_request", "in_response_to"),    # ответ на другой запрос внутри ответа
    ("expired", "expired"),                 # срок утверждения вышел
    ("not_yet", "expired"),                 # утверждение ещё не начало действовать
    ("bad_time", "bad_time"),               # время без часового пояса
    ("destination", "response_fields"),     # адрес ответа не наш
    ("status", "status"),                   # поставщик ответил отказом
    ("missing_issuer_response", "response_fields"),
])
def test_attacks_are_refused(cfg, case, code):
    if case == "tampered":
        raw = _good(cfg).replace(b"i.petrov</saml:NameID>", b"admin</saml:NameID>")
    elif case == "unsigned":
        raw = etree.tostring(etree.fromstring(_assertion().encode()))
    elif case == "other_key":
        other_key, other_cert = _pair("evil.example.org")
        raw = _sign(_assertion(), cfg, key=other_key, cert=other_cert)
    elif case == "sha1":
        # SHA-1 библиотека не подписывает: подмена алгоритма в подписанном ответе тоже должна отказать
        raw = _good(cfg).replace(b"xmldsig-more#rsa-sha256", b"xmldsig#rsa-sha1")
    elif case == "two_signatures":
        root = etree.fromstring(_good(cfg))
        extra = etree.fromstring(etree.tostring(root.find(".//ds:Signature", SAML_NS)))
        root.find(f".//{{{sso.SAML}}}Subject").append(extra)
        raw = etree.tostring(root)
    elif case == "wrap_unsigned_first":
        evil = _assertion(login="admin", aid="_evil").encode()
        signed = _good(cfg)
        raw = signed.replace(b"<saml:Assertion", evil + b"<saml:Assertion", 1)
    elif case == "wrap_moved":
        root = etree.fromstring(_good(cfg))
        moved = root.find(f"{{{sso.SAML}}}Assertion")
        ext = etree.Element(f"{{{sso.SAMLP}}}Extensions")
        root.remove(moved)
        ext.append(moved)
        root.append(ext)
        root.append(etree.fromstring(_assertion(login="admin", aid="_evil").encode()))
        raw = etree.tostring(root)
    elif case == "duplicate_id":
        root = etree.fromstring(_good(cfg))
        dup = etree.SubElement(root, f"{{{sso.SAMLP}}}Extensions")
        dup.set("ID", "_a1")
        raw = etree.tostring(root)
    elif case == "encrypted":
        raw = _good(cfg).replace(b"<saml:Assertion", b"<saml:EncryptedAssertion").replace(b"</saml:Assertion>", b"</saml:EncryptedAssertion>")
    elif case == "issuer":
        raw = _good(cfg, issuer="https://evil.example.org")
    elif case == "audience":
        raw = _good(cfg, audience="https://other.example.org")
    elif case == "recipient":
        raw = _good(cfg, recipient="https://evil.example.org/acs")
    elif case == "no_in_response_to":
        raw = _good(cfg, in_response_to=None)
    elif case == "other_request":
        raw = _good(cfg).replace(b'InResponseTo="_req1">', b'InResponseTo="_req2">', 1)   # только ответ, утверждение — на наш запрос
    elif case == "expired":
        raw = _good(cfg, not_after=_ts(timedelta(minutes=-10)), not_before=_ts(timedelta(minutes=-20)))
    elif case == "not_yet":
        raw = _good(cfg, not_before=_ts(timedelta(minutes=10)), not_after=_ts(timedelta(minutes=20)))
    elif case == "bad_time":
        raw = _good(cfg, not_after=(datetime.now(UTC) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S"))
    elif case == "destination":
        raw = _good(cfg, destination="https://evil.example.org/acs")
    elif case == "status":
        raw = _good(cfg, status="urn:oasis:names:tc:SAML:2.0:status:Responder")
    elif case == "missing_issuer_response":
        raw = _good(cfg).replace(f"<saml:Issuer>{IDP}</saml:Issuer><samlp:Status>".encode(), b"<samlp:Status>", 1)
    with pytest.raises(sso.SsoError) as exc:
        _check(raw)
    assert str(exc.value) == code


def test_doctype_and_entities_are_refused(cfg):
    evil = (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>')
    with pytest.raises(sso.SsoError):
        _check(evil)
    raw = _good(cfg)
    with pytest.raises(sso.SsoError):
        _check(raw.replace(b"<samlp:Response", b'<!DOCTYPE samlp:Response [<!ENTITY e "x">]><samlp:Response', 1))


def test_size_and_garbage_are_refused(cfg):
    with pytest.raises(sso.SsoError) as exc:
        _check(b"x" * (saml_login.MAX_BYTES + 1))
    assert str(exc.value) == "too_large"
    with pytest.raises(sso.SsoError) as exc:
        _check(b"<not xml")
    assert str(exc.value) == "bad_xml"


def test_clock_skew_is_tolerated(cfg):
    raw = _good(cfg, not_after=_ts(timedelta(seconds=-60)))
    assert _check(raw).login == "i.petrov"   # в пределах SKEW


def test_authn_request_is_redirect_binding(cfg):
    url = saml_login.authn_request("_req1")
    parts = urlsplit(url)
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == SSO_URL
    raw = zlib.decompressobj(-15).decompress(base64.b64decode(parse_qs(parts.query)["SAMLRequest"][0]))
    assert b'ID="_req1"' in raw and f"AssertionConsumerServiceURL=\"{ACS}\"".encode() in raw and IDP.encode() not in raw


def test_disabled_without_cert(monkeypatch, cfg):
    assert saml_login.enabled()
    monkeypatch.setattr(settings(), "portal_saml_idp_cert", "")
    assert not saml_login.enabled()


class _Session:
    def __init__(self, directory=None):
        self.directory = directory

    async def get(self, _model, _id):
        return self.directory


def _user(**kw):
    base = {"login": "i.petrov", "admin_role": None, "must_change_password": False, "source": "local", "directory_id": None}
    return SimpleNamespace(**(base | kw))


@pytest.fixture
def no_lock(monkeypatch):
    async def ok(_session, _user):
        return None
    monkeypatch.setattr(authflow, "lock_user", ok)

    async def allowed(*_a):
        return False
    monkeypatch.setattr(portal, "_portal_denied", allowed)


@pytest.mark.asyncio
async def test_refusal_rules(no_lock, monkeypatch):
    s = _Session()
    assert await portal._saml_refusal(s, None, None) == "unknown_user"
    assert await portal._saml_refusal(s, _user(admin_role="superadmin"), None) == "admin"
    assert await portal._saml_refusal(s, _user(must_change_password=True), None) == "password_change_required"
    assert await portal._saml_refusal(s, _user(source="ldap", directory_id=None), None) == "directory_disabled"
    assert await portal._saml_refusal(_Session(SimpleNamespace(enabled=False)), _user(source="ldap", directory_id=1), None) == "directory_disabled"
    assert await portal._saml_refusal(_Session(SimpleNamespace(enabled=True)), _user(source="ldap", directory_id=1), None) is None
    assert await portal._saml_refusal(s, _user(), None) is None

    async def locked(_session, _user):
        return "locked"
    monkeypatch.setattr(authflow, "lock_user", locked)
    assert await portal._saml_refusal(s, _user(), None) == "locked"

    async def denied(*_a):
        return True
    monkeypatch.setattr(authflow, "lock_user", lambda *_a: _ok())
    monkeypatch.setattr(portal, "_portal_denied", denied)
    assert await portal._saml_refusal(s, _user(), None) == "policy_deny"


async def _ok():
    return None


# ------------------------------------------------------------------------------------------------- с базой данных
DB = os.environ.get("MFA_GATE_TEST_DB", "")
needs_db = pytest.mark.skipif(not DB, reason="MFA_GATE_TEST_DB не задан: нужна чистая база с миграциями (alembic upgrade head)")


@pytest.fixture
def db(monkeypatch, cfg):
    """Своя база на каждый тест: движок привязан к циклу событий теста."""
    monkeypatch.setattr(settings(), "database_url", DB)
    db_mod.engine.cache_clear()
    db_mod.sessionmaker.cache_clear()
    yield
    db_mod.engine.cache_clear()
    db_mod.sessionmaker.cache_clear()


async def _make_user(login, **fields):
    from mfa_gate.models import User
    async with db_mod.sessionmaker()() as s:
        s.add(User(**{"login": login, "display_name": "Петров Иван", "source": "local", "status": "active"} | fields))
        await s.commit()


def _request_id(location: str) -> str:
    query = parse_qs(urlsplit(location).query)["SAMLRequest"][0]
    return re.search(r'ID="([^"]+)"', zlib.decompressobj(-15).decompress(base64.b64decode(query)).decode()).group(1)


async def _post_response(client, raw: bytes):
    body = "SAMLResponse=" + quote(base64.b64encode(raw).decode(), safe="")
    return await client.post("/api/v1/portal/saml/acs", content=body, headers={"content-type": "application/x-www-form-urlencoded"}, follow_redirects=False)


async def _audit_reasons(login: str) -> list:
    from mfa_gate.models import AuditEvent
    async with db_mod.sessionmaker()() as s:
        return [e.details.get("reason") for e in (await s.scalars(select(AuditEvent).where(AuditEvent.event == "portal.saml_failed",
                                                                                         AuditEvent.actor == login))).all()]


@needs_db
@pytest.mark.asyncio
async def test_db_one_time_request_and_assertion(db, cfg):
    now, req = datetime.now(UTC), "_" + uuid.uuid4().hex
    async with db_mod.sessionmaker()() as s:
        await saml_login.remember(s, req, sha256_hex("browser-a"), now)
        await s.commit()
    async with db_mod.sessionmaker()() as s:
        assert not await saml_login.take_request(s, req, sha256_hex("browser-b"), now)   # чужой браузер
        assert await saml_login.take_request(s, req, sha256_hex("browser-a"), now)
        await s.commit()
    async with db_mod.sessionmaker()() as s:
        assert not await saml_login.take_request(s, req, sha256_hex("browser-a"), now)   # уже погашен
    login = _check(_good(cfg, aid=_fresh()))
    async with db_mod.sessionmaker()() as s:
        assert await saml_login.take_assertion(s, login, now)
        await s.commit()
    async with db_mod.sessionmaker()() as s:
        assert not await saml_login.take_assertion(s, login, now)   # повтор того же утверждения


@needs_db
@pytest.mark.asyncio
async def test_db_login_end_to_end(db, cfg):
    """Путь через кабинет: вход открывает сеанс только до второго фактора; повтор, чужой браузер, админ и неизвестный отказывают."""
    login = "i." + uuid.uuid4().hex[:8]
    await _make_user(login)
    await _make_user("admin." + login, admin_role="superadmin")
    await _make_user("off." + login, status="disabled")
    transport = httpx.ASGITransport(app=create_app())
    async with httpx.AsyncClient(transport=transport, base_url=SP) as c, httpx.AsyncClient(transport=transport, base_url=SP) as other:
        start = await c.get("/api/v1/portal/saml/login", follow_redirects=False)
        assert start.status_code == 303 and start.headers["location"].startswith(SSO_URL)
        request_id, browser = _request_id(start.headers["location"]), c.cookies.get("mfa_gate_saml")
        raw = _good(cfg, in_response_to=request_id, login=login, aid=_fresh())
        done = await _post_response(c, raw)
        assert done.headers["location"] == "/" and "mfa_gate_portal" in done.headers["set-cookie"]
        me = await c.get("/api/v1/portal/me")
        assert me.status_code == 200 and me.json()["stage"] != "ready"   # без второго фактора кабинет закрыт

        # тот же ответ снова, с тем же браузером и запросом (запрос восстановлен вручную): отказ по одноразовости утверждения
        async with db_mod.sessionmaker()() as s:
            await saml_login.remember(s, request_id, sha256_hex(browser), datetime.now(UTC))
            await s.commit()
        c.cookies.set("mfa_gate_saml", browser, domain="gate.example.org", path="/api/v1/portal/saml")   # та же cookie, что выдал сервер
        assert (await _post_response(c, raw)).headers["location"] == "/?saml=failed"
        # ответ в другом браузере (без cookie того, кто начал вход)
        start = await c.get("/api/v1/portal/saml/login", follow_redirects=False)
        bad = await _post_response(other, _good(cfg, in_response_to=_request_id(start.headers["location"]), login=login, aid=_fresh()))
        assert bad.headers["location"] == "/?saml=failed" and "mfa_gate_portal" not in bad.headers.get("set-cookie", "")
        # администратор панели, отключённый и неизвестный — не входят
        for name in ("admin." + login, "off." + login, "nobody." + login):
            start = await c.get("/api/v1/portal/saml/login", follow_redirects=False)
            res = await _post_response(c, _good(cfg, in_response_to=_request_id(start.headers["location"]), login=name, aid=_fresh()))
            assert res.headers["location"] == "/?saml=failed" and "mfa_gate_portal" not in res.headers.get("set-cookie", "")
    assert set(await _audit_reasons("admin." + login)) == {"admin"}
    assert set(await _audit_reasons("off." + login)) == {"user_disabled"}
    assert set(await _audit_reasons("nobody." + login)) == {"unknown_user"}
    assert sorted(await _audit_reasons(login)) == ["no_request", "replay"]   # повтор и ответ в чужом браузере


@needs_db
@pytest.mark.asyncio
async def test_db_refuses_without_https_and_when_off(db, cfg, monkeypatch):
    transport = httpx.ASGITransport(app=create_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://gate.example.org") as plain:
        assert (await plain.get("/api/v1/portal/saml/login", follow_redirects=False)).status_code == 409
    monkeypatch.setattr(settings(), "portal_saml_idp_cert", "")
    async with httpx.AsyncClient(transport=transport, base_url=SP) as c:
        assert (await c.get("/api/v1/portal/saml/login", follow_redirects=False)).status_code == 404
        assert (await _post_response(c, _good(cfg))).status_code == 404
