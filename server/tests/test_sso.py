"""Единый вход без БД: подпись SAML проверяет независимая библиотека, разбор запросов сайта и подпись токенов."""
import base64
import time
import types
import uuid
import zlib

import pytest
from lxml import etree
from signxml import XMLVerifier

from mfa_gate.models import SsoApp, User
from mfa_gate.security.secretbox import SecretBox
from mfa_gate.services import sso

NS = {"saml": sso.SAML, "samlp": sso.SAMLP}


@pytest.fixture(autouse=True)
def _box(monkeypatch):
    box = SecretBox(base64.b64encode(bytes(32)).decode())
    monkeypatch.setattr(sso, "box", lambda: box)


@pytest.fixture
def signer(_box):
    row = sso._new_key()
    return sso._signer(row["key_enc"], row["cert"])


def app(**kw) -> SsoApp:
    return SsoApp(**{"resource_id": uuid.uuid4(), "protocol": "saml", "client_id": "https://site.example.org/?a=1&b=<2>", "name_id": "login",
                     "redirect_uris": ["https://site.example.org/acs?x=1&y=2"], **kw})


def user(**kw) -> User:
    return User(**{"id": uuid.uuid4(), "login": "i.petrov", "display_name": 'Иван "Ваня" <Петров> & Ко\r\n\x07', "email": "i.petrov@example.org", **kw})


def response(signer, site, person, groups=("Бухгалтерия & склад",), request_id="_req1"):
    return base64.b64decode(sso.saml_response(signer, site, person, list(groups), site.redirect_uris[0], request_id))


@pytest.mark.parametrize("request_id", ["_req1", None])
def test_saml_signature_is_valid_for_independent_library(signer, request_id):
    site, person = app(), user()
    cert = base64.b64encode(signer.cert_der).decode()
    signed = XMLVerifier().verify(etree.fromstring(response(signer, site, person, request_id=request_id)), x509_cert=cert).signed_xml
    assert signed.tag == f"{{{sso.SAML}}}Assertion"
    assert signed.findtext(".//saml:NameID", namespaces=NS) == "i.petrov"
    assert signed.findtext(".//saml:Audience", namespaces=NS) == site.client_id
    data = signed.find(".//saml:SubjectConfirmationData", NS)
    assert data.get("Recipient") == site.redirect_uris[0] and data.get("InResponseTo") == request_id
    attrs = {a.get("Name"): [v.text for v in a] for a in signed.findall(".//saml:Attribute", NS)}
    assert attrs["groups"] == ["Бухгалтерия & склад"] and attrs["name"][0].startswith('Иван "Ваня" <Петров> & Ко')


def test_saml_forged_login_is_rejected(signer):
    xml = response(signer, app(), user()).replace(b">i.petrov<", b">admin<")
    with pytest.raises(Exception, match="(?i)digest"):
        XMLVerifier().verify(etree.fromstring(xml), x509_cert=base64.b64encode(signer.cert_der).decode())


def test_saml_by_email_needs_email(signer):
    assert b">i.petrov@example.org</saml:NameID>" in response(signer, app(name_id="email"), user())
    with pytest.raises(sso.SsoError, match="no_email"):
        response(signer, app(name_id="email"), user(email=None))


def authn(xml: str, deflated: bool = True) -> str:
    c = zlib.compressobj(wbits=-15)
    return base64.b64encode(c.compress(xml.encode()) + c.flush() if deflated else xml.encode()).decode()


AUTHN = (f'<samlp:AuthnRequest xmlns:samlp="{sso.SAMLP}" xmlns:saml="{sso.SAML}" ID="_abc.1" Version="2.0" ForceAuthn="true" '
         'AssertionConsumerServiceURL="https://site.example.org/acs"><saml:Issuer> https://site.example.org </saml:Issuer></samlp:AuthnRequest>')


def test_authn_request_both_bindings():
    for deflated in (True, False):
        got = sso.parse_authn_request(authn(AUTHN, deflated), deflated=deflated)
        assert got["issuer"] == "https://site.example.org" and got["id"] == "_abc.1" and got["force"]


@pytest.mark.parametrize("value", [
    "", "%%%", authn("<x/>"), authn('<!DOCTYPE a [<!ENTITY b "c">]>' + AUTHN), authn(AUTHN.replace("_abc.1", '1 bad')),
    authn("<a>" + "x" * 200_000 + "</a>"), base64.b64encode(b"\xff" * 50).decode()])
def test_bad_authn_requests(value):
    with pytest.raises(sso.SsoError):
        sso.parse_authn_request(value, deflated=True)


def test_jwt_verifies_and_rejects_changes(signer):
    good = signer.jwt({"sub": "1", "exp": time.time() + 60}, "at+jwt")
    assert signer.verify(good, "at+jwt")["sub"] == "1"
    assert signer.verify(good, "JWT") is None, "ID-токен и токен доступа не взаимозаменяемы"
    assert signer.verify(signer.jwt({"sub": "1", "exp": time.time() - 1}, "at+jwt"), "at+jwt") is None
    head, body, sign = good.split(".")
    for bad in ("", "a.b.c", f"{head}.{body[:-2]}AA.{sign}", f"{head}.{body}."):
        assert signer.verify(bad, "at+jwt") is None


def test_request_blob_survives_only_untouched(monkeypatch):
    blob = sso.seal(app(), "https://site.example.org/acs", state="s", nonce=None)
    data = sso.unseal(blob)
    assert data["state"] == "s" and "nonce" not in data
    for bad in ("", "abc", blob[:-3] + "AAA"):
        with pytest.raises(sso.SsoError, match="bad_request"):
            sso.unseal(bad)
    late = time.time() + sso.REQUEST_MINUTES * 60 + 5
    monkeypatch.setattr(sso, "time", types.SimpleNamespace(time=lambda: late))
    with pytest.raises(sso.SsoError, match="expired"):
        sso.unseal(blob)


def test_http_url():
    assert sso.http_url("https://site.example.org/cb?x=1") and sso.http_url("http://127.0.0.1:8080/cb")
    for bad in ("", "javascript:alert(1)", "//site.example.org", "https://", "https://a.example.org/#x", "https://a.example.org/a b", "https://a\\b"):
        assert not sso.http_url(bad), bad
