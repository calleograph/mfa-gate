"""Единый вход на сайты: OpenID Connect (код авторизации) и SAML 2.0 (HTTP-POST). Решение о входе принимает личный кабинет.

Ключ подписи один на установку, создаётся при первом обращении и хранится зашифрованным.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
import uuid
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from urllib.parse import urlencode, urlsplit
from xml.etree import ElementTree
from xml.sax.saxutils import escape

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..models import Group, Setting, SsoApp, User
from ..security.crypto import b64url, b64url_decode, box
from . import authflow
from .policy import norm_name

REQUEST_MINUTES = 30   # от открытия сайта до конца входа
CODE_SECONDS = 60
TOKEN_SECONDS = 600


class SsoError(Exception):
    """Код ошибки для страницы кабинета."""


def issuer() -> str:
    return settings().public_url.rstrip("/")


# ------------------------------------------------------------------------------------------------- ключ подписи
@dataclass(frozen=True)
class Signer:
    key: rsa.RSAPrivateKey
    cert_der: bytes
    kid: str

    def sign(self, data: bytes) -> bytes:
        return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())

    def jwk(self) -> dict:
        n = self.key.public_key().public_numbers()
        num = lambda v: b64url(v.to_bytes((v.bit_length() + 7) // 8, "big"))   # noqa: E731
        return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid, "n": num(n.n), "e": num(n.e), "x5c": [base64.b64encode(self.cert_der).decode()]}

    def jwt(self, claims: dict, typ: str = "JWT") -> str:
        part = lambda v: b64url(json.dumps(v, ensure_ascii=False, separators=(",", ":")).encode())   # noqa: E731
        head = f"{part({'alg': 'RS256', 'typ': typ, 'kid': self.kid})}.{part(claims)}"
        return f"{head}.{b64url(self.sign(head.encode()))}"

    def verify(self, token: str, typ: str) -> dict | None:
        try:
            head, body, sign = token.split(".")
            self.key.public_key().verify(b64url_decode(sign), f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
            claims = json.loads(b64url_decode(body))
            return claims if json.loads(b64url_decode(head))["typ"] == typ and claims["exp"] > time.time() else None
        except (ValueError, KeyError, InvalidSignature):
            return None


def _new_key() -> dict:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name, now = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "MFA Gate")]), datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3650)).sign(key, hashes.SHA256()))
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return {"key_enc": box().encrypt(pem, aad=b"sso:key"), "cert": base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()}


@lru_cache(maxsize=2)
def _signer(key_enc: str, cert: str) -> Signer:
    der = base64.b64decode(cert)
    key = serialization.load_pem_private_key(box().decrypt(key_enc, aad=b"sso:key").encode(), None)
    return Signer(key, der, hashlib.sha256(der).hexdigest()[:16])


async def signer(session: AsyncSession) -> Signer:
    row = await session.get(Setting, "sso")
    if row is None:   # два экземпляра api могут создавать ключ одновременно: действует записанный первым
        await session.execute(insert(Setting).values(key="sso", value=_new_key()).on_conflict_do_nothing())
        await session.commit()
        row = await session.get(Setting, "sso")
    return _signer(row.value["key_enc"], row.value["cert"])


# ------------------------------------------------------------------------------------------------- запрос входа
def seal(app: SsoApp, target: str, **params) -> str:
    """Проверенный запрос сайта, который браузер проносит через вход в кабинет. Зашифрован: подменить адрес возврата нельзя."""
    data = {"app": str(app.resource_id), "to": target, "at": int(time.time()), **{k: v for k, v in params.items() if v is not None}}
    return b64url(box().encrypt(json.dumps(data), aad=b"sso:request").encode())


def unseal(blob: str) -> dict:
    try:
        data = json.loads(box().decrypt(b64url_decode(blob).decode(), aad=b"sso:request"))
    except Exception:   # noqa: BLE001 — любое искажение значит одно: запрос не наш
        raise SsoError("bad_request") from None
    if data["at"] < time.time() - REQUEST_MINUTES * 60:
        raise SsoError("expired")
    return data


def http_url(value: str) -> bool:
    try:
        u = urlsplit(value)
        return u.scheme in ("http", "https") and bool(u.hostname) and not u.fragment and not re.search(r"[\s\\]", value)
    except ValueError:
        return False


def same_site(url: str, app: SsoApp) -> bool:
    return urlsplit(url)[:2] in {urlsplit(u)[:2] for u in (*app.redirect_uris, app.launch_url)}


def audience(token: str) -> str:
    """client_id из id_token_hint. Подпись не важна: по нему только выбирается сайт, адрес возврата сверяется отдельно."""
    try:
        aud = json.loads(b64url_decode(token.split(".")[1]))["aud"]
        return aud if isinstance(aud, str) else ""
    except (ValueError, KeyError, IndexError, TypeError):
        return ""


def with_query(url: str, **params) -> str:
    return url + ("&" if "?" in url else "?") + urlencode({k: v for k, v in params.items() if v is not None})


# ------------------------------------------------------------------------------------------------- сведения о сотруднике
async def user_groups(session: AsyncSession, user: User) -> list[str]:
    """Группы MFA Gate, в которых состоит сотрудник, в том числе через группу каталога."""
    names = await authflow._groups(session, user)
    return [n for n in (await session.scalars(select(Group.name).order_by(Group.name))).all() if norm_name(n) in names]


async def claims(session: AsyncSession, user: User, scope: str) -> dict:
    scopes, out = scope.split(), {"sub": str(user.id)}
    if "profile" in scopes:
        out |= {"name": user.display_name or user.login, "preferred_username": user.login}
    if "email" in scopes and user.email:
        # адрес берётся из каталога или вписан администратором: подтверждать его письмом незачем
        out |= {"email": user.email, "email_verified": True}
    if "groups" in scopes:
        out["groups"] = await user_groups(session, user)
    return out


# ------------------------------------------------------------------------------------------------- SAML
SAMLP, SAML, DS = "urn:oasis:names:tc:SAML:2.0:protocol", "urn:oasis:names:tc:SAML:2.0:assertion", "http://www.w3.org/2000/09/xmldsig#"
POST_BINDING, REDIRECT_BINDING = (f"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-{b}" for b in ("POST", "Redirect"))
EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
FIELDS = ("login", "name", "first_name", "last_name", "email", "phone", "groups", "id")
NAME_ID = {"id": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
           "login": "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified", "email": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"}


def _xml(raw: bytes) -> ElementTree.Element:
    if b"<!DOCTYPE" in raw.upper() or b"\0" in raw:   # без сущностей и UTF-16, в котором их можно спрятать
        raise SsoError("bad_request")
    return ElementTree.fromstring(raw)   # noqa: S314 — DOCTYPE отвергнут выше


def parse_request(value: str, *, deflated: bool, kind: str = "AuthnRequest") -> dict:
    """Кто просит вход (или выход) и на какой запрос отвечать. Подпись запроса не нужна: ответ уходит только на адрес, заданный администратором."""
    try:
        raw = base64.b64decode(value, validate=True)
        if deflated:
            raw = zlib.decompressobj(-15).decompress(raw, 100_000)
        if len(raw) >= 100_000:
            raise SsoError("bad_request")
        root = _xml(raw)
    except (ValueError, zlib.error, ElementTree.ParseError):
        raise SsoError("bad_request") from None
    request_id = root.get("ID", "")
    if root.tag != f"{{{SAMLP}}}{kind}" or not re.fullmatch(r"[A-Za-z_][\w.-]{0,255}", request_id, re.ASCII):
        raise SsoError("bad_request")
    return {"issuer": (root.findtext(f"{{{SAML}}}Issuer") or "").strip(), "id": request_id, "acs": root.get("AssertionConsumerServiceURL"),
            "force": root.get("ForceAuthn") in ("true", "1")}


def parse_sp_metadata(raw: bytes) -> dict:
    md = "{urn:oasis:names:tc:SAML:2.0:metadata}"
    try:
        root = _xml(raw)
    except (SsoError, ElementTree.ParseError):
        raise SsoError("Это не XML с метаданными сайта") from None
    entity = next((e for e in root.iter(f"{md}EntityDescriptor") if e.find(f"{md}SPSSODescriptor") is not None), None)
    if entity is None:
        raise SsoError("В файле нет раздела SPSSODescriptor: нужны метаданные самого сайта, а не MFA Gate")
    sp = entity.find(f"{md}SPSSODescriptor")
    acs = sorted((e for e in sp.iter(f"{md}AssertionConsumerService") if e.get("Binding") == POST_BINDING), key=lambda e: e.get("isDefault") != "true")
    if not acs:
        raise SsoError("Сайт не принимает ответ способом HTTP-POST — такой вход не поддерживается")
    out = [e for e in sp.iter(f"{md}SingleLogoutService") if e.get("Binding") == REDIRECT_BINDING]
    formats = " ".join(e.text or "" for e in sp.iter(f"{md}NameIDFormat"))
    return {"client_id": entity.get("entityID", ""), "redirect_uris": [e.get("Location", "") for e in acs],
            "logout_url": (out[0].get("ResponseLocation") or out[0].get("Location", "")) if out else "",
            "name_id": "email" if "emailAddress" in formats else "id" if "persistent" in formats else "login"}


def logout_response(sign: Signer, app: SsoApp, request_id: str, state: str | None) -> str:
    """Адрес, на который браузер относит сайту ответ «выход выполнен»: HTTP-Redirect, подписана строка запроса (SAML Bindings, раздел о подписи запроса)."""
    at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    xml = (f'<samlp:LogoutResponse xmlns:samlp="{SAMLP}" Destination="{_attr(app.logout_url)}" ID="_{uuid.uuid4().hex}" InResponseTo="{_attr(request_id)}" '
           f'IssueInstant="{at}" Version="2.0"><saml:Issuer xmlns:saml="{SAML}">{_text(issuer())}</saml:Issuer><samlp:Status>'
           f'<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>')
    deflate = zlib.compressobj(wbits=-15)
    query = {"SAMLResponse": base64.b64encode(deflate.compress(xml.encode()) + deflate.flush()).decode()} | ({"RelayState": state} if state else {}) \
        | {"SigAlg": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"}
    signed = urlencode(query)
    return app.logout_url + ("&" if "?" in app.logout_url else "?") + signed + "&" + urlencode({"Signature": base64.b64encode(sign.sign(signed.encode())).decode()})


def _names(user: User) -> tuple[str, str]:
    """Имя и фамилия из отображаемого: «Фамилия Имя Отчество» в русских каталогах, «Имя Фамилия» — если слов два."""
    words = (user.display_name or user.login).split()
    return (words[1], words[0]) if len(words) == 3 else (words[0], " ".join(words[1:]))


def saml_attributes(app: SsoApp, user: User, groups: list[str]) -> dict[str, list[str]]:
    first, last = _names(user)
    known = {"login": [user.login], "name": [user.display_name or user.login], "first_name": [first], "last_name": [last] if last else [],
             "email": [user.email] if user.email else [], "phone": [user.phone] if user.phone else [], "groups": groups, "id": [str(user.id)]}
    wanted = app.attributes or {k: k for k in ("login", "name", "email", "groups")}
    return {name: [source[1:]] if source.startswith("=") else known[source] for name, source in wanted.items()}


def _text(value: str) -> str:
    """Текст узла или атрибута в каноническом виде; недопустимые в XML символы выброшены."""
    clean = re.sub("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]", "", value)
    return escape(re.sub(r"[\t\n\r]", " ", clean))


def _attr(value: str) -> str:
    return _text(value).replace("&gt;", ">").replace('"', "&quot;")


def saml_response(sign: Signer, app: SsoApp, user: User, groups: list[str], acs: str, request_id: str | None) -> str:
    """Ответ SAML с подписанным утверждением, base64.

    Утверждение сразу пишется в виде Exclusive C14N (порядок атрибутов, пространства имён по месту использования, без пустых тегов),
    поэтому подписывается сама строка и библиотека для XML-подписи не нужна. Проверяет это независимая библиотека в test_sso.py.
    """
    subject = {"login": user.login, "email": user.email, "id": str(user.id)}[app.name_id]
    if not subject:
        raise SsoError("no_email")
    now = datetime.now(UTC).replace(microsecond=0)
    at = lambda **shift: (now + timedelta(**shift)).strftime("%Y-%m-%dT%H:%M:%SZ")   # noqa: E731
    me, sp, aid = _text(issuer()), _text(app.client_id), "_" + secrets.token_hex(20)
    reply = f' InResponseTo="{_attr(request_id)}"' if request_id else ""
    attrs = saml_attributes(app, user, groups)
    attributes = "".join(
        f'<saml:Attribute Name="{_attr(k)}" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:{"uri" if ":" in k else "basic"}">'
        + "".join(f"<saml:AttributeValue>{_text(v)}</saml:AttributeValue>" for v in values) + "</saml:Attribute>" for k, values in attrs.items() if values)
    head = f'<saml:Assertion xmlns:saml="{SAML}" ID="{aid}" IssueInstant="{at()}" Version="2.0"><saml:Issuer>{me}</saml:Issuer>'
    body = (f'<saml:Subject><saml:NameID Format="{NAME_ID[app.name_id]}">{_text(subject)}</saml:NameID>'
            f'<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData{reply} '
            f'NotOnOrAfter="{at(minutes=5)}" Recipient="{_attr(acs)}"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>'
            f'<saml:Conditions NotBefore="{at(minutes=-2)}" NotOnOrAfter="{at(minutes=5)}"><saml:AudienceRestriction><saml:Audience>{sp}</saml:Audience>'
            f'</saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{at()}" SessionIndex="{aid}"><saml:AuthnContext>'
            f'<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>'
            f'</saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement>{attributes}</saml:AttributeStatement></saml:Assertion>')
    digest = base64.b64encode(hashlib.sha256((head + body).encode()).digest()).decode()
    info = (f'<ds:CanonicalizationMethod Algorithm="{EXC_C14N}"></ds:CanonicalizationMethod>'
            f'<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>'
            f'<ds:Reference URI="#{aid}"><ds:Transforms><ds:Transform Algorithm="{DS}enveloped-signature"></ds:Transform>'
            f'<ds:Transform Algorithm="{EXC_C14N}"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256">'
            f'</ds:DigestMethod><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>')
    value = base64.b64encode(sign.sign(f'<ds:SignedInfo xmlns:ds="{DS}">{info}'.encode())).decode()
    signature = (f'<ds:Signature xmlns:ds="{DS}"><ds:SignedInfo>{info}<ds:SignatureValue>{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>'
                 f'<ds:X509Certificate>{base64.b64encode(sign.cert_der).decode()}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>')
    xml = (f'<samlp:Response xmlns:samlp="{SAMLP}" Destination="{_attr(acs)}" ID="_{uuid.uuid4().hex}"{reply} IssueInstant="{at()}" Version="2.0">'
           f'<saml:Issuer xmlns:saml="{SAML}">{me}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>'
           f'</samlp:Status>{head}{signature}{body}</samlp:Response>')
    return base64.b64encode(xml.encode()).decode()


def saml_metadata(sign: Signer) -> str:
    me = _attr(issuer())
    services = "".join(f'<md:SingleSignOnService Binding="{b}" Location="{me}/sso/saml"/>' for b in (REDIRECT_BINDING, POST_BINDING))
    logout = f'<md:SingleLogoutService Binding="{REDIRECT_BINDING}" Location="{me}/sso/saml/logout"/>'
    formats = "".join(f"<md:NameIDFormat>{f}</md:NameIDFormat>" for f in NAME_ID.values())
    return (f'<?xml version="1.0" encoding="UTF-8"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{me}">'
            f'<md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="{SAMLP}"><md:KeyDescriptor use="signing">'
            f'<ds:KeyInfo xmlns:ds="{DS}"><ds:X509Data><ds:X509Certificate>{base64.b64encode(sign.cert_der).decode()}</ds:X509Certificate></ds:X509Data>'
            f'</ds:KeyInfo></md:KeyDescriptor>{logout}{formats}{services}</md:IDPSSODescriptor></md:EntityDescriptor>')
