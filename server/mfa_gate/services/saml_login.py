"""Вход в кабинет через внешний SAML 2.0 поставщик удостоверений. MFA Gate здесь поставщик услуг (SP).

Поставщик проверяет пароль, второй фактор MFA Gate обязателен (решение принимает api/portal.py). Ответ принимается только если подписано
утверждение (Assertion) и подпись проверена сертификатом из настроек, а не из самого ответа. Разбор и сверка полей — здесь, подпись — signxml.
Одноразовость и привязка к браузеру — в таблицах saml_requests / saml_assertions (миграция 0027).
"""
from __future__ import annotations

import base64
import re
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from urllib.parse import urlencode
from xml.etree import ElementTree

from cryptography import x509
from signxml import SignatureConfiguration, XMLVerifier
from signxml.exceptions import SignXMLException
from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..models import SamlAssertion, SamlRequest
from ..security.crypto import sha256_hex
from .sso import DS, POST_BINDING, SAML, SAMLP, SsoError, _attr, _text, _xml, issuer

REQUEST_MINUTES = 10   # от открытия страницы поставщика до возврата
SKEW = timedelta(minutes=2)   # расхождение часов между нами и поставщиком
MAX_BYTES = 100_000
ACS_PATH = "/api/v1/portal/saml/acs"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"


@lru_cache(maxsize=1)
def _idp_cert(encoded: str) -> x509.Certificate:
    return x509.load_der_x509_certificate(base64.b64decode(encoded, validate=True))


def enabled() -> bool:
    cfg = settings()
    return bool(cfg.portal_saml_idp_entity_id and cfg.portal_saml_idp_sso_url and cfg.portal_saml_idp_cert)


def acs_url() -> str:
    return issuer() + ACS_PATH


def authn_request(request_id: str) -> str:
    """Адрес входа у поставщика: запрос в HTTP-Redirect. Запрос не подписан: ответ всё равно проверяется по подписи и по InResponseTo."""
    cfg = settings()
    at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    xml = (f'<samlp:AuthnRequest xmlns:samlp="{SAMLP}" xmlns:saml="{SAML}" ID="{request_id}" Version="2.0" IssueInstant="{at}" '
           f'Destination="{_attr(cfg.portal_saml_idp_sso_url)}" AssertionConsumerServiceURL="{_attr(acs_url())}" ProtocolBinding="{POST_BINDING}">'
           f'<saml:Issuer>{_text(issuer())}</saml:Issuer></samlp:AuthnRequest>')
    deflate = zlib.compressobj(wbits=-15)
    query = urlencode({"SAMLRequest": base64.b64encode(deflate.compress(xml.encode()) + deflate.flush()).decode()})
    sso_url = cfg.portal_saml_idp_sso_url
    return sso_url + ("&" if "?" in sso_url else "?") + query


def _when(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise SsoError("bad_time") from None
    if moment.tzinfo is None:   # время без часового пояса неоднозначно: отказ
        raise SsoError("bad_time")
    return moment


@dataclass(frozen=True)
class Login:
    login: str          # логин, как его назвал поставщик (в нижнем регистре)
    in_response_to: str  # ID нашего запроса, на который ответил поставщик
    key: str            # ключ для одноразовости: издатель и ID утверждения
    until: datetime     # до этого момента утверждение нельзя повторно принять


def check(raw: bytes, now: datetime) -> Login:
    """Проверка ответа поставщика. Любое отклонение — SsoError с кодом причины (в журнал аудита, пользователю — общий отказ)."""
    cfg = settings()
    if len(raw) > MAX_BYTES:
        raise SsoError("too_large")
    try:
        root = _xml(raw)   # без DOCTYPE и сущностей: это проверяет _xml
    except ElementTree.ParseError:
        raise SsoError("bad_xml") from None
    assertion_tag, idp = f"{{{SAML}}}Assertion", cfg.portal_saml_idp_entity_id
    if root.tag != f"{{{SAMLP}}}Response" or len(list(root.iter(assertion_tag))) != 1 or root.find(assertion_tag) is None \
            or next(root.iter(f"{{{SAML}}}EncryptedAssertion"), None) is not None:
        raise SsoError("wrapped")   # одно утверждение, прямо в ответе; зашифрованные не принимаем
    if len(list(root.iter(f"{{{DS}}}Signature"))) != 1:   # одна подпись на весь ответ: вторая могла бы сослаться на чужой элемент
        raise SsoError("signature")
    ids = [e.get("ID") for e in root.iter() if e.get("ID") is not None]
    if len(ids) != len(set(ids)):   # второй элемент с ID утверждения подменил бы ссылку подписи
        raise SsoError("wrapped")
    try:
        result = XMLVerifier().verify(raw, x509_cert=_idp_cert(cfg.portal_saml_idp_cert), expect_config=SignatureConfiguration(location=f"./{{{SAML}}}Assertion/"))
    except (SignXMLException, ValueError, KeyError, TypeError):
        raise SsoError("signature") from None
    signed = result.signed_xml   # только то, что подписано: остальной ответ не читаем
    if getattr(signed, "tag", None) != assertion_tag:
        raise SsoError("signature")

    # поля ответа без подписи: проверяются, но доверия не дают — решает подписанное утверждение
    if root.get("Destination") != acs_url() or root.findtext(f"{{{SAML}}}Issuer", "").strip() != idp:
        raise SsoError("response_fields")
    status = root.find(f"{{{SAMLP}}}Status/{{{SAMLP}}}StatusCode")
    if status is None or status.get("Value") != SUCCESS:
        raise SsoError("status")

    if signed.get("Version") != "2.0" or signed.findtext(f"{{{SAML}}}Issuer", "").strip() != idp or not signed.get("ID"):
        raise SsoError("issuer")
    cond = signed.find(f"{{{SAML}}}Conditions")
    if cond is None:
        raise SsoError("conditions")
    not_after, not_before = _when(cond.get("NotOnOrAfter")), _when(cond.get("NotBefore"))
    if not_after is None or now >= not_after + SKEW or (not_before is not None and now < not_before - SKEW):
        raise SsoError("expired")
    audiences = cond.findall(f"{{{SAML}}}AudienceRestriction")
    if len(audiences) != 1 or [a.text.strip() if a.text else "" for a in audiences[0].findall(f"{{{SAML}}}Audience")] != [issuer()]:
        raise SsoError("audience")

    confirmations = signed.findall(f"{{{SAML}}}Subject/{{{SAML}}}SubjectConfirmation")
    if len(confirmations) != 1 or confirmations[0].get("Method") != BEARER:
        raise SsoError("subject")
    data = confirmations[0].find(f"{{{SAML}}}SubjectConfirmationData")
    data_until = _when(data.get("NotOnOrAfter")) if data is not None else None
    in_response_to = data.get("InResponseTo") if data is not None else None
    if data is None or data.get("Recipient") != acs_url() or not in_response_to or data_until is None or now >= data_until + SKEW:
        raise SsoError("recipient")
    if root.get("InResponseTo") != in_response_to:   # ответ на наш запрос, а не на чужой или подставленный
        raise SsoError("in_response_to")

    name_id = signed.findtext(f"{{{SAML}}}Subject/{{{SAML}}}NameID")
    login = name_id
    if cfg.portal_saml_login_attribute:
        values = [v.text for a in signed.iter(f"{{{SAML}}}Attribute") if a.get("Name") == cfg.portal_saml_login_attribute
                  for v in a.findall(f"{{{SAML}}}AttributeValue")]
        login = values[0] if len(values) == 1 else None
    login = (login or "").strip().lower()
    if not login or len(login) > 255 or re.search(r"[\s\x00-\x1f]", login):
        raise SsoError("login")
    return Login(login, in_response_to, sha256_hex(f"{idp}|{signed.get('ID')}"), not_after + SKEW)


# ------------------------------------------------------------------------------------------------- хранилище (общее для всех экземпляров)
async def remember(session: AsyncSession, request_id: str, browser: str, now: datetime) -> None:
    await session.execute(delete(SamlRequest).where(SamlRequest.expires_at < now))
    session.add(SamlRequest(id=sha256_hex(request_id), browser=browser, expires_at=now + timedelta(minutes=REQUEST_MINUTES)))


async def take_request(session: AsyncSession, request_id: str, browser: str, now: datetime) -> bool:
    """Запрос гасится одним DELETE: повтор ответа и ответ чужому браузеру не проходят."""
    taken = await session.scalar(delete(SamlRequest).where(SamlRequest.id == sha256_hex(request_id), SamlRequest.browser == browser,
                                                           SamlRequest.expires_at > now).returning(SamlRequest.id))
    return taken is not None


async def take_assertion(session: AsyncSession, login: Login, now: datetime) -> bool:
    """Утверждение записывается один раз; второй раз — конфликт и отказ."""
    await session.execute(delete(SamlAssertion).where(SamlAssertion.expires_at < now))
    fresh = await session.scalar(insert(SamlAssertion).values(id=login.key, expires_at=login.until).on_conflict_do_nothing()
                                 .returning(SamlAssertion.id))
    return fresh is not None

