"""Microsoft Entra ID как внешний метод второго фактора без БД: подсказка с поддельным издателем, сопоставление и выпуск id_token.

Ключи Entra подменяются своими: настоящий тенант не проверяется. Повтор подсказки (таблица one_time_tokens) здесь не покрыт.
"""
import asyncio
import json
import time
import uuid
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from mfa_gate.models import EntraEam, User
from mfa_gate.security.crypto import b64url
from mfa_gate.services import entra, sso

TENANT = "8c2d1f0e-1111-4a2b-9c3d-000000000001"
CLIENT = "0a1b2c3d-2222-4e5f-8a9b-000000000002"
SITE = "https://mfa.example.org"


@pytest.fixture
def entra_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def ours():
    """Наш подписант: им подписываем и id_token, и подделки «под Entra» (второй набор ключей)."""
    return sso.Signer(rsa.generate_private_key(public_exponent=65537, key_size=2048), b"\x00", "ours")


@pytest.fixture(autouse=True)
def _site(monkeypatch):
    monkeypatch.setattr(sso, "issuer", lambda: SITE)


def cfg(**kw) -> EntraEam:
    return EntraEam(**{"id": 1, "enabled": True, "tenant_id": TENANT, "client_id": CLIENT, "match_claim": "preferred_username",
                       "match_field": "email", **kw})


def hint(key, **kw) -> str:
    now = int(time.time())
    claims = {"iss": f"https://login.microsoftonline.com/{TENANT}/v2.0", "tid": TENANT, "aud": CLIENT, "sub": "sub-ivan",
              "iat": now, "exp": now + 60, "oid": "oid-1", "preferred_username": "i.petrov@example.org"} | kw
    return sso.Signer(key, b"\x00", "ent1").jwt({k: v for k, v in claims.items() if v is not None})


def found(key) -> dict:
    return {"ent1": key.public_key()}


def check(token, key, **kw):
    return entra.check_hint(token, found(key), TENANT, CLIENT, time.time())


def user(**kw) -> User:
    return User(**{"id": uuid.uuid4(), "login": "i.petrov", "email": "i.petrov@example.org", "status": "active", **kw})


def test_valid_hint_is_accepted(entra_key):
    claims = check(hint(entra_key), entra_key)
    assert claims["sub"] == "sub-ivan" and claims["tid"] == TENANT


def test_forged_issuer_signed_by_own_key_is_refused(entra_key, ours):
    """Подделка: подсказка подписана чужим ключом, но издатель и арендатор — как у Entra."""
    with pytest.raises(entra.EamError, match="access_denied"):
        check(hint(ours.key), entra_key)


def test_unknown_kid_is_refused(entra_key):
    token = sso.Signer(entra_key, b"\x00", "other-kid").jwt({"iss": "x"})
    with pytest.raises(entra.EamError):
        check(token, entra_key)


def test_tampered_payload_is_refused(entra_key):
    head, _, sig = hint(entra_key).split(".")
    evil = b64url(json.dumps({"iss": f"https://login.microsoftonline.com/{TENANT}/v2.0", "tid": TENANT, "aud": CLIENT, "sub": "admin",
                              "iat": int(time.time())}).encode())
    with pytest.raises(entra.EamError):
        check(f"{head}.{evil}.{sig}", entra_key)


@pytest.mark.parametrize("claims", [
    {"iss": "https://login.microsoftonline.com/other-tenant/v2.0"},
    {"tid": "00000000-0000-0000-0000-000000000009"},
    {"aud": "someone-else"},
])
def test_wrong_issuer_tenant_or_audience_is_refused(entra_key, claims):
    with pytest.raises(entra.EamError, match="access_denied"):
        check(hint(entra_key, **claims), entra_key)


@pytest.mark.parametrize("iat", [int(time.time()) - 3600, int(time.time()) + 3600])
def test_stale_or_future_hint_is_refused(entra_key, iat):
    with pytest.raises(entra.EamError, match="access_denied"):
        check(hint(entra_key, iat=iat), entra_key)


def test_hint_without_subject_is_refused(entra_key):
    with pytest.raises(entra.EamError):
        check(hint(entra_key, sub=None), entra_key)


def test_match_needs_exactly_one_active_user():
    c = cfg()
    claims = {"preferred_username": "i.petrov@example.org"}
    assert entra.pick([user()], claims, c).login == "i.petrov"
    with pytest.raises(entra.EamError):   # чужой или никакой сотрудник
        entra.pick([], claims, c)
    with pytest.raises(entra.EamError):   # неоднозначно: два сотрудника с одним адресом
        entra.pick([user(), user(login="other")], claims, c)
    with pytest.raises(entra.EamError):   # отключённый сотрудник
        entra.pick([user(status="disabled")], claims, c)
    with pytest.raises(entra.EamError):   # нет нужного claim
        entra.pick([user()], {"oid": "x"}, c)


def test_disabled_or_foreign_config_refuses_everything():
    assert entra.enabled(cfg(), CLIENT)
    assert not entra.enabled(None, CLIENT)
    assert not entra.enabled(cfg(enabled=False), CLIENT)
    assert not entra.enabled(cfg(), "another-client")
    assert not entra.enabled(cfg(client_id=""), "")


def test_successful_id_token_matches_entra_reference(entra_key, ours, monkeypatch):
    async def fake_signer(session):
        return ours
    monkeypatch.setattr(sso, "signer", fake_signer)
    person = user()
    data = {"uid": str(person.id), "sub": "sub-ivan", "client_id": CLIENT, "state": "st-1", "nonce": "n-1"}
    for method, amr in (("totp", "otp"), ("push", "swk"), ("webauthn", "fido"), ("sms", "sms")):
        out = asyncio.run(entra.enter(None, SimpleNamespace(method=method), person, data))
        assert out["post"]["url"] == entra.REDIRECT and out["post"]["fields"]["state"] == "st-1"
        claims = ours.verify(out["post"]["fields"]["id_token"], "JWT")
        assert claims["iss"] == f"{SITE}/sso/eam" and claims["aud"] == CLIENT and claims["sub"] == "sub-ivan"
        assert claims["nonce"] == "n-1" and claims["acr"] == "possessionorinherence" and claims["amr"] == [amr]
        assert claims["exp"] - claims["iat"] <= 120


def test_second_factor_session_of_another_employee_gets_no_token(ours, monkeypatch):
    async def fake_signer(session):
        return ours
    monkeypatch.setattr(sso, "signer", fake_signer)
    data = {"uid": str(uuid.uuid4()), "sub": "sub-ivan", "client_id": CLIENT}
    with pytest.raises(sso.SsoError, match="bad_request"):
        asyncio.run(entra.enter(None, SimpleNamespace(method="totp"), user(), data))


def test_unknown_method_gets_no_token(ours, monkeypatch):
    async def fake_signer(session):
        return ours
    monkeypatch.setattr(sso, "signer", fake_signer)
    person = user()
    data = {"uid": str(person.id), "sub": "sub-ivan", "client_id": CLIENT}
    with pytest.raises(sso.SsoError, match="bad_request"):
        asyncio.run(entra.enter(None, SimpleNamespace(method="password"), person, data))


def test_every_cabinet_method_has_an_entra_amr():
    """Способ без amr дал бы «bad request» после подтверждения."""
    from mfa_gate.services.policy import METHODS

    assert set(METHODS) | {"backup_code"} <= set(entra.AMR)
