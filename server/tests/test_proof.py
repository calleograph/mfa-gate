"""Проверка браузера перед входом: подпись задачи, привязка к логину, срок, одноразовость, порог и выключатель (без БД)."""
import asyncio
import hashlib
import types

import pytest
from fastapi import HTTPException
from sqlalchemy.dialects import postgresql

from mfa_gate.services import limits, proof


class FakeResult:
    def __init__(self, value):
        self.value = value

    def scalar(self):
        return self.value


class FakeSession:
    """Вставка с ON CONFLICT DO NOTHING: первый раз возвращает id, повтор — пусто. Остальное не нужно тестам."""

    def __init__(self):
        self.spent = set()
        self.commits = 0

    async def execute(self, stmt):
        jti = stmt.compile(dialect=postgresql.dialect()).params["id"]
        if jti in self.spent:
            return FakeResult(None)
        self.spent.add(jti)
        return FakeResult(jti)

    async def commit(self):
        self.commits += 1


@pytest.fixture(autouse=True)
def cfg(monkeypatch):
    monkeypatch.setattr(proof, "settings", lambda: types.SimpleNamespace(master_key="test-master-key"))
    monkeypatch.setattr(proof, "BITS", 8)   # короче перебор в тестах; сервер берёт то же значение из кода
    monkeypatch.setattr(proof.authflow, "organization_flag", _flag(True))


def _flag(value):
    async def flag(session, name):
        return value
    return flag


def _counts(login=0, ip=0):
    async def count(session, key, window):
        return login if key.startswith("pow-login:") else ip
    return count


def _request(header=""):
    return types.SimpleNamespace(headers={"x-pow": header} if header else {})


def _solve(challenge: str) -> str:
    n = 0
    while True:
        header = f"{challenge}|{n}"
        if int.from_bytes(hashlib.sha256(header.encode()).digest(), "big") >> (256 - proof.BITS) == 0:
            return header
        n += 1


def _unsolved(challenge: str) -> str:
    n = 0
    while True:
        header = f"{challenge}|{n}"
        if int.from_bytes(hashlib.sha256(header.encode()).digest(), "big") >> (256 - proof.BITS):
            return header
        n += 1


def _challenge_of(exc: HTTPException) -> str:
    assert exc.status_code == 428 and exc.detail["code"] == "pow_required"
    return exc.detail["challenge"]


def run(coro):
    return asyncio.run(coro)


def test_failures_below_threshold_need_no_proof(monkeypatch):
    monkeypatch.setattr(proof.limits, "count", _counts(login=proof.FAIL_LOGIN - 1, ip=proof.FAIL_IP - 1))
    assert run(proof.guard(FakeSession(), _request(), "203.0.113.7", "alice")) is None


def test_valid_proof_passes_once(monkeypatch):
    monkeypatch.setattr(proof.limits, "count", _counts(login=proof.FAIL_LOGIN))
    session = FakeSession()
    with pytest.raises(HTTPException) as err:
        run(proof.guard(session, _request(), "203.0.113.7", "alice"))
    header = _solve(_challenge_of(err.value))
    assert run(proof.guard(session, _request(header), "203.0.113.7", "alice")) is None
    with pytest.raises(HTTPException):   # повтор той же задачи
        run(proof.guard(session, _request(header), "203.0.113.7", "alice"))


def test_forged_signature_rejected(monkeypatch):
    monkeypatch.setattr(proof.limits, "count", _counts(ip=proof.FAIL_IP))
    with pytest.raises(HTTPException) as err:
        run(proof.guard(FakeSession(), _request(), "203.0.113.7", "alice"))
    body, _, sig = _challenge_of(err.value).partition(".")
    forged = _solve(f"{body}.{'A' * len(sig)}")
    with pytest.raises(HTTPException):
        run(proof.guard(FakeSession(), _request(forged), "203.0.113.7", "alice"))


def test_challenge_bound_to_other_login_rejected(monkeypatch):
    monkeypatch.setattr(proof.limits, "count", _counts(login=proof.FAIL_LOGIN))
    with pytest.raises(HTTPException) as err:
        run(proof.guard(FakeSession(), _request(), "203.0.113.7", "alice"))
    header = _solve(_challenge_of(err.value))
    with pytest.raises(HTTPException):
        run(proof.guard(FakeSession(), _request(header), "203.0.113.7", "bob"))


def test_expired_challenge_rejected(monkeypatch):
    monkeypatch.setattr(proof.limits, "count", _counts(login=proof.FAIL_LOGIN))
    monkeypatch.setattr(proof, "TTL", -1)
    with pytest.raises(HTTPException) as err:
        run(proof.guard(FakeSession(), _request(), "203.0.113.7", "alice"))
    with pytest.raises(HTTPException):
        run(proof.guard(FakeSession(), _request(_solve(_challenge_of(err.value))), "203.0.113.7", "alice"))


def test_unsolved_nonce_rejected(monkeypatch):
    monkeypatch.setattr(proof.limits, "count", _counts(login=proof.FAIL_LOGIN))
    with pytest.raises(HTTPException) as err:
        run(proof.guard(FakeSession(), _request(), "203.0.113.7", "alice"))
    with pytest.raises(HTTPException):
        run(proof.guard(FakeSession(), _request(_unsolved(_challenge_of(err.value))), "203.0.113.7", "alice"))


def test_disabled_setting_changes_nothing(monkeypatch):
    monkeypatch.setattr(proof.authflow, "organization_flag", _flag(False))
    monkeypatch.setattr(proof.limits, "count", _counts(login=100, ip=100))
    assert run(proof.guard(FakeSession(), _request(), "203.0.113.7", "alice")) is None


def test_failed_counts_are_read_back_by_key(monkeypatch):
    hits = []

    async def hit(session, key, window):
        hits.append((key, window))
        return 1

    monkeypatch.setattr(limits, "hit", hit)
    run(proof.failed(FakeSession(), "203.0.113.7", "  Alice "))
    assert hits == [("pow-ip:203.0.113.7", proof.WINDOW), ("pow-login:alice", proof.WINDOW)]
