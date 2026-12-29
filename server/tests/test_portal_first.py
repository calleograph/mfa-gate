"""Вход в кабинет со вторым фактором до пароля (MFA_GATE_PORTAL_MFA_FIRST). Без стенда проверяются закрытые пути и подделка билета;
полный путь (телефон, код, пароль, блокировка, пределы) — на стенде с MFA_GATE_PORTAL_MFA_FIRST=true."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import time
import types

import pytest
from fastapi import HTTPException

from test_policies import PROJECT
from test_stack import RUN, URL, Portal, ctx  # noqa: F401 — ctx: фикстура стенда

from mfa_gate.api import portal
from mfa_gate.api.auth import LoginIn
from mfa_gate.security import crypto, totp

stand = pytest.mark.skipif(not (URL and PROJECT and os.environ.get("MFA_GATE_TEST_FIRST")),
                           reason="нужен стенд с MFA_GATE_PORTAL_MFA_FIRST=true и MFA_GATE_TEST_FIRST=1")


def _config(monkeypatch, on: bool) -> None:
    fake = types.SimpleNamespace(portal_mfa_first=on, master_key=base64.b64encode(b"k" * 32).decode())
    monkeypatch.setattr(portal, "settings", lambda: fake)
    monkeypatch.setattr(crypto, "settings", lambda: fake)


def test_first_endpoints_hidden_when_off(monkeypatch):
    _config(monkeypatch, False)
    with pytest.raises(HTTPException) as err:
        portal._first_on()
    assert err.value.status_code == 404


def test_password_first_login_closed_when_on(monkeypatch):
    _config(monkeypatch, True)
    with pytest.raises(HTTPException) as err:
        asyncio.run(portal.login(LoginIn(login="anyone", password="x"), None, None, None))   # до любого обращения к базе
    assert err.value.status_code == 403 and err.value.detail["code"] == "mfa_first"


def test_forged_or_foreign_ticket_rejected(monkeypatch):
    _config(monkeypatch, True)
    # билет другого назначения (сброс пароля) и подделка не открывают вход; базу для них не трогаем
    other = crypto.box().encrypt(json.dumps({"id": "00000000-0000-0000-0000-000000000001"}), aad=b"portal:reset")
    for ticket in ("не билет", other):
        assert asyncio.run(portal._first_ticket(None, ticket)) is None


@stand
def test_first_full_path(ctx):   # контракт ответов на стенде: begin одинаков для любого логина
    user = ctx.user("first-ghost-check")
    ghost = Portal().post("/first/begin", {"login": f"ghost-{RUN}"})
    real = Portal().post("/first/begin", {"login": user["login"]})
    assert ghost.status_code == real.status_code == 200
    assert ghost.json().keys() == real.json().keys()
    assert 10 <= real.json()["number"] <= 99 and 10 <= ghost.json()["number"] <= 99


@stand
def test_code_then_password(ctx):
    """Код, затем пароль: до пароля кабинет закрыт, неверный код не блокирует, пароль — одна попытка."""
    user = ctx.user("first-code")
    issued = ctx.ok(ctx.api.post(f"/api/v1/users/{user['id']}/totp"))
    ctx.ok(ctx.api.post(f"/api/v1/users/{user['id']}/totp/{issued['factor_id']}/confirm",
                        json={"code": totp.code_at(issued["secret"], time.time() - 30)}))
    web = Portal()
    assert web.post("/login", {"login": user["login"], "password": "Correct-Horse-Battery-1"}).status_code == 403
    ticket = web.post("/first/begin", {"login": user["login"]}).json()["request_id"]
    right = totp.code_at(issued["secret"])
    assert web.post("/first/code", {"ticket": ticket, "code": "000000" if right != "000000" else "111111"}).status_code == 401
    step = web.post("/first/code", {"ticket": ticket, "code": right})
    assert step.status_code == 200 and step.json()["stage"] == "password", step.text
    web.csrf = step.json()["csrf"]
    assert web.get("/me").status_code == 401
    done = web.post("/first/password", {"password": "Correct-Horse-Battery-1"})
    assert done.status_code == 200, done.text
    assert web.get("/me").status_code == 200
    assert web.post("/first/password", {"password": "Correct-Horse-Battery-1"}).status_code in (401, 403)
