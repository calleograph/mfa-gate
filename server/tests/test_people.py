"""Сверка числа, свои роли администраторов, вид страниц входа и настройка фактора из окна VPN. Первая часть — без стенда, вторая — на стенде."""
from __future__ import annotations

import asyncio
import base64
import importlib
import pkgutil
import secrets
import struct
import time
import uuid
from contextlib import contextmanager

import httpx
import pytest
from fastapi import HTTPException
from fastapi.routing import APIRoute
from pydantic import ValidationError
from test_policies import INSIDE, PASSWORD, PROJECT, _exec, _try
from test_stack import PUSH_TIMEOUT, RUN, URL, Ctx, Phone, Portal, _totp_user, ctx, in_thread, radius  # noqa: F401 — ctx: фикстура стенда

from mfa_gate import api
from mfa_gate.api.deps import ROLES, SCOPED, Principal, need
from mfa_gate.api.roles import PERMISSIONS, RoleIn
from mfa_gate.radius import packet as rp
from mfa_gate.security import totp
from mfa_gate.services import branding

stack = pytest.mark.skipif(not (URL and PROJECT), reason="нет MFA_GATE_TEST_URL и MFA_GATE_TEST_PROJECT — стенд не поднят")


# ------------------------------------------------------------------------------------------------ маршруты
def _checks(dependant):
    for d in dependant.dependencies:
        if hasattr(d.call, "permission"):
            yield d.call
        yield from _checks(d)


def _routes(*skip: str) -> dict[str, list]:
    found = {}
    for m in pkgutil.iter_modules(api.__path__):
        router = getattr(importlib.import_module(f"mfa_gate.api.{m.name}"), "router", None)
        for r in getattr(router, "routes", []) if m.name not in skip else []:
            if isinstance(r, APIRoute):
                found |= {f"{method} {r.path.removeprefix('/api/v1/')}": list(_checks(r.dependant)) for method in r.methods}
    return found


OPEN_TO_SCOPED = {   # каждый из них проверен на чужом сотруднике в test_scoped_role; новый маршрут сюда — только вместе с такой проверкой
    "GET users", "POST users", "GET users/{user_id}", "PATCH users/{user_id}", "DELETE users/{user_id}", "POST users/{user_id}/unlock",
    "POST users/{user_id}/reenroll", "DELETE users/{user_id}/backup-codes", "POST users/{user_id}/enrollment", "POST users/{user_id}/totp",
    "DELETE users/{user_id}/keys/{key_id}", "POST users/{user_id}/totp/token", "POST users/{user_id}/totp/{factor_id}/confirm",
    "DELETE users/{user_id}/totp/{factor_id}", "DELETE users/{user_id}/messengers/{link_id}", "GET users/{user_id}/access",
    "GET users/{user_id}/activesync", "POST users/{user_id}/activesync/{device_id}/approve", "DELETE users/{user_id}/activesync/{device_id}",
    "GET users/export.csv", "GET devices", "POST devices/{device_id}/revoke", "GET groups", "GET resources", "GET organization", "GET policies",
    "GET auth-requests", "GET auth-requests/export.csv", "POST auth-requests/{request_id}/skip", "GET auth-requests/problems",
    "GET audit", "GET audit/export.csv", "GET notifications/invites", "POST notifications/invites",
}


def test_every_route_is_guarded_and_scoped_list_is_exact():
    panel = _routes("auth", "portal", "device", "sso", "gate")
    unguarded = {name for name, checks in panel.items() if not checks}
    assert unguarded == {"GET portal/brand.css", "GET portal/logo"}, "маршрут панели без проверки права"
    scoped = {name for name, checks in panel.items() if checks and all(c.scoped for c in checks)}
    assert scoped == OPEN_TO_SCOPED
    assert {c.permission for name in scoped for c in panel[name]} == SCOPED, "право разрешено в ограниченной роли, но ни один маршрут его не учитывает"


def test_scoped_principal_is_refused_by_default():
    p = Principal("admin", "x", {"users:read"}, groups=(uuid.uuid4(),))
    assert asyncio.run(need("users:read", scoped=True)(p)) is p
    with pytest.raises(HTTPException) as e:
        asyncio.run(need("users:read")(p))
    assert e.value.detail["code"] == "group_scope"


def test_role_permissions():
    assert RoleIn(name=" Кадры ", permissions=["users:write"]).permissions == ["users:read", "users:write"]
    for bad in (["admins:write"], ["auth:write"], ["*"], ["users"], []):
        with pytest.raises(ValidationError):
            RoleIn(name="x", permissions=bad)
    assert set(PERMISSIONS) == {p for p in ROLES["admin"] if not p.startswith("auth:")}, "своя роль не сильнее встроенной «Администратор»"


# --------------------------------------------------------------------------------------------- вид страниц
def png(width: int = 1, height: int = 1) -> bytes:
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", width, height) + b"\x08\x06\0\0\0" + bytes(20)


def svg(body: str = "", attrs: str = "") -> bytes:
    return f'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 9 9" {attrs}>{body}</svg>'.encode()


def test_logo_types():
    assert branding.check_logo(png()) == "image/png"
    assert branding.check_logo(b"\xef\xbb\xbf" + svg('<path d="M0 0h9"/><use href="#a"/><image href="data:image/png;base64,AA"/>')) == "image/svg+xml"


@pytest.mark.parametrize("raw", [
    b"", b"GIF89a" + bytes(60), b"\xff\xd8\xff" + bytes(60), png(3000, 1), png(0, 1), png()[:20], svg() + b" " * branding.LOGO_LIMIT, b"<html/>", b"<svg/>",
    svg("<script>alert(1)</script>"), svg("<SCRIPT/>"), svg(attrs='onload="alert(1)"'), svg("<foreignObject/>"), svg('<image href="https://example.org/x.png"/>'),
    svg('<a xlink:href="javascript:alert(1)"/>'), svg('<image href="data:image/svg+xml;base64,AA"/>'), b"<!DOCTYPE svg>" + svg(),
    b'<!DOCTYPE s [<!ENTITY a "aaaa">]>' + svg("&a;"),
])
def test_bad_logo(raw):
    with pytest.raises(ValueError, match="."):
        branding.check_logo(raw)


def test_any_color_is_readable():
    rgb = lambda s: tuple(bytes.fromhex(s[1:]))   # noqa: E731
    for color in [f"#{r:02x}{g:02x}{b:02x}" for r in range(0, 256, 51) for g in range(0, 256, 51) for b in range(0, 256, 51)]:
        for theme, surface in branding.SURFACE.items():
            c = {k: rgb(v) for k, v in branding.palette(color, theme).items()}
            assert branding.contrast(c["accent"], surface) >= 3, (color, theme)
            assert min(branding.contrast(c["on-accent"], c["accent"]), branding.contrast(c["on-accent"], c["accent-hover"])) >= 4.5, (color, theme)
            assert branding.contrast(c["accent-ink"], c["accent-soft"]) >= 4.5, (color, theme)
    assert branding.css("") == "" and branding.adjusted("#0a5c8f") == ["dark"] and branding.adjusted("#ffee00") == ["light"]


@pytest.mark.parametrize("bad", [{"color": "red"}, {"color": "#fff;}"}, {"url": "javascript:alert(1)"}, {"email": "a@b\nBcc: x"}, {"phone": "<b>"}, {"name": "x" * 61}])
def test_bad_branding(bad):
    with pytest.raises(ValidationError):
        branding.Branding(**bad)


# -------------------------------------------------------------------------------------------------- стенд
class Modern(Phone):
    """Приложение, которое умеет спросить число."""

    @property
    def auth(self) -> dict:
        return super().auth | {"X-MFA-Gate-Number": "1"}


def _modern(ctx: Ctx, name: str) -> Modern:
    phone = Modern(**vars(ctx.enroll(name)))
    ctx.ok(ctx.dev.get("/api/device/v1/ping", headers=phone.auth))
    return phone


def _decide(ctx: Ctx, phone: Phone, item: dict, number: int | None = None, decision: str = "approve") -> httpx.Response:
    body = {"decision": decision, "signature": phone.sign(item, decision)} | ({"number": number} if number else {})
    return ctx.dev.post(f"/api/device/v1/requests/{item['id']}/decision", headers=phone.auth, json=body)


def _admin(ctx: Ctx, login: str) -> httpx.Client:
    web = httpx.Client(base_url=URL, timeout=30, headers={"X-Forwarded-For": f"10.20.32.{secrets.randbelow(250) + 1}"})
    ctx.ok(web.post("/api/v1/auth/login", json={"login": login, "password": PASSWORD}))
    setup = ctx.ok(web.post("/api/v1/auth/totp-setup"))
    web.headers["X-CSRF-Token"] = ctx.ok(web.post(f"/api/v1/auth/totp-setup/{setup['factor_id']}", json={"code": totp.code_at(setup["secret"])}))["csrf"]
    return web


@pytest.fixture(scope="module")
def root(ctx) -> httpx.Client:
    login = f"people-root-{RUN}"
    _exec("api", "python", "-m", "mfa_gate", "create-admin", login, "--password-stdin", stdin=PASSWORD)
    return _admin(ctx, login)


@pytest.fixture
def numbers(ctx):
    ctx.ok(ctx.api.put("/api/v1/organization", json={"number_match": True}))
    yield
    ctx.ok(ctx.api.put("/api/v1/organization", json={"number_match": False}))


@contextmanager
def _radius_client(ctx: Ctx, **change):
    rc = ctx.radius_client
    url, body = f"/api/v1/radius-clients/{rc['id']}", {k: rc[k] for k in ("resource_id", "name", "address", "nas_identifier", "enabled", "first_factor")}
    ctx.ok(ctx.api.put(url, json=body | change))
    try:
        time.sleep(16)   # RADIUS перечитывает клиентов раз в 10–15 с
        yield
    finally:
        ctx.ok(ctx.api.put(url, json=body))
        time.sleep(16)


@stack
def test_number_in_portal_and_api(ctx, numbers):
    login = ctx.user("num")["login"]
    phone = _modern(ctx, "num")
    p = Portal()
    p.login(login)
    started = ctx.ok(p.post("/mfa/push"))
    item = ctx.pending(phone)[0]
    right = started["number"]
    assert 10 <= right <= 99 and item["number_required"] is True
    assert "number" not in item, "само число телефону не сообщается"
    assert ctx.ok(p.post("/mfa/push"))["number"] == right, "повторное нажатие показывает то же число"
    assert _decide(ctx, phone, item).json()["code"] == "number_required"
    wrong = 10 + (right - 9) % 90
    first = _decide(ctx, phone, item, wrong)
    assert (first.status_code, first.json()["code"]) == (422, "wrong_number") and "2" in first.json()["message"]
    assert _decide(ctx, phone, item, right).json()["status"] == "approved"
    assert ctx.ok(p.get(f"/mfa/push/{started['request_id']}", wait=5))["status"] == "approved"

    # три ошибки закрывают запрос: верное число уже не поможет
    ask = {"login": login, "password": PASSWORD, "number": True}
    made = ctx.ok(ctx.api.post("/api/v1/access-requests", json=ask))
    item = ctx.pending(phone)[0]
    wrong = 10 + (made["number"] - 9) % 90
    assert [_decide(ctx, phone, item, wrong).json()["code"] for _ in range(3)] == ["wrong_number", "wrong_number", "number_closed"]
    assert _decide(ctx, phone, item, made["number"]).status_code == 409
    done = ctx.ok(ctx.api.get(f"/api/v1/access-requests/{made['id']}"))
    assert (done["status"], done["reason"], done.get("number")) == ("rejected", "number_mismatch", None)
    journal = ctx.api.get("/api/v1/audit", params={"q": login, "size": 200}).text
    history = ctx.ok(ctx.api.get("/api/v1/auth-requests", params={"login": login}))["items"]
    assert "number_mismatch" in journal and f": {made['number']}," not in journal and all("number" not in r for r in history)

    # отказ числа не требует; программа, которая о числе не знает, и старое приложение работают как раньше
    ctx.ok(ctx.api.post("/api/v1/access-requests", json=ask))
    assert _decide(ctx, phone, ctx.pending(phone)[0], decision="deny").json()["status"] == "denied"
    old_agent = ctx.ok(ctx.api.post("/api/v1/access-requests", json={"login": login, "password": PASSWORD}))
    item = ctx.pending(phone)[0]
    assert old_agent.get("number") is None and item["number_required"] is False and _decide(ctx, phone, item).status_code == 200


@stack
def test_number_with_old_phones(ctx, numbers):
    login = ctx.user("num-old")["login"]
    old = ctx.enroll("num-old")
    ask = {"login": login, "password": PASSWORD, "number": True}
    assert ctx.ok(ctx.api.get("/api/v1/organization"))["old_phones"] >= 1
    assert ctx.ok(ctx.api.post("/api/v1/access-requests", json=ask)).get("number") is None, "сверять нечем — вход как раньше"
    assert _decide(ctx, old, ctx.pending(old)[0]).status_code == 200
    new = _modern(ctx, "num-old")
    made = ctx.ok(ctx.api.post("/api/v1/access-requests", json=ask))
    refused = _decide(ctx, old, ctx.pending(old)[0])
    assert refused.json()["code"] == "number_required" and "обновите" in refused.json()["message"], "старый телефон не обходит сверку"
    assert _decide(ctx, new, ctx.pending(new)[0], made["number"]).status_code == 200


@stack
def test_number_and_setup_in_radius(ctx, numbers):
    login = ctx.user("num-vpn")["login"]
    phone = _modern(ctx, "num-vpn")
    nobody = ctx.user("setup-vpn")["login"]
    # шлюз не отмечен как умеющий вопросы: число показать негде, подсказки нет
    t, box = in_thread(radius, login, PASSWORD, ctx.radius_secret, timeout=PUSH_TIMEOUT + 10)
    item = ctx.pending(phone)[0]
    assert item["number_required"] is False and _decide(ctx, phone, item).status_code == 200
    t.join()
    assert box["result"][0].code == rp.ACCESS_ACCEPT and _try(ctx, nobody, calling="10.9.8.7").code == rp.ACCESS_REJECT

    with _radius_client(ctx, ask_method=True, offer_setup=True):
        asked = _try(ctx, login)
        text = asked.text(rp.REPLY_MESSAGE)
        number = int("".join(c for c in text.split("число")[1][:5] if c.isdigit()))
        assert asked.code == rp.ACCESS_CHALLENGE and _decide(ctx, phone, ctx.pending(phone)[0], number).status_code == 200
        assert _try(ctx, login, "", state=asked.get(rp.STATE)).code == rp.ACCESS_ACCEPT
        assert _try(ctx, login, "", state=asked.get(rp.STATE)).code == rp.ACCESS_REJECT, "одобрение одноразовое"

        asked = _try(ctx, nobody, calling="10.9.8.7")
        assert asked.code == rp.ACCESS_CHALLENGE and URL in asked.text(rp.REPLY_MESSAGE)
        assert _try(ctx, nobody, "", state=asked.get(rp.STATE), calling="10.9.8.7").code == rp.ACCESS_REJECT, "ничего не настроил — отказ"
        for calling in (INSIDE.replace("198.51.100", "203.0.113"), "aa-bb-cc-dd-ee-ff"):
            assert _try(ctx, nobody, calling=calling).code == rp.ACCESS_REJECT, "вне разрешённых сетей подсказки нет"
        assert _try(ctx, nobody, "wrong", calling="10.9.8.7").code == rp.ACCESS_REJECT
        asked = _try(ctx, nobody, calling="10.9.8.7")
        ctx.phones["setup-vpn"] = new = _modern(ctx, "setup-vpn")
        again = _try(ctx, nobody, "", state=asked.get(rp.STATE), calling="10.9.8.7")
        number = int("".join(c for c in again.text(rp.REPLY_MESSAGE).split("число")[1][:5] if c.isdigit()))
        assert again.code == rp.ACCESS_CHALLENGE and _decide(ctx, new, ctx.pending(new)[0], number).status_code == 200
        assert _try(ctx, nobody, "", state=again.get(rp.STATE), calling="10.9.8.7").code == rp.ACCESS_ACCEPT


@stack
def test_reset_does_not_reveal_phones(ctx, numbers):
    login = ctx.user("num-reset")["login"]
    replies = [ctx.ok(Portal().post("/password/reset/push", {"login": x})) for x in (login, f"ghost-{RUN}")]
    assert replies[0].keys() == replies[1].keys() and all(10 <= x["number"] <= 99 for x in replies)


@stack
def test_scoped_role(ctx, root):
    mine, foreign = (ctx.ok(root.post("/api/v1/groups", json={"name": f"{n}-{RUN}", **extra}), 201) for n, extra in
                     (("свои", {"directory_group": f"CN=Own-{RUN}, DC=example,DC=org"}), ("чужие", {})))
    inside = ctx.user("scope-in", group_ids=[mine["id"]])
    outside = ctx.user("scope-out", group_ids=[foreign["id"]])
    mapped = ctx.user("scope-ldap")
    _exec("postgres", "psql", "-U", "mfagate", "-d", "mfagate", "-c",
          f"UPDATE users SET directory_groups = '[\"cn=own-{RUN},dc=example,dc=org\"]' WHERE id = '{mapped['id']}'")
    phones = {n: ctx.enroll(n) for n in ("scope-in", "scope-out")}
    for n, phone in phones.items():
        ctx.ok(ctx.api.post("/api/v1/access-requests", json={"login": ctx.users[n]["login"], "password": PASSWORD}))
        _decide(ctx, phone, ctx.pending(phone)[0])
    open_request = ctx.ok(ctx.api.post("/api/v1/access-requests", json={"login": outside["login"], "password": PASSWORD}))["id"]

    everything = sorted(SCOPED)
    refused = root.post("/api/v1/roles", json={"name": "x", "permissions": ["radius:read"], "group_ids": [mine["id"]]})
    assert refused.status_code == 422 and "radius:read" in refused.json()["message"]
    role = ctx.ok(root.post("/api/v1/roles", json={"name": f"Филиал {RUN}", "permissions": everything, "group_ids": [mine["id"]]}), 201)
    boss = ctx.ok(root.post("/api/v1/users", json={"login": f"scope-boss-{RUN}", "password": PASSWORD, "admin_role": role["code"]}), 201)
    web = _admin(ctx, boss["login"])
    me = ctx.ok(web.get("/api/v1/auth/me"))
    assert me["role_label"] == role["name"] and me["group_scope"] and sorted(me["permissions"]) == everything

    names = {u["login"] for u in ctx.ok(web.get("/api/v1/users", params={"size": 200}))["items"]}
    assert names == {inside["login"], mapped["login"]}, "свои — и по группе, и по сопоставленной группе каталога"
    others = (outside["login"], boss["login"], phones["scope-out"].device_id)
    for path in ("users/export.csv", "devices", "auth-requests", "auth-requests/export.csv", "audit", "audit/export.csv", "auth-requests/problems", "notifications/invites"):
        r = web.get(f"/api/v1/{path}", params={} if path.endswith("csv") else {"size": 200})
        assert r.status_code == 200, path
        assert not [x for x in others if x in r.text], f"{path}: видно чужое"
        if path in ("users/export.csv", "devices", "auth-requests", "auth-requests/export.csv", "audit"):
            assert inside["login"] in r.text, f"{path}: не видно своего"
    assert [g["name"] for g in ctx.ok(web.get("/api/v1/groups"))["items"]] == [mine["name"]]
    for path in ("resources", "policies", "organization"):
        assert web.get(f"/api/v1/{path}").status_code == 200, path
    today = ctx.ok(web.get("/api/v1/organization"))["now"][:10]
    for path in ("auth-requests", "auth-requests/export.csv", "audit", "audit/export.csv"):   # отбор по датам не расширяет видимость
        r = web.get(f"/api/v1/{path}", params={"date_from": today, "date_to": today, "resource": ""})
        assert r.status_code == 200 and not [x for x in others if x in r.text], f"{path} с датами: видно чужое"

    # каждый маршрут с адресом сотрудника, телефона или запроса — на чужом
    ids = {"user_id": outside["id"], "device_id": phones["scope-out"].device_id, "request_id": open_request}
    body = {"display_name": "x", "code": "123456", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "reason": "проверка"}
    tried = 0
    for name in sorted(OPEN_TO_SCOPED):
        method, path = name.split(" ", 1)
        if "{" not in path:
            continue
        path = path.format_map({k: ids.get(k, str(uuid.uuid4())) for k in ("user_id", "device_id", "request_id", "key_id", "factor_id", "link_id")})
        r = web.request(method, f"/api/v1/{path}", **({} if method in ("GET", "DELETE") else {"json": body}))
        assert r.status_code == 404, f"{name}: {r.status_code} {r.text}"
        tried += 1
    assert tried == sum("{" in n for n in OPEN_TO_SCOPED)
    assert ctx.ok(ctx.api.get(f"/api/v1/users/{outside["id"]}"))["device_list"][0]["status"] == "active", "чужой сотрудник не тронут"
    invited = web.post("/api/v1/notifications/invites", json={"user_ids": [outside["id"]]})
    assert invited.status_code != 200 or outside["login"] not in invited.text and not invited.json().get("sent"), invited.text

    # закрыто целиком
    for name in sorted(set(_routes("auth", "portal", "device", "sso", "gate")) - OPEN_TO_SCOPED - {"GET portal/brand.css", "GET portal/logo"}):
        method, path = name.split(" ", 1)
        path = path.replace("{kind}", "telegram").replace("{what}", "mail")
        path = "/".join(str(uuid.uuid4()) if part.startswith("{") else part for part in path.split("/"))
        assert web.request(method, f"/api/v1/{path}").status_code == 403, name

    # свои: можно менять, но не вывести из-под ограничения и не выдать лишнего
    ctx.ok(web.patch(f"/api/v1/users/{inside['id']}", json={"display_name": "Свой"}))
    assert web.patch(f"/api/v1/users/{inside['id']}", json={"group_ids": [foreign["id"]]}).status_code in (403, 422)
    assert web.patch(f"/api/v1/users/{inside['id']}", json={"admin_role": role["code"]}).status_code == 403
    assert web.post("/api/v1/users", json={"login": f"scope-x-{RUN}", "password": PASSWORD}).status_code in (403, 422), "новый сотрудник — только в своей группе"
    made = ctx.ok(web.post("/api/v1/users", json={"login": f"scope-y-{RUN}", "password": PASSWORD, "group_ids": [mine["id"]]}), 201)
    ctx.ok(web.delete(f"/api/v1/users/{made['id']}"), 204)
    # почтой программы за единым входом узнают человека: роль группы её не задаёт, а чужую не повторит никто, кроме главного администратора
    mail = {"email": f"boss-{RUN}@example.org"}
    new = {"login": f"scope-z-{RUN}", "password": PASSWORD, "group_ids": [mine["id"]]}
    assert web.post("/api/v1/users", json=new | mail).json()["code"] == "identity"
    assert web.patch(f"/api/v1/users/{inside['id']}", json=mail).json()["code"] == "identity"
    ctx.ok(web.patch(f"/api/v1/users/{inside['id']}", json={"email": ""}))
    ctx.ok(root.patch(f"/api/v1/users/{outside['id']}", json=mail))
    assert ctx.api.patch(f"/api/v1/users/{inside['id']}", json={"email": mail["email"].upper()}).json()["code"] == "identity"
    rows = ctx.ok(ctx.api.post("/api/v1/users/import", json={"csv": f"login;email\n{inside['login']};{mail['email']}"}))["rows"]
    assert rows[0]["action"] == "error"

    assert root.delete(f"/api/v1/roles/{role['id']}").json()["code"] == "role_in_use"
    # изменение роли действует в открытом сеансе
    ctx.ok(root.put(f"/api/v1/roles/{role['id']}", json={"name": role["name"], "permissions": ["devices:read"], "group_ids": [mine["id"]]}))
    assert web.get("/api/v1/users").status_code == 403 and web.get("/api/v1/devices").status_code == 200
    ctx.ok(root.patch(f"/api/v1/users/{boss['id']}", json={"admin_role": None}))
    assert web.get("/api/v1/devices").status_code == 401
    ctx.ok(root.delete(f"/api/v1/roles/{role['id']}"), 204)


@stack
def test_role_cannot_grant_more_than_it_has(ctx, root):
    role = ctx.ok(root.post("/api/v1/roles", json={"name": f"Ключи {RUN}", "permissions": ["apiclients:write", "users:write", "devices:write", "admins:read"]}), 201)
    boss = ctx.ok(root.post("/api/v1/users", json={"login": f"keys-boss-{RUN}", "password": PASSWORD, "admin_role": role["code"]}), 201)
    web = _admin(ctx, boss["login"])
    chief = ctx.ok(root.get("/api/v1/users", params={"q": f"people-root-{RUN}"}))["items"][0]["id"]
    for method, path, body in (
        ("POST", "roles", {"name": "x", "permissions": ["users:read"]}), ("PUT", f"roles/{role['id']}", {"name": "x", "permissions": ["radius:write"]}),
        ("DELETE", f"roles/{role['id']}", None), ("PATCH", f"users/{boss['id']}", {"admin_role": "superadmin"}),
        ("PATCH", f"users/{chief}", {"password": "Hijacked-Password-1"}), ("POST", f"users/{chief}/enrollment", None), ("DELETE", f"users/{chief}", None),
        ("POST", "users", {"login": f"new-root-{RUN}", "password": PASSWORD, "admin_role": "auditor"}),
        ("POST", "api-clients", {"name": f"k1-{RUN}", "scopes": ["radius:write"]}),
    ):
        r = web.request(method, f"/api/v1/{path}", **({"json": body} if body else {}))
        assert r.status_code == 403, f"{method} {path}: {r.status_code} {r.text}"
    own = ctx.ok(web.post("/api/v1/api-clients", json={"name": f"k3-{RUN}", "scopes": ["users:read"]}), 201)
    strong = ctx.ok(root.post("/api/v1/api-clients", json={"name": f"k4-{RUN}", "scopes": ["radius:write"]}), 201)
    assert web.put(f"/api/v1/api-clients/{own['id']}", json={"name": f"k3-{RUN}", "scopes": ["system:write"]}).status_code == 403
    assert web.post(f"/api/v1/api-clients/{strong['id']}/rotate").status_code == 403, "секрет чужого сильного ключа — тоже повышение прав"
    assert ctx.api.post("/api/v1/roles", json={"name": "x", "permissions": ["users:read"]}).status_code == 403


@stack
def test_branding(ctx, root):
    page = lambda: ctx.ok(httpx.get(f"{URL}/api/v1/portal/app"))["brand"]   # noqa: E731
    assert not any(page().values()) and httpx.get(f"{URL}/api/v1/portal/brand.css").text == "" and httpx.get(f"{URL}/api/v1/portal/logo").status_code == 404
    body = {"name": "Пример", "color": "#0a7d5a", "contact": "Поддержка", "phone": "+7 000 000-00-00", "email": "help@example.org", "url": "https://help.example.org/"}
    try:
        ctx.ok(root.put("/api/v1/branding", json=body | {"logo": base64.b64encode(svg()).decode()}))
        shown = page()
        assert shown["name"] == "Пример" and shown["email"] == "help@example.org"
        logo = httpx.get(URL + shown["logo"])
        assert logo.headers["content-type"].startswith("image/svg+xml") and logo.headers["content-security-policy"] == branding.LOGO_CSP
        assert logo.headers["x-content-type-options"] == "nosniff"
        assert "--accent:" in httpx.get(f"{URL}/api/v1/portal/brand.css").text
        assert root.put("/api/v1/branding", json=body | {"logo": base64.b64encode(svg("<script/>")).decode()}).status_code == 422
        ctx.ok(root.put("/api/v1/branding", json=body))
        assert page()["logo"] == shown["logo"], "без поля logo прежний остаётся"
    finally:
        ctx.ok(root.put("/api/v1/branding", json={"logo": ""}))
    assert not any(page().values())
