"""Условия правил входа, выбор способа по RADIUS, пропуск входа администратором, выгрузка и загрузка CSV — на работающем стенде.

Запуск: scripts/e2e.sh или вручную с переменными test_stack.py; MFA_GATE_TEST_PROJECT — имя compose-проекта (сдвинуть время в базе, завести администратора).
"""
from __future__ import annotations

import csv
import io
import os
import secrets
import subprocess
import time
from contextlib import contextmanager

import httpx
import pytest
from test_stack import PUSH_TIMEOUT, RUN, URL, Ctx, Portal, _enroll_by_uri, _signed_in, _site, _totp_user, ctx, in_thread, radius  # noqa: F401 — ctx: фикстура стенда

from mfa_gate.radius import packet as rp
from mfa_gate.security import totp

PROJECT = os.environ.get("MFA_GATE_TEST_PROJECT")
pytestmark = [pytest.mark.stack, pytest.mark.skipif(not URL, reason="нет MFA_GATE_TEST_URL — стенд не поднят")]
needs_docker = pytest.mark.skipif(not PROJECT, reason="нет MFA_GATE_TEST_PROJECT")
PASSWORD = "Correct-Horse-Battery-1"
INSIDE, OUTSIDE, MAC = "198.51.100.7", "203.0.113.7", "aa-bb-cc-dd-ee-ff"


def _exec(service: str, *cmd: str, stdin: str = "") -> str:
    done = subprocess.run(["docker", "exec", "-i", f"{PROJECT}-{service}-1", *cmd], input=stdin, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    return done.stdout


@contextmanager
def _rule(ctx: Ctx, **body):
    """Правило только для своих сотрудников: остальные тесты на стенде его не замечают."""
    group = ctx.ok(ctx.api.post("/api/v1/groups", json={"name": f"rule-{secrets.token_hex(3)}"}), 201)
    made = ctx.ok(ctx.api.post("/api/v1/policies", json={"name": group["name"], "priority": 1, "groups": [group["name"]], **body}), 201)
    try:
        yield group["id"], made
    finally:
        ctx.ok(ctx.api.delete(f"/api/v1/policies/{made['id']}"), 204)


def _join(ctx: Ctx, name: str, group_id: str) -> None:
    ctx.ok(ctx.api.patch(f"/api/v1/users/{ctx.users[name]['id']}", json={"group_ids": [group_id]}))


def _try(ctx: Ctx, login: str, password: str = PASSWORD, calling: str = INSIDE, **kw) -> rp.Packet:
    pkt, _ = radius(login, password, ctx.radius_secret, calling=calling, **kw)
    assert pkt is not None
    return pkt


def test_network_condition(ctx):
    login = ctx.user("net-allow")["login"]
    with _rule(ctx, action="allow", networks=["198.51.100.0/24"]) as (group, _):
        _join(ctx, "net-allow", group)
        assert _try(ctx, login).code == rp.ACCESS_ACCEPT
        assert _try(ctx, login, calling=OUTSIDE).code == rp.ACCESS_REJECT, "вне сети нужен второй фактор, а его нет"
        assert _try(ctx, login, calling=MAC).code == rp.ACCESS_REJECT, "адрес неизвестен — послабление не действует"
    with _rule(ctx, action="deny", networks=["198.51.100.0/24"]) as (group, _):
        login, _secret = _totp_user(ctx, "net-deny")
        _join(ctx, "net-deny", group)
        assert _try(ctx, login).code == rp.ACCESS_REJECT
        assert _try(ctx, login, calling=OUTSIDE).code == rp.ACCESS_CHALLENGE
        assert _try(ctx, login, calling=MAC).code == rp.ACCESS_REJECT, "адрес неизвестен — запрет действует"


def test_device_condition(ctx):   # не запускалась: нужен стенд (scripts/e2e.sh)
    login = ctx.user("dev-allow")["login"]
    with _rule(ctx, action="allow", devices=[MAC]) as (group, _):
        _join(ctx, "dev-allow", group)
        assert _try(ctx, login, calling="AA:BB:CC:DD:EE:FF").code == rp.ACCESS_ACCEPT, "тот же MAC в другой записи"
        assert _try(ctx, login, calling=INSIDE).code == rp.ACCESS_REJECT, "другое устройство — правило не подходит"

def test_hours_follow_organization_timezone(ctx):
    user = ctx.user("hours")
    before = ctx.ok(ctx.api.get("/api/v1/organization"))["timezone"]
    assert ctx.api.put("/api/v1/organization", json={"timezone": "Mars/Base"}).status_code == 422

    def action(**params) -> str:
        got = ctx.ok(ctx.api.get(f"/api/v1/users/{user['id']}/access", params={"ip": INSIDE, **params}))
        return next(i for i in got["items"] if i["resource_id"] == ctx.resource["id"])["action"]
    with _rule(ctx, action="allow", weekdays=[1], time_from="22:00", time_to="06:00") as (group, _):
        _join(ctx, "hours", group)
        try:
            ctx.ok(ctx.api.put("/api/v1/organization", json={"timezone": "Asia/Yekaterinburg"}))
            for at, expected in (("2026-12-28T21:59", "deny"), ("2026-12-28T22:00", "allow"), ("2026-12-29T05:59", "allow"), ("2026-12-29T06:00", "deny"),
                                 ("2026-12-28T17:00:00Z", "allow"), ("2026-12-28T16:59:00Z", "deny")):   # Екатеринбург — UTC+5
                assert action(at=at) == expected, at
        finally:
            ctx.ok(ctx.api.put("/api/v1/organization", json={"timezone": before}))
    # правило на «сейчас» и на «не сейчас» — настоящим входом
    now = ctx.ok(ctx.api.get("/api/v1/organization"))["now"]
    hour = int(now[11:13])
    for start, end, code in ((hour, (hour + 2) % 24, rp.ACCESS_ACCEPT), ((hour + 3) % 24, (hour + 4) % 24, rp.ACCESS_REJECT)):
        with _rule(ctx, action="allow", time_from=f"{start:02}:00", time_to=f"{end:02}:00") as (group, _):
            _join(ctx, "hours", group)
            assert _try(ctx, user["login"]).code == code


def test_effective_access(ctx):
    user = ctx.user("access")
    site = _site(ctx, "Закрытый сайт", protocol="oidc", redirect_uris=["https://closed.example.org/cb"], groups=[f"никто-{RUN}"])
    with _rule(ctx, action="allow", networks=["198.51.100.0/24"], resource_ids=[ctx.resource["id"], site["id"]]) as (group, rule):
        _join(ctx, "access", group)
        url = f"/api/v1/users/{user['id']}/access"
        by = lambda **p: {i["resource"]: i for i in ctx.ok(ctx.api.get(url, params=p))["items"]}   # noqa: E731
        inside = by(ip=INSIDE)
        assert inside[ctx.resource["name"]] | {"resource_id": ""} == {"resource_id": "", "resource": ctx.resource["name"], "action": "allow", "why": None,
                                                                      "policy": rule["name"], "methods": [], "ready": [], "remember_hours": 0}
        assert inside[site["name"]]["why"] == "site_groups" and inside["Личный кабинет"]["why"] == "no_factor"
        assert by()[ctx.resource["name"]]["why"] == "no_factor", "адрес неизвестен"
        assert ctx.api.get(url, params={"ip": "office"}).status_code == 422


def test_second_factor_is_not_asked_again(ctx):
    login, secret = _totp_user(ctx, "again")
    fresh = iter(range(-30, 60, 30))

    def confirm(calling: str = INSIDE) -> None:
        asked = _try(ctx, login, calling=calling)
        assert asked.code == rp.ACCESS_CHALLENGE
        nonlocal fresh
        for shift in fresh:   # следующий ещё не использованный код
            if _try(ctx, login, totp.code_at(secret, time.time() + shift), calling, state=asked.get(rp.STATE)).code == rp.ACCESS_ACCEPT:
                return
            asked = _try(ctx, login, calling=calling)
        time.sleep(31)
        assert _try(ctx, login, totp.code_at(secret, time.time() + 30), calling, state=asked.get(rp.STATE)).code == rp.ACCESS_ACCEPT

    with _rule(ctx, remember_hours=2) as (group, _):
        _join(ctx, "again", group)
        assert _try(ctx, login).code == rp.ACCESS_CHALLENGE, "ещё не подтверждал"
        confirm()
        assert _try(ctx, login).code == rp.ACCESS_ACCEPT, "тот же адрес и ресурс — только пароль"
        assert _try(ctx, login, "wrong").code == rp.ACCESS_REJECT, "пароль проверяется всегда"
        assert _try(ctx, login, calling=OUTSIDE).code == rp.ACCESS_CHALLENGE, "другой адрес"
        assert _try(ctx, login, calling=MAC).code == rp.ACCESS_CHALLENGE, "неизвестный адрес"
        other = ctx.ok(ctx.api.post("/api/v1/resources", json={"name": f"Другой ресурс {RUN}"}), 201)
        ask = lambda resource: ctx.ok(ctx.api.post("/api/v1/access-requests", json={"login": login, "password": PASSWORD, "resource_id": resource, "source_ip": INSIDE}))["status"]   # noqa: E731
        assert ask(other["id"]) == "challenge" and ask(ctx.resource["id"]) == "accepted"
        last = ctx.ok(ctx.api.get("/api/v1/auth-requests", params={"login": login, "reason": "remembered"}))["items"][0]
        assert last["status"] == "allowed" and "недавно" in last["reason_text"]

        if PROJECT:   # прошло чуть меньше и чуть больше двух часов
            shift = lambda t: _exec("postgres", "psql", "-U", "mfagate", "-d", "mfagate", "-c",   # noqa: E731
                                    f"UPDATE auth_requests SET decided_at = now() - interval '{t}' WHERE login = '{login}' AND status = 'approved'")
            shift("119 minutes")
            assert _try(ctx, login).code == rp.ACCESS_ACCEPT
            shift("121 minutes")
            assert _try(ctx, login).code == rp.ACCESS_CHALLENGE, "пропущенные входы срок не продлевают"
            shift("1 minute")
            assert _try(ctx, login).code == rp.ACCESS_ACCEPT
        # отзыв любого способа, смена пароля и отключение возвращают вопрос
        uid = ctx.users["again"]["id"]
        issued = ctx.ok(ctx.api.post(f"/api/v1/users/{uid}/totp"))
        ctx.ok(ctx.api.delete(f"/api/v1/users/{uid}/totp/{issued['factor_id']}"), 204)
        assert _try(ctx, login).code == rp.ACCESS_CHALLENGE
        for change in ({"password": PASSWORD}, {"status": "disabled"}):
            confirm()
            assert _try(ctx, login).code == rp.ACCESS_ACCEPT
            ctx.ok(ctx.api.patch(f"/api/v1/users/{uid}", json=change))
            ctx.ok(ctx.api.patch(f"/api/v1/users/{uid}", json={"status": "active"}))
            assert _try(ctx, login).code == rp.ACCESS_CHALLENGE, change
    assert _try(ctx, login).code == rp.ACCESS_CHALLENGE, "без правила спрашивает всегда"


def test_code_and_phone_are_both_required(ctx):
    """Правило «код и телефон»: вход проходит, только когда приняты и верный код, и подтверждение на телефоне. «Не спрашивать повторно» не действует."""
    login, secret = _totp_user(ctx, "both-rule")
    phone = ctx.enroll("both-rule")
    with _rule(ctx, require_both=True, remember_hours=2) as (group, _):
        _join(ctx, "both-rule", group)
        assert _try(ctx, login).code == rp.ACCESS_REJECT, "одного пароля мало, код не спрашивают — отказ"
        assert _try(ctx, login, f"{PASSWORD},000000").code == rp.ACCESS_REJECT, "неверный код"
        t, box = in_thread(radius, login, f"{PASSWORD},{totp.code_at(secret)}", ctx.radius_secret, timeout=PUSH_TIMEOUT + 10)
        items = ctx.pending(phone, wait=10)
        assert len(items) == 1, "код принят — спрашивают телефон"
        assert ctx.ok(ctx.decide(phone, items[0], "approve"))["status"] == "approved"
        t.join()
        assert box["result"][0].code == rp.ACCESS_ACCEPT
        assert _try(ctx, login).code == rp.ACCESS_REJECT, "повторный вход только по паролю — не проходит"


def test_radius_asks_which_method(ctx):
    login, secret = _totp_user(ctx, "ask")
    phone = ctx.enroll("ask")
    rc = ctx.radius_client
    url, body = f"/api/v1/radius-clients/{rc['id']}", {k: rc[k] for k in ("resource_id", "name", "address", "nas_identifier", "enabled", "first_factor")}
    assert rc["ask_method"] is False
    ctx.ok(ctx.api.put(url, json={**body, "ask_method": True}))
    try:
        time.sleep(16)   # RADIUS перечитывает клиентов раз в 10–15 с
        asked = _try(ctx, login)
        assert asked.code == rp.ACCESS_CHALLENGE and "1 — запрос на телефон" in asked.text(rp.REPLY_MESSAGE) and ctx.pending(phone, wait=0) == []
        state = asked.get(rp.STATE)
        first, one = in_thread(radius, login, "1", ctx.radius_secret, state=state, timeout=PUSH_TIMEOUT + 10)
        item = ctx.pending(phone)[0]
        again, two = in_thread(radius, login, "1", ctx.radius_secret, state=state, timeout=PUSH_TIMEOUT + 10)   # шлюз не дождался и повторил новым пакетом
        time.sleep(1)
        assert len(ctx.pending(phone, wait=0)) == 1
        ctx.ok(ctx.decide(phone, item, "approve"))
        first.join()
        again.join()
        assert one["result"][0].code == two["result"][0].code == rp.ACCESS_ACCEPT
        asked = _try(ctx, login)
        assert _try(ctx, login, totp.code_at(secret), state=asked.get(rp.STATE)).code == rp.ACCESS_ACCEPT
        asked = _try(ctx, login)
        assert _try(ctx, login, "7", state=asked.get(rp.STATE)).code == rp.ACCESS_REJECT
        only_code, _ = _totp_user(ctx, "ask-code")
        assert "1 —" not in _try(ctx, only_code).text(rp.REPLY_MESSAGE), "выбирать не из чего"
    finally:
        ctx.ok(ctx.api.put(url, json=body))
        time.sleep(16)


def test_history_filters_and_csv(ctx):
    login = f"=csv-{RUN}"   # логин, который Excel счёл бы формулой
    ctx.ok(ctx.api.post("/api/v1/users", json={"login": login, "password": PASSWORD}), 201)
    _try(ctx, login)
    today = ctx.ok(ctx.api.get("/api/v1/organization"))["now"][:10]
    count = lambda path="/api/v1/auth-requests", **p: ctx.ok(ctx.api.get(path, params=p))["total"]   # noqa: E731
    assert count(login=login, date_from=today, date_to=today, resource=ctx.resource["name"].upper()) == 1
    assert count(login=login, date_to="2020-01-01") == count(login=login, resource="нет такого") == count(login=login, method="push") == 0
    assert count(login=login, date_from="2999-01-01") == 0 and ctx.api.get("/api/v1/auth-requests", params={"date_from": "вчера"}).status_code == 422
    assert count("/api/v1/audit", resource=ctx.resource["name"], date_from=today) > 0 == count("/api/v1/audit", resource=ctx.resource["name"], date_to="2020-01-01")
    assert count("/api/v1/audit", method="totp", event="auth.accept") < count("/api/v1/audit", event="auth.accept")
    text = ctx.api.get("/api/v1/auth-requests/export.csv", params={"login": login}).content.decode("utf-8-sig")
    rows = list(csv.DictReader(io.StringIO(text), delimiter=";"))
    assert len(rows) == 1 and rows[0]["login"] == "'" + login and rows[0]["reason"] == "no_factor" and rows[0]["resource"] == ctx.resource["name"]


def test_users_csv_round_trip(ctx):
    group = ctx.ok(ctx.api.post("/api/v1/groups", json={"name": f"Склад {RUN}"}), 201)
    ctx.user("csv-old")
    load = lambda text, apply=False: ctx.api.post("/api/v1/users/import", json={"csv": text, "apply": apply})   # noqa: E731
    head = "login;display_name;phone;groups;password\n"
    bad = head + f"csv-new-{RUN};Новый;;Нет такой группы;{PASSWORD}\ncsv-old-{RUN};Старый;;;\n"
    seen = ctx.ok(load(bad))
    assert seen["count"] == {"create": 0, "update": 1, "same": 0, "error": 1} and "Нет такой группы" in seen["rows"][0]["errors"][0] and not seen["applied"]
    assert load(bad, True).status_code == 422
    good = head + f"csv-new-{RUN};Новый;+7 900;{group['name']};{PASSWORD}\ncsv-old-{RUN};Старый;;;\n"
    assert PASSWORD not in load(good).text
    find = lambda q: ctx.ok(ctx.api.get("/api/v1/users", params={"q": q}))["items"]   # noqa: E731
    assert not find(f"csv-new-{RUN}") and find(f"csv-old-{RUN}")[0]["display_name"] == "csv-old", "просмотр ничего не меняет"
    assert ctx.ok(load(good, True))["applied"]
    new = find(f"csv-new-{RUN}")[0]
    assert (new["display_name"], new["phone"], [g["name"] for g in new["groups"]], new["source"]) == ("Новый", "+7 900", [group["name"]], "local")
    assert find(f"csv-old-{RUN}")[0]["display_name"] == "Старый"
    login, _ = f"csv-new-{RUN}", ctx.ok(Portal().c.post("/api/v1/portal/login", json={"login": f"csv-new-{RUN}", "password": PASSWORD}))
    out = ctx.api.get("/api/v1/users/export.csv").content.decode("utf-8-sig")
    lines = [line for line in out.splitlines() if login in line or line.startswith("login")]
    assert "'+7 900" in lines[1]
    back = ctx.ok(load("\n".join(lines)))
    assert back["count"] == {"create": 0, "update": 0, "same": 1, "error": 0} and set(back["ignored"]) == {"admin_role", "last_login_at"}


@needs_docker
def test_admin_skips_one_login(ctx):
    root = f"skip-root-{RUN}"
    _exec("api", "python", "-m", "mfa_gate", "create-admin", root, "--password-stdin", stdin=PASSWORD)
    web = httpx.Client(base_url=URL, timeout=20, headers={"X-Forwarded-For": "10.20.31.1"})
    ctx.ok(web.post("/api/v1/auth/login", json={"login": root, "password": PASSWORD}))
    setup = ctx.ok(web.post("/api/v1/auth/totp-setup"))
    me = ctx.ok(web.post(f"/api/v1/auth/totp-setup/{setup['factor_id']}", json={"code": totp.code_at(setup["secret"])}))
    web.headers["X-CSRF-Token"] = me["csrf"]
    skip = lambda request_id, reason="Телефон в ремонте, проверен звонком", c=web: c.post(f"/api/v1/auth-requests/{request_id}/skip", json={"reason": reason})   # noqa: E731

    login = ctx.user("skip")["login"]
    phone = ctx.enroll("skip")
    with _rule(ctx, remember_hours=2) as (group, _):
        _join(ctx, "skip", group)
        t, box = in_thread(radius, login, PASSWORD, ctx.radius_secret, timeout=PUSH_TIMEOUT + 10)
        item = ctx.pending(phone)[0]
        assert skip(item["id"], "  ").status_code == 422, "без причины нельзя"
        assert skip(item["id"], c=ctx.api).status_code == 403, "ключ API — не человек"
        done = ctx.ok(skip(item["id"]))
        t.join()
        assert done["reason"] == "admin_skip" and box["result"][0].code == rp.ACCESS_ACCEPT
        assert skip(item["id"]).status_code == 409 and ctx.decide(phone, item, "deny").status_code == 409, "решение одно"
        event = ctx.ok(ctx.api.get("/api/v1/audit", params={"event": "auth.admin_skip", "actor": root}))["items"][0]
        assert (event["target"], event["severity"], event["details"]["comment"]) == (login, "warning", "Телефон в ремонте, проверен звонком")
        t, box = in_thread(radius, login, PASSWORD, ctx.radius_secret, timeout=PUSH_TIMEOUT + 10)
        ctx.ok(ctx.decide(phone, ctx.pending(phone)[0], "deny"))   # пропуск не считается подтверждением: спросили снова
        t.join()
        assert box["result"][0].code == rp.ACCESS_REJECT

    # свой вход, вход в кабинет и чужой запрос кода не пропускаются
    uid = ctx.ok(web.get("/api/v1/users", params={"q": root}))["items"][0]["id"]
    _enroll_by_uri(ctx, ctx.ok(web.post(f"/api/v1/users/{uid}/enrollment"))["uri"], "root")
    mine = ctx.ok(ctx.api.post("/api/v1/access-requests", json={"login": root, "password": PASSWORD}))
    assert mine["status"] == "pending" and skip(mine["id"]).json()["code"] == "own_request"
    p = Portal()
    p.login(login)
    assert skip(ctx.ok(p.post("/mfa/push"))["request_id"]).json()["code"] == "not_skippable"
    coder, _ = _totp_user(ctx, "skip-code")
    asked = ctx.ok(ctx.api.post("/api/v1/access-requests", json={"login": coder, "password": PASSWORD}))
    assert asked["status"] == "challenge" and skip(asked["id"]).json()["code"] == "not_skippable"


def test_portal_and_sites_check_address(ctx):
    site = _site(ctx, "Сайт по адресу", protocol="oidc", redirect_uris=["https://net.example.org/cb"], launch_url="https://net.example.org/")
    p, _ = _signed_in(ctx, "net-site")   # браузер из 10.20.30.0/24
    listed = lambda: site["name"] in [a["name"] for a in ctx.ok(p.get("/apps"))["items"]]   # noqa: E731
    assert listed()
    with _rule(ctx, action="deny", networks=["10.20.30.0/24"], resource_ids=[site["id"]]) as (group, _):
        _join(ctx, "net-site", group)
        assert not listed()
        p.c.headers["X-Forwarded-For"] = OUTSIDE
        assert listed(), "с другого адреса правило не действует"
    with _rule(ctx, action="deny", networks=["10.20.30.0/24"]) as (group, _):
        _join(ctx, "net-site", group)
        Portal("10.20.30.200").login(f"net-site-{RUN}", status=401)
        Portal(OUTSIDE).login(f"net-site-{RUN}")
