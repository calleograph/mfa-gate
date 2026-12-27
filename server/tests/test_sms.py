"""Код по SMS: настройки шлюза, запрос, номера; на стенде — вход всеми путями, пределы и сбои шлюза."""
from __future__ import annotations

import os
import secrets
import subprocess
import time
import uuid

import pytest
from fake_sinks import FakeSms
from test_policies import PROJECT, _join, _rule
from test_stack import RUN, URL, Portal, _totp_user, ctx, radius  # noqa: F401 — ctx: фикстура стенда

from mfa_gate.radius import packet as rp
from mfa_gate.security import totp
from mfa_gate.services import sms

URL_OK = "https://sms.example.org/send"


# ------------------------------------------------------------------------------------------------ без стенда
@pytest.mark.parametrize(("raw", "expected"), [
    ("+7 (900) 000-00-01", "79000000001"), ("8 900 000 00 01", "79000000001"), ("+49 151 00000001", "4915100000001"), ("7-900-000-00-01", "79000000001"),
    ("9000000001", None), ("1234", None), ("+79000000001, 101", None), ("79000000001;79000000002", None), ("", None), (None, None), ("٧٩٠٠٠٠٠٠٠٠١", None)])
def test_number(raw, expected):
    assert sms.number(raw) == expected


@pytest.mark.parametrize("bad", [
    {"url": "http://sms.example.org/"}, {"url": "https://user:pass@sms.example.org/"}, {"url": "https://sms.example.org/{secret}"}, {"url": "https://"},
    {"url": "https://sms.example.org:99999/"}, {"headers": "Host: other.example.org"}, {"headers": "без двоеточия"}, {"headers": "Authorization: Bearer abc"},
    {"headers": "X-Name: имя"}, {"body": "to={phone}"}, {"body": "to={phone}\ntext={text}\napi_key=abc"}, {"format": "json", "body": "to={phone}"},
    {"format": "json", "body": '{"to":"{phone}","text":"{text}","auth":{"token":"abc"}}'}, {"format": "json", "method": "GET", "body": '{"a":"{phone}{text}"}'},
    {"success_code": 302}, {"ca_cert": "нет"}, {"url": "https://sms.example.org/send?api_key=abc"}])
def test_settings_are_checked(bad):
    with pytest.raises(ValueError):
        sms.Sms(**({"enabled": True, "url": URL_OK} | bad))


def test_request_is_built_from_template():
    text = 'Код "1" {secret}\nконец'
    form = sms.Sms(url=URL_OK, body="to={phone}\ntext={text}\nkey={secret}").request("79000000001", text, "s3cret")
    assert form["data"] == {"to": "79000000001", "text": text, "key": "s3cret"}, "подставленное не подставляется второй раз"
    made = sms.Sms(url=URL_OK, format="json", headers="Authorization: Bearer {secret}", body='{"messages":[{"to":"+{phone}","text":"{text}"}],"n":1}').request("7", text, "k")
    assert made["json"] == {"messages": [{"to": "+7", "text": text}], "n": 1} and made["headers"] == {"Authorization": "Bearer k"}
    got = sms.Sms(url=URL_OK + "?v=1", method="GET").request("7", "а&б=в", "")
    assert "data" not in got and got["url"].startswith(URL_OK + "?v=1&to=7&text=") and "а&б" not in got["url"]


def test_message_fits_one_sms(monkeypatch):
    monkeypatch.setattr(sms.settings(), "server_name", "Очень длинное название организации и её сервера")
    assert len(sms.message("123456")) <= 70 and "123456" in sms.message("123456")


def test_code_depends_on_request(monkeypatch):
    monkeypatch.setattr(sms.settings(), "master_key", "k" * 44)
    one = uuid.uuid4()
    assert sms.code(one, "a") == sms.code(one, "a") and len(sms.code(one, "a")) == 6
    assert len({sms.code(one, str(n)) for n in range(50)}) > 45


async def test_send_does_not_follow_redirects_and_hides_secrets(monkeypatch):
    fake, other = FakeSms(), FakeSms()
    cfg = sms.Sms(url=fake.url, ca_cert=fake.pem, body="to={phone}\ntext={text}\nkey={secret}", success_text='"status":"ok"')
    try:
        status, answer = await sms.send(cfg, "s3cret", "79000000001", "Код 123456")
        assert status == 200 and fake.requests[0]["data"]["key"] == "s3cret"
        fake.reply = (200, {}, '{"error":"bad key s3cret for 79000000001 code 123456"}')
        with pytest.raises(sms.SmsError) as err:
            await sms.send(cfg, "s3cret", "79000000001", "Код 123456")
        assert not any(x in str(err.value) for x in ("s3cret", "79000000001", "123456"))
        fake.reply = (302, {"location": other.url}, "")
        with pytest.raises(sms.SmsError, match="перенаправляет"):
            await sms.send(cfg, "", "7", "x")
        assert not other.requests
        with pytest.raises(sms.NotSent, match="сертификату"):
            await sms.send(cfg.model_copy(update={"ca_cert": other.pem}), "", "7", "x")
        fake.reply = None
        monkeypatch.setattr(sms, "TIMEOUT", 1)
        with pytest.raises(sms.SmsError) as err:
            await sms.send(cfg, "", "7", "x")
        assert not isinstance(err.value, sms.NotSent), "шлюз мог принять сообщение: повтор оплатили бы дважды"
    finally:
        fake.stop()
        other.stop()
    with pytest.raises(sms.NotSent):
        await sms.send(cfg, "", "7", "x")


# --------------------------------------------------------------------------------------------------- стенд
HOST = (os.environ.get("MFA_GATE_TEST_BOTS") or "").rpartition(":")[0]


def _phone() -> tuple[str, str]:
    digits = f"7900{secrets.randbelow(10**7):07}"
    return "+" + digits, digits


@pytest.mark.stack
@pytest.mark.skipif(not URL or not HOST, reason="нет стенда")
class TestStack:
    @pytest.fixture
    def gate(self, ctx):
        fake = FakeSms(HOST)
        body = {"enabled": True, "url": fake.url, "ca_cert": fake.pem, "secret": "sms-s3cret", "body": "to={phone}\ntext={text}", "headers": "X-Api-Key: {secret}"}
        ctx.ok(ctx.api.put("/api/v1/sms", json=body))
        yield fake
        ctx.ok(ctx.api.put("/api/v1/sms", json={"enabled": False, "secret": ""}))
        fake.stop()

    def person(self, ctx, name: str, **kw) -> tuple[dict, str]:
        raw, digits = _phone()
        return ctx.user(name, phone=raw, **kw), digits

    def test_settings_and_probe(self, ctx, gate):
        text = ctx.api.get("/api/v1/sms").text
        assert "sms-s3cret" not in text and '"has_secret":true' in text
        moved = ctx.api.put("/api/v1/sms", json={"enabled": True, "url": "https://evil.example.org/", "ca_cert": gate.pem})
        assert moved.status_code == 422 and moved.json()["code"] == "password_required"
        done = ctx.ok(ctx.api.post("/api/v1/sms/test", json={"phone": "+7 900 000-00-01"}))
        assert done["ok"] and done["status"] == 200 and gate.requests[-1]["headers"]["X-Api-Key"] == "sms-s3cret"
        assert ctx.api.post("/api/v1/sms/test", json={"phone": "12345"}).status_code == 422
        gate.reply = (500, {}, "сбой")
        done = ctx.ok(ctx.api.post("/api/v1/sms/test", json={"phone": "+7 900 000-00-01"}))
        assert not done["ok"] and "500" in done["error"]
        check = next(c for c in ctx.ok(ctx.api.get("/api/v1/system/diagnostics"))["checks"] if c["name"] == "Код по SMS")
        assert check["status"] == "error"

    def test_not_offered_without_rule(self, ctx, gate):
        user, _ = self.person(ctx, "sms-norule")
        assert Portal().login(user["login"])["stage"] == "enroll", "без отметки в правиле SMS не появляется"
        pkt, _ = radius(user["login"], "Correct-Horse-Battery-1", ctx.radius_secret)
        assert pkt.code == rp.ACCESS_REJECT and not gate.items

    def test_radius(self, ctx, gate):
        user, digits = self.person(ctx, "sms-radius")
        with _rule(ctx, methods=["sms"]) as (group, _):
            _join(ctx, "sms-radius", group)
            ask = lambda pw, state=None: radius(user["login"], pw, ctx.radius_secret, calling="198.51.100.9", **({"state": state} if state else {}))[0]   # noqa: E731
            pkt = ask("Correct-Horse-Battery-1")
            assert pkt.code == rp.ACCESS_CHALLENGE and pkt.text(rp.REPLY_MESSAGE) == sms.PROMPT
            state, code = pkt.get(rp.STATE), gate.code(digits)
            again = ask("Correct-Horse-Battery-1")
            assert again.get(rp.STATE) == state, "повтор входа сразу же не отправляет второе сообщение"
            wrong = f"{(int(code) + 1) % 10**6:06}"
            pkt = ask(wrong, state)
            assert pkt.code == rp.ACCESS_CHALLENGE and pkt.text(rp.REPLY_MESSAGE) == sms.WRONG
            assert ask("", state).code == rp.ACCESS_CHALLENGE, "пустой ответ попытку не тратит"
            assert ask(code, state).code == rp.ACCESS_ACCEPT
            assert ask(code, state).code == rp.ACCESS_REJECT, "код одноразовый"
            time.sleep(3)
            assert not gate.items

    def test_attempts_choice_and_limits(self, ctx, gate):
        user, digits = self.person(ctx, "sms-api")
        with _rule(ctx, methods=["push", "sms"]) as (group, _):
            _join(ctx, "sms-api", group)
            ctx.enroll("sms-api")
            body = {"login": user["login"], "resource_id": ctx.resource["id"]}
            start = lambda **kw: ctx.ok(ctx.api.post("/api/v1/access-requests", json=body | kw))   # noqa: E731
            answer = lambda r, code: ctx.ok(ctx.api.post(f"/api/v1/access-requests/{r['id']}/otp", json={"code": code}))   # noqa: E731
            asked = start(choose=True)
            assert asked["methods"] == ["push", "sms"]
            asked = answer(asked, "sms")
            assert (asked["status"], asked["method"], asked["message"]) == ("challenge", "sms", sms.PROMPT)
            code = gate.code(digits)
            wrong = f"{(int(code) + 7) % 10**6:06}"
            assert [answer(asked, wrong)["status"] for _ in range(3)] == ["challenge", "challenge", "rejected"]
            assert answer(asked, code)["status"] == "rejected", "после трёх ошибок верный код уже не годится"
            for _ in range(2):
                answer(start(choose=True), "sms")
                gate.code(digits)
            fourth = answer(start(choose=True), "sms")
            assert (fourth["status"], fourth["message"]) == ("challenge", sms.PROMPT), "предел исчерпан, но ответ прежний"
            time.sleep(4)
            assert not gate.items
            events = [e["event"] for e in ctx.ok(ctx.api.get("/api/v1/audit", params={"event": "auth.sms", "actor": user["login"]}))["items"]]
            assert events.count("auth.sms_sent") == 3 and events.count("auth.sms_limited") == 1
            # тот же номер в чужой карточке предел не обходит
            twin = ctx.user("sms-twin", phone="+" + digits)
            _join(ctx, "sms-twin", group)
            assert ctx.ok(ctx.api.post("/api/v1/access-requests", json=body | {"login": twin["login"]}))["status"] == "challenge"
            time.sleep(4)
            assert not gate.items

    def test_gateway_failure_looks_the_same(self, ctx, gate):
        user, digits = self.person(ctx, "sms-fail")
        gate.reply = (500, {}, "сбой")
        with _rule(ctx, methods=["sms"]) as (group, _):
            _join(ctx, "sms-fail", group)
            asked = ctx.ok(ctx.api.post("/api/v1/access-requests", json={"login": user["login"], "resource_id": ctx.resource["id"]}))
            assert (asked["status"], asked["message"]) == ("challenge", sms.PROMPT)
            gate.wait(lambda m: m[0] == digits)
            time.sleep(5)
            assert len(gate.requests) == 1, "ответ шлюза получен: повтор мог бы оплатить второе сообщение"
            assert ctx.ok(ctx.api.get(f"/api/v1/access-requests/{asked['id']}"))["status"] == "challenge"

    def test_portal(self, ctx, gate):
        """Новый сотрудник входит по SMS и подключает код; после этого SMS новый способ добавить уже не даёт."""
        user, digits = self.person(ctx, "sms-portal")
        with _rule(ctx, methods=["sms", "totp"]) as (group, _):
            _join(ctx, "sms-portal", group)
            p = Portal()
            st = p.login(user["login"])
            assert (st["stage"], st["login_methods"]) == ("mfa", ["sms"])
            assert p.post("/totp").status_code == 403, "по одному паролю настроить способ нельзя: сначала SMS"
            asked = ctx.ok(p.post("/mfa/sms"))
            assert ctx.ok(p.post("/mfa/sms"))["request_id"] == asked["request_id"]
            code = gate.code(digits)
            bad = p.post(f"/mfa/sms/{asked['request_id']}", {"code": f"{(int(code) + 1) % 10**6:06}"})
            assert (bad.status_code, bad.json()["code"]) == (401, "invalid_otp")
            other = Portal()
            other.login(user["login"])
            assert other.post(f"/mfa/sms/{asked['request_id']}", {"code": code}).status_code == 404, "код годится только своему окну"
            assert ctx.ok(p.post(f"/mfa/sms/{asked['request_id']}", {"code": code}))["stage"] == "ready"
            setup = ctx.ok(p.post("/totp"))
            ctx.ok(p.post(f"/totp/{setup['factor_id']}/confirm", {"code": totp.code_at(setup["secret"])}))
            assert p.post("/totp").json()["code"] == "weak_session"
            assert p.post("/backup-codes").json()["code"] == "weak_session"

    def test_panel_only_when_allowed(self, ctx, gate):
        user, digits = self.person(ctx, "sms-admin")
        subprocess.run(["docker", "exec", f"{PROJECT}-postgres-1", "psql", "-U", "mfagate", "-qc", f"UPDATE users SET admin_role='auditor' WHERE id='{user['id']}'"], check=True)

        def enter():
            import httpx
            c = httpx.Client(base_url=URL, timeout=30, headers={"X-Forwarded-For": f"10.44.0.{secrets.randbelow(250) + 1}"})
            got = c.post("/api/v1/auth/login", json={"login": user["login"], "password": "Correct-Horse-Battery-1"}).json()
            return c, got
        c, got = enter()
        assert got["next"] == "totp_setup" and c.post("/api/v1/auth/mfa/sms").status_code == 403
        cfg = {k: v for k, v in ctx.ok(ctx.api.get("/api/v1/sms")).items() if k in sms.Sms.model_fields}
        ctx.ok(ctx.api.put("/api/v1/sms", json=cfg | {"panel": True}))
        c, got = enter()
        assert (got["next"], got["methods"]) == ("mfa", ["sms"])
        assert c.post("/api/v1/auth/totp-setup").status_code == 409, "знание пароля не заменяет SMS"
        asked = c.post("/api/v1/auth/mfa/sms").json()
        done = c.post(f"/api/v1/auth/mfa/sms/{asked['request_id']}", json={"code": gate.code(digits)})
        assert done.status_code == 200 and done.json()["mfa_passed"] and c.get("/api/v1/users").status_code == 200

    def test_sms_does_not_replace_lost_factor(self, ctx, gate):
        login, _ = _totp_user(ctx, "sms-lost")
        raw, digits = _phone()
        ctx.ok(ctx.api.patch(f"/api/v1/users/{ctx.users['sms-lost']['id']}", json={"phone": raw}))
        with _rule(ctx, methods=["sms", "totp", "push"]) as (group, _):
            _join(ctx, "sms-lost", group)
            p = Portal()
            assert set(p.login(login)["login_methods"]) == {"totp", "sms"}
            asked = ctx.ok(p.post("/mfa/sms"))
            assert ctx.ok(p.post(f"/mfa/sms/{asked['request_id']}", {"code": gate.code(digits)}))["stage"] == "ready"
            for path in ("/totp", "/devices/enrollment", "/backup-codes"):
                assert p.post(path).json()["code"] == "weak_session", path


def test_numbers_in_one_field():
    assert sms.numbers("+7 900 000-00-01; 8 900 000 00 02, 101") == ["79000000001", "79000000002"]
    assert sms.numbers("+79000000001;+79000000001") == ["79000000001"] and sms.numbers("101") == [] == sms.numbers(None)
    assert len(sms.numbers(";".join(f"+7900000000{i}" for i in range(1, 6)))) == 3
