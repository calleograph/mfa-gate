"""Уведомления. Без стенда — форматы и сеть с поддельными серверами; со стендом (scripts/e2e.sh) — весь путь через worker."""
from __future__ import annotations

import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time
from collections import Counter
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from fake_sinks import FakeSmtp, FakeSyslog
from test_stack import RUN, URL, Portal, bots, ctx  # noqa: F401 — фикстуры стенда

from mfa_gate.models import AuditEvent
from mfa_gate.services import notify
from mfa_gate.services.delivery import DeliveryError, Mail, Syslog, check_email, letter, smtp_open, smtp_send, syslog_line, syslog_send, to_html


# ---------------------------------------------------------------------------------------------------- почта
def mail(fake: FakeSmtp, **kw) -> Mail:
    return Mail(**{"enabled": True, "host": "127.0.0.1", "port": fake.port, "security": "none", "sender": "gate@example.org", **kw})


def test_template_is_escaped_and_single_pass():
    cfg = notify.Messages(subject="Привет, {name}", body="Здравствуйте, {name}!\n\nОткройте {url}\n\n{note}\n\nКонец <b>{login}</b>")
    subject, text = notify.invitation(cfg, "<img src=x onerror=1> {login}\r\nBcc: evil@example.org", "ivan")
    assert "\n" not in subject and "{login}" in subject, "подстановка внутри имени не раскрывается, перевод строки убран"
    assert "\n\n\n" not in text, "пустая {note} не оставляет дыры"
    page = to_html(text, notify.cabinet())
    assert "<img" not in page and "&lt;img" in page and "<b>" not in page
    assert page.count("<a ") == 1 and f'<a href="{notify.cabinet()}">' in page
    assert notify.REENROLL_NOTE in notify.invitation(notify.Messages(), "Иван", "ivan", True)[1]


@pytest.mark.parametrize("bad", [{"subject": "a\nBcc: x@example.org"}, {"subject": "a\rb"}, {"body": "нет ссылки"}, {"body": "{url} {password}"}, {"subject": "{oops}"}])
def test_bad_templates_rejected(bad):
    with pytest.raises(ValueError):
        notify.Messages(**bad)


@pytest.mark.parametrize("bad", ["a@b\r\nBcc: c@example.org", "a b@example.org", "Имя <a@example.org>", "a@example.org, b@example.org", "a@", "", "a@-.example.org", "a@example..org"])
def test_bad_addresses_rejected(bad):
    with pytest.raises(ValueError):
        check_email(bad)
    if bad:
        with pytest.raises(ValueError):
            Mail(sender=bad)


@pytest.mark.parametrize("bad", ["https://mail.example.org", "mail.example.org:25", "a b", "a\r\nb", "-x"])
def test_bad_hosts_rejected(bad):
    for model in (Mail, Syslog):
        with pytest.raises(ValueError):
            model(host=bad)


def test_headers_cannot_be_injected():
    cfg = Mail(sender="gate@example.org")
    with pytest.raises(ValueError):
        Mail(sender_name="Имя\r\nBcc: evil@example.org")
    msg = letter(cfg, "user@example.org", "Тема\r\nBcc: evil@example.org", "текст", "1")
    head = msg.as_bytes().split(b"\n\n")[0]
    assert msg["Bcc"] is None and b"\nBcc" not in head and [p.get_content_type() for p in msg.iter_parts()] == ["text/plain", "text/html"]


@pytest.mark.parametrize("security", ["none", "starttls", "tls"])
def test_smtp_delivery(security):
    fake = FakeSmtp(security=security, password="s3cret")
    cfg = mail(fake, security=security, ca_cert=fake.pem, login="gate")
    smtp = smtp_open(cfg, "s3cret")
    smtp_send(smtp, letter(cfg, "ivan@example.org", "Тема", "Здравствуйте\n\nТекст", "7"))
    got = fake.wait(lambda m: True)
    assert (got.rcpt, got["subject"], got["message-id"]) == ("ivan@example.org", "Тема", "<7@example.org>")
    assert "Здравствуйте" in got.get_body(("plain",)).get_content() and "<p>Текст</p>" in got.get_body(("html",)).get_content()
    fake.refuse = {"gone@example.org": (550, "5.1.1 No such user"), "busy@example.org": (451, "try later")}
    for to, final in (("gone@example.org", True), ("busy@example.org", False)):
        with pytest.raises(DeliveryError) as exc:
            smtp_send(smtp, letter(cfg, to, "Тема", "Текст", "8"))
        assert (exc.value.final, exc.value.shared) == (final, False)
    smtp.close()
    with pytest.raises(DeliveryError, match="логин или пароль") as exc:
        smtp_open(cfg, "wrong")
    assert exc.value.shared and "wrong" not in str(exc.value)
    if security != "none":
        with pytest.raises(DeliveryError, match="нельзя доверять"):
            smtp_open(cfg.model_copy(update={"ca_cert": ""}), "s3cret")
        smtp_open(cfg.model_copy(update={"ca_cert": "", "verify_tls": False}), "s3cret").close()
    fake.stop()


def test_smtp_errors_are_readable():
    fake = FakeSmtp()
    with pytest.raises(DeliveryError, match="не поддерживает STARTTLS"):
        smtp_open(mail(fake, security="starttls"), "")
    with pytest.raises(DeliveryError, match="вход по паролю"):
        smtp_open(mail(fake, login="gate"), "x")
    fake.stop()
    with pytest.raises(DeliveryError, match="отказал в соединении"):
        smtp_open(mail(fake), "")
    with pytest.raises(DeliveryError, match="не найдено"):
        smtp_open(mail(fake, host="no-such-host.invalid"), "")


# --------------------------------------------------------------------------------------------------- syslog
def event(**kw) -> AuditEvent:
    return AuditEvent(**{"id": 5, "at": datetime(2026, 12, 27, 10, 0, 0, 1500, UTC), "event": "auth.reject", "severity": "warning", "actor": "ivan", "target": "VPN",
                         "ip": "198.51.100.7", "result": "fail", "details": {"reason": "push_denied"}, **kw})


def test_syslog_formats():
    line = syslog_line(notify.event_out(event()), "json").decode()
    head, _, body = line.partition(" - {")
    assert head == "<84>1 2026-12-27T10:00:00.001500Z localhost mfa-gate - auth.reject"
    assert json.loads("{" + body)["details"] == {"reason": "push_denied"}
    cef = syslog_line(notify.event_out(event(actor="a=b|c\\d\ne", target="x|y", details={})), "cef").decode()
    assert " - CEF:0|MFA Gate|MFA Gate|" in cef and "|auth.reject|auth.reject|6|" in cef
    assert "suser=a\\=b|c\\\\d\\ne " in cef and "src=198.51.100.7" in cef and "\n" not in cef and "cs1Label=target cs1=x|y" in cef
    assert "src=" not in syslog_line(notify.event_out(event(ip="00-11-22")), "cef").decode()
    big = syslog_line(notify.event_out(event(details={"x": "я" * 9000})), "json")
    assert json.loads(big[big.index(b"{"):])["details"] == {"truncated": True}
    assert b"\n" not in syslog_line(notify.event_out(event(event="a\r\n<1>b", severity="odd")), "json").split(b"{")[0]


@pytest.mark.parametrize("transport", ["udp", "tcp", "tls"])
def test_syslog_transport(transport):
    sink = FakeSyslog(transport)
    cfg = Syslog(enabled=True, host="127.0.0.1", port=sink.port, transport=transport, ca_cert=sink.pem)
    lines = [f"<84>1 строка {i}".encode() for i in range(50)]
    syslog_send(cfg, lines)
    sink.wait(lambda m: m == lines[-1])
    assert sink.items == lines
    if transport == "tls":
        with pytest.raises(DeliveryError, match="нельзя доверять"):
            syslog_send(cfg.model_copy(update={"ca_cert": ""}), lines)
    sink.stop()
    with pytest.raises(DeliveryError, match="отказал"):   # UDP тоже: система сообщает «порт закрыт»
        syslog_send(cfg, lines)


@pytest.mark.parametrize("reset", [True, False])
def test_syslog_lost_connection_is_an_error(reset):
    """Приёмник принял соединение и сразу оборвал: порция не считается доставленной."""
    server = socket.create_server(("127.0.0.1", 0))

    def drop() -> None:
        conn, _ = server.accept()
        if not reset:
            conn.recv(100_000)
        conn.close()
    threading.Thread(target=drop, daemon=True).start()
    with pytest.raises(DeliveryError):
        syslog_send(Syslog(enabled=True, host="127.0.0.1", port=server.getsockname()[1], transport="tcp"), [b"x" * 1000])
    server.close()


# -------------------------------------------------------------------------------------------------- события
def test_events_become_messages():
    kind, _, subject, body = notify.admin_text(event(event="user.locked", target="ivan", details={"attempts": 8, "minutes": 15}))
    assert kind == "locked" and "ivan" in subject and "15 мин" in body
    assert notify.admin_text(event())[0] == "denied" and notify.admin_text(event(details={"reason": "push_expired"})) is None
    assert notify.admin_text(event(event="admin.login", result="ok"))[0] == "admin_login" and notify.admin_text(event(event="admin.login")) is None
    assert notify.admin_text(event(event="admin.emergency_code_issued", details={"minutes": 10}))[0] == "emergency"
    assert notify.admin_text(event(event="policy.deleted"))[0] == "changes"
    for details, hit in (({"admin_role": "admin"}, True), ({"admin_role": None, "fields": ["admin_role"]}, True), ({"admin_role": None, "fields": ["email"]}, False)):
        assert bool(notify.admin_text(event(event="user.updated", details=details))) is hit
    assert notify.admin_text(event(event="service.down", details={"message": "нет связи"}))[1] == notify.admin_text(event(event="service.up", details={}))[1]
    assert "Pixel" in notify.staff_text(event(event="device.enrolled", details={"device_name": "Pixel"}))[1]
    assert "Telegram" in notify.staff_text(event(event="messenger.linked", target="telegram:1", details={}))[1]
    assert notify.staff_text(event(event="portal.backup_code_used", details={})) and notify.staff_text(event())
    assert notify.staff_text(event(details={"reason": "invalid_otp"})) is None


def test_outage_needs_two_checks_in_a_row():
    state, down, up = notify.transitions({}, {"A": "x"})
    assert (down, up) == ([], []) and notify.transitions(state, {}) == ({}, [], [])
    state, down, _ = notify.transitions(state, {"A": "x"})
    assert down == ["A"] and notify.transitions(state, {"A": "x"})[1] == []
    assert notify.transitions(state, {}) == ({}, [], ["A"])


async def test_horizon_waits_for_open_transactions():
    """Запись 10 видна, а транзакция 100 (в ней может быть запись 9) ещё открыта: читать до 10 нельзя, пока она не завершится."""
    answers = [(10, 100, 105), (12, 100, 110), (12, 105, 111), (12, 111, 111)]

    async def execute(_q):
        return SimpleNamespace(one=lambda: answers.pop(0))
    horizon, seen = notify.Horizon(), []
    for _ in range(4):
        seen.append(await horizon.read(SimpleNamespace(execute=execute)))
    assert seen == [0, 0, 10, 12]


# --------------------------------------------------------------------------------------------------- стенд
HOST = (os.environ.get("MFA_GATE_TEST_BOTS") or "").rpartition(":")[0]   # адрес этого компьютера для контейнеров стенда
PROJECT = os.environ.get("MFA_GATE_TEST_VPN_PROJECT")
stack = [pytest.mark.stack, pytest.mark.skipif(not URL or not HOST, reason="нет стенда")]
API = "/api/v1/notifications"


@pytest.fixture
def smtp(ctx):
    fake = FakeSmtp(HOST, security="starttls", password="s3cret")
    ctx.ok(ctx.api.put(f"{API}/mail", json={"enabled": True, "host": HOST, "port": fake.port, "security": "starttls", "ca_cert": fake.pem, "login": "gate",
                                            "password": "s3cret", "sender": "gate@example.org"}))
    yield fake
    ctx.ok(ctx.api.put(f"{API}/messages", json={}))
    ctx.ok(ctx.api.put(f"{API}/alerts", json={"enabled": False}))
    ctx.ok(ctx.api.put(f"{API}/mail", json={"enabled": False}))
    fake.stop()


def to(login: str, words: str = ""):
    return lambda m: m.rcpt == f"{login}@example.org" and words in m["subject"]


def mailbox_user(ctx, name: str, **kw) -> dict:
    return ctx.user(name, email=f"{name}-{RUN}@example.org", **kw)


class TestStack:
    pytestmark = stack

    def test_mail_settings_and_probe(self, ctx, smtp):
        text = ctx.api.get(API).text
        assert "s3cret" not in text and json.loads(text)["mail"]["has_password"]
        done = ctx.ok(ctx.api.post(f"{API}/test/mail", json={"to": f"probe-{RUN}@example.org"}))
        assert done["ok"] and smtp.wait(to(f"probe-{RUN}"))
        assert ctx.api.post(f"{API}/test/mail", json={"to": "a@example.org\r\nBcc: b@example.org"}).status_code == 422
        smtp.refuse[f"gone-{RUN}@example.org"] = (550, "No such user")
        bad = ctx.ok(ctx.api.post(f"{API}/test/mail", json={"to": f"gone-{RUN}@example.org"}))
        assert not bad["ok"] and "No such user" in bad["items"][0]["error"]
        cfg = {k: v for k, v in json.loads(text)["mail"].items() if k not in ("has_password", "error")}
        stolen = ctx.api.put(f"{API}/mail", json=cfg | {"host": "192.0.2.9"})
        assert stolen.status_code == 422 and stolen.json()["code"] == "password_required", "сохранённый пароль не уходит на другой сервер"
        ctx.ok(ctx.api.put(f"{API}/mail", json=cfg | {"sender_name": "Проверка"}))
        assert ctx.ok(ctx.api.post(f"{API}/test/mail", json={"to": f"probe2-{RUN}@example.org"}))["ok"], "прежний пароль остался"

    def test_rights(self, ctx, smtp):
        key = ctx.ok(ctx.api.post("/api/v1/api-clients", json={"name": f"ro-{RUN}", "scopes": ["system:read", "users:read"]}), 201)
        auth = (key["key_id"], key["secret"])
        assert ctx.dev.get(API, auth=auth).status_code == 200
        for method, path in (("PUT", "/mail"), ("PUT", "/messages"), ("PUT", "/alerts"), ("PUT", "/syslog"), ("POST", "/test/mail"), ("POST", "/invites")):
            assert ctx.dev.request(method, API + path, json={}, auth=auth).status_code == 403, path

    def test_invites(self, ctx, smtp):
        ann, nomail = mailbox_user(ctx, "inv-ann"), ctx.user("inv-nomail")
        out = ctx.ok(ctx.api.post(f"{API}/invites", json={"user_ids": [ann["id"], nomail["id"]], "reenroll": True}))
        assert (out["sent"], out["permits"], out["without_email"]) == (1, 0, [nomail["login"]]), "ещё не настраивал — разрешение не нужно"
        got = smtp.wait(to(ann["login"]))
        assert "127.0.0.1" in got.get_body(("plain",)).get_content() and notify.REENROLL_NOTE not in got.get_body(("plain",)).get_content()
        info = ctx.ok(ctx.api.get(f"{API}/invites"))
        assert info["mail"] and info["with_email"] >= 1 and info["total"] > info["with_email"]
        assert ctx.api.post(f"{API}/invites", json={"everyone": True, "expected": info["with_email"] + 1}).status_code == 409
        # телефон потерян: письмо и разрешение одним действием; пароль по-прежнему нужен
        phone = ctx.enroll("inv-ann")
        ctx.ok(ctx.api.post(f"/api/v1/devices/{phone.device_id}/revoke"))
        assert Portal().login(ann["login"])["enroll_denied"] == "reenroll"
        out = ctx.ok(ctx.api.post(f"{API}/invites", json={"user_ids": [ann["id"]], "reenroll": True}))
        assert out["permits"] == 1
        smtp.wait(lambda m: to(ann["login"])(m) and notify.REENROLL_NOTE in m.get_body(("plain",)).get_content())
        assert Portal().login(ann["login"])["stage"] == "enroll"
        before = len(smtp.items)
        total = ctx.ok(ctx.api.get(f"{API}/invites"))["with_email"]
        assert ctx.ok(ctx.api.post(f"{API}/invites", json={"everyone": True, "expected": total}))["sent"] == total
        smtp.wait(lambda _m: len(smtp.items) >= before + total)

    def test_staff_mail_and_auto_invite(self, ctx, smtp):
        ctx.ok(ctx.api.put(f"{API}/messages", json={"security": True, "auto_invite": True, "subject": "Добро пожаловать, {name}"}))
        bob = mailbox_user(ctx, "staff-bob")
        assert smtp.wait(to(bob["login"], "Добро пожаловать"))["subject"] == "Добро пожаловать, staff-bob"
        phone = ctx.enroll("staff-bob")
        assert "test-staff-bob" in smtp.wait(to(bob["login"], "новый способ")).get_body(("plain",)).get_content()
        ctx.ok(ctx.api.post("/api/v1/access-requests", json={"login": bob["login"], "resource_id": ctx.resource["id"]}))
        ctx.ok(ctx.decide(phone, ctx.pending(phone)[0], "deny"))
        assert ctx.resource["name"] in smtp.wait(to(bob["login"], "отклонили")).get_body(("plain",)).get_content()

    def test_admin_alerts_are_merged(self, ctx, smtp, bots):
        box, chat = f"soc-{RUN}", secrets.randbelow(10**9)
        chief = mailbox_user(ctx, "chief")
        subprocess.run(["docker", "exec", f"{PROJECT}-postgres-1", "psql", "-U", "mfagate", "-qc",
                        f"UPDATE users SET admin_role='auditor' WHERE id='{chief['id']}'; INSERT INTO messenger_links (id, user_id, kind, external_id, name) "
                        f"VALUES (gen_random_uuid(), '{chief['id']}', 'telegram', '{chat}', '')"], check=True)
        body = {"enabled": True, "emails": [f"{box}@example.org"], "recipients": [chief["id"]], "minutes": 1}
        assert ctx.ok(ctx.api.put(f"{API}/alerts", json=body))["alerts"]["targets"] == 3
        probe = ctx.ok(ctx.api.post(f"{API}/test/alerts", json={}))
        assert probe["ok"] and {x["channel"] for x in probe["items"]} == {"email", "telegram"}
        policy = ctx.ok(ctx.api.post("/api/v1/policies", json={"name": f"merge-{RUN}", "priority": 9000, "enabled": False}), 201)
        start = time.monotonic()
        for n in range(3):
            ctx.ok(ctx.api.put(f"/api/v1/policies/{policy['id']}", json={"name": f"merge-{RUN}", "priority": 9001 + n, "enabled": False}))
        mine = lambda: [m for m in smtp.items if m.rcpt == f"{box}@example.org" and f"merge-{RUN}" in m["subject"]]   # noqa: E731
        smtp.wait(lambda _m: mine())
        bots.wait("telegram", chat, lambda m: f"merge-{RUN}" in m["text"])
        assert smtp.wait(to(chief["login"], f"merge-{RUN}"))
        time.sleep(8)
        assert len(mine()) == 1, "повторы придержаны"
        smtp.wait(lambda _m: len(mine()) == 2, timeout=70)
        assert time.monotonic() - start > 55 and "Повторилось за это время: 3" in mine()[1].get_body(("plain",)).get_content()
        ctx.ok(ctx.api.delete(f"/api/v1/policies/{policy['id']}"), 204)

        # блокировка записи и поток отклонённых запросов
        eve = mailbox_user(ctx, "eve")
        for _ in range(9):
            ctx.api.post("/api/v1/access-requests", json={"login": eve["login"], "password": "wrong", "resource_id": ctx.resource["id"]})
        smtp.wait(to(box, f"Заблокирован вход: {eve['login']}"))
        kim = mailbox_user(ctx, "kim")
        phone = ctx.enroll("kim")
        for n in range(3):
            ctx.ok(ctx.api.post("/api/v1/access-requests", json={"login": kim["login"], "resource_id": ctx.resource["id"]}))
            ctx.ok(ctx.decide(phone, ctx.pending(phone)[0], "deny"))
            if n == 1:
                time.sleep(6)
                assert not [m for m in smtp.items if to(box, kim["login"])(m)], "два отказа — ещё не поток"
        smtp.wait(to(box, f"Подозрительные запросы на вход: {kim['login']}"))

    def test_queue_survives_outage_and_restart(self, ctx, smtp):
        """Почта лежит, worker перезапущен, потом работают два: каждое письмо приходит ровно один раз."""
        ctx.ok(ctx.api.put(f"{API}/messages", json={}))
        people = [mailbox_user(ctx, f"queue-{i}") for i in range(12)]
        port, pem = smtp.port, smtp.pem
        smtp.stop()
        ctx.ok(ctx.api.post(f"{API}/invites", json={"user_ids": [p["id"] for p in people]}))
        time.sleep(6)
        assert ctx.ok(ctx.api.get(API))["queued"] >= 12
        checks = {c["name"]: c for c in ctx.ok(ctx.api.get("/api/v1/system/diagnostics"))["checks"]}
        assert checks["Почта"]["status"] == "error" and "в очереди писем: " in checks["Почта"]["message"]
        subprocess.run(["docker", "restart", "-t", "1", f"{PROJECT}-worker-1"], check=True, capture_output=True)
        second = subprocess.run(["docker", "inspect", "-f", "{{.Config.Image}}|{{json .Config.Env}}|{{range .Mounts}}{{.Source}}{{end}}", f"{PROJECT}-worker-1"],
                                check=True, capture_output=True, text=True).stdout.strip().split("|")
        env = [x for pair in json.loads(second[1]) for x in ("-e", pair)]
        subprocess.run(["docker", "run", "-d", "--name", f"{PROJECT}-worker-extra", "--network", f"{PROJECT}_backend", "--tmpfs", "/tmp",
                        "-v", f"{second[2]}:/run/secrets/master_key:ro", *env, second[0], "worker"], check=True, capture_output=True)
        fake = FakeSmtp(HOST, port, security="starttls", password="s3cret")
        try:
            ctx.ok(ctx.api.put(f"{API}/mail", json={"enabled": True, "host": HOST, "port": port, "security": "starttls", "ca_cert": fake.pem, "login": "gate",
                                                    "password": "s3cret", "sender": "gate@example.org"}))
            fake.wait(lambda _m: {p["email"] for p in people} <= {m.rcpt for m in fake.items}, timeout=60)
            time.sleep(5)
            times = Counter(m.rcpt for m in fake.items)
            assert [times[p["email"]] for p in people] == [1] * 12 and pem != fake.pem
        finally:
            subprocess.run(["docker", "rm", "-f", f"{PROJECT}-worker-extra"], check=True, capture_output=True)
            fake.stop()

    def test_outage_and_recovery_are_reported(self, ctx, smtp):
        """Каталог не отвечает две проверки подряд — сообщение; восстановление приходит сразу, хотя окно объединения ещё открыто."""
        box = f"duty-{RUN}"
        ctx.ok(ctx.api.put(f"{API}/alerts", json={"enabled": True, "emails": [f"{box}@example.org"], "channels": ["email"], "events": ["service"], "minutes": 60}))
        with socket.create_server((HOST, 0)) as probe:
            port = probe.getsockname()[1]
        directory = ctx.ok(ctx.api.post("/api/v1/ldap", json={"name": f"dir-{RUN}", "hosts": [HOST], "port": port, "base_dn": "dc=example,dc=org"}), 201)
        try:
            down = smtp.wait(to(box, "Не работает: Каталог"), timeout=100)
            assert f"dir-{RUN}" in down["subject"] and "недоступны" in down.get_body(("plain",)).get_content()
            with socket.create_server((HOST, port)):
                assert f"dir-{RUN}" in smtp.wait(to(box, "Снова работает: Каталог"), timeout=60)["subject"]
            assert len([m for m in smtp.items if to(box, f"dir-{RUN}")(m)]) == 2
        finally:
            ctx.ok(ctx.api.delete(f"/api/v1/ldap/{directory['id']}"), 204)
            ctx.ok(ctx.api.put(f"{API}/alerts", json={"enabled": False}))

    @pytest.mark.parametrize("transport", ["udp", "tcp", "tls"])
    def test_syslog_resumes_after_outage(self, ctx, transport):
        sink = FakeSyslog(transport, HOST)
        body = {"enabled": True, "host": HOST, "port": sink.port, "transport": transport, "ca_cert": sink.pem, "format": "cef" if transport == "tls" else "json"}
        ctx.ok(ctx.api.put(f"{API}/syslog", json=body))
        assert ctx.ok(ctx.api.post(f"{API}/test/syslog", json={}))["ok"]
        sink.wait(lambda m: b"notifications.probe" in m)

        def groups(tag: str, n: int) -> list[bytes]:
            names = [f"{tag}-{transport}-{RUN}-{i}" for i in range(n)]
            for name in names:
                ctx.ok(ctx.api.post("/api/v1/groups", json={"name": name}), 201)
            return [name.encode() for name in names]
        first = groups("before", 5)
        sink.wait(lambda m: first[-1] in m)
        ctx.api.post("/api/v1/access-requests", json={"login": f"nobody-{RUN}", "password": "Top-Secret-Password", "resource_id": ctx.resource["id"], "client_name": "sink"})
        entry = sink.wait(lambda m: f"nobody-{RUN}".encode() in m)
        assert b"unknown_user" in entry and b"sink" in entry, "к событию входа добавлена история"
        sink.stop()
        lost = groups("during", 30)
        time.sleep(5)
        check = next(c for c in ctx.ok(ctx.api.get("/api/v1/system/diagnostics"))["checks"] if c["name"] == "Журнал на syslog")
        assert check["status"] == "error" and "не отправлено событий" in check["message"]
        again = FakeSyslog(transport, HOST, sink.port)
        ctx.ok(ctx.api.put(f"{API}/syslog", json=body | {"ca_cert": again.pem}))   # у нового приёмника новый сертификат; место в журнале прежнее
        again.wait(lambda m: lost[-1] in m, timeout=70)
        time.sleep(3)
        got = [m for m in sink.items + again.items if b"group.created" in m]
        times = [sum(name in re.split(rb'[" =]', m) for m in got) for name in first + lost]
        # UDP не подтверждает доставку: порция, на середине которой приёмник пропал, уходит ещё раз целиком
        assert min(times) == 1 and max(times) <= (2 if transport == "udp" else 1), "без потерь, по TCP и TLS — и без дублей"
        assert not any(b"Top-Secret-Password" in m for m in sink.items + again.items)
        ctx.ok(ctx.api.put(f"{API}/syslog", json={"enabled": False}))
        again.stop()
