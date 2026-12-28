"""Доменный пароль в кабинете и синхронизация на работающем стенде с контроллером домена Samba AD.

Запуск: scripts/e2e.sh; вручную — test.env стенда и переменные из MFA_GATE_SAMBA_KEEP=<файл> tests/ldap_fixture/samba.sh
(MFA_GATE_SAMBA_BIND — адрес, доступный контейнерам стенда). Каталог меняется по ходу, прогон — один на контроллер."""
from __future__ import annotations

import os
import subprocess
import time

import httpx
import pytest

from mfa_gate.security import totp
from test_people import _admin
from test_policies import PASSWORD, _exec
from test_stack import PUSH_TIMEOUT, RUN, URL, Ctx, Portal

HOST = os.environ.get("MFA_GATE_TEST_AD_HOST")
pytestmark = [pytest.mark.stack, pytest.mark.skipif(not (URL and HOST), reason="нужны стенд и контроллер домена (scripts/e2e.sh)")]
PW, NEW = os.environ.get("MFA_GATE_TEST_AD_USER_PASSWORD", ""), "Новый-Пароль-2026"


def samba(*args: str) -> None:
    subprocess.run(["docker", "exec", os.environ["MFA_GATE_TEST_AD_CONTAINER"], "samba-tool", *args], check=True, capture_output=True)


def sql(query: str) -> None:
    subprocess.run(["docker", "exec", f"{os.environ['MFA_GATE_TEST_VPN_PROJECT']}-postgres-1", "psql", "-U", "mfagate", "-d", "mfagate", "-qc", query],
                   check=True, capture_output=True)


class Domain(Ctx):
    def __init__(self) -> None:
        super().__init__()
        self.body = {"name": f"ad-{RUN}", "hosts": [HOST], "port": int(os.environ["MFA_GATE_TEST_AD_LDAPS"]), "verify_tls": False, "timeout": 10,
                     "bind_dn": "svc-mfa@example.org", "bind_password": os.environ["MFA_GATE_TEST_AD_BIND_PASSWORD"], "base_dn": "DC=example,DC=org"}
        self.id = self.ok(self.api.post("/api/v1/ldap", json=self.body), 201)["id"]
        self.secrets: dict[str, str] = {}

    def configure(self, **kw) -> None:
        self.ok(self.api.put(f"/api/v1/ldap/{self.id}", json={**self.body, **kw}))

    def person(self, login: str) -> dict | None:
        rows = [u for u in self.ok(self.api.get("/api/v1/users", params={"q": login}))["items"] if u["login"] == login]
        return rows[0] if rows else None

    def give_totp(self, login: str) -> None:
        uid = self.person(login)["id"]
        issued = self.ok(self.api.post(f"/api/v1/users/{uid}/totp"))
        self.ok(self.api.post(f"/api/v1/users/{uid}/totp/{issued['factor_id']}/confirm", json={"code": totp.code_at(issued["secret"], time.time() - 30)}))
        self.secrets[login] = issued["secret"]

    def code(self, login: str) -> str:
        """Ещё не использованный код: шаг кода после входа повторно не принимается."""
        sql(f"UPDATE totp_factors SET last_step = NULL WHERE user_id = (SELECT id FROM users WHERE login = '{login}')")
        return totp.code_at(self.secrets[login])

    def sync(self, **kw) -> dict:
        body = {"groups": ["vpn-users"], "hours": 1, "disable": True, "max_loss": 20, **kw}
        self.ok(self.api.put(f"/api/v1/ldap/{self.id}/sync", json=body))
        for _ in range(60):
            d = next(x for x in self.ok(self.api.get("/api/v1/ldap"))["items"] if x["id"] == self.id)
            if d["sync_result"]:
                return d["sync_result"]
            time.sleep(1)
        pytest.fail("worker не запустил синхронизацию за минуту")

    def preview(self, **kw) -> httpx.Response:
        return self.api.post(f"/api/v1/ldap/{self.id}/sync/preview", json={"groups": ["vpn-users"], "disable": True, **kw})


@pytest.fixture(scope="module")
def ad() -> Domain:
    sql("DELETE FROM rate_limits")
    d = Domain()
    yield d
    d.ok(d.api.delete(f"/api/v1/ldap/{d.id}"), 204)


def names(part: dict) -> list[str]:
    return sorted(x["login"] for x in part["items"])


def test_sync_preview_changes_nothing_then_creates(ad):
    p = ad.ok(ad.preview())
    assert names(p["create"]) == ["alice", "carol", "dave"] and p["present"] == 3 and not p["error"]
    assert ad.person("alice") is None, "пробный просмотр ничего не меняет"
    assert ad.preview(groups=[]).status_code == 422 and ad.preview(groups=["нет-такой"]).status_code == 503
    assert ad.api.put(f"/api/v1/ldap/{ad.id}/sync", json={"groups": [], "hours": 4}).status_code == 422
    done = ad.sync()
    assert (done["created"], done["disabled"], done["error"]) == (3, 0, "")
    alice = ad.person("alice")
    assert alice["source"] == "ldap" and {"engineers", "vpn-users"} <= set(alice["directory_groups"]) and alice["last_login_at"] is None
    assert ad.person("erin") is None, "отключённых в домене не заводим"
    listed = lambda **kw: {u["login"] for u in ad.ok(ad.api.get("/api/v1/users", params={"source": "ldap", **kw}))["items"]}   # noqa: E731
    assert {"alice", "dave"} <= listed(state="never") and {"alice", "dave"} <= listed(factor="none") and not listed(state="stale") & {"alice"}
    sql("UPDATE users SET last_login_at = now() - interval '100 days', locked_until = now() + interval '1 hour' WHERE login = 'alice'")
    assert listed(state="stale") == {"alice"} == listed(state="locked") and "alice" not in listed(state="stale", days=120)
    sql("UPDATE users SET last_login_at = NULL, locked_until = NULL WHERE login = 'alice'")


def test_sync_safety_disable_and_return(ad):
    samba("group", "removemembers", "vpn-users", "dave")
    done = ad.sync()
    assert "1 из 3" in done["error"] and done["disabled"] == 0 and ad.person("dave")["status"] == "active"
    checks = {c["name"]: c["status"] for c in ad.ok(ad.api.get("/api/v1/system/diagnostics"))["checks"]}
    assert checks[f"Каталог «ad-{RUN}»: синхронизация"] == "error"
    bad = ad.sync(groups=["vpn-users", "нет-такой"], max_loss=100)
    assert "нет-такой" in bad["error"] and ad.person("dave")["status"] == "active"
    assert names(ad.ok(ad.preview(max_loss=50))["disable"]) == ["dave"]
    assert ad.sync(max_loss=50)["disabled"] == 1
    dave = ad.person("dave")
    assert dave["status"] == "disabled" and dave["disabled_by_sync"]
    samba("group", "addmembers", "vpn-users", "dave")
    assert ad.sync(max_loss=50)["enabled"] == 1 and ad.person("dave")["status"] == "active"
    # отключил администратор — синхронизация не включает
    ad.ok(ad.api.patch(f"/api/v1/users/{dave['id']}", json={"status": "disabled"}))
    assert ad.sync(max_loss=50)["enabled"] == 0 and ad.person("dave")["status"] == "disabled"
    ad.ok(ad.api.patch(f"/api/v1/users/{dave['id']}", json={"status": "active"}))
    ad.ok(ad.api.put(f"/api/v1/ldap/{ad.id}/sync", json={"groups": ["vpn-users"], "hours": 0}))


def test_change_own_password(ad):
    ad.give_totp("alice")
    first, p = Portal(), Portal()
    for x in (first, p):
        assert x.login("alice", PW)["stage"] == "mfa"
        assert x.get("/password").status_code == 401, "до второго фактора пароль не меняют"
        st = ad.ok(x.post("/mfa", {"code": ad.code("alice")}))
        assert st["stage"] == "ready" and st["password"] is False, "по умолчанию выключено"
    assert p.post("/password", {"current_password": PW, "new_password": NEW}).status_code == 403
    refused = ad.api.put(f"/api/v1/ldap/{ad.id}", json={**ad.body, "encryption": "none", "password_change": True})
    assert refused.status_code == 422 and refused.json()["fields"][0]["field"] == "password_change"
    ad.configure(password_change=True)
    assert ad.ok(p.get("/me"))["password"] is True and any("7 символов" in r for r in ad.ok(p.get("/password"))["rules"])
    assert p.c.post("/api/v1/portal/password", json={"current_password": PW, "new_password": NEW}).status_code == 403, "без CSRF"
    assert p.post("/password", {"current_password": "Wrong-" + PW, "new_password": NEW}).json()["code"] == "bad_password"
    weak = p.post("/password", {"current_password": PW, "new_password": "Aa1"})
    assert weak.status_code == 422 and "короткий" in weak.json()["message"]
    ad.ok(p.post("/password", {"current_password": PW, "new_password": NEW}))
    assert first.get("/me").status_code == 401 and p.get("/me").status_code == 200, "остальные сеансы закрыты"
    Portal().login("alice", PW + "x", 401)
    assert Portal().login("alice", NEW)["stage"] == "mfa"


def test_must_change_password_at_login(ad):
    """dave: «сменить при первом входе». Без второго фактора — отказ с объяснением; с ним — сначала новый пароль, потом кабинет."""
    assert Portal().login("dave", "Wrong-" + PW, 401)["code"] == "bad_credentials"
    assert "истёк" in Portal().login("dave", PW, 403)["message"]
    vpn = ad.ok(ad.api.post("/api/v1/access-requests", json={"login": "dave", "password": PW}))
    assert (vpn["status"], vpn["reason"]) == ("rejected", "password_expired") and "Неверный логин" in vpn["message"]
    ad.give_totp("dave")
    p = Portal()
    st = p.login("dave", PW)
    assert (st["stage"], st["mode"]) == ("mfa", "expired")
    assert p.get("/password").status_code == 401 and p.post("/password", {"current_password": PW, "new_password": NEW}).status_code == 401
    assert ad.ok(p.post("/mfa", {"code": ad.code("dave")}))["stage"] == "password"
    for path in ("/history", "/sessions", "/apps"):
        assert p.get(path).status_code == 401, "кабинет закрыт, пока пароль не сменён"
    assert p.post("/totp").status_code == 401 and p.post("/backup-codes").status_code == 401
    assert ad.ok(p.post("/password", {"current_password": PW, "new_password": NEW}))["me"]["stage"] == "ready"
    assert p.get("/history").status_code == 200 and Portal().login("dave", NEW)["stage"] == "mfa"


def reset(path: str, **body) -> httpx.Response:
    return httpx.post(f"{URL}/api/v1/portal/password/reset/{path}", json=body, timeout=40)


def test_reset_does_not_reveal_logins(ad):
    assert ad.ok(ad.dev.get("/api/v1/portal/app"))["password_reset"] is False
    off = reset("code", login="alice", code=ad.code("alice"))
    assert off.status_code == 401, "по умолчанию сброс выключен"
    ad.configure(password_change=True, password_reset=True)
    assert ad.ok(ad.dev.get("/api/v1/portal/app"))["password_reset"] is True
    took = []
    for login in ("alice", f"ghost-{RUN}"):
        t = time.monotonic()
        r = reset("code", login=login, code="000000")
        took.append(time.monotonic() - t)
        assert (r.status_code, r.json()) == (off.status_code, off.json())
    assert abs(took[0] - took[1]) < 0.3
    # администратор панели — как несуществующий, даже с верным кодом
    sql("UPDATE users SET admin_role = 'auditor' WHERE login = 'alice'")
    assert reset("code", login="alice", code=ad.code("alice")).json() == off.json()
    sql("UPDATE users SET admin_role = NULL, failed_attempts = 0, locked_until = NULL WHERE login = 'alice'")
    # пять попыток в сутки на человека, как бы ни записали логин, и столько же — на несуществующего
    assert [reset("code", login=x, code="000000").status_code for x in ("EXAMPLE\\alice", "alice@example.org", "any\\ALICE")] == [401, 401, 429]
    assert [reset("code", login=f"ghost-{RUN}", code="000000").status_code for _ in range(5)] == [401, 401, 401, 401, 429]
    sql("DELETE FROM rate_limits; UPDATE users SET failed_attempts = 0, locked_until = NULL")


def test_reset_with_code(ad):
    p = Portal()
    p.login("alice", NEW)
    codes = ad.ok(p.post("/mfa", {"code": ad.code("alice")})) and ad.ok(p.post("/backup-codes"))["codes"]
    assert reset("code", login="alice", code=codes[0]).status_code == 422, "запасной код не подходит"
    q = Portal()
    r = q.post("/password/reset/code", {"login": "alice", "code": ad.code("alice")})
    st = ad.ok(r)
    q.csrf = st["csrf"]
    assert (st["stage"], st["mode"]) == ("password", "reset") and q.get("/history").status_code == 401
    assert st["unlock"] is True, "контроллер домена — Active Directory: можно только снять блокировку"
    for _ in range(4):   # заблокирована в домене: сброс снимает и это
        Portal().login("alice", "Wrong-" + PW, 401)
    sql("UPDATE users SET failed_attempts = 0, locked_until = NULL")
    assert "короткий" in q.post("/password", {"new_password": "Aa1"}).json()["message"]
    assert ad.ok(q.post("/password", {"new_password": NEW + "-2"})) == {"ok": True, "unlocked": True}
    assert q.get("/password").status_code == 401 and p.get("/me").status_code == 401, "право на сброс одноразовое, сеансы закрыты"
    assert Portal().login("alice", NEW + "-2")["stage"] == "mfa"


def test_unlock_keeps_password_and_consumes_session(ad):
    for _ in range(4):
        Portal().login("alice", "Wrong-" + PW, 401)
    # Сбрасываем только местную защиту. Сам домен должен по-прежнему отклонять верный пароль.
    sql("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE login = 'alice'")
    Portal().login("alice", NEW + "-2", 401)
    q = Portal()
    st = ad.ok(q.post("/password/reset/code", {"login": "alice", "code": ad.code("alice")}))
    q.csrf = st["csrf"]
    assert ad.ok(q.post("/password/unlock")) == {"ok": True}
    assert q.post("/password/unlock").status_code == 401
    assert Portal().login("alice", NEW + "-2")["stage"] == "mfa"


def test_reset_with_phone_and_protected_group(ad):
    ad.users["carol"] = ad.person("carol")
    phone = ad.enroll("carol")
    # сброс заказывают без пароля: число из браузера нужно при любой настройке, приложению без сверки запрос не отправляется
    def modern() -> None:   # приложение называет свои умения в каждом запросе; помощники теста заголовок не шлют
        ad.ok(ad.dev.get("/api/device/v1/ping", headers=phone.auth | {"X-MFA-Gate-Number": "1"}))

    modern()
    denied = ad.ok(reset("push", login="carol"))
    ghost = ad.ok(reset("push", login=f"ghost-{RUN}"))
    assert denied.keys() == ghost.keys() and len(denied["request_id"]) == len(ghost["request_id"])
    (item,) = ad.pending(phone)
    assert item["resource"] == "Смена забытого пароля"
    ad.decide(phone, item, "deny")
    assert ad.ok(reset("wait", ticket=denied["request_id"])) == ad.ok(reset("wait", ticket=ghost["request_id"])) == {"status": "pending"}, "отказ не виден"
    time.sleep(PUSH_TIMEOUT)
    assert ad.ok(reset("wait", ticket=denied["request_id"])) == ad.ok(reset("wait", ticket=ghost["request_id"])) == {"status": "expired"}
    assert reset("wait", ticket="x").status_code == 400

    modern()
    asked, ghost = ad.ok(reset("push", login="carol")), ad.ok(reset("push", login=f"ghost-{RUN}"))
    assert asked.keys() == ghost.keys() and all(10 <= x["number"] <= 99 for x in (asked, ghost)), "по числу не узнать, есть ли логин"
    (item,) = ad.pending(phone)
    assert item["number_required"] and ad.decide(phone, item, "approve").json()["code"] == "number_required"
    assert ad.ok(reset("wait", ticket=asked["request_id"])) == {"status": "pending"}
    ad.ok(ad.dev.post(f"/api/device/v1/requests/{item['id']}/decision", headers=phone.auth,
                      json={"decision": "approve", "signature": phone.sign(item, "approve"), "number": asked["number"]}))
    p = Portal()
    st = ad.ok(p.post("/password/reset/wait", {"ticket": asked["request_id"], "wait": 5}))
    assert st["status"] == "approved" and st["me"]["mode"] == "reset"
    p.csrf = st["me"]["csrf"]
    assert ad.ok(reset("wait", ticket=asked["request_id"]))["status"] == "pending", "подтверждение одноразовое"
    # администратор домена: подтвердил себя, но сбросить пароль всё равно нельзя
    assert p.get("/password").json()["code"] == "protected" and p.post("/password", {"new_password": NEW}).json()["code"] == "protected"
    # окно предела — фиксированные 10 минут и может смениться посреди теста, поэтому просим с запасом
    assert 429 in [reset("push", login="carol").status_code for _ in range(5)]

    events = ad.ok(ad.api.get("/api/v1/audit", params={"size": 200}))["items"]
    assert {"portal.password_changed", "portal.password_reset", "portal.password_failed", "ldap.synced", "user.sync_disabled"} <= {e["event"] for e in events}
    assert not any(x in str(events) for x in (PW, NEW)), "паролей в журнале нет"


def test_scoped_role_takes_only_its_own_domain_people(ad):
    """bob в домене состоит только в office: роль группы engineers не заберёт его к себе и не выдаст ему второй фактор."""
    login = f"dir-root-{RUN}"
    _exec("api", "python", "-m", "mfa_gate", "create-admin", login, "--password-stdin", stdin=PASSWORD)
    root = _admin(ad, login)
    mine, office = (ad.ok(root.post("/api/v1/groups", json={"name": f"{n}-{RUN}", "directory_group": n}), 201) for n in ("engineers", "office"))
    role = ad.ok(root.post("/api/v1/roles", json={"name": f"Отдел {RUN}", "permissions": ["users:read", "users:write"], "group_ids": [mine["id"]]}), 201)
    ad.ok(root.post("/api/v1/users", json={"login": f"dir-boss-{RUN}", "password": PASSWORD, "admin_role": role["code"]}), 201)
    web = _admin(ad, f"dir-boss-{RUN}")
    bob = {"login": "bob", "source": "ldap", "group_ids": [mine["id"]]}
    assert web.post("/api/v1/users", json=bob).json()["code"] == "identity"
    ad.ok(root.put(f"/api/v1/roles/{role['id']}", json={"name": role["name"], "permissions": ["users:read", "users:write"], "group_ids": [office["id"]]}))
    ad.ok(web.post("/api/v1/users", json=bob | {"group_ids": [office["id"]]}), 201)
    # местную запись с доменным логином не заведёт и API-клиент: она заслонила бы человека из каталога
    assert ad.api.post("/api/v1/users", json={"login": "erin", "password": PASSWORD}).json()["code"] in ("identity", "exists")
    assert ad.api.post("/api/v1/users", json={"login": "frank", "password": PASSWORD}).json()["code"] == "identity"


def test_radius_map_is_validated_and_kept(ad):
    """Пары «атрибут каталога=атрибут RADIUS» проверяются при сохранении домена и возвращаются в списке; значения сотрудников разбирает юнит-тест."""
    assert ad.api.put(f"/api/v1/ldap/{ad.id}", json={**ad.body, "radius_map": ["ipHostNumber=Framed-IP-Address", "x=User-Name"]}).status_code == 422
    ad.configure(radius_map=["ipHostNumber=framed-ip-address"])
    got = next(x for x in ad.ok(ad.api.get("/api/v1/ldap"))["items"] if x["id"] == ad.id)
    assert got["radius_map"] == ["ipHostNumber=Framed-IP-Address"]
    ad.configure(radius_map=[])
