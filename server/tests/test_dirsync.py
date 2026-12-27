"""Решения синхронизации без БД и каталога: кого завести, включить, отключить и когда не отключать никого."""
from __future__ import annotations

import uuid

from mfa_gate.models import User
from mfa_gate.services.dirsync import make_plan
from mfa_gate.services.ldap import DirectoryUser

DIR = uuid.uuid4()


def person(n: str) -> DirectoryUser:
    return DirectoryUser(dn=f"CN={n},DC=example,DC=org", external_id=f"id-{n}", login=n, display_name=n, email=None, phone=None, groups=[])


def user(n: str, **kw) -> User:
    return User(**{"id": uuid.uuid4(), "login": n, "source": "ldap", "directory_id": DIR, "external_id": f"id-{n}", "status": "active",
                   "disabled_by_sync": False, **kw})


def plan(found, users, disable=True, max_loss=20):
    return make_plan([(person(n), on) for n, on in found.items()], users, DIR, disable, max_loss)


def names(rows) -> list[str]:
    return sorted(x.login for x in rows)


def test_new_returned_and_gone():
    users = [user(f"u{i}") for i in range(9)] + [user("back", status="disabled", disabled_by_sync=True), user("fired", status="disabled")]
    p = plan({**{f"u{i}": True for i in range(8)}, "back": True, "fired": True, "new": True, "off": False}, users)
    assert names(p.create) == ["new"] and names(p.enable) == ["back"], "отключённого администратором синхронизация не включает"
    assert names(p.disable) == ["u8"] and not p.error
    assert not plan({"u0": True}, users, disable=False).disable


def test_disabled_in_domain_and_renamed():
    users = [user(f"u{i}") for i in range(10)]
    p = plan({**{f"u{i}": i != 3 for i in range(10)}}, users)
    assert names(p.disable) == ["u3"]
    users[0].login = "old-name"   # переименован в домене: узнаём по идентификатору
    assert not plan({f"u{i}": True for i in range(10)}, users).disable


def test_too_many_gone_disables_nobody():
    users = [user(f"u{i}") for i in range(10)]
    assert names(plan({f"u{i}": True for i in range(8)}, users).disable) == ["u8", "u9"]     # ровно 20 % — ещё можно
    p = plan({f"u{i}": True for i in range(7)} | {"new": True}, users)
    assert not p.disable and "3 из 10" in p.error and names(p.create) == ["new"]
    for found in ({}, {"u0": False}):   # пустой ответ не отключает всех даже при доле 100 %
        p = plan(found, users, max_loss=100)
        assert not p.disable and p.error
    assert len(plan({"u0": True}, users, max_loss=100).disable) == 9


def test_superadmin_local_and_foreign_are_never_disabled():
    users = [*(user(f"u{i}") for i in range(8)), user("root", admin_role="superadmin"), user("oper", admin_role="operator"),
             user("local", source="local", directory_id=None, external_id=None), user("other", directory_id=uuid.uuid4())]
    p = plan({f"u{i}": True for i in range(8)}, users)
    assert names(p.disable) == ["oper"]


def test_taken_login_is_a_conflict():
    users = [user("local", source="local", directory_id=None, external_id=None), user("ivan", external_id="id-former-ivan"), user("early", external_id=None)]
    p = plan({"local": True, "ivan": True, "early": True}, users, disable=False)
    assert sorted(p.conflicts) == ["ivan", "local"] and not p.create and names(p.present) == ["early"]
