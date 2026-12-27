"""Синхронизация пользователей с группами каталога: новых сотрудников завести, ушедших отключить, вернувшихся включить.

Правило одно: сомневаемся — не отключаем. Каталог ответил с ошибкой или не целиком — запуск не меняет ничего; пропало больше
sync_max_loss % сотрудников — новые заводятся, но никто не отключается, администратор видит ошибку.
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import engine, sessionmaker
from ..models import LdapDirectory, User
from . import authflow, ldap
from .audit import audit

log = logging.getLogger(__name__)
LOCK = 0x4D464153   # «MFAS»: advisory lock PostgreSQL, один запуск на всю установку
BATCH = 100
POLL_SECONDS = 15


@dataclass
class Plan:
    present: list[ldap.DirectoryUser] = field(default_factory=list)   # включены в домене и состоят в группах: завести или обновить
    create: list[ldap.DirectoryUser] = field(default_factory=list)    # из них новые
    enable: list[User] = field(default_factory=list)
    disable: list[User] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)                # логин занят другой записью MFA Gate
    error: str = ""                                                   # почему никого не отключаем


def make_plan(found: list[tuple[ldap.DirectoryUser, bool]], users: Iterable[User], directory_id: uuid.UUID, disable: bool, max_loss: int) -> Plan:
    """found — ответ каталога целиком; users — все записи MFA Gate. Ничего не меняет."""
    plan = Plan()
    by_login = {u.login: u for u in users}
    own = [u for u in by_login.values() if u.source == "ldap" and u.directory_id == directory_id]
    by_id = {u.external_id: u for u in own if u.external_id}
    kept: set[uuid.UUID] = set()
    for person, enabled in found:
        user, namesake = by_id.get(person.external_id), by_login.get(person.login.lower())
        if user is None and namesake is not None:   # та же проверка, что в authflow._provision
            if namesake.source == "ldap" and namesake.directory_id in (None, directory_id) and namesake.external_id in (None, person.external_id):
                user = namesake
            else:
                plan.conflicts.append(person.login)
                continue
        if not enabled:
            continue
        plan.present.append(person)
        if user is None:
            plan.create.append(person)
            continue
        kept.add(user.id)
        if user.status == "disabled" and user.disabled_by_sync:
            plan.enable.append(user)
    if not disable:
        return plan
    active = [u for u in own if u.status == "active" and u.admin_role != "superadmin"]
    gone = [u for u in active if u.id not in kept]
    if gone and not plan.present:
        plan.error = "В выбранных группах не нашлось ни одного включённого сотрудника. Никто не отключён: проверьте группы и права учётной записи домена."
    elif gone and len(gone) * 100 > max_loss * len(active):
        plan.error = (f"Пропало {len(gone)} из {len(active)} сотрудников — больше допустимых {max_loss} %. Никто не отключён. Если так и должно быть, "
                      "увеличьте допустимую долю и сохраните настройки синхронизации.")
    else:
        plan.disable = gone
    return plan


async def plan(session: AsyncSession, directory: LdapDirectory, groups: list[str], disable: bool, max_loss: int) -> Plan:
    if not groups:
        raise ldap.LdapError("config_error", "не выбраны группы")
    await session.commit()   # пока отвечает каталог, соединение с БД свободно
    found = await ldap.members(directory, groups)
    return make_plan(found, (await session.scalars(select(User))).all(), directory.id, disable, max_loss)


async def run(session: AsyncSession, directory: LdapDirectory) -> dict:
    """Один запуск; итог — в directory.sync_result."""
    result: dict = {"created": 0, "enabled": 0, "disabled": 0, "present": 0, "conflicts": [], "error": ""}
    try:
        p = await plan(session, directory, directory.sync_groups, directory.sync_disable, directory.sync_max_loss)
    except ldap.LdapError as exc:
        result["error"] = f"Каталог не дал полный список, ничего не изменено: {ldap.tls_help(exc.detail or exc.code)}"
    else:
        result.update(present=len(p.present), conflicts=p.conflicts[:20], error=p.error)
        new = {x.external_id for x in p.create}
        for i, person in enumerate(p.present, 1):
            user = await authflow._provision(session, directory, person)
            if user is not None and person.external_id in new:
                result["created"] += 1
                audit(session, "user.created", target=user.login, source="ldap", directory=directory.name)
            if i % BATCH == 0:   # строки пользователей заблокированы до фиксации: не задерживать входы
                await session.commit()
        # состояние перепроверяется в самом UPDATE: пока шёл запуск, запись мог изменить администратор
        for event, status, rows in (("enabled", "active", p.enable), ("disabled", "disabled", p.disable)):
            for user in rows:
                stmt = update(User).where(User.id == user.id, User.status != status, or_(User.admin_role.is_(None), User.admin_role != "superadmin"))
                if event == "enabled":
                    stmt = stmt.where(User.disabled_by_sync)
                done = await session.execute(stmt.values(status=status, disabled_by_sync=event == "disabled"))
                if done.rowcount:
                    result[event] += 1
                    audit(session, f"user.sync_{event}", target=user.login, severity="warning" if event == "disabled" else "info", directory=directory.name)
    result["at"] = datetime.now(UTC).isoformat()
    if result["error"] or result["created"] or result["enabled"] or result["disabled"]:
        audit(session, "ldap.synced", target=directory.name, result="fail" if result["error"] else "ok", severity="warning" if result["error"] else "info",
              created=result["created"], enabled=result["enabled"], disabled=result["disabled"], error=result["error"] or None)
    await session.execute(update(LdapDirectory).where(LdapDirectory.id == directory.id).values(sync_result=result))
    await session.commit()
    return result


async def run_due() -> None:
    """Каталоги, которым пора. Блокировка держится транзакцией отдельного соединения: упавший процесс её не оставит."""
    async with engine().connect() as guard:
        if not await guard.scalar(select(func.pg_try_advisory_xact_lock(LOCK))):
            return
        async with sessionmaker()() as session:
            now = datetime.now(UTC)
            for d in (await session.scalars(select(LdapDirectory).where(LdapDirectory.enabled, LdapDirectory.sync_hours > 0))).all():
                if d.sync_at is None or d.sync_at + timedelta(hours=d.sync_hours) <= now:
                    d.sync_at = now   # до запуска: повторный сбой не должен крутиться каждые 15 с
                    await session.commit()
                    try:
                        log.info("синхронизация каталога %s: %s", d.name, await run(session, d))
                    except Exception:   # иначе администратор увидел бы лишь то, что ничего не происходит
                        log.exception("синхронизация каталога %s", d.name)
                        await session.rollback()
                        error = {"error": "Внутренняя ошибка синхронизации. Подробности: ./mfagatectl logs worker", "at": now.isoformat()}
                        await session.execute(update(LdapDirectory).where(LdapDirectory.id == d.id).values(sync_result=error))
                        await session.commit()


async def forever() -> None:
    while True:
        try:
            await run_due()
        except Exception:
            log.exception("синхронизация каталогов завершилась ошибкой")
        await asyncio.sleep(POLL_SECONDS)
