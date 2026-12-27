"""Пользователи в CSV: выгрузка и загрузка. Загрузка — в два шага: просмотр (что изменится, ошибки по строкам) и применение целиком или никак.

Файл заводит и меняет отдельных (местных) пользователей. У доменных из файла берутся только группы: остальное приходит из каталога.
Пустая ячейка ничего не меняет. Роли в панели через файл не выдаются.
"""
from __future__ import annotations

import asyncio
import csv
import io
from dataclasses import dataclass, field

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import Group, User
from ..security.crypto import hash_password
from ..services import authflow
from ..services.audit import audit
from ..services.policy import norm_name
from .deps import ROLES, Principal, allowed, need, role_labels
from .manage import FORMULA, UserIn, _dt, csv_download, email_taken, login_in_directory, trusted

router = APIRouter(prefix="/api/v1", tags=["users"])
PROFILE = ("display_name", "email", "phone")
COLUMNS = ("login", *PROFILE, "groups", "status", "source", "password")
MAX_ROWS = 500   # пароли новых записей хэшируются в этом же запросе: 500 штук — десятки секунд


@router.get("/users/export.csv")
async def export_users(p: Principal = Depends(need("users:read", scoped=True)), session: AsyncSession = Depends(get_session)):
    roles = {code: name for code, name in (await role_labels(session)).items() if code not in ROLES}   # встроенные — кодом, свои — названием
    audit(session, "user.exported", actor=p.name, ip=p.ip)
    await session.commit()
    return csv_download("mfa-gate-users.csv", ["login", *PROFILE, "groups", "status", "source", "admin_role", "last_login_at"],
                        select(User).where(*p.only()).order_by(User.login),
                        lambda u: (u.login, u.display_name, u.email, u.phone, "|".join(sorted(g.name for g in u.groups)), u.status, u.source,
                                   roles.get(u.admin_role or "", u.admin_role), _dt(u.last_login_at)))


@dataclass
class Row:
    line: int
    login: str
    action: str = "same"                      # create | update | same | error
    changes: dict[str, list] = field(default_factory=dict)   # поле → [было, станет]
    errors: list[str] = field(default_factory=list)
    password: str = field(default="", repr=False)


def parse(text: str) -> tuple[list[tuple[int, dict[str, str]]], list[str]]:
    """Строки файла и столбцы, которые не используются. ValueError — файл целиком не подходит."""
    text = text.removeprefix("\ufeff")
    head = text.partition("\n")[0]
    reader = csv.DictReader(io.StringIO(text), delimiter=max(";,\t", key=head.count), strict=True)
    try:
        names = [(n or "").strip().lower() for n in reader.fieldnames or []]
        if "login" not in names:
            raise ValueError("В первой строке нет столбца login: нужны названия столбцов, а не сразу данные")
        if len(names) != len(set(names)):
            raise ValueError("В первой строке повторяются названия столбцов")
        reader.fieldnames = names
        rows = []
        for raw in reader:
            if None in raw:
                raise ValueError(f"Строка {reader.line_num}: значений больше, чем столбцов")
            cells = {k: (v or "") if k == "password" else (v or "").strip() for k, v in raw.items()}
            # апостроф перед «=», «+»… добавляет выгрузка: Excel не должен выполнить значение как формулу
            cells = {k: v[1:] if v.startswith("'") and v[1:].startswith(FORMULA) and k != "password" else v for k, v in cells.items()}
            if any(cells.values()):
                rows.append((reader.line_num, cells))
            if len(rows) > MAX_ROWS:
                raise ValueError(f"За один раз — не больше {MAX_ROWS} строк: разделите файл")
    except csv.Error as exc:
        raise ValueError(f"Строка {reader.line_num}: файл не похож на CSV ({exc})") from None
    return rows, [n for n in names if n not in COLUMNS]


def plan(rows: list[tuple[int, dict[str, str]]], users: dict[str, User], groups: list[Group], admins: bool) -> list[Row]:
    """Что сделает каждая строка. admins — можно ли менять учётные записи администраторов."""
    known = {norm_name(g.directory_group): g for g in groups if g.directory_group} | {norm_name(g.name): g for g in groups}
    out, seen = [], set()
    for line, cells in rows:
        login = cells["login"].lower()
        row, user = Row(line, login), users.get(login)
        out.append(row)
        if not login:
            row.errors.append("Нет логина")
        elif login in seen:
            row.errors.append("Этот логин в файле уже был")
        seen.add(login)
        wanted: dict[str, object] = {f: cells[f] for f in PROFILE if cells.get(f)}
        if status := cells.get("status", "").lower():
            wanted["status"] = status
            if status not in ("active", "disabled"):
                row.errors.append("status: нужно active или disabled")
        names = [n.strip() for n in cells.get("groups", "").split("|") if n.strip()]
        row.errors += [f"Группы «{n}» нет: создайте её или исправьте название" for n in names if norm_name(n) not in known]
        if names and not row.errors:
            wanted["groups"] = sorted({known[norm_name(n)].name for n in names})
        try:   # те же ограничения, что в форме: допустимые символы и длина
            UserIn(login=login or "x", password=(cells.get("password") or None) if user is None else None, **{f: wanted[f] for f in PROFILE if f in wanted})
        except ValidationError as exc:
            texts = {"password": "пароль: не короче 12 символов", "login": "логин: без пробелов и косых черт, до 255 символов"}
            row.errors += [texts.get(str(e["loc"][0]), f"{e['loc'][0]}: слишком длинное значение") for e in exc.errors()]
        if user is None:
            if cells.get("source", "").lower() not in ("", "local"):
                row.errors.append("Доменного пользователя файлом не завести: он появится сам при первом входе")
            elif not cells.get("password"):
                row.errors.append("Новому пользователю нужен пароль: столбец password")
            row.action, row.password = "create", cells.get("password", "")
            row.changes = {k: [None, v] for k, v in wanted.items()}
        else:
            was = {f: getattr(user, f) or "" for f in PROFILE} | {"status": user.status, "groups": sorted(g.name for g in user.groups)}
            row.changes = {k: [was[k], v] for k, v in wanted.items() if was[k] != v}
            if user.source == "ldap" and row.changes.keys() & set(PROFILE):
                row.errors.append("Доменный пользователь: имя, почта и телефон берутся из каталога, из файла — только группы и состояние")
            if row.changes and user.admin_role and not admins:
                row.errors.append("Учётные записи администраторов меняет только главный администратор")
            elif "status" in row.changes and user.admin_role:
                row.errors.append("Состояние администратора меняется только в его карточке")
            row.action = "update" if row.changes else "same"
        if row.errors:
            row.action = "error"
    return out


class ImportIn(BaseModel):
    csv: str = Field(max_length=2_000_000, description="Содержимое файла: первая строка — названия столбцов, разделитель — точка с запятой, запятая или табуляция")
    apply: bool = Field(False, description="false — только показать, что изменится")


@router.post("/users/import")
async def import_users(body: ImportIn, p: Principal = Depends(need("users:write")), session: AsyncSession = Depends(get_session)):
    """Загрузка пользователей из CSV: login, display_name, email, phone, groups (через |), status, password (только новым)."""
    try:
        raw, ignored = parse(body.csv)
    except ValueError as exc:
        raise HTTPException(422, {"code": "bad_csv", "message": str(exc)}) from None
    if not raw:
        raise HTTPException(422, {"code": "bad_csv", "message": "В файле нет ни одного пользователя"})
    logins = {cells["login"].lower() for _, cells in raw}
    users = {u.login: u for u in (await session.scalars(select(User).where(User.login.in_(logins)))).all()}
    groups = list((await session.scalars(select(Group))).all())
    rows = plan(raw, users, groups, allowed(p.perms, "admins:write"))
    if not trusted(p):   # как в карточке: чужую почту и доменный логин себе не записать
        seen: set[str] = set()
        for r in rows:
            if r.action not in ("create", "update"):
                continue
            if r.action == "create" and (message := await login_in_directory(session, r.login)):
                r.errors.append(message)
            if email := str(r.changes.get("email", (None, ""))[1]).lower():
                own = users[r.login].id if r.login in users else None
                if message := "Эта почта повторяется в файле" if email in seen else await email_taken(session, email, own):
                    r.errors.append(message)
                seen.add(email)
            if r.errors:
                r.action = "error"
    count = {a: sum(r.action == a for r in rows) for a in ("create", "update", "same", "error")}
    if body.apply:
        if count["error"]:
            raise HTTPException(422, {"code": "import_errors", "message": "В файле есть строки с ошибками — ничего не изменено. Исправьте их и загрузите файл снова"})
        by_name = {g.name: g for g in groups}
        hashes = await asyncio.to_thread(lambda: {r.login: hash_password(r.password) for r in rows if r.action == "create"})
        for r in rows:
            if r.action == "same":
                continue
            values = {k: new for k, (_, new) in r.changes.items()}
            if "groups" in values:
                values["groups"] = [by_name[n] for n in values["groups"]]
            if r.action == "create":
                session.add(User(login=r.login, source="local", directory_groups=[], password_hash=hashes[r.login], **{"groups": [], **values}))
            else:
                for k, v in values.items():
                    setattr(users[r.login], k, v)
                if values.get("status") == "disabled":
                    authflow.forget(users[r.login])
            audit(session, "user.created" if r.action == "create" else "user.updated", actor=p.name, target=r.login, ip=p.ip, via="csv", fields=sorted(r.changes))
        audit(session, "user.imported", actor=p.name, ip=p.ip, severity="warning", created=count["create"], updated=count["update"])
        await session.commit()
    return {"applied": body.apply, "count": count, "ignored": ignored,
            "rows": [{"line": r.line, "login": r.login, "action": r.action, "changes": r.changes, "errors": r.errors} for r in rows]}
