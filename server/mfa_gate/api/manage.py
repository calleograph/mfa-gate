"""Управляющий API v1: используется веб-панелью (сессия администратора) и интеграциями (ключ API со scopes)."""
from __future__ import annotations

import asyncio
import base64
import csv
import io
import ipaddress
import re
import uuid
from collections.abc import AsyncIterator, Callable, Iterable
from datetime import UTC, date, datetime, time, timedelta
from typing import Annotated, Literal
from urllib.parse import urlsplit
from zoneinfo import available_timezones

from cryptography import x509
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import Select, String, cast, delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..db import get_session, sessionmaker
from ..models import (ActiveSyncDevice, AdminSession, ApiClient, AuditEvent, AuthRequest, Device, EntraEam, Group, Heartbeat, LdapDirectory, MessengerLink,
                      OneTimeToken, Policy, RadiusClient, Resource, SecurityKey, Setting, SsoApp, TotpFactor, User)
from ..radius.packet import REPLY_ATTRIBUTES, parse_reply_attribute
from ..security import totp
from ..security.crypto import b64url, box, hash_password, new_token, sha256_hex
from ..services import authflow, desk, events, kerberos, messenger, sms, sso, vpn, webgate
from ..services.audit import audit
from ..services.notify import NO_FACTOR
from ..services.policy import METHODS, Decision, norm_name, parse_ip, requires_both
from ..services.policy import timezone as organization_timezone
from .deps import AREAS, ROLES, Principal, RateLimiter, allowed, custom_role, in_scope, need, role_labels, untrusted_proxies

router = APIRouter(prefix="/api/v1")
REENROLL_HOURS = 24
NOT_FOUND = {"code": "not_found", "message": "Объект не найден"}


def _404(obj):
    if obj is None:
        raise HTTPException(404, NOT_FOUND)
    return obj


def _dt(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


async def _page(session: AsyncSession, stmt: Select, page: int, size: int) -> tuple[list, int]:
    total = await session.scalar(select(func.count()).select_from(stmt.order_by(None).subquery()))
    rows = (await session.scalars(stmt.offset((page - 1) * size).limit(size))).all()
    return list(rows), total or 0


def _cidr(value: str) -> str:
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError:
        raise ValueError(f"не IP-адрес и не сеть: {value}") from None


async def _period(session: AsyncSession, column, date_from: date | None, date_to: date | None) -> list:
    """Условия «с … по …» включительно; день начинается в полночь по часовому поясу организации."""
    zone = await organization_timezone(session)
    return ([column >= datetime.combine(date_from, time.min, zone)] if date_from else []) + \
        ([column < datetime.combine(date_to + timedelta(days=1), time.min, zone)] if date_to and date_to < date.max else [])


FORMULA = ("=", "+", "-", "@", "\t", "\r")


def csv_cell(v):
    """Excel выполнил бы значение, похожее на формулу: такие получают апостроф в начале."""
    return "'" + v if isinstance(v, str) and v.startswith(FORMULA) else v


def csv_download(name: str, header: list[str], stmt: Select, row: Callable[..., Iterable], excel: bool = True) -> StreamingResponse:
    """Порциями: журнал за год — сотни тысяч строк, целиком он останавливал бы api на секунды.
    excel — с BOM и точкой с запятой: так русский Excel открывает файл двойным щелчком."""
    async def lines() -> AsyncIterator[str]:
        buf = io.StringIO()
        writer = csv.writer(buf, delimiter=";" if excel else ",")
        if excel:
            buf.write("\ufeff")
        writer.writerow(header)
        async with sessionmaker()() as session:
            found = await session.stream_scalars(stmt.execution_options(yield_per=500))
            async for part in found.partitions():
                for item in part:
                    writer.writerow([csv_cell(v) for v in row(item)])
                yield buf.getvalue()
                buf.seek(0)
                buf.truncate()
        yield buf.getvalue()   # ничего не нашлось — только заголовок
    return StreamingResponse(lines(), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename={name}"})


# ------------------------------------------------------------------------------------------------ пользователи
ROLE_CODE = f"^({'|'.join(ROLES)}|[0-9a-f]{{32}})$"


Extra = Annotated[dict[Annotated[str, Field(min_length=1, max_length=64)], Annotated[str, Field(max_length=256)]],
                  Field(max_length=20, description="Свои поля организации: табельный номер, подразделение и подобное")]


class UserIn(BaseModel):
    login: str = Field(min_length=1, max_length=255, pattern=r"^[^\s/\\]+$")
    source: Literal["local", "ldap"] = "local"
    display_name: str = Field("", max_length=255)
    email: str | None = Field(None, max_length=255)
    phone: str | None = Field(None, max_length=64)
    password: str | None = Field(None, min_length=12, max_length=1024)
    admin_role: str | None = Field(None, max_length=32, pattern=ROLE_CODE, description="superadmin, admin, operator, auditor или код своей роли из /roles")
    group_ids: list[uuid.UUID] = []
    extra: Extra = {}


class UserPatch(BaseModel):
    display_name: str | None = Field(None, max_length=255)
    email: str | None = Field(None, max_length=255)
    phone: str | None = Field(None, max_length=64)
    status: Literal["active", "disabled"] | None = None
    admin_role: str | None = Field(None, max_length=32, pattern=f"^$|{ROLE_CODE}")
    group_ids: list[uuid.UUID] | None = None
    password: str | None = Field(None, min_length=12, max_length=1024)
    extra: Extra | None = None


def user_out(u: User, roles: dict[str, str], *, devices: int | None = None, totp_count: int | None = None, messengers: list[str] | None = None) -> dict:
    return {"id": str(u.id), "login": u.login, "display_name": u.display_name, "email": u.email, "phone": u.phone, "extra": u.extra or {}, "source": u.source,
            "status": u.status, "disabled_by_sync": u.disabled_by_sync, "admin_role": u.admin_role, "admin_role_label": roles.get(u.admin_role or ""),
            "radius_attributes": u.radius_attributes or [], "directory_radius_attributes": u.directory_radius_attributes or [],
            "groups": [{"id": str(g.id), "name": g.name} for g in u.groups], "directory_groups": u.directory_groups or [],
            "locked_until": _dt(u.locked_until) if u.locked_until and u.locked_until > datetime.now(UTC) else None,
            "last_login_at": _dt(u.last_login_at), "created_at": _dt(u.created_at), "devices": devices, "totp": totp_count,
            "messengers": messengers}


async def _pick_groups(session: AsyncSession, p: Principal, ids: list[uuid.UUID], now: Iterable[Group] = ()) -> list[Group]:
    """Новый состав групп сотрудника. Роль, ограниченная группами, распоряжается только своими: чужие остаются как были."""
    kept = [] if p.groups is None else [g for g in now if g.id not in p.groups]
    if p.groups is not None and not set(ids) <= {*p.groups, *(g.id for g in kept)}:
        raise HTTPException(403, {"code": "group_scope", "message": "Добавлять можно только в группы вашей роли"})
    wanted = set(ids) - {g.id for g in kept}
    return kept + (list((await session.scalars(select(Group).where(Group.id.in_(wanted)))).all()) if wanted else [])


async def _own(session: AsyncSession, p: Principal, user_id: uuid.UUID | None) -> User:
    """Сотрудник, которого видит эта роль; чужой неотличим от несуществующего."""
    return _404(await session.scalar(select(User).where(User.id == user_id, *p.only())))


def trusted(p: Principal) -> bool:
    """Кому верим, когда запись может стать чужим «я»: по логину и почте программы и домен узнают человека."""
    return allowed(p.perms, "admins:write")


async def email_taken(session: AsyncSession, email: str, own: uuid.UUID | None = None) -> str:
    """Почему эту почту нельзя записать; '' — можно. Программы за единым входом узнают человека по почте."""
    if email and await session.scalar(select(User.id).where(func.lower(User.email) == email.lower(), User.id != own).limit(1)):
        return "Эта почта уже записана у другого сотрудника: повторить её может только главный администратор"
    return ""


async def login_in_directory(session: AsyncSession, login: str) -> str:
    """Почему такой логин нельзя отдать местной записи; '' — можно. Местная запись заслоняет доменную с тем же логином."""
    from ..services import ldap as ldap_service   # noqa: PLC0415

    for directory in (await session.scalars(select(LdapDirectory).where(LdapDirectory.enabled))).all():
        try:
            if await ldap_service.lookup(directory, login):
                return f"Логин есть в каталоге «{directory.name}»: добавьте доменного пользователя"
        except ldap_service.LdapError as exc:
            if exc.code != "not_found":
                return f"Не удалось проверить логин в каталоге «{directory.name}»: повторите позже"
    return ""


def _refuse(field: str, message: str) -> HTTPException:
    return HTTPException(403, {"code": "identity", "message": message, "fields": [{"field": field, "message": message}]})


async def _check_role(session: AsyncSession, code: str | None) -> None:
    if code and code not in ROLES and await custom_role(session, code) is None:
        raise HTTPException(422, {"code": "validation", "message": "Такой роли нет", "fields": [{"field": "admin_role", "message": "Такой роли нет"}]})


def _role_name(user: User, roles: dict[str, str]) -> str | None:
    """Для журнала: встроенная роль — кодом, своя — названием."""
    return user.admin_role if user.admin_role in ROLES else roles.get(user.admin_role or "")


def _guard_admin_target(p: Principal, user: User) -> None:
    """Учётные записи администраторов меняет только главный администратор: иначе оператор сменил бы пароль или выпустил
    себе TOTP/привязку телефона суперадмина и вошёл под ним."""
    if user.admin_role and "*" not in p.perms and "admins:write" not in p.perms:
        raise HTTPException(403, {"code": "forbidden", "message": "Учётные записи администраторов меняет только главный администратор"})


async def _admin_target(session: AsyncSession, p: Principal, user_id: uuid.UUID) -> User:
    user = await _own(session, p, user_id)
    _guard_admin_target(p, user)
    return user


async def _guard_last_superadmin(session: AsyncSession, user: User) -> None:
    if user.admin_role == "superadmin":
        others = await session.scalar(select(func.count()).select_from(User).where(
            User.admin_role == "superadmin", User.status == "active", User.id != user.id))
        if not others:
            raise HTTPException(409, {"code": "last_superadmin", "message": "Нельзя лишить прав последнего главного администратора"})


@router.get("/users", tags=["users"])
async def list_users(q: str = "", source: str | None = None, factor: str | None = Query(None, pattern="^none$"),
                     state: Literal["never", "stale", "locked", "disabled"] | None = Query(None, description="never — ни разу не входили; stale — не входили days дней"),
                     days: int = Query(90, ge=1, le=3650),
                     page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200),
                     p: Principal = Depends(need("users:read", scoped=True)), session: AsyncSession = Depends(get_session)):
    stmt = select(User).where(*p.only()).order_by(User.login)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(User.login.like(like), func.lower(User.display_name).like(like), func.lower(User.email).like(like)))
    if source in ("local", "ldap"):
        stmt = stmt.where(User.source == source)
    if factor == "none":
        stmt = stmt.where(User.status == "active", *NO_FACTOR)
    now = datetime.now(UTC)
    if state:
        stmt = stmt.where({"never": User.last_login_at.is_(None), "stale": User.last_login_at < now - timedelta(days=days),
                           "locked": User.locked_until > now, "disabled": User.status == "disabled"}[state])
        if state in ("never", "stale"):   # отключённых проверять незачем
            stmt = stmt.where(User.status == "active")
    rows, total = await _page(session, stmt, page, size)
    ids = [u.id for u in rows]
    dev = dict((await session.execute(select(Device.user_id, func.count()).where(Device.user_id.in_(ids), Device.status == "active")
                                      .group_by(Device.user_id))).all())
    tot = dict((await session.execute(select(TotpFactor.user_id, func.count()).where(TotpFactor.user_id.in_(ids), TotpFactor.status == "active")
                                      .group_by(TotpFactor.user_id))).all())
    links: dict[uuid.UUID, list[str]] = {}
    for user_id, kind in await session.execute(select(MessengerLink.user_id, MessengerLink.kind).where(MessengerLink.user_id.in_(ids)).distinct()):
        links.setdefault(user_id, []).append(kind)
    roles = await role_labels(session)
    return {"items": [user_out(u, roles, devices=dev.get(u.id, 0), totp_count=tot.get(u.id, 0), messengers=links.get(u.id, [])) for u in rows], "total": total}


@router.post("/users", tags=["users"], status_code=201)
async def create_user(body: UserIn, p: Principal = Depends(need("users:write", scoped=True)), session: AsyncSession = Depends(get_session)):
    if body.admin_role and "*" not in p.perms and "admins:write" not in p.perms:
        raise HTTPException(403, {"code": "forbidden", "message": "Назначать роли может только главный администратор"})
    await _check_role(session, body.admin_role)
    if p.groups is not None and not body.group_ids:   # иначе запись сразу пропала бы у того, кто её завёл
        message = "Выберите хотя бы одну группу вашей роли"
        raise HTTPException(422, {"code": "validation", "message": message, "fields": [{"field": "group_ids", "message": message}]})
    login = body.login.strip().lower()
    if await session.scalar(select(User.id).where(User.login == login)):
        raise HTTPException(409, {"code": "exists", "message": "Пользователь с таким логином уже есть"})
    groups = await _pick_groups(session, p, body.group_ids)
    if not trusted(p):
        if body.source == "local" and (message := await login_in_directory(session, login)):
            raise _refuse("login", message)
        if message := await email_taken(session, body.email):
            raise _refuse("email", message)
    if p.groups is not None and body.source == "local" and body.email:
        raise _refuse("email", "Почту задаёт администратор без ограничения по группам")
    user = User(login=login, source=body.source, display_name=body.display_name, email=body.email, phone=body.phone, extra=body.extra,
                admin_role=body.admin_role, directory_groups=[], groups=groups)
    if body.source == "local":
        if not body.password:
            raise HTTPException(422, {"code": "password_required", "message": "Для локального пользователя нужен пароль (от 12 символов)"})
        user.password_hash = await asyncio.to_thread(hash_password, body.password)
    else:   # заранее заводим доменного пользователя, чтобы привязать устройство до первого входа
        from ..services import ldap as ldap_service   # noqa: PLC0415
        directories = (await session.scalars(select(LdapDirectory).where(LdapDirectory.enabled).order_by(LdapDirectory.priority))).all()
        found, failed = None, []
        for directory in directories:
            try:
                found = await ldap_service.lookup(directory, login)
            except ldap_service.LdapError as exc:
                if exc.code != "not_found":
                    failed.append(f"«{directory.name}»")
                continue
            if found:
                user.directory_id, user.external_id = directory.id, found.external_id
                user.display_name = body.display_name or found.display_name
                user.email, user.phone, user.directory_groups = body.email or found.email, body.phone or found.phone, found.groups
                authflow.save_directory_radius(session, user, found, directory.name)
                user.login = found.login.lower()
                break
        if found is None and failed:
            raise HTTPException(503, {"code": "directory_unavailable", "message": f"Поиск в каталоге не удался: {', '.join(failed)}. "
                                      "Запустите диагностику в разделе «Домен (AD)»"})
        if found is None:
            raise HTTPException(404, {"code": "not_in_directory", "message": "Пользователь не найден ни в одном каталоге"})
        if p.groups is not None:   # иначе роль группы забрала бы к себе любого сотрудника домена и выдала ему второй фактор
            mine = await session.scalars(select(Group.directory_group).where(Group.id.in_(p.groups)))
            if not {norm_name(n) for n in found.groups} & {norm_name(n) for n in mine if n.strip()}:
                raise _refuse("login", "Сотрудник не входит в группу каталога вашей роли: добавить его может администратор без ограничения по группам")
            if body.email and body.email.lower() != found.email.lower():
                raise _refuse("email", "Почту доменного сотрудника даёт каталог")
    session.add(user)
    roles = await role_labels(session)
    audit(session, "user.created", actor=p.name, target=user.login, ip=p.ip, source=user.source, admin_role=_role_name(user, roles))
    await session.commit()
    return user_out(user, roles)


@router.get("/users/{user_id}", tags=["users"])
async def get_user(user_id: uuid.UUID, p: Principal = Depends(need("users:read", scoped=True)), session: AsyncSession = Depends(get_session)):
    user = await _own(session, p, user_id)
    devices = (await session.scalars(select(Device).where(Device.user_id == user.id).order_by(Device.created_at.desc()))).all()
    factors = (await session.scalars(select(TotpFactor).where(TotpFactor.user_id == user.id).order_by(TotpFactor.created_at))).all()
    links = (await session.scalars(select(MessengerLink).where(MessengerLink.user_id == user.id).order_by(MessengerLink.created_at))).all()
    requests = (await session.scalars(select(AuthRequest).where(AuthRequest.user_id == user.id)
                                      .order_by(AuthRequest.created_at.desc()).limit(20))).all()
    now = datetime.now(UTC)
    backup = await session.scalar(select(func.count()).select_from(OneTimeToken).where(
        OneTimeToken.user_id == user.id, OneTimeToken.purpose == "backup_code", OneTimeToken.used_at.is_(None)))
    permit = await session.scalar(select(func.max(OneTimeToken.expires_at)).where(
        OneTimeToken.user_id == user.id, OneTimeToken.purpose == "reenroll", OneTimeToken.used_at.is_(None), OneTimeToken.expires_at > now))
    return {**user_out(user, await role_labels(session)), "device_list": [device_out(d) for d in devices],
            "mfa_enrolled_at": _dt(user.mfa_enrolled_at), "backup_codes_left": backup or 0, "reenroll_until": _dt(permit),
            "totp_list": [{"id": str(f.id), "name": f.name, "status": f.status, "last_used_at": _dt(f.last_used_at),
                           "created_at": _dt(f.created_at)} for f in factors],
            "messenger_list": [{"id": str(x.id), "kind": x.kind, "name": x.name, "created_at": _dt(x.created_at), "last_used_at": _dt(x.last_used_at)}
                               for x in links],
            "key_list": [{"id": str(k.id), "name": k.name, "host": k.rp_id, "created_at": _dt(k.created_at), "last_used_at": _dt(k.last_used_at)}
                         for k in (await session.scalars(select(SecurityKey).where(SecurityKey.user_id == user.id).order_by(SecurityKey.created_at))).all()],
            "requests": [request_out(r) for r in requests]}


@router.patch("/users/{user_id}", tags=["users"])
async def update_user(user_id: uuid.UUID, body: UserPatch, p: Principal = Depends(need("users:write", scoped=True)),
                      session: AsyncSession = Depends(get_session)):
    user = await _admin_target(session, p, user_id)
    changes = body.model_dump(exclude_unset=True)
    if "admin_role" in changes and (changes["admin_role"] or None) != user.admin_role:
        if "*" not in p.perms and "admins:write" not in p.perms:
            raise HTTPException(403, {"code": "forbidden", "message": "Менять роли может только главный администратор"})
        await _check_role(session, changes["admin_role"])
        await _guard_last_superadmin(session, user)
        user.admin_role = changes["admin_role"] or None
    if changes.get("status") == "disabled":
        await _guard_last_superadmin(session, user)
    email = changes.get("email")
    if email is not None and email.lower() != (user.email or "").lower():
        if p.groups is not None:
            raise _refuse("email", "Почту меняет администратор без ограничения по группам")
        if not trusted(p) and (message := await email_taken(session, email, user.id)):
            raise _refuse("email", message)
    if changes.get("status") not in (None, user.status):   # решение администратора: синхронизация такую запись сама не включит
        user.disabled_by_sync = False
    for f in ("display_name", "email", "phone", "extra", "status"):
        if f in changes and changes[f] is not None:
            setattr(user, f, changes[f])
    if body.password or changes.get("status") == "disabled":
        authflow.forget(user)
    if body.password:
        if user.source != "local":
            raise HTTPException(422, {"code": "not_local", "message": "Пароль доменного пользователя меняется в каталоге"})
        user.password_hash = await asyncio.to_thread(hash_password, body.password)
        # прежний пароль мог быть известен постороннему: его открытые сеансы закрываются
        await session.execute(delete(AdminSession).where(AdminSession.user_id == user.id))
    if body.group_ids is not None:
        user.groups = await _pick_groups(session, p, body.group_ids, user.groups)
        await session.flush()
        if p.groups is not None and not await session.scalar(select(User.id).where(User.id == user.id, in_scope(p.groups))):
            message = "Оставьте хотя бы одну группу вашей роли, иначе вы перестанете видеть этого сотрудника"
            raise HTTPException(422, {"code": "validation", "message": message, "fields": [{"field": "group_ids", "message": message}]})
    roles = await role_labels(session)
    audit(session, "user.updated", actor=p.name, target=user.login, ip=p.ip, fields=sorted(k for k in changes if k != "password"),
          password_changed=bool(body.password), admin_role=_role_name(user, roles))
    await session.commit()
    return user_out(user, roles)


@router.put("/users/{user_id}/radius-attributes", tags=["users"])
async def set_user_radius(user_id: uuid.UUID, body: UserRadiusIn, p: Principal = Depends(need("groups:write")),
                          session: AsyncSession = Depends(get_session)):
    """Атрибуты шлюза у сотрудника — права как у групп: без ограничения по группам (оператор и роль по группам не могут)."""
    user = _404(await session.get(User, user_id))
    user.radius_attributes = body.radius_attributes
    audit(session, "user.radius_attributes", actor=p.name, target=user.login, ip=p.ip, count=len(body.radius_attributes))
    await session.commit()
    return user_out(user, await role_labels(session))


@router.post("/users/{user_id}/unlock", tags=["users"])
async def unlock_user(user_id: uuid.UUID, p: Principal = Depends(need("users:write", scoped=True)), session: AsyncSession = Depends(get_session)):
    user = await _admin_target(session, p, user_id)
    user.failed_attempts, user.locked_until = 0, None
    audit(session, "user.unlocked", actor=p.name, target=user.login, ip=p.ip)
    await session.commit()
    return user_out(user, await role_labels(session))


@router.post("/users/{user_id}/reenroll", tags=["users"])
async def allow_reenroll(user_id: uuid.UUID, p: Principal = Depends(need("devices:write", scoped=True)), session: AsyncSession = Depends(get_session)):
    """Восстановление после потери телефона: на 24 ч сотрудник может сам настроить фактор в портале по одному паролю
    (по-прежнему только из сетей регистрации). Разрешение гаснет при подтверждении нового фактора."""
    expires = permit_reenroll(session, await _admin_target(session, p, user_id), p)
    await session.commit()
    return {"reenroll_until": _dt(expires)}


def permit_reenroll(session: AsyncSession, user: User, p: Principal) -> datetime:
    expires = datetime.now(UTC) + timedelta(hours=REENROLL_HOURS)
    authflow.forget(user)
    session.add(OneTimeToken(user_id=user.id, purpose="reenroll", token_hash=sha256_hex(new_token()), expires_at=expires, created_by=p.name))
    audit(session, "user.reenroll_allowed", actor=p.name, target=user.login, ip=p.ip, severity="warning")
    return expires


@router.delete("/users/{user_id}/backup-codes", tags=["users"], status_code=204)
async def reset_backup_codes(user_id: uuid.UUID, p: Principal = Depends(need("devices:write", scoped=True)), session: AsyncSession = Depends(get_session)):
    user = await _admin_target(session, p, user_id)
    await session.execute(delete(OneTimeToken).where(OneTimeToken.user_id == user.id, OneTimeToken.purpose == "backup_code"))
    audit(session, "user.backup_codes_reset", actor=p.name, target=user.login, ip=p.ip, severity="warning")
    await session.commit()


@router.delete("/users/{user_id}", tags=["users"], status_code=204)
async def delete_user(user_id: uuid.UUID, p: Principal = Depends(need("users:write", scoped=True)), session: AsyncSession = Depends(get_session)):
    user = await _admin_target(session, p, user_id)
    await _guard_last_superadmin(session, user)
    audit(session, "user.deleted", actor=p.name, target=user.login, ip=p.ip, severity="warning", admin_role=_role_name(user, await role_labels(session)))
    await session.delete(user)
    await session.commit()


@router.post("/users/{user_id}/enrollment", tags=["devices"])
async def device_enrollment(user_id: uuid.UUID, p: Principal = Depends(need("devices:write", scoped=True)), session: AsyncSession = Depends(get_session)):
    """Одноразовая ссылка привязки телефона: показывается QR-кодом, на сервере хранится только хэш."""
    user = await _admin_target(session, p, user_id)
    return await issue_enrollment(session, user, p.name, p.ip, timedelta(hours=settings().enrollment_ttl_hours))


async def issue_enrollment(session: AsyncSession, user: User, actor: str, ip: str, ttl: timedelta) -> dict:
    """Ссылка ведёт на внешний адрес Device API: телефон привязывается и подтверждает входы из дома, до подключения VPN."""
    token = new_token()
    expires = datetime.now(UTC) + ttl
    session.add(OneTimeToken(user_id=user.id, purpose="enroll_device", token_hash=sha256_hex(token), expires_at=expires, created_by=actor))
    audit(session, "device.enrollment_issued", actor=actor, target=user.login, ip=ip)
    await session.commit()
    cfg = settings()
    uri = (f"mfagate://enroll?v=1&url={b64url(cfg.device_url.encode())}&token={token}"
           f"&label={b64url(f'{user.login}@{cfg.server_name}'.encode())}")
    return {"uri": uri, "qr_svg": totp.qr_svg(uri), "expires_at": _dt(expires)}


@router.post("/users/{user_id}/totp", tags=["devices"])
async def totp_issue(user_id: uuid.UUID, p: Principal = Depends(need("devices:write", scoped=True)), session: AsyncSession = Depends(get_session)):
    user = await _admin_target(session, p, user_id)
    issued = await authflow.issue_totp(session, user, "Аутентификатор")
    audit(session, "totp.issued", actor=p.name, target=user.login, ip=p.ip)
    await session.commit()
    return issued


@router.delete("/users/{user_id}/keys/{key_id}", tags=["devices"], status_code=204)
async def key_delete(user_id: uuid.UUID, key_id: uuid.UUID, p: Principal = Depends(need("devices:write", scoped=True)), session: AsyncSession = Depends(get_session)):
    """Удалить ключ безопасности сотрудника."""
    user = await _admin_target(session, p, user_id)
    key = await session.get(SecurityKey, key_id)
    if key is None or key.user_id != user_id:
        raise HTTPException(404, NOT_FOUND)
    audit(session, "key.revoked", actor=p.name, target=str(user_id), ip=p.ip, severity="warning")
    await session.delete(key)
    authflow.forget(user)
    await session.commit()


class TokenIn(BaseModel):
    """Готовый аппаратный токен: секрет выдаёт поставщик вместе с ним."""
    secret: str = Field(max_length=256, description="Секрет токена: Base32 или шестнадцатеричный")
    name: str = Field("Аппаратный токен", min_length=1, max_length=128, description="Например, серийный номер")
    digits: Literal[6, 8] = 6
    period: Literal[0, 30, 60] = Field(30, description="0 — токен по счётчику (HOTP), код меняется по кнопке")
    algorithm: Literal["sha1", "sha256", "sha512"] = "sha1"
    code: str = Field(min_length=6, max_length=8, description="Код, который токен показывает сейчас")

    @field_validator("secret")
    @classmethod
    def _secret(cls, v):
        return totp.normalize_secret(v)


@router.post("/users/{user_id}/totp/token", tags=["devices"], status_code=201)
async def totp_token(user_id: uuid.UUID, body: TokenIn, p: Principal = Depends(need("devices:write", scoped=True)), session: AsyncSession = Depends(get_session)):
    """Привязать сотруднику аппаратный токен. Код проверяется сразу: так видно, что секрет введён верно и часы токена не ушли."""
    user = await _admin_target(session, p, user_id)
    params = {"digits": body.digits, "period": body.period, "algorithm": body.algorithm}
    step = totp.verify(body.secret, body.code, **params)
    if step is None:
        raise HTTPException(400, {"code": "invalid_otp", "message": "Код не подошёл: проверьте секрет, число цифр и период, указанные поставщиком"})
    factor = TotpFactor(id=uuid.uuid4(), user_id=user.id, name=body.name, status="active", last_step=step, params=params)
    factor.secret_enc = box().encrypt(body.secret, aad=b"totp:" + str(factor.id).encode())
    session.add(factor)
    await authflow.factor_activated(session, user)
    audit(session, "totp.enrolled", actor=p.name, target=str(user_id), ip=p.ip, kind="token")
    await session.commit()
    return {"id": str(factor.id), "status": factor.status}


class TotpConfirm(BaseModel):
    code: str = Field(min_length=6, max_length=8)
    name: str = Field("Аутентификатор", max_length=128)


@router.post("/users/{user_id}/totp/{factor_id}/confirm", tags=["devices"])
async def totp_confirm(user_id: uuid.UUID, factor_id: uuid.UUID, body: TotpConfirm, p: Principal = Depends(need("devices:write", scoped=True)),
                       session: AsyncSession = Depends(get_session)):
    user = await _admin_target(session, p, user_id)
    factor = await session.get(TotpFactor, factor_id)
    if factor is None or factor.user_id != user_id or factor.status != "pending":
        raise HTTPException(404, NOT_FOUND)
    step = totp.verify(box().decrypt(factor.secret_enc, aad=b"totp:" + str(factor.id).encode()), body.code)
    if step is None:
        raise HTTPException(400, {"code": "invalid_otp", "message": "Код не подошёл — проверьте время на телефоне"})
    factor.status, factor.last_step, factor.name = "active", step, body.name
    await authflow.factor_activated(session, user)
    audit(session, "totp.enrolled", actor=p.name, target=str(user_id), ip=p.ip)
    await session.commit()
    return {"id": str(factor.id), "status": factor.status}


@router.delete("/users/{user_id}/totp/{factor_id}", tags=["devices"], status_code=204)
async def totp_delete(user_id: uuid.UUID, factor_id: uuid.UUID, p: Principal = Depends(need("devices:write", scoped=True)),
                      session: AsyncSession = Depends(get_session)):
    user = await _admin_target(session, p, user_id)
    factor = await session.get(TotpFactor, factor_id)
    if factor is None or factor.user_id != user_id:
        raise HTTPException(404, NOT_FOUND)
    audit(session, "totp.revoked", actor=p.name, target=str(user_id), ip=p.ip, severity="warning")
    await session.delete(factor)
    authflow.forget(user)
    await session.commit()


@router.delete("/users/{user_id}/messengers/{link_id}", tags=["devices"], status_code=204)
async def messenger_unlink(user_id: uuid.UUID, link_id: uuid.UUID, p: Principal = Depends(need("devices:write", scoped=True)),
                           session: AsyncSession = Depends(get_session)):
    user = await _admin_target(session, p, user_id)
    link = await session.get(MessengerLink, link_id)
    if link is None or link.user_id != user_id:
        raise HTTPException(404, NOT_FOUND)
    audit(session, "messenger.unlinked", actor=p.name, target=str(user_id), ip=p.ip, severity="warning", kind=link.kind)
    await session.delete(link)
    authflow.forget(user)
    await session.commit()


@router.get("/users/{user_id}/access", tags=["users"])
async def user_access(user_id: uuid.UUID, ip: str = Query("", max_length=64, description="Адрес сотрудника; пусто — неизвестен"),
                      device: str = Query("", max_length=64, description="Calling-Station-Id устройства (MAC или имя); пусто — неизвестен"),
                      at: datetime | None = Query(None, description="Когда; без пояса — местное время организации, пусто — сейчас"),
                      p: Principal = Depends(need("users:read", scoped=True)), _: Principal = Depends(need("policies:read", scoped=True)),
                      session: AsyncSession = Depends(get_session)):
    """Что получится, если сотрудник с верным паролем войдёт на каждый ресурс с этого адреса в это время."""
    user = await _own(session, p, user_id)
    if ip.strip() and parse_ip(ip) is None:
        raise HTTPException(422, {"code": "validation", "message": "Нужен IP-адрес", "fields": [{"field": "ip", "message": "Нужен IP-адрес"}]})
    zone = await organization_timezone(session)
    at = datetime.now(zone) if at is None else at.replace(tzinfo=zone) if at.tzinfo is None else at.astimezone(zone)
    groups, decide = await authflow.rules(session, user, ip, at, device.strip() or None)
    ready = await authflow.user_methods(session, user, METHODS)
    sites = {a.resource_id: a for a in (await session.scalars(select(SsoApp))).all()}

    def verdict(name: str, res: Resource | None) -> dict:
        d, portal = decide(res.id if res else None), res is None or res.id in sites
        if portal and d.action == "allow":   # кабинет, через который входят и на сайты, без второго фактора не пускает никого
            d = Decision("mfa", policy=d.policy)
        ways = [m for m in ready if m in d.methods]
        both = requires_both(d.policy) and res is not None   # кабинет входит одним фактором, поэтому правило «код и телефон» для него не считается
        if res and not res.enabled:
            action, why = "deny", "resource_disabled"
        elif res and res.id in sites and not webgate.visible(sites[res.id], groups):
            action, why = "deny", "site_groups"
        elif both and (res.id in sites or not {"totp", "push"} <= set(ways)):   # сайты входят по сеансу кабинета, один фактор тут не закрывает
            action, why = "deny", "both_required"
        elif d.action == "mfa" and not ways:
            action, why = ("allow", "no_factor_allowed") if d.on_unavailable == "allow" and not portal else ("deny", "no_factor")
        else:
            action, why = d.action, None
        return {"resource_id": str(res.id) if res else None, "resource": name, "action": action, "why": why, "policy": d.policy.name if d.policy else None,
                "methods": d.methods if d.action == "mfa" else [], "ready": ways if d.action == "mfa" else [],
                "remember_hours": d.policy.remember_hours if d.policy and action == "mfa" and ip.strip() and not portal and not both else 0}
    resources = (await session.scalars(select(Resource).order_by(Resource.name))).all()
    return {"at": at.isoformat(), "timezone": zone.key, "items": [verdict("Личный кабинет", None), *(verdict(r.name, r) for r in resources)]}


# ---------------------------------------------------------------------------------------------------- устройства
def device_out(d: Device) -> dict:
    return {"id": str(d.id), "user_id": str(d.user_id), "name": d.name, "platform": d.platform, "app_version": d.app_version,
            "status": d.status, "push_provider": d.push_provider, "number_match": d.number_match, "last_seen_at": _dt(d.last_seen_at), "created_at": _dt(d.created_at)}


@router.get("/devices", tags=["devices"])
async def list_devices(page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200), p: Principal = Depends(need("devices:read", scoped=True)),
                       session: AsyncSession = Depends(get_session)):
    stmt = select(Device, User.login).join(User, User.id == Device.user_id).where(*p.only()).order_by(Device.created_at.desc())
    total = await session.scalar(select(func.count()).select_from(Device).where(*p.only(Device.user_id)))
    rows = (await session.execute(stmt.offset((page - 1) * size).limit(size))).all()
    return {"items": [{**device_out(d), "login": login} for d, login in rows], "total": total}


@router.post("/devices/{device_id}/revoke", tags=["devices"])
async def revoke_device(device_id: uuid.UUID, p: Principal = Depends(need("devices:write", scoped=True)), session: AsyncSession = Depends(get_session)):
    device = _404(await session.get(Device, device_id))
    authflow.forget(await _admin_target(session, p, device.user_id))
    device.status, device.push_token_enc = "revoked", None
    audit(session, "device.revoked", actor=p.name, target=str(device.id), ip=p.ip, severity="warning")
    await session.commit()
    return device_out(device)


@router.get("/users/{user_id}/activesync", tags=["devices"])
async def list_activesync(user_id: uuid.UUID, p: Principal = Depends(need("devices:read", scoped=True)), session: AsyncSession = Depends(get_session)):
    user = await _own(session, p, user_id)
    rows = (await session.execute(select(ActiveSyncDevice, Resource.name).join(Resource, Resource.id == ActiveSyncDevice.resource_id)
                                  .where(ActiveSyncDevice.user_id == user.id).order_by(ActiveSyncDevice.created_at.desc()))).all()
    return {"items": [webgate.activesync_out(row, name) for row, name in rows]}


@router.post("/users/{user_id}/activesync/{device_id}/approve", tags=["devices"])
async def approve_activesync(user_id: uuid.UUID, device_id: uuid.UUID, p: Principal = Depends(need("devices:write", scoped=True)),
                             session: AsyncSession = Depends(get_session)):
    user = await _admin_target(session, p, user_id)
    device = _404(await webgate.owned_activesync(session, user, device_id))
    device.approved_at = datetime.now(UTC)
    audit(session, "activesync.approved", actor=p.name, target=str(device.id), ip=p.ip, via="panel")
    await session.commit()
    return webgate.activesync_out(device, (await session.get(Resource, device.resource_id)).name)


@router.delete("/users/{user_id}/activesync/{device_id}", tags=["devices"], status_code=204)
async def remove_activesync(user_id: uuid.UUID, device_id: uuid.UUID, p: Principal = Depends(need("devices:write", scoped=True)),
                            session: AsyncSession = Depends(get_session)):
    user = await _admin_target(session, p, user_id)
    device = _404(await webgate.owned_activesync(session, user, device_id))
    await session.delete(device)
    audit(session, "activesync.removed", actor=p.name, target=str(device_id), ip=p.ip, severity="warning", via="panel")
    await session.commit()


# -------------------------------------------------------------------------------------------------------- группы
def reply_lines(lines: list[str]) -> list[str]:
    return ["=".join(parse_reply_attribute(line)) for line in lines if line.strip()]


def radius_map_lines(lines: list[str]) -> list[str]:
    from ..services.ldap import parse_radius_map  # noqa: PLC0415

    return [f"{attr}={name}" for attr, name in parse_radius_map([line for line in lines if line.strip()])]


class UserRadiusIn(BaseModel):
    radius_attributes: list[str] = Field([], max_length=16, description="«Имя=значение» сверх групповых; одиночный атрибут важнее группового")
    _radius_attributes = field_validator("radius_attributes")(reply_lines)


class GroupIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str = Field("", max_length=2000)
    directory_group: str | None = Field(None, max_length=1024)
    radius_attributes: list[str] = Field([], max_length=16)
    session_minutes: int | None = Field(None, ge=5, le=1440, description="Сколько минут бездействия живёт сеанс кабинета; из групп сотрудника действует меньшее")
    _radius_attributes = field_validator("radius_attributes")(reply_lines)


def group_out(g: Group, members: int = 0) -> dict:
    return {"id": str(g.id), "name": g.name, "description": g.description, "directory_group": g.directory_group,
            "radius_attributes": g.radius_attributes or [], "session_minutes": g.session_minutes, "members": members}


async def _sites_with(session: AsyncSession, group: Group) -> list[SsoApp]:
    name = norm_name(group.name)
    return [a for a in (await session.scalars(select(SsoApp))).all() if name in {norm_name(g) for g in a.groups}]


async def _policies_with(session: AsyncSession, group: Group) -> list[Policy]:
    name = norm_name(group.name)
    return [x for x in (await session.scalars(select(Policy))).all()
            if name in {norm_name(g) for g in [*x.groups, *x.exclude_groups]}]


@router.get("/groups", tags=["groups"])
async def list_groups(p: Principal = Depends(need("groups:read", scoped=True)), session: AsyncSession = Depends(get_session)):
    from ..models import UserGroup  # noqa: PLC0415
    counts = dict((await session.execute(select(UserGroup.group_id, func.count()).group_by(UserGroup.group_id))).all())
    rows = (await session.scalars(select(Group).where(*([] if p.groups is None else [Group.id.in_(p.groups)])).order_by(Group.name))).all()
    return {"items": [group_out(g, counts.get(g.id, 0)) for g in rows], "total": len(rows), "radius_attributes": list(REPLY_ATTRIBUTES)}


@router.post("/groups", tags=["groups"], status_code=201)
async def create_group(body: GroupIn, p: Principal = Depends(need("groups:write")), session: AsyncSession = Depends(get_session)):
    if await session.scalar(select(Group.id).where(Group.name == body.name)):
        raise HTTPException(409, {"code": "exists", "message": "Группа с таким именем уже есть"})
    group = Group(**body.model_dump())
    session.add(group)
    audit(session, "group.created", actor=p.name, target=body.name, ip=p.ip)
    await session.commit()
    return group_out(group)


@router.put("/groups/{group_id}", tags=["groups"])
async def update_group(group_id: uuid.UUID, body: GroupIn, p: Principal = Depends(need("groups:write")),
                       session: AsyncSession = Depends(get_session)):
    group = _404(await session.get(Group, group_id))
    policies = await _policies_with(session, group) if body.name != group.name else []
    for policy in policies:   # политики ссылаются на группу по имени: без переноса запрет или исключение молча перестали бы действовать
        for field in ("groups", "exclude_groups"):
            setattr(policy, field, [body.name if norm_name(g) == norm_name(group.name) else g for g in getattr(policy, field)])
    for app in await _sites_with(session, group) if body.name != group.name else []:
        app.groups = [body.name if norm_name(g) == norm_name(group.name) else g for g in app.groups]
    for k, v in body.model_dump().items():
        setattr(group, k, v)
    audit(session, "group.updated", actor=p.name, target=group.name, ip=p.ip, policies=[x.name for x in policies])
    await session.commit()
    return group_out(group)


@router.delete("/groups/{group_id}", tags=["groups"], status_code=204)
async def delete_group(group_id: uuid.UUID, p: Principal = Depends(need("groups:write")), session: AsyncSession = Depends(get_session)):
    group = _404(await session.get(Group, group_id))
    if used := await _policies_with(session, group):
        raise HTTPException(409, {"code": "group_in_use", "message": "Группа используется в правилах входа: "
                                  + ", ".join(f"«{x.name}»" for x in used) + ". Сначала уберите её оттуда"})
    if sites := await _sites_with(session, group):
        raise HTTPException(409, {"code": "group_in_use", "message": "По этой группе открыты сайты: "
                                  + ", ".join(f"«{x.resource.name}»" for x in sites) + ". Сначала уберите её оттуда"})
    audit(session, "group.deleted", actor=p.name, target=group.name, ip=p.ip)
    await session.delete(group)
    await session.commit()


# ---------------------------------------------------------------------------------------------------- ресурсы
class GatewaySettings(BaseModel):
    """Внутренний сайт за веб-шлюзом (services/webgate.py)."""
    upstream: str = Field(max_length=300, description="Внутренний адрес: https://mail.example.org или http://192.0.2.10:8080")
    verify_tls: bool = Field(True, description="Проверять сертификат внутреннего сайта")
    ca_cert: str = Field("", max_length=20_000, description="Сертификат своего центра сертификации, PEM")
    inner_host: bool = Field(False, description="Передавать сайту его внутреннее имя вместо внешнего (заголовок Host)")
    send_user: bool = Field(False, description="Передавать сайту логин, имя, почту и группы (X-Remote-User, X-Remote-Name, X-Remote-Email, X-Remote-Groups)")
    paths: list[str] = Field([], max_length=50, description="Доступны только эти разделы: /owa/*; пусто — весь сайт")
    open_paths: list[str] = Field([], max_length=50, description="Разделы без входа и второго фактора: /webhook/*")
    activesync: bool = Field(False, description="Почта ActiveSync (/Microsoft-Server-ActiveSync): без входа в браузере, пускать только одобренные устройства")
    session_hours: int = Field(8, ge=1, le=168, description="Через сколько часов войти заново")

    _upstream = field_validator("upstream")(webgate.check_upstream)

    @field_validator("paths", "open_paths")
    @classmethod
    def _paths(cls, v):
        for path in v:
            if not webgate.PATH_RE.fullmatch(path) or path.startswith(webgate.PREFIX):
                raise ValueError(f"«{path[:100]}» — не раздел сайта вида /owa/*")
        if "/*" in v:
            raise ValueError("/* — это весь сайт. Для «Доступны только» оставьте список пустым, а открыть без входа весь сайт нельзя")
        return v

    @field_validator("ca_cert")
    @classmethod
    def _ca(cls, v):
        try:
            if v.strip() and not [x509.load_der_x509_certificate(der) for der in webgate.pem_certs(v)]:
                raise ValueError
        except ValueError:
            raise ValueError("Нужен сертификат в виде текста: -----BEGIN CERTIFICATE-----…") from None
        return v.strip()


class DeskSettings(BaseModel):
    """Компьютер, который открывается в браузере (services/desk.py)."""
    host: str = Field(max_length=253, description="Имя или адрес компьютера в сети компании")
    port: int = Field(0, ge=0, le=65535, description="0 — обычный: 3389 для RDP, 22 для SSH")
    login_mode: Literal["ask", "saved"] = Field("ask", description="ask — сотрудник вводит логин и пароль сам; saved — одна сохранённая запись на всех")
    username: str = Field("", max_length=255)
    secret: str | None = Field(None, max_length=20_000, description="Пароль или закрытый ключ SSH для saved. Не указан — прежний; в ответах не возвращается")
    domain: str = Field("", max_length=255, description="RDP: домен, если его нет в логине")
    fingerprint: str = Field("", max_length=300, description="RDP: отпечаток сертификата; пусто — не проверяется")
    host_key: str = Field("", max_length=4000, description="SSH: открытый ключ сервера, строка из ssh-keyscan; пусто — не проверяется")
    copy_out: bool = Field(False, description="Разрешить копировать текст с удалённого компьютера")
    paste_in: bool = Field(True, description="Разрешить вставлять текст на удалённый компьютер")
    sound: bool = False
    layout: str = Field("en-us-qwerty", max_length=40, pattern=r"^[a-z\-]+$", description="RDP: раскладка клавиатуры на компьютере")
    session_hours: int = Field(8, ge=1, le=24)

    @field_validator("host")
    @classmethod
    def _host(cls, v):
        v = v.strip()
        if not desk.HOST_RE.fullmatch(v) or v.lower() in ("localhost", "guacd", "postgres", "api", "desk", "web") or v.startswith(("127.", "169.254.", "0.")):
            raise ValueError("Имя или адрес компьютера — вида pc-12.example.org или 192.0.2.15")
        return v

    @field_validator("fingerprint")
    @classmethod
    def _fingerprint(cls, v):
        """Служба рабочих столов понимает только «sha256:AA:BB:…»: приводим к этому виду то, что копируют из openssl и Windows."""
        found = []
        for one in filter(None, (x.strip() for x in v.split(","))):
            body = re.sub(r"^sha-?(1|256):|[:\s]", "", one.split("=")[-1], flags=re.I)
            kind = {40: "sha1", 64: "sha256"}.get(len(body))
            if not kind or not re.fullmatch(r"[0-9A-Fa-f]+", body):
                raise ValueError("Отпечаток сертификата — SHA-1 (40 знаков) или SHA-256 (64 знака) из 0–9, A–F, двоеточия не обязательны")
            found.append(f"{kind}:" + ":".join(body[i:i + 2] for i in range(0, len(body), 2)))
        return ",".join(found)

    @model_validator(mode="after")
    def _known_host(self):
        """Служба ждёт строку known_hosts «адрес тип ключ» и не проверяет ed25519: берём из вставленного ключ ECDSA или RSA."""
        if not self.host_key.strip():
            self.host_key = ""
            return self
        words = [line.split() for line in self.host_key.splitlines() if not line.startswith("#")]
        keys = {w: line[i + 1] for line in words for i, w in enumerate(line[:-1]) if w == "ssh-rsa" or w.startswith("ecdsa-sha2-")}
        if not keys:
            raise ValueError("Нужен ключ ECDSA или RSA: ssh-keyscan -t ecdsa,rsa адрес")
        kind = min(keys, key=lambda k: k == "ssh-rsa")
        self.host_key = f"{self.host} {kind} {keys[kind]}"
        return self


class SsoSettings(BaseModel):
    """Сайт каталога: единый вход или публикация через веб-шлюз. Протокол после создания не меняется."""
    protocol: Literal["oidc", "saml", "web", "rdp", "ssh"]
    client_id: str = Field("", max_length=512, description="SAML: Entity ID сайта. web: внешнее имя, mail.example.org. OpenID Connect: выдаёт MFA Gate")
    redirect_uris: list[str] = Field([], max_length=20, description="Адреса возврата (redirect URI или ACS), сверяются буква в букву; для web не нужны")
    groups: list[str] = Field([], max_length=100, description="Кому сайт виден и открывается: группы MFA Gate или домена; пусто — всем сотрудникам")
    category: str = Field("", max_length=64, description="Раздел каталога в личном кабинете")
    gateway: GatewaySettings | None = Field(None, description="Только для web")
    desk: DeskSettings | None = Field(None, description="Только для rdp и ssh")
    public: bool = Field(False, description="OpenID Connect: сайт без серверной части, вместо секрета — PKCE")
    launch_url: str = Field("", max_length=1024, description="Адрес, который открывает плитка в личном кабинете")
    name_id: Literal["login", "email", "id"] = Field("login", description="SAML: NameID — логин, почта или постоянный номер сотрудника")
    attributes: dict[str, str] = Field({}, max_length=50, description="SAML: свои имена атрибутов. Имя у сайта → login, name, first_name, last_name, "
                                       "email, phone, groups, id или =постоянное значение. Пусто — login, name, email, groups")
    logout_url: str = Field("", max_length=1024, description="SAML: адрес выхода (SLO) сайта, на него уходит ответ на запрос выхода")

    @field_validator("attributes")
    @classmethod
    def _attributes(cls, v):
        for name, source in v.items():
            if not name.strip() or len(name) > 255 or len(source) > 1024 or not (source.startswith("=") or source in sso.FIELDS):
                raise ValueError(f"«{name[:60]}»: после имени — одно из {', '.join(sso.FIELDS)} или =значение")
        return v

    @field_validator("logout_url")
    @classmethod
    def _logout(cls, v):
        if v and not sso.http_url(v):
            raise ValueError("Адрес выхода — вида https://portal.example.org/saml/slo")
        return v

    @field_validator("redirect_uris")
    @classmethod
    def _urls(cls, v):
        for url in [v] if isinstance(v, str) else v:
            if (url or not isinstance(v, str)) and (len(url) > 1024 or not sso.http_url(url)):
                raise ValueError(f"«{url[:100]}» — не адрес вида https://portal.example.org/path")
        return v

    @model_validator(mode="after")
    def _entity(self):
        self.client_id = self.client_id.strip()
        if self.protocol == "web":
            self.client_id = self.client_id.lower().rstrip(".")
            if not webgate.HOST_RE.fullmatch(self.client_id):
                raise ValueError("Внешнее имя сайта — вида mail.example.org, без https:// и порта")
            if self.gateway is None:
                raise ValueError("Укажите внутренний адрес сайта")
            self.launch_url = self.launch_url or "/"
            if not re.fullmatch(r"/[^\s\\#]*", self.launch_url) or self.launch_url.startswith("//"):
                raise ValueError("Начальная страница — путь на сайте, например /owa/")
            self.redirect_uris = [webgate.ENTER]
            return self
        if self.protocol in desk.PROTOCOLS:
            if self.desk is None:
                raise ValueError("Укажите адрес компьютера")
            self.desk.port = self.desk.port or desk.PROTOCOLS[self.protocol]
            self.redirect_uris, self.launch_url = [], ""
            return self
        if self.launch_url and not sso.http_url(self.launch_url):
            raise ValueError(f"«{self.launch_url[:100]}» — не адрес вида https://portal.example.org/path")
        if not self.redirect_uris:
            raise ValueError("Укажите адрес возврата")
        if self.protocol == "saml" and not self.client_id:
            raise ValueError("Укажите Entity ID сайта")
        return self


class ResourceIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    kind: Literal["vpn", "server", "app", "other"] = "vpn"
    description: str = Field("", max_length=2000)
    enabled: bool = True
    sso: SsoSettings | None = Field(None, description="Единый вход. При изменении: не указан — настройки прежние")


def resource_out(r: Resource, app: SsoApp | None = None) -> dict:
    return {"id": str(r.id), "name": r.name, "kind": r.kind, "description": r.description, "enabled": r.enabled, "created_at": _dt(r.created_at),
            "sso": {"protocol": app.protocol, "client_id": app.client_id, "redirect_uris": app.redirect_uris, "launch_url": app.launch_url,
                    "groups": app.groups, "category": app.category, "gateway": app.gateway if app.protocol == "web" else None,
                    "desk": {k: v for k, v in app.gateway.items() if k != "secret_enc"} | {"has_secret": bool(app.gateway.get("secret_enc"))}
                    if app.protocol in desk.PROTOCOLS else None,
                    "site_url": webgate.tile_url(app) if app.protocol in ("web", *desk.PROTOCOLS) and webgate.enabled() else None,
                    "public": app.secret_hash is None, "name_id": app.name_id, "attributes": app.attributes, "logout_url": app.logout_url,
                    "last_used_at": _dt(app.last_used_at)} if app else None}


def _desk_gateway(app: SsoApp, new: DeskSettings) -> dict:
    old, out = app.gateway or {}, new.model_dump(exclude={"secret"})
    if new.login_mode == "saved":
        if new.secret:
            out["secret_enc"] = box().encrypt(new.secret, aad=desk.aad(app))
        elif old.get("secret_enc") and (old["host"], old["port"], old["username"]) == (new.host, new.port, new.username):
            out["secret_enc"] = old["secret_enc"]
        else:   # иначе сохранённый пароль можно было бы отправить на свой компьютер, просто сменив адрес
            raise HTTPException(422, {"code": "secret_required", "message": "Введите пароль или ключ: он нужен для сохранённой записи и после смены адреса или логина"})
    return out


async def _save_sso(session: AsyncSession, res: Resource, body: SsoSettings) -> tuple[SsoApp, str | None]:
    """Настройки сайта; второе значение — новый секрет, который показывается один раз."""
    app = await session.scalar(select(SsoApp).where(SsoApp.resource_id == res.id))
    if app and app.protocol != body.protocol:
        raise HTTPException(409, {"code": "protocol", "message": "Протокол изменить нельзя: добавьте сайт заново"})
    if body.protocol in ("saml", "web") and await session.scalar(select(SsoApp.id).where(SsoApp.client_id == body.client_id, SsoApp.resource_id != res.id)):
        raise HTTPException(409, {"code": "exists", "message": "Сайт с таким " + ("Entity ID" if body.protocol == "saml" else "внешним именем") + " уже подключён"})
    if body.protocol == "web" and body.client_id == webgate.web_host():
        raise HTTPException(409, {"code": "exists", "message": "Это имя занято личным кабинетом: сайту нужно своё"})
    if app is None:
        app = SsoApp(resource_id=res.id, protocol=body.protocol, client_id=new_token(16))
        session.add(app)
    secret = None
    app.groups, app.category = body.groups, body.category.strip()
    if body.protocol in desk.PROTOCOLS:
        app.gateway = _desk_gateway(app, body.desk)
    elif body.protocol == "web":
        app.gateway = body.gateway.model_dump()
    if body.protocol in ("saml", "web"):
        app.client_id = body.client_id
    elif body.protocol != "oidc" or body.public:
        app.secret_hash = None
    elif app.secret_hash is None:
        secret = new_token()
        app.secret_hash = sha256_hex(secret)
    app.redirect_uris, app.launch_url, app.name_id = body.redirect_uris, body.launch_url, body.name_id
    app.attributes, app.logout_url = body.attributes, body.logout_url
    return app, secret


@router.get("/resources", tags=["resources"])
async def list_resources(_: Principal = Depends(need("resources:read", scoped=True)), session: AsyncSession = Depends(get_session)):
    rows = (await session.scalars(select(Resource).order_by(Resource.name))).all()
    apps = {a.resource_id: a for a in (await session.scalars(select(SsoApp))).all()}
    return {"items": [resource_out(r, apps.get(r.id)) for r in rows], "total": len(rows)}


@router.post("/resources", tags=["resources"], status_code=201)
async def create_resource(body: ResourceIn, p: Principal = Depends(need("resources:write")), session: AsyncSession = Depends(get_session)):
    if await session.scalar(select(Resource.id).where(Resource.name == body.name)):
        raise HTTPException(409, {"code": "exists", "message": "Ресурс с таким именем уже есть"})
    res = Resource(**body.model_dump(exclude={"sso"}))
    session.add(res)
    await session.flush()
    app, secret = await _save_sso(session, res, body.sso) if body.sso else (None, None)
    audit(session, "resource.created", actor=p.name, target=body.name, ip=p.ip, **({"sso": app.protocol} if app else {}))
    await session.commit()
    return resource_out(res, app) | ({"secret": secret} if secret else {})


@router.put("/resources/{resource_id}", tags=["resources"])
async def update_resource(resource_id: uuid.UUID, body: ResourceIn, p: Principal = Depends(need("resources:write")),
                          session: AsyncSession = Depends(get_session)):
    res = _404(await session.get(Resource, resource_id))
    for k, v in body.model_dump(exclude={"sso"}).items():
        setattr(res, k, v)
    app, secret = (await _save_sso(session, res, body.sso) if body.sso
                   else (await session.scalar(select(SsoApp).where(SsoApp.resource_id == res.id)), None))
    audit(session, "resource.updated", actor=p.name, target=res.name, ip=p.ip)
    await session.commit()
    return resource_out(res, app) | ({"secret": secret} if secret else {})


class MetadataIn(BaseModel):
    xml: str = Field(max_length=500_000)


@router.post("/resources/saml-metadata", tags=["resources"])
async def read_saml_metadata(body: MetadataIn, _: Principal = Depends(need("resources:write"))):
    """Разобрать метаданные сайта: Entity ID, адреса ACS и выхода для формы. Ничего не сохраняет."""
    try:
        return sso.parse_sp_metadata(body.xml.encode())
    except sso.SsoError as exc:
        raise HTTPException(422, {"code": "metadata", "message": str(exc)}) from None


@router.post("/resources/{resource_id}/sso-secret", tags=["resources"])
async def rotate_sso_secret(resource_id: uuid.UUID, p: Principal = Depends(need("resources:write")), session: AsyncSession = Depends(get_session)):
    """Новый секрет OpenID Connect; прежний перестаёт действовать сразу."""
    app = _404(await session.scalar(select(SsoApp).where(SsoApp.resource_id == resource_id, SsoApp.secret_hash.is_not(None))))
    secret = new_token()
    app.secret_hash = sha256_hex(secret)
    audit(session, "resource.sso_secret", actor=p.name, target=app.resource.name, ip=p.ip, severity="warning")
    await session.commit()
    return resource_out(app.resource, app) | {"secret": secret}


@router.delete("/resources/{resource_id}", tags=["resources"], status_code=204)
async def delete_resource(resource_id: uuid.UUID, p: Principal = Depends(need("resources:write")), session: AsyncSession = Depends(get_session)):
    res = _404(await session.get(Resource, resource_id))
    # политика без единственного ресурса стала бы действовать на все ресурсы, а запрет — перестал бы действовать
    if used := [x.name for x in (await session.scalars(select(Policy))).all() if str(res.id) in x.resource_ids]:
        raise HTTPException(409, {"code": "resource_in_use", "message": "Ресурс используется в правилах входа: "
                                  + ", ".join(f"«{x}»" for x in used) + ". Сначала уберите его оттуда"})
    audit(session, "resource.deleted", actor=p.name, target=res.name, ip=p.ip, severity="warning")
    # ключ привязан к этому ресурсу: оставшись без него, он подошёл бы к любому
    await session.execute(delete(ApiClient).where(ApiClient.resource_id == res.id))
    await session.delete(res)
    await session.commit()


# ------------------------------------------------------------------------------- веб-шлюз: включён ли и что через него открыто
@router.get("/gateway", tags=["resources"])
async def get_gateway(_: Principal = Depends(need("resources:read")), session: AsyncSession = Depends(get_session)):
    """Внешний адрес, доступны ли рабочие столы и открытые сейчас сеансы сайтов, рабочих столов и терминалов."""
    rows = await session.execute(select(AdminSession, User, SsoApp).join(User, User.id == AdminSession.user_id)
                                 .join(SsoApp, SsoApp.resource_id == AdminSession.resource_id)
                                 .where(AdminSession.kind == "site", AdminSession.expires_at > datetime.now(UTC))
                                 .order_by(AdminSession.created_at.desc()).limit(500))
    items = [{"id": s.id[:16], "login": u.login, "display_name": u.display_name, "resource": a.resource.name, "kind": a.protocol, "ip": s.ip,
              "created_at": _dt(s.created_at), "expires_at": _dt(s.expires_at)} for s, u, a in rows]
    return {"web_url": settings().web_url, "desktops": desk.enabled(), "items": items, "total": len(items)}


@router.delete("/gateway/sessions/{session_id}", tags=["resources"], status_code=204)
async def close_gateway_session(session_id: str = Path(pattern="^[0-9a-f]{16}$"), p: Principal = Depends(need("resources:write")),
                                session: AsyncSession = Depends(get_session)):
    """Закрыть сеанс. Сайт закроется за 10 секунд, рабочий стол — за 15; войти снова сотрудник сможет, если правила разрешают."""
    row = _404(await session.scalar(select(AdminSession).where(AdminSession.kind == "site", AdminSession.id.startswith(session_id))))
    user, app = await session.get(User, row.user_id), await session.scalar(select(SsoApp).where(SsoApp.resource_id == row.resource_id))
    audit(session, "site.closed", actor=p.name, target=f"{user.login}: {app.resource.name if app else ''}", ip=p.ip, severity="warning")
    await session.delete(row)
    await session.commit()


# ---------------------------------------------------------------------------------------------- RADIUS-клиенты
HOST_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")


class UpstreamIn(BaseModel):
    host: str = Field(max_length=253, description="Имя или адрес RADIUS-сервера, который проверяет пароль")
    port: int = Field(1812, ge=1, le=65535)
    backup: str = Field("", max_length=253, description="Запасной сервер: тот же порт и секрет; пусто — нет")
    timeout: int = Field(5, ge=1, le=30, description="Секунд на ответ каждого сервера")
    shared_secret: str | None = Field(None, min_length=8, max_length=128, description="Общий секрет с тем сервером; пусто при изменении — прежний")

    @field_validator("host", "backup")
    @classmethod
    def _host(cls, v: str, info) -> str:
        v = v.strip()
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            if HOST_RE.fullmatch(v) or (not v and info.field_name == "backup"):
                return v
            raise ValueError("нужно имя сервера или IP-адрес, без порта") from None


class RadiusClientIn(BaseModel):
    resource_id: uuid.UUID | None = Field(None, description="Пусто — ресурс VPN с именем клиента создаётся (или берётся существующий) сам")
    name: str = Field(min_length=1, max_length=255)
    address: str = Field(max_length=64)
    secret: str | None = Field(None, min_length=16, max_length=128, description="Пусто — сгенерировать; показывается один раз")
    nas_identifier: str | None = Field(None, max_length=255)
    first_factor: Literal["mfa_gate", "gateway", "radius"] = Field("mfa_gate", description="radius — пароль проверяет другой RADIUS-сервер, см. upstream")
    upstream: UpstreamIn | None = None
    ask_method: bool = Field(False, description="Предлагать выбор способа через Access-Challenge, если у сотрудника их несколько, и показывать число для сверки")
    offer_setup: bool = Field(False, description="Нет ни одного способа подтверждения — вместо отказа показать через Access-Challenge адрес личного кабинета")
    reject_delay: int = Field(0, ge=0, le=10, description="Пауза перед Access-Reject, секунды. Шлюз должен ждать дольше неё; другие пакеты при этом не задерживаются")
    enabled: bool = True

    @field_validator("address")
    @classmethod
    def _addr(cls, v: str) -> str:
        return _cidr(v)


def radius_out(c: RadiusClient) -> dict:
    return {"id": str(c.id), "resource_id": str(c.resource_id), "name": c.name, "address": c.address, "nas_identifier": c.nas_identifier,
            "first_factor": c.first_factor, "upstream": {k: v for k, v in c.upstream.items() if k != "secret_enc"} if c.upstream else None,
            "ask_method": c.ask_method, "offer_setup": c.offer_setup, "reject_delay": c.reject_delay, "enabled": c.enabled,
            "last_seen_at": _dt(c.last_seen_at), "created_at": _dt(c.created_at)}


@router.get("/radius-clients", tags=["radius"])
async def list_radius(_: Principal = Depends(need("radius:read")), session: AsyncSession = Depends(get_session)):
    rows = (await session.scalars(select(RadiusClient).order_by(RadiusClient.name))).all()
    return {"items": [radius_out(c) for c in rows], "total": len(rows)}


async def client_resource(session: AsyncSession, client, body, actor: Principal, kind: str, via: str) -> uuid.UUID:
    """Ресурс клиента RADIUS или LDAP. Не выбран: при изменении — прежний, при создании — с названием клиента, без отдельного шага."""
    if body.resource_id is None and client.resource_id is None:
        resource = await session.scalar(select(Resource).where(Resource.name == body.name))
        if resource is None:
            resource = Resource(id=uuid.uuid4(), name=body.name, kind=kind)
            session.add(resource)
            audit(session, "resource.created", actor=actor.name, target=body.name, ip=actor.ip, via=via)
            await session.flush()
        return resource.id
    return _404(await session.get(Resource, body.resource_id or client.resource_id)).id


def _upstream(client: RadiusClient, body: RadiusClientIn) -> dict | None:
    if body.first_factor != "radius":
        return None
    old = client.upstream or {}
    missing = ("host", "Укажите RADIUS-сервер, который проверяет пароль") if body.upstream is None else \
        ("upstream.shared_secret", "Укажите общий секрет с этим сервером") if not (body.upstream.shared_secret or old) else None
    if missing:
        raise HTTPException(422, {"code": "validation", "message": missing[1], "fields": [{"field": missing[0], "message": missing[1]}]})
    secret = box().encrypt(body.upstream.shared_secret, aad=b"radius-upstream:" + str(client.id).encode()) if body.upstream.shared_secret else old["secret_enc"]
    return body.upstream.model_dump(exclude={"shared_secret"}) | {"secret_enc": secret}


async def _save_radius(session: AsyncSession, client: RadiusClient, body: RadiusClientIn, actor: Principal) -> str | None:
    client.upstream = _upstream(client, body)
    body.resource_id = await client_resource(session, client, body, actor, "vpn", "radius_client")
    # один адрес и один NAS-Identifier — один клиент: иначе неясно, каким секретом проверять пакет (разные по размеру сети допустимы — выигрывает более узкая)
    body.nas_identifier = body.nas_identifier or None
    if await session.scalar(select(RadiusClient.id).where(RadiusClient.address == body.address, RadiusClient.id != client.id,
                                                          RadiusClient.nas_identifier.is_not_distinct_from(body.nas_identifier))):
        raise HTTPException(409, {"code": "address_in_use", "message": f"Адрес {body.address} уже назначен другому RADIUS-клиенту. "
                                  "Несколько клиентов за одним адресом различаются по NAS-Identifier: задайте каждому свой"})
    for k in ("resource_id", "name", "address", "nas_identifier", "first_factor", "ask_method", "offer_setup", "reject_delay", "enabled"):
        setattr(client, k, getattr(body, k))
    if body.secret or not client.secret_enc:
        secret = body.secret or new_token(24)
        client.secret_enc = box().encrypt(secret, aad=b"radius:" + str(client.id).encode())
        return secret
    return None


@router.post("/radius-clients", tags=["radius"], status_code=201)
async def create_radius(body: RadiusClientIn, p: Principal = Depends(need("radius:write")), session: AsyncSession = Depends(get_session)):
    client = RadiusClient(id=uuid.uuid4(), secret_enc="")
    secret = await _save_radius(session, client, body, p)
    session.add(client)
    audit(session, "radius_client.created", actor=p.name, target=body.name, ip=p.ip, address=client.address, first_factor=client.first_factor)
    await session.commit()
    return {**radius_out(client), "secret": secret}


@router.put("/radius-clients/{client_id}", tags=["radius"])
async def update_radius(client_id: uuid.UUID, body: RadiusClientIn, p: Principal = Depends(need("radius:write")),
                        session: AsyncSession = Depends(get_session)):
    client = _404(await session.get(RadiusClient, client_id))
    secret = await _save_radius(session, client, body, p)
    audit(session, "radius_client.updated", actor=p.name, target=client.name, ip=p.ip, secret_changed=secret is not None,
          first_factor=client.first_factor)
    await session.commit()
    return {**radius_out(client), "secret": secret}


@router.delete("/radius-clients/{client_id}", tags=["radius"], status_code=204)
async def delete_radius(client_id: uuid.UUID, p: Principal = Depends(need("radius:write")), session: AsyncSession = Depends(get_session)):
    client = _404(await session.get(RadiusClient, client_id))
    audit(session, "radius_client.deleted", actor=p.name, target=client.name, ip=p.ip, severity="warning")
    await session.delete(client)
    await session.commit()


# ------------------------------------------------------------------------------------------------- API-клиенты
SCOPES = sorted({f"{a}:{m}" for a in AREAS if a != "admins" for m in ("read", "write")})


class ApiClientIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    scopes: list[str] = ["auth:write"]
    resource_id: uuid.UUID | None = None
    allowed_cidrs: list[str] = []
    enabled: bool = True

    @field_validator("scopes")
    @classmethod
    def _scopes(cls, v: list[str]) -> list[str]:
        bad = [s for s in v if s not in SCOPES]
        if bad:
            raise ValueError(f"неизвестные права: {', '.join(bad)}")
        return sorted(set(v))

    @field_validator("allowed_cidrs")
    @classmethod
    def _cidrs(cls, v: list[str]) -> list[str]:
        return [_cidr(c) for c in v if c.strip()]


def api_client_out(c: ApiClient) -> dict:
    return {"id": str(c.id), "name": c.name, "key_id": c.key_id, "scopes": c.scopes, "resource_id": str(c.resource_id) if c.resource_id else None,
            "allowed_cidrs": c.allowed_cidrs, "enabled": c.enabled, "last_used_at": _dt(c.last_used_at), "created_at": _dt(c.created_at)}


def _guard_scopes(p: Principal, scopes: Iterable[str]) -> None:
    """Ключ с правами шире своих — обход собственной роли."""
    if extra := sorted(s for s in scopes if not allowed(p.perms, s)):
        raise HTTPException(403, {"code": "forbidden", "message": f"У этого ключа есть права, которых нет у вас: {', '.join(extra)}"})


@router.get("/api-clients", tags=["api-clients"])
async def list_api_clients(_: Principal = Depends(need("apiclients:read")), session: AsyncSession = Depends(get_session)):
    rows = (await session.scalars(select(ApiClient).order_by(ApiClient.name))).all()
    return {"items": [api_client_out(c) for c in rows], "total": len(rows), "scopes": SCOPES}


@router.post("/api-clients", tags=["api-clients"], status_code=201)
async def create_api_client(body: ApiClientIn, p: Principal = Depends(need("apiclients:write")), session: AsyncSession = Depends(get_session)):
    _guard_scopes(p, body.scopes)
    secret = new_token()
    client = ApiClient(key_id="tf_" + new_token(9), secret_hash=sha256_hex(secret), **body.model_dump())
    session.add(client)
    audit(session, "api_client.created", actor=p.name, target=body.name, ip=p.ip, scopes=body.scopes)
    await session.commit()
    return {**api_client_out(client), "secret": secret}


@router.put("/api-clients/{client_id}", tags=["api-clients"])
async def update_api_client(client_id: uuid.UUID, body: ApiClientIn, p: Principal = Depends(need("apiclients:write")),
                            session: AsyncSession = Depends(get_session)):
    client = _404(await session.get(ApiClient, client_id))
    _guard_scopes(p, [*client.scopes, *body.scopes])
    for k, v in body.model_dump().items():
        setattr(client, k, v)
    audit(session, "api_client.updated", actor=p.name, target=client.name, ip=p.ip, scopes=body.scopes)
    await session.commit()
    return api_client_out(client)


@router.post("/api-clients/{client_id}/rotate", tags=["api-clients"])
async def rotate_api_client(client_id: uuid.UUID, p: Principal = Depends(need("apiclients:write")), session: AsyncSession = Depends(get_session)):
    client = _404(await session.get(ApiClient, client_id))
    _guard_scopes(p, client.scopes)
    secret = new_token()
    client.secret_hash = sha256_hex(secret)
    audit(session, "api_client.rotated", actor=p.name, target=client.name, ip=p.ip, severity="warning")
    await session.commit()
    return {**api_client_out(client), "secret": secret}


@router.delete("/api-clients/{client_id}", tags=["api-clients"], status_code=204)
async def delete_api_client(client_id: uuid.UUID, p: Principal = Depends(need("apiclients:write")), session: AsyncSession = Depends(get_session)):
    client = _404(await session.get(ApiClient, client_id))
    audit(session, "api_client.deleted", actor=p.name, target=client.name, ip=p.ip, severity="warning")
    await session.delete(client)
    await session.commit()


# ----------------------------------------------------------------------------------------------------- политики
class PolicyIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    priority: int = Field(100, ge=0, le=100000)
    enabled: bool = True
    resource_ids: list[uuid.UUID] = []
    groups: list[str] = []
    exclude_groups: list[str] = []
    action: Literal["mfa", "allow", "deny"] = "mfa"
    methods: list[Literal["push", "telegram", "max", "express", "totp", "sms", "webauthn"]] = ["push", "telegram", "max", "totp", "webauthn"]
    on_unavailable: Literal["deny", "allow"] = "deny"
    networks: list[str] = Field([], max_length=100, description="Сети сотрудника, CIDR; пусто — любые")
    devices: list[str] = Field([], max_length=100, description="Calling-Station-Id из RADIUS: MAC или имя; пусто — любые. Значение присылает клиент, его можно подделать")
    weekdays: list[Annotated[int, Field(ge=1, le=7)]] = Field([], description="1 — понедельник … 7 — воскресенье; пусто — любые")
    time_from: str | None = Field(None, description="«09:00» по часовому поясу организации; пусто — круглосуточно")
    time_to: str | None = Field(None, validate_default=True, description="Не включая. Меньше начала — до утра следующего дня")
    remember_hours: int = Field(0, ge=0, le=720, description="Не спрашивать второй фактор повторно на том же ресурсе с того же адреса; 0 — всегда спрашивать")
    require_both: bool = Field(False, description="Вход — только когда приняты и код из приложения (TOTP), и подтверждение на телефоне. "
                               "Запасные коды, «не спрашивать повторно» и пропуск по паролю не обходят")

    @model_validator(mode="after")
    def _both_needs_both(self):
        if self.require_both and not {"push", "totp"} <= set(self.methods):
            raise ValueError("для «кода и телефона» нужны способы «Уведомление на телефон» и «Код из приложения»")
        return self

    @field_validator("networks")
    @classmethod
    def _networks(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(_cidr(n) for n in v if n.strip()))

    @field_validator("devices")
    @classmethod
    def _devices(cls, v: list[str]) -> list[str]:
        values = [d.strip() for d in v if d.strip()]
        if any(len(d) > 64 for d in values):   # шлюз присылает не больше 64 знаков: длиннее не совпадёт никогда
            raise ValueError("устройство — не длиннее 64 знаков")
        return list(dict.fromkeys(values))

    @field_validator("weekdays")
    @classmethod
    def _weekdays(cls, v: list[int]) -> list[int]:
        return sorted(set(v))

    @field_validator("time_from", "time_to")
    @classmethod
    def _clock(cls, v: str | None) -> str | None:
        if v and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v, re.ASCII):
            raise ValueError("нужно время вида 09:00")
        return v or None

    @field_validator("time_to")
    @classmethod
    def _interval(cls, v: str | None, info) -> str | None:
        start = info.data.get("time_from")
        if bool(v) != bool(start) and "time_from" in info.data:
            raise ValueError("укажите и начало, и конец или оставьте оба поля пустыми")
        if v and v == start:
            raise ValueError("начало и конец совпадают; для круглосуточного правила оставьте оба поля пустыми")
        return v


def policy_out(x: Policy) -> dict:
    return {"id": str(x.id), "name": x.name, "priority": x.priority, "enabled": x.enabled, "resource_ids": [str(r) for r in x.resource_ids],
            "groups": x.groups, "exclude_groups": x.exclude_groups, "action": x.action, "methods": x.methods,
            "on_unavailable": x.on_unavailable, "networks": x.networks, "devices": x.devices, "weekdays": x.weekdays, "time_from": x.time_from, "time_to": x.time_to,
            "remember_hours": x.remember_hours, "require_both": x.require_both, "created_at": _dt(x.created_at)}


def _policy_values(body: PolicyIn) -> dict:
    data = body.model_dump()
    data["resource_ids"] = [str(r) for r in body.resource_ids]
    data["groups"] = [g.strip() for g in body.groups if g.strip()]
    data["exclude_groups"] = [g.strip() for g in body.exclude_groups if g.strip()]
    return data


class OrganizationIn(BaseModel):
    """Меняются только переданные поля."""
    timezone: str | None = Field(None, max_length=64)
    number_match: bool | None = Field(None, description="Телефон спрашивает двузначное число с экрана входа")
    hide_login: bool | None = Field(None, description="Не писать логин сотрудника в запросах Telegram, MAX, eXpress и приложения")
    login_pow: bool | None = Field(None, description="После неудач входа требовать короткую задачу в браузере (от ботов)")

    @field_validator("timezone")
    @classmethod
    def _zone(cls, v: str | None) -> str | None:
        if v is not None and v not in available_timezones():
            raise ValueError("нет такого часового пояса")
        return v


@router.get("/organization", tags=["policies"])
async def get_organization(_: Principal = Depends(need("policies:read", scoped=True)), session: AsyncSession = Depends(get_session)):
    """Часовой пояс организации: по нему считаются дни и часы в правилах входа и даты в журналах. Сверка числа при подтверждении на телефоне:
    old_phones — у скольких активных телефонов приложение ещё не умеет спросить число."""
    zone = await organization_timezone(session)
    return {"timezone": zone.key, "now": datetime.now(zone).isoformat(), "number_match": await authflow.number_match(session),
            "hide_login": await authflow.organization_flag(session, "hide_login"),
            "login_pow": await authflow.organization_flag(session, "login_pow"),
            "old_phones": await session.scalar(select(func.count()).select_from(Device).where(Device.status == "active", ~Device.number_match)),
            "timezones": sorted({zone.key, "UTC"} | {z for z in available_timezones() if "/" in z and not z.startswith("Etc/")})}


@router.put("/organization", tags=["policies"])
async def put_organization(body: OrganizationIn, p: Principal = Depends(need("policies:write")), session: AsyncSession = Depends(get_session)):
    row = await session.get(Setting, "organization")
    changes = body.model_dump(exclude_none=True)
    if row is None:
        session.add(Setting(key="organization", value=changes))
    else:
        row.value = {**row.value, **changes}
    audit(session, "organization.updated", actor=p.name, ip=p.ip, severity="warning", **changes)
    await session.commit()
    return changes


class EntraIn(BaseModel):
    """Вход через Microsoft Entra ID как второй фактор. Выключено, пока не включено явно."""
    enabled: bool = False
    tenant_id: str = Field("", max_length=36, pattern=r"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})?$",
                           description="Арендатор Entra (GUID)")
    client_id: str = Field("", max_length=36, pattern=r"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})?$",
                           description="Application (client) ID приложения MFA Gate в Entra (GUID)")
    match_claim: Literal["preferred_username", "upn"] = Field("preferred_username", description="Какой claim подсказки сравнивать")
    match_field: Literal["login", "email"] = Field("email", description="Какое поле сотрудника должно совпасть точно")


def entra_out(cfg: EntraEam | None) -> dict:
    if cfg is None:
        return EntraIn().model_dump() | {"configured": False}
    return {"enabled": cfg.enabled, "tenant_id": cfg.tenant_id, "client_id": cfg.client_id, "match_claim": cfg.match_claim,
            "match_field": cfg.match_field, "configured": bool(cfg.tenant_id and cfg.client_id)}


@router.get("/entra-eam", tags=["sso"])
async def get_entra_eam(_: Principal = Depends(need("resources:read")), session: AsyncSession = Depends(get_session)):
    return entra_out(await session.get(EntraEam, 1))


@router.put("/entra-eam", tags=["sso"])
async def put_entra_eam(body: EntraIn, p: Principal = Depends(need("resources:write")), session: AsyncSession = Depends(get_session)):
    row = await session.get(EntraEam, 1) or EntraEam(id=1)
    values = body.model_dump() | {"tenant_id": body.tenant_id.lower(), "client_id": body.client_id.lower()}
    for key, value in values.items():
        setattr(row, key, value)
    session.add(row)
    audit(session, "sso.entra_eam", actor=p.name, ip=p.ip, severity="warning", **values)
    await session.commit()
    return entra_out(row)


@router.get("/policies", tags=["policies"])
async def list_policies(_: Principal = Depends(need("policies:read", scoped=True)), session: AsyncSession = Depends(get_session)):
    rows = (await session.scalars(select(Policy).order_by(Policy.priority, Policy.name))).all()
    return {"items": [policy_out(x) for x in rows], "total": len(rows)}


@router.post("/policies", tags=["policies"], status_code=201)
async def create_policy(body: PolicyIn, p: Principal = Depends(need("policies:write")), session: AsyncSession = Depends(get_session)):
    policy = Policy(**_policy_values(body))
    session.add(policy)
    audit(session, "policy.created", actor=p.name, target=body.name, ip=p.ip, action=body.action, on_unavailable=body.on_unavailable,
          remember_hours=body.remember_hours, require_both=body.require_both, severity="warning" if body.action == "allow" or body.on_unavailable == "allow" else "info")
    await session.commit()
    return policy_out(policy)


@router.put("/policies/{policy_id}", tags=["policies"])
async def update_policy(policy_id: uuid.UUID, body: PolicyIn, p: Principal = Depends(need("policies:write")),
                        session: AsyncSession = Depends(get_session)):
    policy = _404(await session.get(Policy, policy_id))
    for k, v in _policy_values(body).items():
        setattr(policy, k, v)
    audit(session, "policy.updated", actor=p.name, target=policy.name, ip=p.ip, action=body.action, on_unavailable=body.on_unavailable,
          remember_hours=body.remember_hours, require_both=body.require_both, severity="warning" if body.action == "allow" or body.on_unavailable == "allow" else "info")
    await session.commit()
    return policy_out(policy)


@router.delete("/policies/{policy_id}", tags=["policies"], status_code=204)
async def delete_policy(policy_id: uuid.UUID, p: Principal = Depends(need("policies:write")), session: AsyncSession = Depends(get_session)):
    policy = _404(await session.get(Policy, policy_id))
    audit(session, "policy.deleted", actor=p.name, target=policy.name, ip=p.ip, severity="warning")
    await session.delete(policy)
    await session.commit()


# ------------------------------------------------------------------------------------------------------- LDAP
class LdapIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    kind: Literal["ad", "openldap"] = "ad"
    hosts: list[str] = Field(min_length=1)
    port: int = Field(636, ge=1, le=65535)
    encryption: Literal["ldaps", "starttls", "none"] = "ldaps"
    verify_tls: bool = True
    ca_cert: str | None = Field(None, max_length=65536)
    bind_dn: str = Field("", max_length=1024)
    bind_password: str | None = Field(None, max_length=1024, description="Пусто при изменении — оставить прежний")
    base_dn: str = Field(min_length=1, max_length=1024)
    user_filter: str = Field("(&(objectClass=user)(objectCategory=person))", max_length=1024)
    login_attribute: str = Field("sAMAccountName", max_length=64)
    id_attribute: str = Field("objectGUID", max_length=64)
    name_attribute: str = Field("displayName", max_length=64)
    email_attribute: str = Field("mail", max_length=64)
    phone_attribute: str = Field("mobile", max_length=64)
    nested_groups: bool = True
    allowed_groups: list[str] = []
    radius_map: list[str] = Field([], max_length=8, description="«атрибут_каталога=Атрибут RADIUS», до 8: значение сотрудника уходит в ответ RADIUS")
    _radius_map = field_validator("radius_map")(radius_map_lines)
    timeout: int = Field(5, ge=1, le=60)
    priority: int = Field(10, ge=0, le=1000)
    enabled: bool = True
    password_change: bool = Field(False, description="Сотрудник меняет свой доменный пароль в кабинете, в том числе истёкший")
    password_reset: bool = Field(False, description="«Не помню пароль»: сброс после подтверждения телефоном или кодом")
    netbios: str = Field("", max_length=64, pattern=r"^[^\\/@\s]*$", description="Краткое имя домена (ДОМЕН\\логин); пусто — первая часть Base DN")
    kerberos: bool = Field(False, description="Вход в кабинет по учётной записи Windows (билет Kerberos) вместо пароля; второй фактор остаётся")
    kerberos_realm: str = Field("", max_length=255, description="Область домена, например CORP.EXAMPLE.ORG: билеты из других областей отклоняются")
    kerberos_keytab: str | None = Field(None, max_length=65536, description="keytab службы HTTP/<имя> в base64. Пусто при изменении — оставить прежний")

    @field_validator("hosts")
    @classmethod
    def _hosts(cls, v: list[str]) -> list[str]:
        hosts = [h.strip() for h in v if h.strip()]
        if not hosts:
            raise ValueError("нужен хотя бы один контроллер")
        return hosts


def ldap_out(d: LdapDirectory) -> dict:
    data = {c.name: getattr(d, c.name) for c in LdapDirectory.__table__.columns if c.name not in ("bind_password_enc", "kerberos_keytab_enc")}
    data.update(id=str(d.id), created_at=_dt(d.created_at), has_bind_password=bool(d.bind_password_enc), has_kerberos_keytab=bool(d.kerberos_keytab_enc))
    return data


def _connection_changed(d: LdapDirectory, body: LdapIn) -> bool:
    """Сохранённый пароль уйдёт на другой узел или менее защищённо: без повторного ввода его мог бы получить любой, кто правит каталог."""
    return (not set(body.hosts) <= set(d.hosts) or (body.ca_cert or "") != (d.ca_cert or "")
            or any(getattr(body, k) != getattr(d, k) for k in ("port", "encryption", "verify_tls", "bind_dn")))


async def _save_ldap(directory: LdapDirectory, body: LdapIn) -> None:
    for name, bad, message in (
            ("password_change", body.password_change and body.encryption == "none", "Нужно шифрование: включите LDAPS или StartTLS"),
            ("password_reset", body.password_reset and body.encryption == "none", "Нужно шифрование: включите LDAPS или StartTLS"),
            ("password_reset", body.password_reset and not body.bind_dn.strip(), "Укажите учётную запись домена: пароль сбрасывает она")):
        if bad:
            raise HTTPException(422, {"code": "validation", "message": message, "fields": [{"field": name, "message": message}]})
    keytab = None
    if body.kerberos_keytab:
        try:
            keytab = base64.b64decode(body.kerberos_keytab, validate=True)
            kerberos.check_keytab(keytab)
        except (ValueError, kerberos.KerberosError):
            raise HTTPException(422, {"code": "validation", "message": "Файл keytab не подходит: нужен keytab службы HTTP с шифрованием, которое принимает домен",
                                      "fields": [{"field": "kerberos_keytab", "message": "Файл keytab не подходит"}]}) from None
    for name, missing, message in (("kerberos_realm", body.kerberos and not body.kerberos_realm.strip(), "Укажите область домена (realm)"),
                                   ("kerberos_keytab", body.kerberos and keytab is None and not directory.kerberos_keytab_enc, "Загрузите keytab службы HTTP")):
        if missing:
            raise HTTPException(422, {"code": "validation", "message": message, "fields": [{"field": name, "message": message}]})
    values = body.model_dump(exclude={"bind_password", "kerberos_keytab"})
    values["allowed_groups"] = [g.strip() for g in body.allowed_groups if g.strip()]
    values["kerberos_realm"] = body.kerberos_realm.strip().upper() or None
    for k, v in values.items():
        setattr(directory, k, v)
    if body.bind_password:
        directory.bind_password_enc = box().encrypt(body.bind_password, aad=b"ldap:" + str(directory.id).encode())
    if keytab is not None:
        directory.kerberos_keytab_enc = box().encrypt(body.kerberos_keytab, aad=b"krb:" + str(directory.id).encode())


@router.get("/ldap", tags=["ldap"])
async def list_ldap(_: Principal = Depends(need("ldap:read")), session: AsyncSession = Depends(get_session)):
    rows = (await session.scalars(select(LdapDirectory).order_by(LdapDirectory.priority, LdapDirectory.name))).all()
    return {"items": [ldap_out(d) for d in rows], "total": len(rows)}


@router.post("/ldap", tags=["ldap"], status_code=201)
async def create_ldap(body: LdapIn, p: Principal = Depends(need("ldap:write")), session: AsyncSession = Depends(get_session)):
    directory = LdapDirectory(id=uuid.uuid4())
    await _save_ldap(directory, body)
    session.add(directory)
    audit(session, "ldap.created", actor=p.name, target=body.name, ip=p.ip, encryption=body.encryption, verify_tls=body.verify_tls,
          severity="warning" if body.encryption == "none" or not body.verify_tls else "info")
    await session.commit()
    return ldap_out(directory)


@router.put("/ldap/{directory_id}", tags=["ldap"])
async def update_ldap(directory_id: uuid.UUID, body: LdapIn, p: Principal = Depends(need("ldap:write")), session: AsyncSession = Depends(get_session)):
    directory = _404(await session.get(LdapDirectory, directory_id))
    if directory.bind_password_enc and body.bind_dn and not body.bind_password and _connection_changed(directory, body):
        message = "Подключение изменено — введите пароль сервисной учётной записи заново"
        raise HTTPException(422, {"code": "bind_password_required", "message": message, "fields": [{"field": "bind_password", "message": message}]})
    await _save_ldap(directory, body)
    audit(session, "ldap.updated", actor=p.name, target=directory.name, ip=p.ip, encryption=body.encryption, verify_tls=body.verify_tls,
          password_change=body.password_change, password_reset=body.password_reset, kerberos=body.kerberos,
          severity="warning" if body.encryption == "none" or not body.verify_tls else "info")
    await session.commit()
    return ldap_out(directory)


@router.delete("/ldap/{directory_id}", tags=["ldap"], status_code=204)
async def delete_ldap(directory_id: uuid.UUID, p: Principal = Depends(need("ldap:write")), session: AsyncSession = Depends(get_session)):
    directory = _404(await session.get(LdapDirectory, directory_id))
    audit(session, "ldap.deleted", actor=p.name, target=directory.name, ip=p.ip, severity="warning")
    await session.delete(directory)
    await session.commit()


class SyncIn(BaseModel):
    groups: list[str] = Field([], max_length=100, description="Группы каталога (имя или DN), чьих членов заводить; вложенные учитываются")
    hours: int = Field(0, ge=0, le=720, description="Как часто запускать, часов; 0 — выключено")
    disable: bool = Field(False, description="Отключать тех, кого больше нет в группах или кто отключён в домене")
    max_loss: int = Field(20, ge=1, le=100, description="Пропало больше этой доли, % — никого не отключать и показать ошибку")

    @field_validator("groups")
    @classmethod
    def _groups(cls, v: list[str]) -> list[str]:
        return [g.strip() for g in v if g.strip()]


def _need_sync_groups(directory: LdapDirectory, body: SyncIn, needed: bool) -> None:
    message = "" if not needed else "Укажите хотя бы одну группу" if not body.groups else \
        "Сначала укажите учётную запись домена в настройках каталога" if not directory.bind_dn else ""
    if message:
        raise HTTPException(422, {"code": "validation", "message": message, "fields": [{"field": "groups", "message": message}]})


@router.put("/ldap/{directory_id}/sync", tags=["ldap"])
async def update_sync(directory_id: uuid.UUID, body: SyncIn, p: Principal = Depends(need("ldap:write")), session: AsyncSession = Depends(get_session)):
    """Расписание синхронизации. После сохранения первый запуск — в течение минуты."""
    directory = _404(await session.get(LdapDirectory, directory_id))
    _need_sync_groups(directory, body, body.hours > 0)
    directory.sync_groups, directory.sync_hours = body.groups, body.hours
    directory.sync_disable, directory.sync_max_loss = body.disable, body.max_loss
    directory.sync_at = directory.sync_result = None
    audit(session, "ldap.sync_updated", actor=p.name, target=directory.name, ip=p.ip, severity="warning" if body.disable and body.hours else "info",
          **body.model_dump())
    await session.commit()
    return ldap_out(directory)


@router.post("/ldap/{directory_id}/sync/preview", tags=["ldap"])
async def preview_sync(directory_id: uuid.UUID, body: SyncIn, p: Principal = Depends(need("ldap:write")), session: AsyncSession = Depends(get_session)):
    """Что изменил бы запуск с такими настройками. Ничего не сохраняет и не меняет."""
    from ..services import dirsync, ldap as ldap_service   # noqa: PLC0415
    directory = _404(await session.get(LdapDirectory, directory_id))
    _need_sync_groups(directory, body, True)
    try:
        plan = await dirsync.plan(session, directory, body.groups, body.disable, body.max_loss)
    except ldap_service.LdapError as exc:
        raise HTTPException(503, {"code": "directory_unavailable", "message": f"Каталог не дал полный список: {ldap_service.tls_help(exc.detail or exc.code)}"}) from None
    people = lambda rows: {"total": len(rows), "items": [{"login": u.login, "display_name": u.display_name} for u in rows[:200]]}   # noqa: E731
    return {"present": len(plan.present), "create": people(plan.create), "enable": people(plan.enable), "disable": people(plan.disable),
            "conflicts": plan.conflicts[:200], "error": plan.error}


class DiagnoseIn(BaseModel):
    login: str | None = Field(None, max_length=255)
    password: str | None = Field(None, max_length=1024)


@router.post("/ldap/{directory_id}/diagnose", tags=["ldap"])
async def diagnose_ldap(directory_id: uuid.UUID, body: DiagnoseIn, p: Principal = Depends(need("ldap:write")),
                        session: AsyncSession = Depends(get_session)):
    from ..services import ldap as ldap_service   # noqa: PLC0415
    directory = _404(await session.get(LdapDirectory, directory_id))
    steps = await ldap_service.diagnose(directory, body.login or None, body.password or None)
    audit(session, "ldap.diagnosed", actor=p.name, target=directory.name, ip=p.ip, login=body.login, ok=all(s.get("ok") for s in steps))
    await session.commit()
    return {"steps": steps, "ok": all(s.get("ok") for s in steps)}


# -------------------------------------------------------------------------------------------- история входов
def request_out(r: AuthRequest) -> dict:
    return {"id": str(r.id), "login": r.login, "resource": r.resource_name, "channel": r.channel, "client": r.client_name,
            "source_ip": r.source_ip, "nas_ip": r.nas_ip, "status": r.status, "method": r.method, "reason": r.reason,
            "reason_text": authflow.REASONS.get(r.reason or "", ""), "created_at": _dt(r.created_at), "decided_at": _dt(r.decided_at),
            "latency_ms": int((r.decided_at - r.created_at).total_seconds() * 1000) if r.decided_at and r.created_at else None}


async def _requests_stmt(login: str = "", status: str = "", channel: str = "", reason: str = "", method: str = "",
                         resource: str = Query("", description="Часть названия ресурса"), date_from: date | None = None, date_to: date | None = None,
                         session: AsyncSession = Depends(get_session)) -> Select:
    stmt = select(AuthRequest).order_by(AuthRequest.created_at.desc()).where(*await _period(session, AuthRequest.created_at, date_from, date_to))
    if login:
        stmt = stmt.where(AuthRequest.login.like(f"%{login.lower()}%"))
    if resource:
        stmt = stmt.where(AuthRequest.resource_name.icontains(resource, autoescape=True))
    for col, val in ((AuthRequest.status, status), (AuthRequest.channel, channel), (AuthRequest.reason, reason), (AuthRequest.method, method)):
        if val:
            stmt = stmt.where(col == val)
    return stmt


@router.get("/auth-requests", tags=["requests"])
async def list_requests(stmt: Annotated[Select, Depends(_requests_stmt)], page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200),
                        p: Principal = Depends(need("requests:read", scoped=True)), session: AsyncSession = Depends(get_session)):
    rows, total = await _page(session, stmt.where(*p.only(AuthRequest.user_id)), page, size)
    names = dict((await session.execute(select(Policy.id, Policy.name).where(Policy.id.in_({r.policy_id for r in rows if r.policy_id})))).all())
    return {"items": [{**request_out(r), "policy": names.get(r.policy_id)} for r in rows], "total": total}


@router.get("/auth-requests/export.csv", tags=["requests"])
async def export_requests(stmt: Annotated[Select, Depends(_requests_stmt)], p: Principal = Depends(need("requests:read", scoped=True)),
                          session: AsyncSession = Depends(get_session)):
    names = dict((await session.execute(select(Policy.id, Policy.name))).all())
    await session.commit()   # не держать соединение из пула, пока файл скачивается
    fields = ("created_at", "decided_at", "login", "resource", "channel", "client", "source_ip", "nas_ip", "status", "method", "reason", "reason_text")

    def row(r: AuthRequest) -> list:
        out = request_out(r)
        return [*(out[f] for f in fields), names.get(r.policy_id)]
    return csv_download("mfa-gate-logins.csv", [*fields, "policy"], stmt.where(*p.only(AuthRequest.user_id)), row)


class SkipIn(BaseModel):
    reason: str = Field(min_length=5, max_length=500, description="Почему вход пропущен; попадает в журнал")

    @field_validator("reason", mode="before")
    @classmethod
    def _strip(cls, v):
        return v.strip() if isinstance(v, str) else v


@router.post("/auth-requests/{request_id}/skip", tags=["requests"])
async def skip_request(request_id: uuid.UUID, body: SkipIn, p: Principal = Depends(need("requests:write", scoped=True)), session: AsyncSession = Depends(get_session)):
    """Пропустить один ожидающий вход без второго фактора: сотрудник без телефона, личность проверена иначе."""
    if p.user is None:   # у ключа нет человека, который отвечает за решение и не должен пропускать сам себя
        raise HTTPException(403, {"code": "forbidden", "message": "Пропустить вход может только администратор в панели"})
    req = _404(await session.get(AuthRequest, request_id))
    if req.user_id == p.user.id:
        raise HTTPException(403, {"code": "own_request", "message": "Свой вход пропустить нельзя: попросите другого администратора"})
    if req.user_id or p.groups is not None:
        await _admin_target(session, p, req.user_id)
    if req.channel in ("admin", "portal"):   # такой сеанс сам выдаёт новые способы входа
        raise HTTPException(409, {"code": "not_skippable", "message": "Вход в панель и личный кабинет так не пропускают. "
                                  "Если телефон потерян, разрешите повторную настройку"})
    if req.status == "pending" and req.method not in authflow.WAITING:
        raise HTTPException(409, {"code": "not_skippable", "message": "Сотрудник сейчас вводит код или выбирает способ: "
                                  "пропустить можно только запрос на телефон или в мессенджер"})
    if req.policy_id and requires_both(await session.get(Policy, req.policy_id)):
        raise HTTPException(409, {"code": "not_skippable", "message": "Правило требует и код, и подтверждение на телефоне: такой вход не пропускают"})
    if await authflow.admin_skip(session, req, p.name, p.ip, body.reason) != "approved":
        raise HTTPException(409, {"code": "already_decided", "message": "Запрос уже закрыт или его время вышло. Пусть сотрудник войдёт ещё раз"})
    await session.commit()
    return request_out(req)


@router.get("/auth-requests/problems", tags=["requests"])
async def problems(days: int = Query(7, ge=1, le=90), p: Principal = Depends(need("requests:read", scoped=True)), session: AsyncSession = Depends(get_session)):
    since = datetime.now(UTC) - timedelta(days=days)
    rows = (await session.execute(
        select(AuthRequest.login, AuthRequest.reason, func.count().label("n"), func.max(AuthRequest.created_at).label("last"))
        .where(AuthRequest.created_at >= since, AuthRequest.status.in_(["rejected", "denied", "expired"]), *p.only(AuthRequest.user_id))
        .group_by(AuthRequest.login, AuthRequest.reason).order_by(func.count().desc()).limit(200))).all()
    return {"items": [{"login": r.login, "reason": r.reason, "reason_text": authflow.REASONS.get(r.reason or "", ""), "count": r.n,
                       "last": _dt(r.last)} for r in rows]}


# ------------------------------------------------------------------------------------------------------- аудит
async def _audit_stmt(event: str = "", actor: str = "", severity: str = "", result: str = "", method: str = "",
                      resource: str = Query("", description="Часть названия ресурса или другого объекта"), date_from: date | None = None,
                      date_to: date | None = None, session: AsyncSession = Depends(get_session)) -> Select:
    stmt = select(AuditEvent).order_by(AuditEvent.at.desc()).where(*await _period(session, AuditEvent.at, date_from, date_to))
    if event:
        stmt = stmt.where(AuditEvent.event.like(f"{event}%"))
    if actor:
        stmt = stmt.where(AuditEvent.actor.ilike(f"%{actor}%"))
    if resource:
        stmt = stmt.where(or_(AuditEvent.target.icontains(resource, autoescape=True), AuditEvent.details["resource"].astext.icontains(resource, autoescape=True)))
    for col, val in ((AuditEvent.severity, severity), (AuditEvent.result, result), (AuditEvent.details["method"].astext, method)):
        if val:
            stmt = stmt.where(col == val)
    return stmt


def _audit_scope(p: Principal) -> list:
    """Записи о своих сотрудниках: их входы и чужие действия с ними. Действия самих администраторов видны, только если цель — свой сотрудник."""
    if p.groups is None:
        return []
    mine = in_scope(p.groups)
    logins, ids = select(User.login).where(mine), select(User.id).where(mine)
    return [or_(AuditEvent.actor.in_(logins.where(User.admin_role.is_(None))), AuditEvent.target.in_(logins),
                AuditEvent.target.in_(select(cast(User.id, String)).where(mine)),
                AuditEvent.target.in_(select(cast(Device.id, String)).where(Device.user_id.in_(ids))))]


def audit_out(a: AuditEvent) -> dict:
    return {"id": a.id, "at": _dt(a.at), "event": a.event, "severity": a.severity, "actor": a.actor, "target": a.target, "ip": a.ip,
            "result": a.result, "details": a.details}


@router.get("/audit", tags=["audit"])
async def list_audit(stmt: Annotated[Select, Depends(_audit_stmt)], page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200),
                     p: Principal = Depends(need("audit:read", scoped=True)), session: AsyncSession = Depends(get_session)):
    rows, total = await _page(session, stmt.where(*_audit_scope(p)), page, size)
    return {"items": [audit_out(a) for a in rows], "total": total}


@router.get("/audit/export.csv", tags=["audit"])
async def export_audit(stmt: Annotated[Select, Depends(_audit_stmt)], p: Principal = Depends(need("audit:read", scoped=True)),
                       session: AsyncSession = Depends(get_session)):
    await session.commit()   # не держать соединение из пула, пока файл скачивается
    return csv_download("mfa-gate-audit.csv", ["at", "event", "severity", "actor", "target", "ip", "result", "details"], stmt.where(*_audit_scope(p)),
                        lambda a: (_dt(a.at), a.event, a.severity, a.actor, a.target, a.ip, a.result, str(a.details)), excel=False)


# ----------------------------------------------------------------------------------------------- VPN-шлюз
async def vpn_profile_response(session: AsyncSession) -> Response:
    """Один профиль для панели и личного кабинета."""
    if not vpn.enabled():
        raise HTTPException(404, {"code": "vpn_disabled", "message": "VPN-шлюз выключен"})
    material = await vpn.keys(session)
    return Response(vpn.profile(material["ca"], material["tls_crypt"]), media_type="application/x-openvpn-profile",
                    headers={"Content-Disposition": 'attachment; filename="mfa-gate-vpn.ovpn"', "Cache-Control": "no-store"})


async def _vpn_out(session: AsyncSession) -> dict:
    cfg, beat = settings(), await session.get(Heartbeat, "vpn")
    online = beat is not None and datetime.now(UTC) - beat.seen_at < timedelta(seconds=60)
    return {"enabled": vpn.enabled(), "host": cfg.vpn_host, "port": cfg.vpn_port, "proto": cfg.vpn_proto,
            "config": (await vpn.load(session)).model_dump(), "running": online, "clients": beat.info.get("clients", []) if online else []}


@router.get("/vpn", tags=["vpn"])
async def get_vpn(_: Principal = Depends(need("resources:read")), session: AsyncSession = Depends(get_session)):
    """Настройки встроенного VPN-шлюза и подключённые сейчас сотрудники."""
    return await _vpn_out(session)


@router.put("/vpn", tags=["vpn"])
async def put_vpn(body: vpn.VpnConfig, p: Principal = Depends(need("resources:write")), session: AsyncSession = Depends(get_session)):
    """Новые настройки применяются сразу: шлюз перезапускается, клиенты переподключаются сами."""
    await vpn.save(session, body)
    audit(session, "vpn.updated", actor=p.name, ip=p.ip, severity="warning", **body.model_dump())
    await events.notify(session, "vpn")
    await session.commit()
    return await _vpn_out(session)


@router.get("/vpn/profile", tags=["vpn"])
async def vpn_profile(_: Principal = Depends(need("resources:read")), session: AsyncSession = Depends(get_session)):
    """Профиль .ovpn, общий для всех сотрудников."""
    return await vpn_profile_response(session)


# --------------------------------------------------------------------------------------------- Telegram и MAX
class MessengerIn(BaseModel):
    token: str = Field(min_length=10, max_length=256, pattern=r"^[A-Za-z0-9_:.-]+$", description="Токен бота; для eXpress — секретный ключ бота")
    host: str = Field("", max_length=253, pattern=r"^[A-Za-z0-9.-]*$", description="eXpress: адрес сервера CTS, например cts.example.org")
    bot_id: str = Field("", max_length=36, description="eXpress: идентификатор бота (UUID)")


@router.get("/messengers", tags=["messengers"])
async def list_messengers(_: Principal = Depends(need("resources:read")), session: AsyncSession = Depends(get_session)):
    """Боты организации для подтверждения входа. Токены не возвращаются."""
    bots = await messenger.bots(session)
    linked = dict((await session.execute(select(MessengerLink.kind, func.count()).group_by(MessengerLink.kind))).all())
    items = []
    for kind, title in messenger.TITLES.items():
        beat = await session.get(Heartbeat, f"bot-{kind}")
        info = beat.info if beat and kind in bots else {}
        items.append({"kind": kind, "title": title, "username": bots[kind].username if kind in bots else None, "linked": linked.get(kind, 0),
                      "error": info.get("error"), "webhook": info.get("webhook", False)})
    return {"items": items, "webhook_url": messenger.webhook_url()}


@router.put("/messengers/{kind}", tags=["messengers"])
async def set_messenger(kind: Literal["telegram", "max", "express"], body: MessengerIn, p: Principal = Depends(need("resources:write")),
                        session: AsyncSession = Depends(get_session)):
    """Подключает бота: токен проверяется обращением к мессенджеру. eXpress присылает события на адрес сервера — только по HTTPS."""
    if kind == "express":
        if not settings().device_url.startswith("https://"):
            raise HTTPException(422, {"code": "bot_unavailable", "message": "Для eXpress нужен внешний адрес сервера по HTTPS — раздел «Настройки → Адреса»."})
        try:
            uuid.UUID(body.bot_id)
        except ValueError:
            raise HTTPException(422, {"code": "bot_unavailable", "message": "Идентификатор бота — UUID",
                                      "fields": [{"field": "bot_id", "message": "Нужен UUID"}]}) from None
        if not body.host:
            raise HTTPException(422, {"code": "bot_unavailable", "message": "Укажите адрес сервера CTS", "fields": [{"field": "host", "message": "Нужен адрес сервера"}]})
    try:
        bot = await messenger.identify(kind, body.token, body.host, body.bot_id)
    except messenger.MessengerError as exc:
        message = "Мессенджер не принял токен. Скопируйте его ещё раз" if exc.final else f"{exc}. Проверьте доступ сервера к мессенджеру"
        raise HTTPException(422, {"code": "bot_unavailable", "message": message, "fields": [{"field": "token", "message": message}]}) from None
    await messenger.save(session, bot, kind)
    audit(session, "messenger.enabled", actor=p.name, target=f"{kind}:{bot.username}", ip=p.ip, severity="warning")
    await events.notify(session, "messenger")
    await session.commit()
    return {"kind": kind, "username": bot.username}


@router.delete("/messengers/{kind}", tags=["messengers"], status_code=204)
async def delete_messenger(kind: Literal["telegram", "max", "express"], p: Principal = Depends(need("resources:write")), session: AsyncSession = Depends(get_session)):
    """Выключает способ. Привязки сотрудников остаются: после повторного подключения того же бота они снова действуют."""
    await messenger.save(session, None, kind)
    audit(session, "messenger.disabled", actor=p.name, target=kind, ip=p.ip, severity="warning")
    await session.commit()


# ------------------------------------------------------------------------------------------------------ код по SMS
class SmsIn(sms.Sms):
    secret: str | None = Field(None, max_length=1024, description="Ключ шлюза для подстановки {secret}. Не передан — оставить прежний, пустая строка — убрать")


class SmsProbeIn(BaseModel):
    phone: str = Field(min_length=5, max_length=64)


_sms_probe = RateLimiter("sms-test", 5, 600, "Проверочных сообщений слишком много. Повторите через 10 минут")


async def _sms_out(session: AsyncSession) -> dict:
    cfg, secret = await sms.load(session)
    beat = await session.get(Heartbeat, "sms")
    phones = (await session.scalars(select(User.phone).where(User.status == "active"))).all()
    rules = (await session.scalars(select(Policy.name).where(Policy.enabled, Policy.action == "mfa", Policy.methods.contains(["sms"])).order_by(Policy.priority))).all()
    return cfg.model_dump() | {"has_secret": bool(secret), "error": beat.info.get("error") if beat and cfg.enabled else None,
                               "with_phone": sum(bool(sms.numbers(x)) for x in phones), "total": len(phones), "rules": rules}


@router.get("/sms", tags=["sms"])
async def get_sms(_: Principal = Depends(need("resources:read")), session: AsyncSession = Depends(get_session)):
    """Настройки SMS-шлюза. Ключ не возвращается."""
    return await _sms_out(session)


@router.put("/sms", tags=["sms"])
async def put_sms(body: SmsIn, p: Principal = Depends(need("resources:write")), session: AsyncSession = Depends(get_session)):
    old, secret = await sms.load(session)
    cfg = sms.Sms(**body.model_dump(exclude={"secret"}))
    # сохранённый ключ уйдёт на другой узел: без повторного ввода его мог бы получить любой, кто правит настройки
    if secret and body.secret is None and (old.url, old.ca_cert) != (cfg.url, cfg.ca_cert):
        message = "Адрес шлюза изменён — введите ключ заново"
        raise HTTPException(422, {"code": "password_required", "message": message, "fields": [{"field": "secret", "message": message}]})
    await sms.save(session, cfg, secret if body.secret is None else body.secret)
    audit(session, "sms.updated", actor=p.name, target=urlsplit(cfg.url).hostname or "", ip=p.ip, severity="warning", enabled=cfg.enabled, panel=cfg.panel,
          secret_changed=body.secret is not None, person_limit=cfg.person_limit, address_limit=cfg.address_limit)
    await session.commit()
    return await _sms_out(session)


@router.post("/sms/test", tags=["sms"])
async def test_sms(body: SmsProbeIn, p: Principal = Depends(need("resources:write")), session: AsyncSession = Depends(get_session)):
    """Проверочное сообщение по сохранённым настройкам, даже если способ ещё выключен."""
    cfg, secret = await sms.load(session)
    to = sms.number(body.phone)
    if not to:
        message = "Нужен один номер с кодом страны: +7 900 000-00-00"
        raise HTTPException(422, {"code": "bad_phone", "message": message, "fields": [{"field": "phone", "message": message}]})
    if not cfg.url:
        raise HTTPException(422, {"code": "disabled", "message": "Сначала укажите адрес шлюза и сохраните настройки"})
    await _sms_probe.check(session, p.name)
    try:
        status, answer = await sms.send(cfg, secret, to, "Проверка SMS-шлюза MFA Gate")
        error = None
    except sms.SmsError as exc:
        status, answer, error = None, "", str(exc)
    audit(session, "sms.test", actor=p.name, target=f"…{to[-4:]}", ip=p.ip, result="fail" if error else "ok", **({"error": error} if error else {}))
    await sms.report(session, error)
    await session.commit()
    return {"ok": not error, "status": status, "answer": answer, "error": error}


# ------------------------------------------------------------------------------------------------- состояние
@router.get("/dashboard", tags=["system"])
async def dashboard(_: Principal = Depends(need("system:read")), session: AsyncSession = Depends(get_session)):
    since = datetime.now(UTC) - timedelta(hours=24)
    by_status = dict((await session.execute(select(AuthRequest.status, func.count()).where(AuthRequest.created_at >= since)
                                            .group_by(AuthRequest.status))).all())
    count = lambda model, *where: session.scalar(select(func.count()).select_from(model).where(*where))   # noqa: E731
    return {
        "users": await count(User), "devices": await count(Device, Device.status == "active"),
        "totp": await count(TotpFactor, TotpFactor.status == "active"), "messengers": await count(MessengerLink), "resources": await count(Resource),
        "radius_clients": await count(RadiusClient, RadiusClient.enabled), "locked_users": await count(User, User.locked_until > datetime.now(UTC)),
        "users_without_factor": await session.scalar(select(func.count()).select_from(User).where(User.status == "active", *NO_FACTOR)),
        # без администраторов: по ним видно, начали ли работать сотрудники
        "directories": await count(LdapDirectory),
        "employees": (staff := await count(User, User.status == "active", User.admin_role.is_(None))),
        "employees_ready": staff - await count(User, User.status == "active", User.admin_role.is_(None), *NO_FACTOR),
        "last24h": by_status,
        "recent": [request_out(r) for r in (await session.scalars(select(AuthRequest).order_by(AuthRequest.created_at.desc()).limit(8))).all()],
    }


@router.get("/system/diagnostics", tags=["system"])
async def diagnostics(_: Principal = Depends(need("system:read")), session: AsyncSession = Depends(get_session)):
    from ..services.health import checks   # noqa: PLC0415
    return await checks(session, sorted(untrusted_proxies))


@router.get("/system/publication", tags=["system"])
async def publication(_: Principal = Depends(need("system:read")), session: AsyncSession = Depends(get_session)):
    from ..services import publication as pub   # noqa: PLC0415
    from ..services.push import build_providers   # noqa: PLC0415
    clients = (await session.scalars(select(RadiusClient).where(RadiusClient.enabled).order_by(RadiusClient.name))).all()
    directories = (await session.scalars(select(LdapDirectory).where(LdapDirectory.enabled).order_by(LdapDirectory.priority))).all()
    upstreams = [(c.name, [h for h in (c.upstream["host"], c.upstream["backup"]) if h], c.upstream["port"]) for c in clients if c.upstream]
    return pub.build(settings(), [(c.name, c.address, c.first_factor) for c in clients],
                     [(d.name, list(d.hosts), d.port, d.encryption) for d in directories], list(build_providers()), upstreams)
