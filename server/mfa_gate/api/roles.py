"""Свои роли администраторов: набор прав из deps.AREAS и, если нужно, ограничение группами сотрудников. Правит только главный администратор."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import AdminRole, Group, User
from ..services.audit import audit
from .deps import AREAS, SCOPED, Principal, need
from .manage import _404

router = APIRouter(prefix="/api/v1/roles", tags=["roles"])
# «admins:write» и «auth» в роль не входят: первое — сам главный администратор, второе — для ключей API
PERMISSIONS = sorted({f"{a}:{m}" for a in AREAS if a != "auth" for m in ("read", "write")} - {"admins:write"})


class RoleIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    permissions: list[str] = Field(min_length=1, max_length=100, description="«область:read» или «область:write»; изменение включает просмотр")
    group_ids: list[uuid.UUID] = Field([], max_length=200, description="Только сотрудники этих групп; пусто — все сотрудники")

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("нужно название")
        return v.strip()

    @field_validator("permissions")
    @classmethod
    def _permissions(cls, v: list[str]) -> list[str]:
        if bad := [x for x in v if x not in PERMISSIONS]:
            raise ValueError(f"неизвестные права: {', '.join(bad)}")
        return sorted({*v, *(x.replace(":write", ":read") for x in v)})


def role_out(r: AdminRole, admins: int = 0) -> dict:
    return {"id": str(r.id), "code": r.id.hex, "name": r.name, "permissions": r.permissions, "group_ids": r.group_ids, "admins": admins,
            "created_at": r.created_at.isoformat() if r.created_at else None}


async def _save(session: AsyncSession, role: AdminRole, body: RoleIn) -> None:
    if body.group_ids:
        if extra := sorted(set(body.permissions) - SCOPED):
            message = f"Вместе с ограничением по группам не действуют права: {', '.join(extra)}. Они касаются всей организации"
            raise HTTPException(422, {"code": "validation", "message": message, "fields": [{"field": "permissions", "message": message}]})
        # уже записанная в роль, но удалённая группа допустима: её id держит ограничение
        known = {str(g) for g in (await session.scalars(select(Group.id).where(Group.id.in_(body.group_ids)))).all()} | set(role.group_ids or [])
        if {str(g) for g in body.group_ids} - known:
            raise HTTPException(422, {"code": "validation", "message": "Такой группы нет", "fields": [{"field": "group_ids", "message": "Такой группы нет"}]})
    role.name, role.permissions, role.group_ids = body.name, body.permissions, sorted({str(g) for g in body.group_ids})


@router.get("")
async def list_roles(_: Principal = Depends(need("admins:read")), session: AsyncSession = Depends(get_session)):
    """Свои роли. code — значение admin_role сотрудника."""
    admins = dict((await session.execute(select(User.admin_role, func.count()).where(User.admin_role.is_not(None)).group_by(User.admin_role))).all())
    rows = (await session.scalars(select(AdminRole).order_by(AdminRole.name))).all()
    return {"items": [role_out(r, admins.get(r.id.hex, 0)) for r in rows], "total": len(rows), "permissions": PERMISSIONS, "scoped_permissions": sorted(SCOPED)}


@router.post("", status_code=201)
async def create_role(body: RoleIn, p: Principal = Depends(need("admins:write")), session: AsyncSession = Depends(get_session)):
    role = AdminRole(id=uuid.uuid4())
    await _save(session, role, body)
    session.add(role)
    audit(session, "role.created", actor=p.name, target=role.name, ip=p.ip, severity="warning", permissions=role.permissions, groups=role.group_ids)
    await session.commit()
    return role_out(role)


@router.put("/{role_id}")
async def update_role(role_id: uuid.UUID, body: RoleIn, p: Principal = Depends(need("admins:write")), session: AsyncSession = Depends(get_session)):
    """Действует сразу, в том числе в открытых сеансах администраторов с этой ролью."""
    role = _404(await session.get(AdminRole, role_id))
    await _save(session, role, body)
    audit(session, "role.updated", actor=p.name, target=role.name, ip=p.ip, severity="warning", permissions=role.permissions, groups=role.group_ids)
    await session.commit()
    return role_out(role)


@router.delete("/{role_id}", status_code=204)
async def delete_role(role_id: uuid.UUID, p: Principal = Depends(need("admins:write")), session: AsyncSession = Depends(get_session)):
    role = _404(await session.get(AdminRole, role_id))
    used = (await session.scalars(select(User.login).where(User.admin_role == role.id.hex).order_by(User.login).limit(20))).all()
    if used:
        raise HTTPException(409, {"code": "role_in_use", "message": f"Роль назначена: {', '.join(used)}. Сначала выберите им другую"})
    audit(session, "role.deleted", actor=p.name, target=role.name, ip=p.ip, severity="warning")
    await session.delete(role)
    await session.commit()
