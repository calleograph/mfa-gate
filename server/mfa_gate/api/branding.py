"""Вид кабинета и страниц входа: настройка в панели и то, что отдаётся без входа (services/branding.py)."""
from __future__ import annotations

import base64

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import Field
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import Setting
from ..services import branding
from ..services.audit import audit
from .deps import Principal, need

router = APIRouter(prefix="/api/v1", tags=["branding"])


class BrandingIn(branding.Branding):
    logo: str | None = Field(None, max_length=300_000, description="PNG или SVG до 200 КБ в base64; пустая строка — убрать, не указан — оставить прежний")


async def _out(session: AsyncSession) -> dict:
    cfg = await branding.load(session)
    return await branding.public(session) | {"color": cfg.color, "adjusted": branding.adjusted(cfg.color)}


@router.get("/branding")
async def get_branding(_: Principal = Depends(need("system:read")), session: AsyncSession = Depends(get_session)):
    """adjusted — темы (light, dark), в которых цвет сдвинут ради контраста."""
    return await _out(session)


async def _store(session: AsyncSession, key: str, value: dict | None) -> None:
    row = await session.get(Setting, key)
    if value is None:
        if row:
            await session.delete(row)
    elif row:
        row.value = value
    else:
        session.add(Setting(key=key, value=value))


@router.put("/branding")
async def put_branding(body: BrandingIn, p: Principal = Depends(need("system:write")), session: AsyncSession = Depends(get_session)):
    if body.logo is not None:
        try:
            await _store(session, "branding_logo", branding.logo_value(base64.b64decode(body.logo, validate=True)) if body.logo else None)
        except ValueError as exc:
            message = f"Логотип не подошёл: {exc}"
            raise HTTPException(422, {"code": "validation", "message": message, "fields": [{"field": "logo", "message": message}]}) from None
    values = body.model_dump(exclude={"logo"})
    await _store(session, "branding", values)
    audit(session, "branding.updated", actor=p.name, ip=p.ip, severity="warning", logo_changed=body.logo is not None, **values)
    await session.commit()
    return await _out(session)


@router.get("/portal/brand.css")
async def brand_css(session: AsyncSession = Depends(get_session)):
    """Цвет организации поверх app.css. Без входа: нужен уже на странице входа."""
    return Response(branding.css((await branding.load(session)).color), media_type="text/css", headers={"Cache-Control": "no-cache"})


@router.get("/portal/logo")
async def logo(session: AsyncSession = Depends(get_session)):
    found = await branding.load_logo(session)
    if found is None:
        raise HTTPException(404, {"code": "not_found", "message": "Логотип не задан"})
    return Response(base64.b64decode(found["data"]), media_type=found["type"],
                    headers={"Content-Security-Policy": branding.LOGO_CSP, "Cache-Control": "public, max-age=31536000, immutable"})
