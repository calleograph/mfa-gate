"""Служебный порт для контейнера web (docs/adr/0023): настройки Caddy и ответ «пускать ли этот запрос»."""
from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import Heartbeat
from ..services import webgate
from .deps import client_ip

router = APIRouter(prefix="/gate", tags=["gate"], include_in_schema=False)


@router.get("/config")
async def config(session: AsyncSession = Depends(get_session)):
    if not webgate.enabled():
        raise HTTPException(404, {"code": "not_found", "message": "Веб-шлюз выключен"})
    apps = await webgate.sites(session)
    stmt = insert(Heartbeat).values(service="web", seen_at=datetime.now(UTC), info={"sites": len(apps)})
    await session.execute(stmt.on_conflict_do_update(index_elements=["service"], set_={"seen_at": stmt.excluded.seen_at, "info": stmt.excluded.info}))
    await session.commit()
    return webgate.caddy_config(apps)


@router.get("/check")
async def check(request: Request, session: AsyncSession = Depends(get_session)):
    h = request.headers
    mode = h.get("sec-fetch-mode")   # старые браузеры его не шлют — тогда решает Accept
    status, headers, body = await webgate.check(session, h.get("x-gate-site", ""), h.get("x-gate-uri", "/"), h.get("x-gate-method", "GET"), request.cookies,
                                                mode == "navigate" if mode else "text/html" in h.get("accept", ""), client_ip(request))
    response = Response(body, status, media_type="text/plain; charset=utf-8", headers={"Cache-Control": "no-store"})
    for name, value in headers:
        response.headers.append(name, value)
    return response


@router.get("/check-activesync")
async def check_activesync(request: Request, session: AsyncSession = Depends(get_session)):
    h = request.headers
    status, headers, body = await webgate.check_activesync(session, h.get("x-gate-site", ""), h.get("x-gate-uri", "/"), h.get("x-gate-method", "GET"),
                                                           h.get("x-gate-auth", ""), client_ip(request))
    response = Response(body, status, media_type="text/plain; charset=utf-8", headers={"Cache-Control": "no-store"})
    for name, value in headers:
        response.headers.append(name, value)
    return response
