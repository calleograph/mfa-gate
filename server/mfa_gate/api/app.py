from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from ..config import INTERNAL_PORT, METRICS_PORT, WEB_CONTROL_PORT, WEB_PORT, settings
from ..db import sessionmaker
from ..services import events, metrics
from . import auth, branding, device, gate, ldap_proxy, manage, notify, portal, roles, sso, user_csv

log = logging.getLogger("mfa_gate.api")
DEVICE_PATHS = ("/api/device/", "/health/")
# что отдаёт порт, на который приходит веб-шлюз из интернета: кабинет без панели и REST API; всё остальное — 404
WEB_PATHS = ("/api/device/", "/api/v1/portal/", "/assets/", "/sso/", "/.well-known/openid-configuration")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    events.hub.start()
    yield
    await events.hub.stop()


def _port(request: Request) -> int | None:
    return (request.scope.get("server") or (None, None))[1]


def create_app() -> FastAPI:
    cfg = settings()
    app = FastAPI(title="MFA Gate API", version=cfg.version, lifespan=lifespan,
                  docs_url="/api/docs" if cfg.docs_enabled else None, redoc_url=None,
                  openapi_url="/api/openapi.json" if cfg.docs_enabled else None,
                  description="REST API MFA Gate. Интеграции: Basic-аутентификация `key_id:secret` API-клиента, права — scopes. "
                              "Панель управления использует те же методы с сессией администратора.")

    @app.exception_handler(HTTPException)
    async def http_error(_request: Request, exc: HTTPException):
        detail = exc.detail if isinstance(exc.detail, dict) else {"code": "error", "message": str(exc.detail)}
        return JSONResponse(detail, status_code=exc.status_code, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, exc: RequestValidationError):
        fields = [{"field": ".".join(str(x) for x in e["loc"][1:]), "message": e["msg"]} for e in exc.errors()]
        return JSONResponse({"code": "validation", "message": "Проверьте поля формы", "fields": fields}, status_code=422)

    @app.exception_handler(IntegrityError)
    async def conflict(_request: Request, _exc: IntegrityError):   # повтор имени при изменении или одновременном создании
        return JSONResponse({"code": "exists", "message": "Объект с таким названием уже есть или был изменён одновременно"}, status_code=409)

    device_host = urlsplit(cfg.device_url).hostname
    split_hosts = device_host and device_host != urlsplit(cfg.public_url).hostname

    @app.middleware("http")
    async def device_host_only(request: Request, call_next):
        # внешний адрес телефонов отдаёт только Device API: ошибка в конфигурации прокси не откроет портал и панель из интернета
        if split_hosts and _port(request) not in (WEB_PORT, WEB_CONTROL_PORT, METRICS_PORT) \
                and (request.headers.get("host") or "").split(":")[0].rstrip(".").lower() == device_host and not request.url.path.startswith(DEVICE_PATHS):
            return JSONResponse({"code": "not_found", "message": "Не найдено"}, status_code=404)
        return await call_next(request)

    @app.middleware("http")
    async def paths_of_port(request: Request, call_next):
        # порт берётся из самого соединения: заголовком Host или X-Forwarded-* его не подделать
        port, path = _port(request), request.url.path
        if port == WEB_CONTROL_PORT:
            ok = path.startswith("/gate/")
        elif port == METRICS_PORT or path == "/metrics":   # только метрики, и только на своём порту
            ok = port == METRICS_PORT and path == "/metrics"
        elif port == WEB_PORT:
            ok = path == "/" or path.startswith(WEB_PATHS)
        else:
            ok = not path.startswith("/gate/") and (not cfg.published_internal or port == INTERNAL_PORT or path.startswith(DEVICE_PATHS))
        if not ok:
            return JSONResponse({"code": "not_found", "message": "Не найдено"}, status_code=404)
        return await call_next(request)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        if not request.url.path.startswith("/api/docs"):
            response.headers.setdefault("Content-Security-Policy",
                                        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'")
        # страницы и модули — со сверкой по ETag (304): без заголовка браузер после обновления сервера сам решает, сколько держать старые
        response.headers.setdefault("Cache-Control", "no-store" if request.url.path.startswith("/api/") else "no-cache")
        return response

    @app.get("/health/live", tags=["system"])
    async def live():
        return {"status": "ok"}

    @app.get("/health/ready", tags=["system"])
    async def ready():
        try:
            async with sessionmaker()() as session:
                await session.execute(text("SELECT 1"))
        except Exception:  # noqa: BLE001
            return JSONResponse({"status": "error", "database": "unavailable"}, status_code=503)
        return {"status": "ok", "version": cfg.version, "events": events.hub.connected}

    @app.get("/metrics", include_in_schema=False)
    async def prometheus():
        async with sessionmaker()() as session:
            return PlainTextResponse(await metrics.render(session), media_type="text/plain; version=0.0.4; charset=utf-8")

    app.include_router(auth.router)
    app.include_router(user_csv.router)   # раньше manage: иначе export.csv сочли бы номером пользователя
    app.include_router(manage.router)
    app.include_router(notify.router)
    app.include_router(roles.router)
    app.include_router(branding.router)
    app.include_router(ldap_proxy.router)
    app.include_router(device.router)
    app.include_router(portal.router)
    app.include_router(sso.router)
    app.include_router(gate.router)

    static = Path(cfg.static_dir)
    if static.is_dir():
        app.mount("/assets", StaticFiles(directory=static / "assets", check_dir=False), name="assets")

        @app.get("/admin", include_in_schema=False)
        async def admin_slash():
            return RedirectResponse("/admin/", status_code=308)

        @app.get("/", include_in_schema=False)
        @app.get("/{path:path}", include_in_schema=False)
        async def spa(path: str = ""):
            if path.startswith(("api/", "health/")):
                raise HTTPException(404, {"code": "not_found", "message": "Не найдено"})
            # / — портал сотрудника, /admin/ — панель управления (у обеих хэш-маршрутизация)
            return FileResponse(static / ("admin.html" if path.startswith("admin/") else "index.html"))

    return app


app = create_app()
