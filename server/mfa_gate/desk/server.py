"""Служба рабочих столов: WebSocket браузера ↔ guacd. Впускает по одноразовому билету, который кабинет выдал тому же сеансу."""
from __future__ import annotations

import asyncio
import codecs
import json
import logging
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert
from starlette.applications import Starlette
from starlette.routing import WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect

from ..config import settings
from ..db import sessionmaker
from ..models import AdminSession, Heartbeat, OneTimeToken, SsoApp, User
from ..security.crypto import box, new_token, sha256_hex
from ..services import authflow, desk, webgate
from ..services.audit import audit

log = logging.getLogger("mfa_gate.desk")
RECHECK_SECONDS = 15   # через столько закрывается сеанс, доступ к которому отозвали
# коды состояния, которые понимает guacamole-common-js
FORBIDDEN, UPSTREAM = "771", "519"
_open: set[str] = set()


async def _allowed(session, app: SsoApp | None, user: User | None, ip: str) -> bool:
    if app is None or not app.resource.enabled or app.protocol not in desk.PROTOCOLS or user is None or user.status != "active":
        return False
    groups, decide = await authflow.rules(session, user, ip)
    decision = decide(app.resource_id)
    # сеанс кабинета подтверждён одним фактором: правило «код и телефон» по нему не открыть
    return webgate.visible(app, groups) and decision.action != "deny" and not authflow.requires_both(decision.policy)


async def _take_ticket(ticket: str, cookie: str, ip: str) -> tuple[SsoApp, User, dict, str] | None:
    """Билет гаснет сразу; годится только в том сеансе кабинета, которому выдан."""
    async with sessionmaker()() as session:
        row = await session.scalar(update(OneTimeToken).where(
            OneTimeToken.token_hash == sha256_hex(ticket), OneTimeToken.purpose == "desk_ticket", OneTimeToken.used_at.is_(None),
            OneTimeToken.expires_at > datetime.now(UTC)).values(used_at=datetime.now(UTC)).returning(OneTimeToken))
        data = row.data if row else None
        if row is not None:
            row.data = None   # пароль, даже зашифрованный, после входа не нужен
        parent = await session.get(AdminSession, sha256_hex(cookie))
        user = await session.get(User, row.user_id) if row else None
        app = await session.scalar(select(SsoApp).where(SsoApp.resource_id == uuid.UUID(data["app"]))) if data else None
        if data is None or parent is None or parent.id != data["parent"] or not parent.mfa_passed or parent.expires_at <= datetime.now(UTC) \
                or not await _allowed(session, app, user, ip):
            await session.commit()
            return None
        sid = sha256_hex(new_token())
        session.add(AdminSession(id=sid, kind="site", user_id=user.id, resource_id=app.resource_id, parent_id=parent.id, mfa_passed=True, csrf="", ip=ip,
                                 expires_at=datetime.now(UTC) + timedelta(hours=app.gateway.get("session_hours", 8))))
        audit(session, "desk.opened", actor=user.login, target=app.resource.name, ip=ip)
        await session.commit()
        return app, user, json.loads(box().decrypt(data["login_enc"], aad=b"desk:ticket")), sid


async def _still(sid: str, app_id: uuid.UUID, ip: str) -> bool:
    async with sessionmaker()() as session:
        row = await session.get(AdminSession, sid)
        if row is None or row.expires_at <= datetime.now(UTC):
            return False
        app = await session.scalar(select(SsoApp).where(SsoApp.resource_id == app_id))
        return await _allowed(session, app, await session.get(User, row.user_id), ip)


async def _connect(app: SsoApp, given: dict) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    host, _, port = settings().guacd.partition(":")
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, int(port or 4822), limit=1 << 20), 5)
    try:
        writer.write(desk.encode("select", app.protocol).encode())
        text = ""
        while not (found := desk.decode(text)):   # первым ответом guacd называет параметры, которые ждёт, — по порядку
            chunk = await asyncio.wait_for(reader.read(65536), 10)
            if not chunk:
                raise ConnectionError("guacd закрыл соединение")
            text += chunk.decode()
        names, screen = found[0][1:], given["screen"]
        values = desk.params(app, given["login"], given["password"], tuple(screen))
        writer.write("".join([
            desk.encode("size", *map(str, screen)), desk.encode("audio", *(["audio/L16"] if app.gateway.get("sound") else [])), desk.encode("video"),
            desk.encode("image", "image/png", "image/jpeg", "image/webp"), desk.encode("timezone", given["timezone"]),
            desk.encode("connect", *(desk.VERSION if n.startswith("VERSION_") else values.get(n, "") for n in names))]).encode())
        await writer.drain()
    except BaseException:
        writer.close()
        raise
    return reader, writer


async def tunnel(ws: WebSocket) -> None:
    origin = urlsplit(settings().web_url)
    if ws.headers.get("origin") != f"{origin.scheme}://{origin.netloc}":   # чужая страница не откроет чужой рабочий стол
        await ws.close(1008)
        return
    ip = ws.headers.get("x-forwarded-for", "")
    taken = await _take_ticket(ws.query_params.get("ticket", ""), ws.cookies.get("mfa_gate_portal", ""), ip)
    await ws.accept(subprotocol="guacamole")
    if taken is None:
        await ws.close(4000 + int(FORBIDDEN), FORBIDDEN)
        return
    app, user, given, sid = taken
    reason, started = "", datetime.now(UTC)
    try:
        reader, writer = await _connect(app, given)
    except (OSError, TimeoutError, ValueError) as exc:
        log.warning("guacd: %s", type(exc).__name__)
        reader, reason = None, UPSTREAM
    given.clear()
    if reader is not None:
        _open.add(sid)
        await ws.send_text(desk.encode("", str(uuid.uuid4())))

        async def down() -> None:
            text = codecs.getincrementaldecoder("utf-8")()
            while chunk := await reader.read(65536):
                if part := text.decode(chunk):
                    await ws.send_text(part)

        async def up() -> None:
            while True:
                message = await ws.receive_text()
                if message.startswith("0."):   # проверка связи самого туннеля, guacd её не знает
                    if len(message) < 100:
                        await ws.send_text(message)
                    continue
                writer.write(message.encode())
                await writer.drain()

        async def watch() -> None:
            while True:
                await asyncio.sleep(RECHECK_SECONDS)
                if not await _still(sid, app.resource_id, ip):
                    return

        tasks = {asyncio.create_task(f()): f.__name__ for f in (down, up, watch)}
        done, rest = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        reason = FORBIDDEN if any(tasks[t] == "watch" for t in done) else ""
        for t in rest:
            t.cancel()
        for t in done | rest:
            try:
                await t
            except (asyncio.CancelledError, WebSocketDisconnect, OSError, RuntimeError):
                pass
            except Exception:
                log.exception("сеанс прерван")
        writer.close()
        _open.discard(sid)
    async with sessionmaker()() as session:
        await session.execute(delete(AdminSession).where(AdminSession.id == sid))
        audit(session, "desk.closed", actor=user.login, target=app.resource.name, ip=ip, minutes=int((datetime.now(UTC) - started).total_seconds() // 60),
              **({"reason": "access_revoked"} if reason == FORBIDDEN else {"reason": "unreachable"} if reason else {}))
        await session.commit()
    try:
        await ws.close(4000 + int(reason) if reason else 1000, reason or None)
    except (RuntimeError, WebSocketDisconnect):   # браузер ушёл первым
        pass


async def _heartbeat() -> None:
    while True:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(*settings().guacd.split(":")), 3)
            writer.close()
            error = None
        except (OSError, TimeoutError) as exc:
            error = type(exc).__name__
        try:
            async with sessionmaker()() as session:
                stmt = insert(Heartbeat).values(service="desk", seen_at=datetime.now(UTC), info={"open": len(_open), "error": error})
                await session.execute(stmt.on_conflict_do_update(index_elements=["service"], set_={"seen_at": stmt.excluded.seen_at, "info": stmt.excluded.info}))
                await session.commit()
            with open("/tmp/desk.alive", "w") as fh:  # noqa: S108 — tmpfs контейнера
                fh.write("1")
        except Exception:
            log.exception("пульс не записан")
        await asyncio.sleep(10)


@asynccontextmanager
async def _lifespan(_app):
    task = asyncio.create_task(_heartbeat())
    yield
    task.cancel()


app = Starlette(routes=[WebSocketRoute("/desk/ws", tunnel)], lifespan=_lifespan)
