"""Второй узел: те же api, radius и worker на общей базе PostgreSQL. Схему базы обновляет только основной узел (MFA_GATE_NODE пуст)."""
from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime

import asyncpg
from sqlalchemy import delete, func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..db import connect
from ..models import Heartbeat, Setting
from ..security.crypto import box

log = logging.getLogger(__name__)
PROBE = "mfa-gate"
AAD = b"cluster"
SKEW = 5   # секунд: сроки кодов и запросов считаются по часам узла


def beat_name(service: str) -> str:
    """Ключ пульса: у второго узла свой, иначе живой узел скрывал бы остановку соседа."""
    return f"{service}@{settings().node}" if settings().node else service


async def beat(session: AsyncSession, service: str, info: dict) -> None:
    stmt = insert(Heartbeat).values(service=beat_name(service), seen_at=datetime.now(UTC), info=info | {"version": settings().version})
    await session.execute(stmt.on_conflict_do_update(index_elements=["service"], set_={"seen_at": stmt.excluded.seen_at, "info": stmt.excluded.info}))


async def primary_alive(session: AsyncSession) -> bool:
    """Работает ли worker основного узла (по часам базы)."""
    return bool(await session.scalar(select(Heartbeat.service).where(Heartbeat.service == "worker", Heartbeat.seen_at > func.now() - text("interval '60 seconds'"))))


async def stamp(session: AsyncSession) -> bool:
    """Контрольное значение, зашифрованное мастер-ключом этой базы. False — ключ на этом сервере другой; прежнее значение не меняется."""
    await session.execute(insert(Setting).values(key="cluster", value={"probe": box().encrypt(PROBE, aad=AAD)}).on_conflict_do_nothing(index_elements=["key"]))
    return await key_matches(session) is not False


async def key_matches(session: AsyncSession) -> bool | None:
    """None — проверить не с чем: основной узел ещё не обновляли."""
    value = await session.scalar(select(Setting.value).where(Setting.key == "cluster"))
    if not value:
        return None
    try:
        return box().decrypt(value["probe"], aad=AAD) == PROBE
    except Exception:  # noqa: BLE001 — любое расхождение ключа
        return False


async def clock_skew(session: AsyncSession) -> float:
    return abs(((await session.scalar(text("SELECT clock_timestamp()"))) - datetime.now(UTC)).total_seconds())


async def problems(session: AsyncSession, head: str | None) -> list[str]:
    """Почему второму узлу нельзя запускаться."""
    if not await session.scalar(text("SELECT to_regclass('alembic_version') IS NOT NULL")):
        return ["база пустая: сначала установите MFA Gate на основном узле с этой же базой"]
    out = []
    current = await session.scalar(text("SELECT version_num FROM alembic_version"))
    if current != head:
        out.append(f"версии узлов расходятся: схема базы {current}, а версия {settings().version} на этом узле рассчитана на {head}. "
                   "Поставьте на оба узла одну версию: сначала mfagatectl update на основном, затем здесь")
    match = await key_matches(session)
    if match is None and current == head:
        out.append("в базе нет отметки о мастер-ключе: выполните mfagatectl install на основном узле и повторите")
    if match is False:
        out.append("мастер-ключ не подходит к этой базе: скопируйте data/secrets/master.key с основного узла. С чужим ключом не работали бы коды, RADIUS и домен")
    if (skew := await clock_skew(session)) > SKEW:
        out.append(f"часы этого узла расходятся с сервером базы на {skew:.0f} с: включите синхронизацию времени (NTP)")
    return out


async def forget(session: AsyncSession, node: str) -> None:
    """Узел выведен из работы: «Проверка системы» больше его не ждёт."""
    await session.execute(delete(Heartbeat).where(Heartbeat.service.endswith(f"@{node}", autoescape=True)))


class Leader:
    """Работа, которую на всех узлах делает один процесс. Блокировка живёт, пока живо её соединение: узел пропал — её получит другой."""

    def __init__(self, name: str) -> None:
        self.name, self.conn = name, None

    async def held(self) -> bool:
        """Блокировка наша? Если свободна — занимает."""
        if self.conn is not None:
            try:
                await asyncio.wait_for(self.conn.execute("SELECT 1"), 5)
                return True
            except (OSError, TimeoutError, asyncpg.PostgresError, asyncpg.InterfaceError):
                await self.release()
        conn = await asyncio.wait_for(connect(), 10)
        try:
            if await conn.fetchval("SELECT pg_try_advisory_lock(hashtextextended($1, 0))", f"mfa-gate:{self.name}"):
                self.conn, conn = conn, None
                return True
            return False
        finally:
            if conn is not None:
                conn.terminate()

    async def release(self) -> None:
        if self.conn is not None:
            self.conn.terminate()
            self.conn = None
