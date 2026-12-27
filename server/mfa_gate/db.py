from __future__ import annotations

import re
import socket
from collections.abc import AsyncIterator
from functools import lru_cache

import asyncpg
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from .config import settings

# сервер базы за минуту забывает пропавший узел: иначе его блокировки держались бы два часа
KEEPALIVE = {"tcp_keepalives_idle": "30", "tcp_keepalives_interval": "10", "tcp_keepalives_count": "3"}


def dsn() -> str:
    """Адрес базы в виде libpq: несколько серверов через запятую, target_session_attrs, sslmode и sslrootcert понимает сам asyncpg."""
    return re.sub(r"([?&])ssl=", r"\1sslmode=", settings().database_url.replace("postgresql+asyncpg://", "postgresql://"))


async def connect() -> asyncpg.Connection:
    """Соединение с базой: одинаковое для запросов, LISTEN и блокировок."""
    conn = await asyncpg.connect(dsn(), timeout=10, server_settings=KEEPALIVE)
    sock = conn._transport.get_extra_info("socket")
    if sock is not None and sock.family != socket.AF_UNIX and hasattr(socket, "TCP_USER_TIMEOUT"):
        # сервер базы исчез из сети: без этого запрос висел бы около 15 минут, а с ним и вход
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, 15000)
    return conn


@lru_cache
def engine() -> AsyncEngine:
    return create_async_engine("postgresql+asyncpg://", async_creator=connect, pool_pre_ping=True, pool_size=10, max_overflow=10)


@lru_cache
def sessionmaker() -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine(), expire_on_commit=False)


async def get_session() -> AsyncIterator[AsyncSession]:
    async with sessionmaker()() as session:
        yield session
