"""Счётчики попыток в PostgreSQL: общие для всех экземпляров и узлов."""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession


async def hit(session: AsyncSession, key: str, window: int) -> int:
    """Засчитывает попытку в текущем окне (секунды) и возвращает их число: одно атомарное INSERT … ON CONFLICT … RETURNING.
    Фиксирует вызывающий. Устаревшие окна удаляет worker."""
    return await session.scalar(text("""
        INSERT INTO rate_limits (key, window_start, hits)
        VALUES (:key, to_timestamp(floor(extract(epoch FROM now()) / :w) * :w), 1)
        ON CONFLICT (key) DO UPDATE SET
          hits = CASE WHEN rate_limits.window_start = EXCLUDED.window_start THEN rate_limits.hits + 1 ELSE 1 END,
          window_start = EXCLUDED.window_start
        RETURNING hits"""), {"key": key[:128], "w": window})


async def count(session: AsyncSession, key: str, window: int) -> int:
    """Попытки в текущем окне без засчитывания (то же окно, что у hit)."""
    return await session.scalar(text("""
        SELECT coalesce(max(hits), 0) FROM rate_limits
        WHERE key = :key AND window_start = to_timestamp(floor(extract(epoch FROM now()) / :w) * :w)"""),
        {"key": key[:128], "w": window}) or 0
