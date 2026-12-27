"""Второй узел и метрики без стенда: адрес базы, имена служб, причины отказа, текстовый формат."""
from __future__ import annotations

import base64
import os

import pytest

from mfa_gate import db
from mfa_gate.config import Settings, settings
from mfa_gate.security.secretbox import SecretBox
from mfa_gate.services import cluster, metrics


def test_database_url_forms(monkeypatch):
    for given, expected in (("postgresql+asyncpg://u:p@db/x", "postgresql://u:p@db/x"), ("postgresql+asyncpg://u:p@db/x?ssl=require", "postgresql://u:p@db/x?sslmode=require"),
                            ("postgresql://u:p%40@a:5432,b:5432/x?target_session_attrs=read-write&sslmode=verify-full", None)):
        monkeypatch.setattr(settings(), "database_url", given)
        assert db.dsn() == (expected or given)


def test_node_name(monkeypatch):
    assert cluster.beat_name("radius") == "radius"
    monkeypatch.setattr(settings(), "node", "b" * 20)
    assert len(cluster.beat_name("radius")) <= 32 and cluster.beat_name("worker") == "worker@" + "b" * 20
    for bad in ("Узел", "a@b", "x" * 21, "-a", "A"):
        with pytest.raises(ValueError):
            Settings(node=bad)


class FakeSession:
    """Ответы по порядку вопросов cluster.problems."""

    def __init__(self, *answers):
        self.answers = list(answers)

    async def scalar(self, _q):
        return self.answers.pop(0)


async def test_node_refuses_foreign_key_and_schema(monkeypatch):
    from datetime import UTC, datetime, timedelta
    ours, foreign = (SecretBox(base64.b64encode(os.urandom(32)).decode()) for _ in range(2))
    monkeypatch.setattr(cluster, "box", lambda: ours)
    good, bad, now = {"probe": ours.encrypt(cluster.PROBE, aad=cluster.AAD)}, {"probe": foreign.encrypt(cluster.PROBE, aad=cluster.AAD)}, datetime.now(UTC)
    assert await cluster.problems(FakeSession(True, "0016", good, now), "0016") == []
    assert "мастер-ключ не подходит" in (await cluster.problems(FakeSession(True, "0016", bad, now), "0016"))[0]
    assert "версии узлов расходятся" in (await cluster.problems(FakeSession(True, "0015", good, now), "0016"))[0]
    assert "нет отметки" in (await cluster.problems(FakeSession(True, "0016", None, now), "0016"))[0]
    assert "часы" in (await cluster.problems(FakeSession(True, "0016", good, now - timedelta(minutes=1)), "0016"))[0]
    assert "база пустая" in (await cluster.problems(FakeSession(False), "0016"))[0]


def test_metrics_text():
    text = metrics.Text()
    text.add("a", "Проверка", [({"x": 'к"\\\n'}, 1), ({}, 1767225600)])
    text.add("empty", "Нет значений", [])
    assert text.lines == ["# HELP mfa_gate_a Проверка", "# TYPE mfa_gate_a gauge", 'mfa_gate_a{x="к\\"\\\\\\n"} 1', "mfa_gate_a 1767225600"]


def test_metrics_only_on_own_port():
    from starlette.testclient import TestClient

    from mfa_gate.api.app import app
    with TestClient(app, base_url="http://testserver") as c:
        assert c.get("/metrics").status_code == 404


def test_monitoring_examples_use_real_metrics():
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parents[2] / "deploy" / "monitoring"
    known = {f"mfa_gate_{name}" for name in re.findall(r'text\.add\("(\w+)"', Path(metrics.__file__).read_text())}
    for file in ("alerts.yml", "grafana-dashboard.json"):
        used = set(re.findall(r"\bmfa_gate_\w+", (root / file).read_text()))
        assert used and used <= known, f"{file}: {used - known}"
