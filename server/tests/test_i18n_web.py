"""Английский интерфейс кабинета: каждая русская строка кабинета имеет перевод (node-проверка)."""

import shutil
import subprocess
from pathlib import Path

import pytest

CHECK = Path(__file__).resolve().parent / "js" / "i18n_check.mjs"


@pytest.mark.skipif(shutil.which("node") is None, reason="нужен node для проверки перевода")
def test_portal_strings_are_translated():
    result = subprocess.run(["node", str(CHECK)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
