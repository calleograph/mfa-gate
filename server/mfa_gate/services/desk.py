"""Рабочие столы и терминалы в браузере (docs/adr/0024): Windows по RDP и Linux по SSH через guacd.

Протоколы разбирает guacd (контейнер без сети базы), здесь — параметры подключения и язык guacd: `длина.значение,…;`.
"""
from __future__ import annotations

import re

from ..config import settings
from ..models import SsoApp
from ..security.crypto import box

PROTOCOLS = {"rdp": 3389, "ssh": 22}
TICKET_SECONDS = 30
VERSION = "VERSION_1_5_0"
HOST_RE = re.compile(r"[A-Za-z0-9]([\w.\-:]{0,251}[A-Za-z0-9])?", re.ASCII)


def enabled() -> bool:
    return bool(settings().desktops and settings().web_url)


def aad(app: SsoApp) -> bytes:
    return b"desk:" + str(app.resource_id).encode()


def encode(*values: str) -> str:
    return ",".join(f"{len(v)}.{v}" for v in values) + ";"


def decode(text: str) -> tuple[list[str], str] | None:
    """Первая полная инструкция и остаток; None — пришла не вся."""
    values, at = [], 0
    while True:
        dot = text.find(".", at)
        if dot < 0:
            if len(text) - at > 9:
                raise ValueError("не протокол guacd")
            return None
        size = int(text[at:dot])
        end = dot + 1 + size
        if end >= len(text):
            return None
        values.append(text[dot + 1:end])
        if text[end] == ";":
            return values, text[end + 1:]
        if text[end] != ",":
            raise ValueError("не протокол guacd")
        at = end + 1


def params(app: SsoApp, login: str, password: str, screen: tuple[int, int, int]) -> dict[str, str]:
    """Параметры подключения. Всё, что решает администратор, берётся из ресурса; от сотрудника — только имя, пароль и размер окна."""
    g = app.gateway
    key = ""
    if g["login_mode"] == "saved":
        secret = box().decrypt(g["secret_enc"], aad=aad(app)) if g.get("secret_enc") else ""
        login, (password, key) = g.get("username", ""), ("", secret) if "PRIVATE KEY" in secret else (secret, "")
    out = {"hostname": g["host"], "port": str(g["port"]), "username": login, "password": password, "disable-copy": "" if g.get("copy_out") else "true",
           "disable-paste": "" if g.get("paste_in") else "true"}
    if app.protocol == "ssh":
        return out | {"private-key": key, "host-key": g.get("host_key", ""), "font-size": "12", "color-scheme": "gray-black", "scrollback": "2000",
                      "server-alive-interval": "3"}   # заодно предел, за который guacd замечает выход из оболочки
    domain, _, name = login.rpartition("\\")   # ДОМЕН\логин; логин@домен Windows понимает сама
    return out | {"username": name, "domain": domain or ("" if "@" in name else g.get("domain", "")), "security": "any",
                  "ignore-cert": "" if g.get("fingerprint") else "true", "cert-fingerprints": g.get("fingerprint", ""),
                  "resize-method": "display-update", "enable-font-smoothing": "true", "server-layout": g.get("layout", "en-us-qwerty"),
                  "disable-audio": "" if g.get("sound") else "true", "width": str(screen[0]), "height": str(screen[1]), "dpi": str(screen[2])}
