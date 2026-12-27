"""Вид кабинета и страниц входа: название, логотип, цвет и «к кому обратиться». Ничего не задано — всё выглядит как обычно."""
from __future__ import annotations

import base64
import hashlib
import re
import struct
from xml.etree import ElementTree

from pydantic import BaseModel, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Setting
from .notify import check_email

LOGO_LIMIT = 200_000
LOGO_SIDE = 2000
# логотип — чужой файл: даже открытый отдельной вкладкой, он не выполнит скрипт и ничего не загрузит
LOGO_CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; sandbox"


class Branding(BaseModel):
    name: str = Field("", max_length=60, description="Вместо «MFA Gate» в кабинете и на страницах входа")
    color: str = Field("", pattern=r"^(#[0-9a-fA-F]{6})?$", description="Основной цвет: #0a7d5a; пусто — обычный синий")
    contact: str = Field("", max_length=200, description="К кому обратиться: «Служба поддержки, с 9 до 18»")
    phone: str = Field("", max_length=40, pattern=r"^[0-9+()\-., доб]*$")
    email: str = Field("", max_length=255)
    url: str = Field("", max_length=500, pattern=r"^(https?://[^\s\"'<>]+)?$", description="Страница поддержки")

    @field_validator("name", "color", "contact", "phone", "email", "url", mode="before")
    @classmethod
    def _strip(cls, v):
        return v.strip() if isinstance(v, str) else v

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        return check_email(v) if v else v


async def load(session: AsyncSession) -> Branding:
    row = await session.get(Setting, "branding")
    return Branding(**row.value) if row else Branding()


async def load_logo(session: AsyncSession) -> dict | None:
    row = await session.get(Setting, "branding_logo")
    return row.value if row else None


async def public(session: AsyncSession) -> dict:
    """То, что видно до входа. Адрес логотипа меняется вместе с файлом: браузер может хранить его сколько угодно."""
    logo = await load_logo(session)
    return (await load(session)).model_dump(exclude={"color"}) | {"logo": f"/api/v1/portal/logo?v={logo['hash']}" if logo else None}


# ------------------------------------------------------------------------------------------------- логотип
def check_logo(raw: bytes) -> str:
    """Тип файла по содержимому. ValueError — не подходит."""
    if len(raw) > LOGO_LIMIT:
        raise ValueError(f"файл больше {LOGO_LIMIT // 1000} КБ")
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        width, height = struct.unpack(">II", raw[16:24]) if raw[12:16] == b"IHDR" and len(raw) > 45 else (0, 0)
        if not (0 < width <= LOGO_SIDE and 0 < height <= LOGO_SIDE):
            raise ValueError(f"PNG повреждён или больше {LOGO_SIDE}×{LOGO_SIDE} точек")
        return "image/png"
    try:
        text = raw.decode("utf-8-sig")
        if re.search(r"<!DOCTYPE|<!ENTITY", text, re.IGNORECASE):   # до разбора: сущности раздуваются в гигабайты
            raise ValueError("в SVG не должно быть DOCTYPE и ENTITY: сохраните файл как «простой SVG»")
        root = ElementTree.fromstring(text)   # noqa: S314 — сущности отсеяны выше
    except (UnicodeDecodeError, ElementTree.ParseError):
        raise ValueError("нужен файл PNG или SVG") from None
    if root.tag != "{http://www.w3.org/2000/svg}svg":
        raise ValueError("нужен файл PNG или SVG")
    for el in root.iter():
        name = str(el.tag).rpartition("}")[2].lower()
        if name in ("script", "foreignobject", "iframe", "handler"):
            raise ValueError(f"в SVG есть <{name}>: логотип не должен ничего выполнять. Сохраните файл как «простой SVG»")
        for key, value in el.attrib.items():
            key = key.rpartition("}")[2].lower()
            if key.startswith("on") or key == "href" and not value.strip().startswith(("#", "data:image/png", "data:image/jpeg")):
                raise ValueError("в SVG есть скрипт или внешняя ссылка. Сохраните файл как «простой SVG»")
    return "image/svg+xml"


def logo_value(raw: bytes) -> dict:
    return {"type": check_logo(raw), "data": base64.b64encode(raw).decode(), "hash": hashlib.sha256(raw).hexdigest()[:16]}


# ---------------------------------------------------------------------------------------------------- цвет
RGB = tuple[int, int, int]
SURFACE = {"light": (0xff, 0xff, 0xff), "dark": (0x16, 0x1c, 0x27)}   # --surface в app.css
BLACK, WHITE = (0, 0, 0), (255, 255, 255)


def _luminance(c: RGB) -> float:
    r, g, b = ((v / 255 / 12.92) if v / 255 <= .04045 else ((v / 255 + .055) / 1.055) ** 2.4 for v in c)
    return .2126 * r + .7152 * g + .0722 * b


def contrast(a: RGB, b: RGB) -> float:
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + .05) / (lo + .05)


def _mix(a: RGB, b: RGB, part: float) -> RGB:
    return tuple(round(x + (y - x) * part) for x, y in zip(a, b, strict=True))


def _readable(c: RGB, on: RGB, ratio: float, towards: RGB) -> RGB:
    """Самый близкий к c оттенок, который виден на on (WCAG 2.2)."""
    return next(m for step in range(101) if contrast(m := _mix(c, towards, step / 100), on) >= ratio)


def palette(color: str, theme: str) -> dict[str, str]:
    base: RGB = tuple(bytes.fromhex(color[1:]))
    surface, towards = SURFACE[theme], BLACK if theme == "light" else WHITE
    accent = _readable(base, surface, 3, towards)               # кнопка заметна на фоне
    on = WHITE if contrast(WHITE, accent) >= 4.5 else BLACK     # хотя бы один из двух всегда даёт 4,5:1
    hover = _mix(accent, BLACK if on == WHITE else WHITE, .14)
    soft = _mix(accent, surface, .86)
    ink = _readable(accent, soft, 4.5, towards)
    colors = {"accent": accent, "accent-hover": hover, "on-accent": on, "accent-soft": soft, "accent-ink": ink, "focus": accent}
    text = {k: "#" + bytes(v).hex() for k, v in colors.items()}
    return text | {"grad": text["accent"], "grad-hover": text["accent-hover"]}


def css(color: str) -> str:
    if not color:
        return ""
    light, dark = ("".join(f"--{k}:{v};" for k, v in palette(color, t).items()) for t in ("light", "dark"))
    return (f":root{{{light}}}\n@media (prefers-color-scheme:dark){{:root:not([data-theme=\"light\"]){{{dark}}}}}\n"
            f":root[data-theme=\"dark\"]{{{dark}}}\n")


def adjusted(color: str) -> list[str]:
    """В каких темах выбранный цвет пришлось сдвинуть, чтобы кнопки были видны."""
    return [t for t in SURFACE if color and palette(color, t)["accent"] != color.lower()]
