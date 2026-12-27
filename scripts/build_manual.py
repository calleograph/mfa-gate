#!/usr/bin/env python3
"""Единое руководство из вики: один Markdown-файл, порядок и части — как в wiki/_Sidebar.md.

Ссылки между страницами становятся ссылками внутри файла, картинки остаются рядом (wiki/images).
Использование: scripts/build_manual.py <куда> [адрес картинок]   — без адреса картинки берутся из wiki/images этого каталога.
Выход 1, если какая-то ссылка ведёт в никуда.
               scripts/build_manual.py --self-test
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WIKI = ROOT / "wiki"
SKIP = {"Home.md", "Журнал-изменений.md", "Сопровождение-вики.md", "Участие-в-разработке.md"}   # служебное: в книге не нужно
FENCE = re.compile(r"^(```|~~~)")


def parts(sidebar: str) -> list[tuple[str, list[str]]]:
    """Части книги и страницы в них. Страница, упомянутая дважды, остаётся в последней своей части: первые списки — маршруты по ролям."""
    out: list[tuple[str, list[str]]] = [("Начало", [])]
    for line in sidebar.splitlines():
        if m := re.search(r"<summary><b>(.+?)</b>|^\*\*([^\[\]*]+)\*\*$", line):
            out.append((m[1] or m[2], []))
        for page in re.findall(r"\]\(([^)#]+\.md)\)", line):
            if page not in SKIP:
                for _, pages in out:
                    if page in pages:
                        pages.remove(page)
                out[-1][1].append(page)
    return [(title, pages) for title, pages in out if pages]


def slug(text: str) -> str:
    """Якорь заголовка по правилам GitHub."""
    text = re.sub(r"[*`]|\[([^\]]*)\]\([^)]*\)", r"\1", text).strip().lower()
    return re.sub(r"[^\w\- ]", "", text).replace(" ", "-")


def page_id(page: str) -> str:
    return "p-" + slug(page.removesuffix(".md"))


def convert(page: str, text: str, pages: set[str], images: str) -> str:
    """Страница как глава: заголовки на уровень-два ниже, у каждого — свой якорь, ссылки ведут внутрь книги."""
    def link(m: re.Match) -> str:
        target, anchor = m[1] or page, (m[2] or "")[1:]
        if target not in pages:
            return "](https://github.com/calleograph/mfa-gate/wiki/" + target.removesuffix(".md") + (m[2] or "") + ")"
        return f"](#{page_id(target)}{'--' + anchor if anchor else ''})"

    out, code = [], False
    for line in text.splitlines():
        if FENCE.match(line.strip()):
            code = not code
        elif not code:
            line = re.sub(r"\]\(images/", f"]({images}/", line)
            line = re.sub(r"\]\((?!https?:|mailto:)([^)\s#/]+\.md)?(#[^)\s]*)?\)", lambda m: link(m) if m[1] or m[2] else m[0], line)
            if m := re.match(r"(#{1,5}) (.+)", line):
                first = len(m[1]) == 1
                anchor = page_id(page) + ("" if first else "--" + slug(m[2]))
                line = f'<a id="{anchor}"></a>\n\n#{"#" * len(m[1])} {m[2]}'
        out.append(line)
    return "\n".join(out).strip() + "\n"


def title_of(text: str) -> str:
    return re.search(r"^# (.+)$", text, re.M)[1]


def build(target: Path, images: str | None = None) -> list[str]:
    book = parts((WIKI / "_Sidebar.md").read_text(encoding="utf-8"))
    pages = {p for _, items in book for p in items}
    texts = {p: (WIKI / p).read_text(encoding="utf-8") for p in pages}
    images = images or os.path.relpath(WIKI / "images", target.parent)
    version = (ROOT / "VERSION").read_text().strip()
    toc = [f"# MFA Gate {version}. Полное руководство", "", "Все инструкции в одном файле: установка, настройка, подключение систем, работа сотрудника, обслуживание и решение проблем. "
           "Собирается из [вики](https://github.com/calleograph/mfa-gate/wiki) командой `scripts/build_manual.py`, поэтому правьте вики, а не этот файл.", "", "## Содержание", ""]
    body = []
    for n, (title, items) in enumerate(book, 1):
        toc.append(f"\n**[Часть {n}. {title}](#part-{n})**\n")
        body.append(f'\n---\n\n<a id="part-{n}"></a>\n\n# Часть {n}. {title}\n')
        for k, page in enumerate(items, 1):
            toc.append(f"- [{n}.{k}. {title_of(texts[page])}](#{page_id(page)})")
            body.append(convert(page, texts[page], pages, images))
    text = "\n".join(toc) + "\n" + "\n".join(body)
    target.write_text(text, encoding="utf-8")
    known = set(re.findall(r'<a id="([^"]+)"', text))
    print(f"страниц {len(pages)}, слов {len(text.split())}")
    return sorted(set(re.findall(r"\]\(#([^)]+)\)", text)) - known)


def self_test() -> None:
    side = "**Старт**\n- [А](А.md)\n<details><summary><b>Дела</b></summary>\n\n- [Б](Б-в.md)\n- [А](А.md)\n"
    assert parts(side) == [("Дела", ["Б-в.md", "А.md"])]
    text = convert("А.md", "# Имя\n[Б](Б-в.md#что-это) [я](#да) [вне](https://example.org/x.md) ![к](images/a.png)\n```\n# не заголовок\n```\n## Да\n", {"А.md", "Б-в.md"}, "../wiki/images")
    for expect in ("](#p-б-в--что-это)", "](#p-а--да)", "(https://example.org/x.md)", "(../wiki/images/a.png)", "\n# не заголовок", '<a id="p-а--да"></a>\n\n### Да', "## Имя"):
        assert expect in text, (expect, text)
    print("самопроверка пройдена")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
    elif lost := build(Path(sys.argv[1]).resolve(), *sys.argv[2:3]):
        sys.exit("ссылки на несуществующие места:\n  " + "\n  ".join(lost))
