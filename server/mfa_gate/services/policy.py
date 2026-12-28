"""Выбор политики доступа. Правила по возрастанию priority, первое совпавшее применяется. Нет совпадений — MFA обязателен."""
from __future__ import annotations

import ipaddress
import os
import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo, available_timezones

from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Group, Policy, Setting

METHODS = ("push", "telegram", "max", "express", "totp", "sms", "webauthn")   # порядок — предпочтение, когда шлюз не умеет спросить сотрудника
# webauthn — только в браузере
# мессенджеры доступны, только когда администратор подключил бота; SMS слабее и стоит денег — только там, где отмечена в правиле;
# eXpress в новых правилах не включается по умолчанию: администратор отмечает его сам
DEFAULT_METHODS = [m for m in METHODS if m not in ("sms", "express")]


@dataclass
class Decision:
    action: str                          # mfa | allow | deny
    methods: list[str] = field(default_factory=lambda: list(DEFAULT_METHODS))
    on_unavailable: str = "deny"
    policy: Policy | None = None


def norm_name(name: str) -> str:
    """Имя или DN группы для сравнения: без регистра и пробелов вокруг запятых. Одно правило для политик, групп и каталога."""
    # shortcut: запятые внутри экранированных значений DN не учитываются; хватает для сравнения DN групп из настроек
    return ",".join(p.strip() for p in name.split(",")).lower()


def _norm(names: Iterable[str]) -> set[str]:
    return {norm_name(n) for n in names if n and n.strip()}


def norm_device(value: str) -> str:
    """Calling-Station-Id для сравнения: MAC без регистра и разделителей («AA-BB-…», «aabb.ccdd.…» — одно и то же), остальное — имя без регистра."""
    compact = re.sub(r"[:.\-\s]", "", value.strip()).lower()
    return compact if re.fullmatch(r"[0-9a-f]{12}", compact) else value.strip().lower()


DEVICE_MAX = 255
_BROWSERS = ((r"Edg\w*/", "Edge"), (r"OPR/", "Opera"), (r"Firefox/", "Firefox"), (r"Chrome/", "Chrome"), (r"Version/.*Safari/", "Safari"))
_SYSTEMS = ((r"Android", "Android"), (r"iPhone|iPad|iPod", "iOS"), (r"Windows NT", "Windows"), (r"Mac OS X", "macOS"), (r"CrOS", "ChromeOS"), (r"Linux", "Linux"))


def device_text(raw: str | None) -> str | None:
    """Устройство из чужой строки (Calling-Station-Id, User-Agent): без управляющих символов, не длиннее колонки."""
    text = "".join(ch for ch in (raw or "")[:1024] if ch.isprintable()).strip()
    return text[:DEVICE_MAX] or None


def browser_and_system(user_agent: str | None) -> str | None:
    """«Chrome · Windows» из User-Agent; неизвестное — сама строка после очистки, чтобы администратор видел, что пришло."""
    ua = device_text(user_agent)
    if ua is None:
        return None
    browser = next((name for pattern, name in _BROWSERS if re.search(pattern, ua)), None)
    system = next((name for pattern, name in _SYSTEMS if re.search(pattern, ua)), None)
    return " · ".join(part for part in (browser, system) if part) or ua


def effective_groups(local: Iterable[Group], directory_groups: Iterable[str], mapped: Iterable[Group]) -> set[str]:
    """Имена групп пользователя: локальные, группы каталога как есть (CN и DN) и группы MFA Gate, сопоставленные группе каталога."""
    directory = _norm(directory_groups)
    names = _norm(g.name for g in local) | directory
    names |= _norm(g.name for g in mapped if g.directory_group and norm_name(g.directory_group) in directory)
    return names


def parse_ip(text: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Адрес человека или None: в RADIUS вместо него (Calling-Station-Id) бывает MAC или номер телефона."""
    try:
        ip = ipaddress.ip_address((text or "").strip())
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def in_networks(ip: str, networks: str) -> bool:
    nets = [n.strip() for n in networks.split(",") if n.strip()]
    if not nets:
        return True
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in ipaddress.ip_network(n, strict=False) for n in nets)
    except ValueError:
        return False


def in_hours(policy: Policy, at: datetime) -> bool:
    """at — местное время организации. Начало входит, конец — нет; после полуночи ночной интервал относится к дню, в который начался."""
    day = at
    if policy.time_from and policy.time_to:
        now, start, end = at.time(), time.fromisoformat(policy.time_from), time.fromisoformat(policy.time_to)
        if start < end:
            if not start <= now < end:
                return False
        elif now < end:
            day = at - timedelta(days=1)
        elif now < start:
            return False
    return not policy.weekdays or day.isoweekday() in policy.weekdays


def requires_both(policy: Policy | None) -> bool:
    """Правило «код и подтверждение на телефоне»: вход проходит, только когда приняты оба. Действует лишь у правила с вторым фактором."""
    return bool(policy and policy.action == "mfa" and policy.require_both)


def _strictness(d: Decision) -> tuple:
    return ("allow", "mfa", "deny").index(d.action), requires_both(d.policy), d.on_unavailable == "deny", -len(d.methods)


def evaluate(policies: Iterable[Policy], resource_id: uuid.UUID | None, groups: set[str], ip: str | None, at: datetime,
             device: str | None = None) -> Decision:
    """Адрес или устройство неизвестны, а правило задано для сетей или устройств: подошло бы оно или нет — не узнать, поэтому действует более строгое из двух решений.
    Послабление (allow) так не получить никогда, запрет (deny) действует, второй фактор не пропадает. device — Calling-Station-Id, его присылает только RADIUS."""
    address, doubtful = parse_ip(ip), []
    device = (device or "").strip() or None
    decision = Decision("mfa")
    for policy in sorted((p for p in policies if p.enabled), key=lambda p: (p.priority, str(p.id))):
        if policy.resource_ids and (resource_id is None or str(resource_id) not in {str(r) for r in policy.resource_ids}):
            continue
        if policy.groups and not (_norm(policy.groups) & groups):
            continue
        if policy.exclude_groups and (_norm(policy.exclude_groups) & groups):
            continue
        if not in_hours(policy, at):
            continue
        if policy.networks and address and not any(address in ipaddress.ip_network(n) for n in policy.networks):
            continue
        if policy.devices and device and norm_device(device) not in {norm_device(d) for d in policy.devices}:
            continue
        methods = [m for m in (policy.methods or DEFAULT_METHODS) if m in METHODS] or list(DEFAULT_METHODS)
        found = Decision(policy.action, methods, policy.on_unavailable or "deny", policy)
        if (policy.networks and address is None) or (policy.devices and device is None):
            if policy.action != "allow":
                doubtful.append(found)
            continue
        decision = found
        break
    return max([decision, *doubtful], key=_strictness)


async def timezone(session: AsyncSession) -> ZoneInfo:
    """Часовой пояс организации: по нему считаются дни и часы в правилах и даты в журналах. Не задан — пояс сервера (TZ) или UTC."""
    row = await session.get(Setting, "organization", populate_existing=True)
    name = (row.value.get("timezone") if row else None) or os.environ.get("TZ")
    return ZoneInfo(name if name in available_timezones() else "UTC")
