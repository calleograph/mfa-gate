"""Зависимости API: адрес клиента, сессия администратора, ключи интеграций, устройство, права."""
from __future__ import annotations

import base64
import ipaddress
import os
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import lru_cache

from fastapi import Depends, HTTPException, Request
from sqlalchemy import ColumnElement, case, cast, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import WEB_CONTROL_PORT, WEB_PORT, settings
from ..db import get_session
from ..models import AdminRole, AdminSession, ApiClient, Device, Group, User, UserGroup
from ..security.crypto import same_hash, sha256_hex
from ..services.policy import in_networks

SESSION_COOKIE = "mfa_gate_session"
PORTAL_COOKIE = "mfa_gate_portal"
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}

# Права: "<область>:read|write". Роли администраторов и scopes API-клиентов используют одни и те же строки.
AREAS = ("users", "groups", "devices", "resources", "policies", "radius", "ldap", "apiclients", "requests", "audit", "system", "admins", "auth")
ROLES: dict[str, set[str]] = {
    "superadmin": {"*"},
    "admin": {f"{a}:{m}" for a in AREAS if a != "admins" for m in ("read", "write")} | {"admins:read"},
    "operator": {"users:read", "users:write", "devices:read", "devices:write", "groups:read", "resources:read", "policies:read",
                 "requests:read", "audit:read", "system:read"},
    "auditor": {f"{a}:read" for a in AREAS},
}
ROLE_LABELS = {"superadmin": "Главный администратор", "admin": "Администратор", "operator": "Оператор", "auditor": "Аудитор"}


# Права, которые действуют и в роли, ограниченной группами: за каждым — маршруты с need(…, scoped=True), которые сами отбирают сотрудников
SCOPED = {"users:read", "users:write", "devices:read", "devices:write", "requests:read", "requests:write", "audit:read", "groups:read",
          "resources:read", "policies:read"}


async def custom_role(session: AsyncSession, code: str | None) -> AdminRole | None:
    """Своя роль записана у сотрудника как id без дефисов; удалённая роль не даёт никаких прав."""
    return None if not code or code in ROLES else await session.get(AdminRole, uuid.UUID(hex=code), populate_existing=True)


async def role_labels(session: AsyncSession) -> dict[str, str]:
    return ROLE_LABELS | {r.id.hex: r.name for r in (await session.scalars(select(AdminRole))).all()}


async def role_of(session: AsyncSession, user: User) -> tuple[str | None, set[str], tuple[uuid.UUID, ...] | None]:
    """Название роли, права и группы, которыми она ограничена (None — все сотрудники)."""
    role = await custom_role(session, user.admin_role)
    if role is None:
        return ROLE_LABELS.get(user.admin_role or ""), ROLES.get(user.admin_role or "", set()), None
    return role.name, set(role.permissions), tuple(uuid.UUID(g) for g in role.group_ids) or None


def in_scope(groups: tuple[uuid.UUID, ...]) -> ColumnElement[bool]:
    """Сотрудники этих групп: добавленные в MFA Gate и пришедшие из сопоставленной группы каталога (как policy.effective_groups)."""
    def norm(name):   # policy.norm_name на SQL
        return func.lower(func.regexp_replace(func.btrim(name), r"\s*,\s*", ",", "g"))
    empty = cast([], JSONB)
    names = func.jsonb_array_elements_text(case((func.jsonb_typeof(User.directory_groups) == "array", User.directory_groups), else_=empty)).column_valued("dn")
    mapped = select(norm(Group.directory_group)).where(Group.id.in_(groups), func.btrim(Group.directory_group) != "")
    return or_(User.id.in_(select(UserGroup.user_id).where(UserGroup.group_id.in_(groups))),
               select(1).where(norm(names).in_(mapped)).correlate(User).exists())


def allowed(perms: set[str], need: str) -> bool:
    return "*" in perms or need in perms


def default_gateway(route_table: str) -> str | None:
    """Шлюз по умолчанию из /proc/net/route (в контейнере это шлюз сети Docker, через который приходят опубликованные порты)."""
    for line in route_table.splitlines()[1:]:
        f = line.split()
        if len(f) > 2 and f[1] == "00000000" and f[2] != "00000000":
            return str(ipaddress.IPv4Address(int(f[2], 16).to_bytes(4, "little")))
    return None


@lru_cache
def _trusted() -> list:
    """auto — loopback и шлюз сети контейнера: reverse proxy на этом же хосте доверенный, узлы локальной сети — нет."""
    items = [n.strip() for n in settings().trusted_proxies.split(",") if n.strip()]
    if "auto" in items:
        items = [i for i in items if i != "auto"] + ["127.0.0.1/32", "::1/128"]
        try:   # шлюз доверенный только в контейнере; на «голом» сервере шлюз по умолчанию — роутер сети, ему доверять нельзя
            gw = default_gateway(open("/proc/net/route").read()) if os.path.exists("/.dockerenv") else None
            if gw:
                items.append(f"{gw}/32")
        except OSError:
            pass
    return [ipaddress.ip_network(n, strict=False) for n in items]


# адреса, приславшие заголовки прокси без доверия: почти всегда reverse proxy, которого нет в MFA_GATE_TRUSTED_PROXIES
# shortcut: память процесса, только для диагностики; при нескольких экземплярах api каждый видит прокси своих запросов
untrusted_proxies: set[str] = set()
PROXY_HEADERS = ("x-forwarded-for", "x-real-ip", "forwarded")


def _from_trusted(request: Request) -> bool:
    if (request.scope.get("server") or (None, None))[1] in (WEB_PORT, WEB_CONTROL_PORT):   # эти порты видит только контейнер web
        return True
    try:
        peer = ipaddress.ip_address(request.client.host if request.client else "")
    except ValueError:
        return False
    return any(peer in net for net in _trusted())


def client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "0.0.0.0"   # noqa: S104 — заглушка, если адрес клиента неизвестен
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded and _from_trusted(request):
        try:
            return str(ipaddress.ip_address(forwarded.split(",")[-1].strip()))   # последний адрес добавлен нашим прокси
        except ValueError:   # мусор вместо адреса — берём адрес соединения
            pass
    return peer


def network_ip(request: Request) -> str:
    """Адрес для проверки «из какой сети». За недоверенным прокси он неизвестен (пусто): адрес самого прокси обычно внутренний,
    и запрос из интернета прошёл бы как запрос из сети компании."""
    if any(h in request.headers for h in PROXY_HEADERS) and not _from_trusted(request):
        if request.client and len(untrusted_proxies) < 20:
            untrusted_proxies.add(request.client.host)
        return ""
    return client_ip(request)


def is_https(request: Request) -> bool:
    """Схема запроса с учётом reverse proxy: X-Forwarded-Proto принимается только от доверенных адресов."""
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return proto == "https" if proto and _from_trusted(request) else request.url.scheme == "https"


def cookie_secure(request: Request) -> bool:
    mode = str(settings().cookie_secure).lower()
    return is_https(request) if mode == "auto" else mode in ("1", "true", "yes")


class RateLimiter:
    """Окно фиксированной длины в PostgreSQL: одно атомарное INSERT … ON CONFLICT … RETURNING на попытку, общий счёт для всех
    экземпляров api. Устаревшие окна удаляет worker."""

    def __init__(self, name: str, limit: int, window: int, message: str = "Слишком много попыток, повторите через минуту"):
        self.name, self.limit, self.window, self.message = name, limit, window, message

    async def check(self, session: AsyncSession, key: str) -> None:
        hits = await session.scalar(text("""
            INSERT INTO rate_limits (key, window_start, hits)
            VALUES (:key, to_timestamp(floor(extract(epoch FROM now()) / :w) * :w), 1)
            ON CONFLICT (key) DO UPDATE SET
              hits = CASE WHEN rate_limits.window_start = EXCLUDED.window_start THEN rate_limits.hits + 1 ELSE 1 END,
              window_start = EXCLUDED.window_start
            RETURNING hits"""), {"key": f"{self.name}:{key}"[:128], "w": self.window})
        await session.commit()
        if hits > self.limit:
            raise HTTPException(429, {"code": "rate_limited", "message": self.message})


_person_limiter = RateLimiter("login", 20, 60)
_address_limiter = RateLimiter("login-ip", 300, 60)


async def check_login_rate(session: AsyncSession, ip: str, login: str) -> None:
    """20 попыток в минуту на человека; на адрес — с запасом: офис за одним NAT входит утром весь сразу. Подбор пароля к одной записи
    останавливает её блокировка, общий предел сдерживает перебор разных логинов."""
    await _address_limiter.check(session, ip)
    await _person_limiter.check(session, f"{ip}|{login.strip().lower()}")


# сброс забытого пароля идёт без пароля, поэтому пределы жёстче. Код: 5 попыток в сутки на человека — подбор шести цифр не имеет смысла.
# Телефон: 2 запроса за 10 минут — меньше push_limit, чтобы посторонний не отрезал сотруднику обычный вход своими запросами
_reset_address = RateLimiter("reset-ip", 30, 3600, "Слишком много попыток с вашего адреса. Повторите через час")
reset_code = RateLimiter("reset-code", 5, 86400, "Слишком много попыток. Повторите завтра или обратитесь к администратору")
reset_push = RateLimiter("reset-push", 2, 600, "Слишком много запросов. Повторите через 10 минут")


async def check_reset_rate(session: AsyncSession, limiter: RateLimiter, ip: str, short_login: str) -> None:
    await _reset_address.check(session, ip)
    await limiter.check(session, short_login)


# токен привязки 256 бит — лимит не от подбора, а от наплыва; в день внедрения телефоны офиса выходят через один NAT-адрес
enroll_limiter = RateLimiter("enroll", 30, 60)


@dataclass
class Principal:
    kind: str                     # admin | api
    name: str
    perms: set[str] = field(default_factory=set)
    user: User | None = None
    api_client: ApiClient | None = None
    ip: str = ""
    groups: tuple[uuid.UUID, ...] | None = None   # роль ограничена сотрудниками этих групп

    def only(self, user_id=None) -> list[ColumnElement[bool]]:
        """Условия запроса «только свои сотрудники»: по User или по столбцу с id сотрудника."""
        if self.groups is None:
            return []
        return [in_scope(self.groups) if user_id is None else user_id.in_(select(User.id).where(in_scope(self.groups)))]


async def _session_of(request: Request, session: AsyncSession, *kinds: str) -> tuple[AdminSession, User] | None:
    token = request.cookies.get(SESSION_COOKIE if "admin" in kinds else PORTAL_COOKIE)
    if not token:
        return None
    row = await session.get(AdminSession, sha256_hex(token))
    # вид проверяется явно: сессия портала не должна открывать панель, даже если её токен подставят в cookie панели
    if row is None or row.kind not in kinds or row.expires_at <= datetime.now(UTC):
        return None
    user = await session.get(User, row.user_id)
    if user is None or user.status != "active" or ("admin" in kinds and not user.admin_role):
        return None
    return row, user


async def admin_session(request: Request, session: AsyncSession = Depends(get_session)) -> tuple[AdminSession, User] | None:
    if not in_networks(network_ip(request), settings().admin_networks):
        return None
    return await _session_of(request, session, "admin")


async def portal_session(request: Request, session: AsyncSession, *kinds: str) -> tuple[AdminSession, User] | None:
    """Без kinds — только обычный сеанс кабинета: пока истёкший пароль не сменён, остальное закрыто."""
    return await _session_of(request, session, *(kinds or ("portal",)))


async def principal(request: Request, session: AsyncSession = Depends(get_session)) -> Principal:
    ip = client_ip(request)
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            key_id, secret = base64.b64decode(auth[6:]).decode().split(":", 1)
        except ValueError:
            raise HTTPException(401, {"code": "bad_credentials", "message": "Неверный формат ключа"}) from None
        client = await session.scalar(select(ApiClient).where(ApiClient.key_id == key_id))
        if client is None or not client.enabled or not same_hash(secret, client.secret_hash):
            raise HTTPException(401, {"code": "bad_credentials", "message": "Неверный ключ API"})
        if client.allowed_cidrs and not any(ipaddress.ip_address(ip) in ipaddress.ip_network(c, strict=False) for c in client.allowed_cidrs):
            raise HTTPException(403, {"code": "ip_not_allowed", "message": "Адрес не разрешён для этого ключа"})
        await session.execute(update(ApiClient).where(ApiClient.id == client.id).values(last_used_at=datetime.now(UTC)))
        await session.commit()
        return Principal("api", f"api:{client.name}", set(client.scopes or []), api_client=client, ip=ip)

    found = await admin_session(request, session)
    if found is None:
        raise HTTPException(401, {"code": "unauthenticated", "message": "Требуется вход"})
    row, user = found
    if not row.mfa_passed:
        raise HTTPException(401, {"code": "mfa_required", "message": "Требуется второй фактор"})
    if request.method in UNSAFE and request.headers.get("x-csrf-token") != row.csrf:
        raise HTTPException(403, {"code": "csrf", "message": "Нет CSRF-токена"})
    now = datetime.now(UTC)
    if row.expires_at - now < timedelta(minutes=settings().admin_session_minutes - 1):   # скользящий срок, без записи на каждый запрос
        row.expires_at = now + timedelta(minutes=settings().admin_session_minutes)
        await session.commit()
    _, perms, groups = await role_of(session, user)
    return Principal("admin", user.login, perms, user=user, ip=ip, groups=groups)


def need(permission: str, scoped: bool = False):
    """scoped — маршрут сам ограничивает выборку группами роли (Principal.only). Остальные для такой роли закрыты: забытая проверка
    означает отказ, а не доступ к чужим сотрудникам."""
    async def check(p: Principal = Depends(principal)) -> Principal:
        if not allowed(p.perms, permission):
            raise HTTPException(403, {"code": "forbidden", "message": f"Нет права {permission}"})
        if p.groups is not None and not scoped:
            raise HTTPException(403, {"code": "group_scope", "message": "Ваша роль ограничена группами сотрудников, этот раздел ей недоступен"})
        return p
    check.permission, check.scoped = permission, scoped
    return check


def asks_number(request: Request) -> bool:
    """Приложение само сообщает в каждом запросе, что умеет спросить число с экрана входа (docs/protocol/device-api.md)."""
    return request.headers.get("x-mfa-gate-number") == "1"


async def device_auth(request: Request, session: AsyncSession = Depends(get_session)) -> Device:
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Device "):
        raise HTTPException(401, {"code": "unauthenticated", "message": "Нет учётных данных устройства"})
    try:
        device_id, secret = auth[7:].split(":", 1)
        device = await session.get(Device, uuid.UUID(device_id))
    except ValueError:
        device = None
    if device is None or not same_hash(secret, device.secret_hash):
        raise HTTPException(401, {"code": "unauthenticated", "message": "Неизвестное устройство"})
    if device.status != "active":
        raise HTTPException(401, {"code": "device_revoked", "message": "Устройство отвязано"})
    owner = await session.get(User, device.user_id)
    if owner is None or owner.status != "active":
        raise HTTPException(401, {"code": "device_revoked", "message": "Учётная запись отключена"})
    now = datetime.now(UTC)
    if device.last_seen_at is None or now - device.last_seen_at > timedelta(minutes=1):
        device.last_seen_at = now
    if device.number_match != asks_number(request):   # приложение обновили — узнаём об этом без новой привязки
        device.number_match = not device.number_match
    # завершаем транзакцию: long-poll держит запрос до 30 с и не должен держать соединение из пула
    await session.commit()
    return device
