"""Сценарий аутентификации, общий для RADIUS и REST API.

Порядок: блокировка → первый фактор → политика → второй фактор. Любая невозможность проверить фактор — отказ, если политика явно
не разрешает иное (on_unavailable=allow; такой обход журналируется как warning).
"""
from __future__ import annotations

import asyncio
import base64
import hmac
import logging
import re
import secrets
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..models import AuthRequest, Device, Group, LdapDirectory, MessengerLink, OneTimeToken, Policy, PushOutbox, Resource, SecurityKey, Setting, TotpFactor, User
from ..security import totp
from ..security.crypto import b64url, box, decision_message, verify_decision, verify_password
from . import events, sms
from .audit import audit
from .policy import DEFAULT_METHODS, METHODS, Decision, effective_groups, evaluate, in_networks, norm_name, parse_ip, requires_both, timezone

log = logging.getLogger(__name__)

# причины отказа — стабильные коды для журналов, API и экрана «Проблемы входа»
REASONS = {
    "local_password": "Неверный логин или пароль (локальная учётная запись).",
    "ldap_password": "Каталог не принял пароль.",
    "unknown_user": "Пользователь не найден ни локально, ни в каталогах.",
    "user_disabled": "Учётная запись отключена.",
    "locked": "Временная блокировка после ошибок входа.",
    "directory_unavailable": "Каталог LDAP/AD недоступен — вход запрещён.",
    "directory_denied": "Каталог отклонил вход (учётная запись заблокирована, пароль истёк или нет нужной группы).",
    "password_expired": "Срок действия доменного пароля истёк или его нужно сменить при первом входе.",
    "policy_deny": "Вход сюда не разрешён, обратитесь к администратору.",
    "no_factor": "Телефон для подтверждения входа не подключён: сделайте это на странице MFA Gate.",
    "invalid_otp": "Неверный или уже использованный одноразовый код.",
    "both_required": "Для входа нужны и код из приложения, и подтверждение на телефоне: введите пароль, запятую и код, телефон должен быть подключён.",
    "push_denied": "Пользователь отклонил запрос.",
    "number_mismatch": "На телефоне трижды ввели не то число, запрос закрыт.",
    "push_expired": "Вход не подтвердили вовремя.",
    "code_required": "Нужен код: введите пароль, запятую и код из приложения — всё в поле пароля.",
    "radius_rejected": "Вход отклонил RADIUS-сервер, который проверяет пароль.",
    "radius_unavailable": "RADIUS-сервер, который проверяет пароль, не ответил.",
    "radius_identity": "Имя внутри запроса EAP не совпало с именем входящего.",
    "push_limited": "Слишком много неподтверждённых запросов на телефон. Повторите через 10 минут.",
    "messenger_failed": "Мессенджер не доставил запрос: бот заблокирован или отключён. Выберите другой способ.",
    "resource_disabled": "Ресурс отключён.",
    # вход разрешён, но без нового подтверждения сотрудником
    "remembered": "Второй фактор не спрашивали: недавно подтверждён с этого же адреса.",
    "admin_skip": "Вход без второго фактора пропустил администратор.",
}


# причины до второго фактора наружу (Reply-Message, экран входа) не различаются: иначе по ответу можно перечислять логины
PRIMARY_REASONS = {"local_password", "ldap_password", "unknown_user", "user_disabled", "locked", "directory_denied", "password_expired", "radius_rejected"}
GENERIC_PRIMARY = "Неверный логин или пароль, либо учётная запись временно заблокирована."


def public_message(reason: str | None) -> str:
    return GENERIC_PRIMARY if reason in PRIMARY_REASONS else REASONS.get(reason or "", "")


@dataclass
class Outcome:
    status: str                       # accept | reject | pending | challenge | choice | setup
    reason: str | None = None
    request_id: uuid.UUID | None = None
    message: str = ""
    methods: tuple[str, ...] = ()   # для status="choice": из чего выбирает сотрудник; ("sms",) — ждём код из SMS
    number: int | None = None       # для status="pending": это число нужно показать на экране входа


PASSWORD_OTP_RE = re.compile(r"(.+),(\d{6})", re.DOTALL)


def split_password(password: str) -> tuple[str, str | None]:
    """Пароль и код, пришедшие одним полем: «пароль,123456» или SCRV1:<base64 пароль>:<base64 код> — так отвечают клиенты OpenVPN,
    у которых в профиле включён static-challenge (отдельное поле для кода). Пустой код — подтверждение на телефоне."""
    if password.startswith("SCRV1:") and password.count(":") == 2:
        try:
            secret, code = (base64.b64decode(part, validate=True).decode() for part in password.split(":")[1:])
        except ValueError:   # не base64 или не UTF-8 — это обычный пароль
            return password, None
        return secret, code.strip() or None
    combined = PASSWORD_OTP_RE.fullmatch(password)
    return (combined.group(1), combined.group(2)) if combined else (password, None)


def _now() -> datetime:
    return datetime.now(UTC)


async def _record_failure(session: AsyncSession, user: User) -> None:
    """Счётчик ошибок одним UPDATE; после истечения блокировки счёт начинается заново."""
    cfg = settings()
    failed = await session.scalar(text("""
        UPDATE users SET
          failed_attempts = CASE WHEN locked_until IS NOT NULL AND locked_until <= now() THEN 1 ELSE failed_attempts + 1 END,
          locked_until = CASE
            WHEN (CASE WHEN locked_until IS NOT NULL AND locked_until <= now() THEN 1 ELSE failed_attempts + 1 END) >= :threshold
            THEN now() + make_interval(mins => :minutes) ELSE
              CASE WHEN locked_until IS NOT NULL AND locked_until <= now() THEN NULL ELSE locked_until END END
        WHERE id = :id RETURNING failed_attempts"""), {"id": user.id, "threshold": cfg.lockout_threshold, "minutes": cfg.lockout_minutes})
    if failed is not None and failed >= cfg.lockout_threshold:
        audit(session, "user.locked", target=user.login, severity="warning", attempts=failed, minutes=cfg.lockout_minutes)


async def lock_user(session: AsyncSession, user: User) -> str | None:
    """Свежие статус и блокировка под блокировкой строки до конца транзакции: параллельные попытки одного пользователя идут по очереди,
    иначе десятки одновременных кодов или push проходят проверку раньше, чем записан счётчик. Возвращает причину отказа или None."""
    await session.refresh(user, ["status", "failed_attempts", "locked_until"], with_for_update={"key_share": True})
    if user.locked_until and user.locked_until > _now():
        return "locked"
    return None if user.status == "active" else "user_disabled"


async def _provision(session: AsyncSession, directory: LdapDirectory, found) -> User | None:
    """Пользователь каталога: связь по external_id (переименование в AD не создаёт дубль), затем по логину."""
    user = None
    if found.external_id:
        user = await session.scalar(select(User).where(User.directory_id == directory.id, User.external_id == found.external_id))
    if user is None:
        user = await session.scalar(select(User).where(User.login == found.login.lower()))
        # запись с тем же логином принимается, только если это тот же человек из того же каталога: иначе доменная учётная запись
        # «унаследовала» бы роль, телефон и TOTP локального пользователя или уволенного сотрудника с тем же логином
        if user is not None and not (user.source == "ldap" and user.directory_id in (None, directory.id)
                                     and user.external_id in (None, found.external_id)):
            audit(session, "auth.identity_conflict", actor=found.login.lower(), target=directory.name, result="fail", severity="critical",
                  existing_source=user.source)
            return None
    login = found.login.lower()
    if user is None:
        user = User(login=login, source="ldap", groups=[])
        session.add(user)
        audit(session, "user.created", target=login, source="ldap", directory=directory.name)
    elif user.login != login:   # переименован в каталоге; занятое имя не отбираем — вход продолжает работать по прежней записи
        taken = await session.scalar(select(User.id).where(User.login == login))
        audit(session, "user.renamed", actor=user.login, target=login, result="fail" if taken else "ok", severity="warning", directory=directory.name)
        if not taken:
            user.login = login
    user.source, user.directory_id, user.external_id = "ldap", directory.id, found.external_id
    user.display_name = found.display_name or user.display_name
    user.email, user.phone = found.email or user.email, found.phone or user.phone
    user.directory_groups = list(found.groups)
    save_directory_radius(session, user, found, directory.name)
    if found.password_changed_at and (user.remember_from is None or found.password_changed_at > user.remember_from):
        user.remember_from = found.password_changed_at
    await session.flush()
    return user


def save_directory_radius(session: AsyncSession, user: User, found, directory_name: str) -> None:
    """Значения каталога у сотрудника перезаписываются при каждом чтении: пропавшее в каталоге исчезает. Неверное — в журнал."""
    user.directory_radius_attributes = list(found.radius)
    for problem in found.radius_skipped:
        audit(session, "user.radius_skipped", target=user.login, source="ldap", directory=directory_name, result="fail", severity="warning",
              reason=problem)


async def find_user(session: AsyncSession, login: str) -> User | None:
    """DOMAIN\\user и UPN — та же доменная запись: блокировка и счётчик ошибок общие."""
    from . import ldap as ldap_service   # noqa: PLC0415

    login = login.strip().lower()
    try:
        short = ldap_service.parse_login(login)[0].lower()
    except ldap_service.LdapError:   # «ivan@», «a\\b\\c»: такого логина не бывает — обычный отказ, а не сбой сервера
        return None
    user = await session.scalar(select(User).where(User.login == login))
    if user is None and short != login:
        user = await session.scalar(select(User).where(User.login == short, User.source == "ldap"))
    return user


async def primary(session: AsyncSession, login: str, password: str, only: LdapDirectory | None = None) -> tuple[User | None, str | None]:
    """Первый фактор. Возвращает (пользователь, None) или (пользователь|None, код причины). only — пароль проверяет только этот каталог."""
    from . import ldap as ldap_service   # noqa: PLC0415 — модуль тянет ldap3, нужен только здесь

    login = login.strip().lower()
    user = await find_user(session, login)
    if only is not None and user is not None and (user.source == "local" or user.directory_id not in (None, only.id)):
        user = None   # запись с тем же логином из другого источника — другой человек
    if user is not None and user.locked_until and user.locked_until > _now():
        return user, "locked"
    if user is not None and user.source == "local" and user.login == login:
        if not await asyncio.to_thread(verify_password, password, user.password_hash):
            await _record_failure(session, user)
            return user, "local_password"
        return user, await lock_user(session, user)

    directories = [only] if only is not None else (
        await session.scalars(select(LdapDirectory).where(LdapDirectory.enabled).order_by(LdapDirectory.priority))).all()
    if user is not None and user.directory_id:
        directories.sort(key=lambda d: d.id != user.directory_id)   # сначала каталог, из которого пользователь пришёл
    if not directories:
        await asyncio.to_thread(verify_password, password, None)   # время ответа как у существующей учётной записи
        return user, "unknown_user"
    await session.commit()   # каталог может отвечать секундами: соединение с БД на это время возвращается в пул
    unavailable = False
    for directory in directories:
        try:
            found = await ldap_service.authenticate(directory, login, password)
        except ldap_service.LdapError as exc:
            if exc.code == "not_found":
                continue
            if exc.code in ("unavailable", "tls_error", "config_error"):
                unavailable = True
                log.warning("каталог %s недоступен: %s", directory.name, exc.code)
                continue
            if exc.code in ldap_service.EXPIRED:   # пароль верный, но без смены домен не пускает: кабинет предложит сменить его
                expired = await _provision(session, directory, exc.user) if exc.user else None
                return (user, "directory_denied") if expired is None else (expired, await lock_user(session, expired) or "password_expired")
            if exc.code != "invalid_credentials":   # отключена, истекла, нет группы — не подбор пароля: в счётчик не идёт
                return user, "directory_denied"
            if user is None and exc.external_id:   # вход под UPN или новым именем: счётчик ошибок — той же записи
                user = await session.scalar(select(User).where(User.directory_id == directory.id, User.external_id == exc.external_id))
            if user is not None:
                await _record_failure(session, user)
            return user, "ldap_password"
        provisioned = await _provision(session, directory, found)
        if provisioned is None:
            return user, "directory_denied"
        return provisioned, await lock_user(session, provisioned)
    return user, "directory_unavailable" if unavailable else "unknown_user"


async def trusted_identity(session: AsyncSession, login: str) -> tuple[User | None, str | None]:
    """Пароль уже проверил шлюз или приложение: запись и группы доменного пользователя берутся свежими из каталога сервисной
    учётной записью — новый сотрудник заводится сам, а исключённый из группы или отключённый в каталоге не проходит по старым данным.
    Каталог недоступен — отказ, как при входе с паролем; каталог без сервисной записи (поиск без пароля невозможен) — по сохранённой записи."""
    from . import ldap as ldap_service   # noqa: PLC0415

    user = await find_user(session, login)
    if user is not None and user.source == "local":
        return user, None
    directories = (await session.scalars(select(LdapDirectory).where(LdapDirectory.enabled).order_by(LdapDirectory.priority))).all()
    if user is not None and user.directory_id:
        directories.sort(key=lambda d: d.id != user.directory_id)
    await session.commit()   # как в primary: не держать соединение с БД, пока отвечает каталог
    reachable, gone, down = False, False, False   # gone — свой каталог ответил, что записи нет; down — каталог не ответил
    for directory in directories:
        try:
            found = await ldap_service.lookup(directory, login, check=True)
        except ldap_service.LdapError as exc:
            if exc.code in ("unavailable", "tls_error", "config_error"):
                log.warning("каталог %s: поиск без пароля невозможен: %s", directory.name, exc.code)
                down = down or exc.code != "config_error"
                continue
            if exc.code != "not_found":
                return user, "directory_denied"
            found = None
        reachable = True
        if found is None:
            gone = gone or (user is not None and user.directory_id == directory.id)
            continue
        provisioned = await _provision(session, directory, found)
        return (user, "directory_denied") if provisioned is None else (provisioned, None)
    if gone:
        return user, "directory_denied"
    if down:   # не смогли проверить, не отключён ли сотрудник: отказ, а не вход по устаревшей записи
        return user, "directory_unavailable"
    if user is not None:
        return user, None
    return None, "directory_unavailable" if directories and not reachable else "unknown_user"


async def kerberos_identity(session: AsyncSession, directory: LdapDirectory, login: str) -> tuple[User | None, str | None]:
    """Билет Kerberos проверил KDC домена: пароль уже проверен, поэтому запись берётся из этого каталога свежей (как в trusted_identity).
    Локальная запись с тем же логином — другой человек, её не отдаём. Каталог не ответил или без сервисной записи — отказ."""
    from . import ldap as ldap_service   # noqa: PLC0415

    await session.commit()   # как в primary: не держать соединение с БД, пока отвечает каталог
    try:
        found = await ldap_service.lookup(directory, login, check=True)
    except ldap_service.LdapError as exc:
        if exc.code in ("unavailable", "tls_error", "config_error"):
            log.warning("каталог %s: поиск по билету невозможен: %s", directory.name, exc.code)
            return None, "directory_unavailable"
        return None, "unknown_user" if exc.code == "not_found" else "directory_denied"
    if found is None:
        return None, "unknown_user"
    provisioned = await _provision(session, directory, found)
    if provisioned is None:
        return None, "directory_denied"
    return provisioned, await lock_user(session, provisioned)


async def _groups(session: AsyncSession, user: User) -> set[str]:
    mapped = (await session.scalars(select(Group).where(Group.directory_group.is_not(None)))).all()
    return effective_groups(user.groups, user.directory_groups or [], mapped)


async def rules(session: AsyncSession, user: User, ip: str | None, at: datetime | None = None,
                device: str | None = None) -> tuple[set[str], Callable[[uuid.UUID | None], Decision]]:
    """Группы сотрудника и решение правил по каждому ресурсу. ip — адрес сотрудника; пусто или не адрес — неизвестен. at — местное время организации.
    device — Calling-Station-Id (MAC или имя устройства); пусто — неизвестно."""
    policies = (await session.scalars(select(Policy).where(Policy.enabled))).all()
    groups, at = await _groups(session, user), at or datetime.now(await timezone(session))
    return groups, lambda resource_id: evaluate(policies, resource_id, groups, ip, at, device)


def forget(user: User) -> None:
    """Прежние подтверждения больше не избавляют от второго фактора."""
    user.remember_from = _now()


async def _remembered(session: AsyncSession, user: User, req: AuthRequest, decision: Decision) -> bool:
    """Сотрудник недавно сам подтвердил вход на этот же ресурс с этого же адреса. Пропуски (allowed, admin_skip) срок не продлевают."""
    hours = decision.policy.remember_hours if decision.policy else 0
    ldap = req.channel == "ldap"   # адрес сотрудника программа по LDAP не передаёт: подтверждение помнится за самой программой
    if not hours or req.resource_id is None or parse_ip(req.nas_ip if ldap else req.source_ip) is None:
        return False
    place = (AuthRequest.channel == "ldap", AuthRequest.nas_ip == req.nas_ip) if ldap else (AuthRequest.source_ip == req.source_ip,)
    since = max(filter(None, (_now() - timedelta(hours=hours), user.remember_from)))
    return bool(await session.scalar(select(AuthRequest.id).where(
        AuthRequest.user_id == user.id, AuthRequest.resource_id == req.resource_id, *place,
        AuthRequest.status == "approved", AuthRequest.reason.is_(None), AuthRequest.method.in_(decision.methods),
        AuthRequest.channel != "sso", AuthRequest.decided_at > since).limit(1)))   # sso — запись о входе сеансом, а не новое подтверждение


async def radius_attributes(session: AsyncSession, request_id: uuid.UUID) -> list[str]:
    """Атрибуты сотрудника (вручную, затем из каталога), затем групп (группы — по имени: порядок в ответе постоянный). Одиночный атрибут
    (пул, профиль, адрес) берётся первый, поэтому у сотрудника он важнее каталога и группы; многозначные (Filter-Id, Class…) складываются."""
    req = await session.get(AuthRequest, request_id)
    user = await session.get(User, req.user_id) if req and req.user_id else None
    if user is None:
        return []
    names = await _groups(session, user)
    groups = (await session.scalars(select(Group).where(Group.radius_attributes != []).order_by(Group.name))).all()
    return [*user.radius_attributes, *(user.directory_radius_attributes or []),
            *(line for g in groups if norm_name(g.name) in names for line in g.radius_attributes)]


async def verify_totp(session: AsyncSession, user: User, code: str) -> bool:
    """Проверка по всем активным TOTP пользователя; принятый шаг фиксируется условным UPDATE (повтор кода не пройдёт)."""
    factors = (await session.scalars(select(TotpFactor).where(TotpFactor.user_id == user.id, TotpFactor.status == "active"))).all()
    for factor in factors:
        secret = box().decrypt(factor.secret_enc, aad=b"totp:" + str(factor.id).encode())
        step = totp.verify(secret, code, factor.last_step, **(factor.params or {}))
        if step is None:
            continue
        res = await session.execute(update(TotpFactor)
                                    .where(TotpFactor.id == factor.id, (TotpFactor.last_step.is_(None)) | (TotpFactor.last_step < step))
                                    .values(last_step=step, last_used_at=_now()))
        if res.rowcount == 1:
            return True
    return False


def _finish(session: AsyncSession, req: AuthRequest, status: str, reason: str | None = None, method: str | None = None) -> None:
    req.status, req.reason, req.decided_at = status, reason, _now()
    if method:
        req.method = method
    ok = status in ("approved", "allowed")
    notable = reason in ("mfa_bypass_unavailable", "push_limited")
    audit(session, "auth.accept" if ok else "auth.reject", actor=req.login, target=req.resource_name, ip=req.source_ip,
          result="ok" if ok else "fail", severity="warning" if notable else "info",
          request_id=str(req.id), channel=req.channel, reason=reason, method=req.method)


async def push_flooded(session: AsyncSession, user: User) -> bool:
    """Защита от «усталости от push»: зная пароль, можно слать запросы, пока сотрудник не нажмёт «Подтвердить»."""
    limit = settings().push_limit
    if limit <= 0:
        return False
    recent = await session.scalar(select(func.count()).select_from(AuthRequest).where(
        AuthRequest.user_id == user.id, AuthRequest.method.in_(("push", "telegram", "max", "express")), AuthRequest.status.in_(("pending", "denied", "expired")),
        AuthRequest.created_at > _now() - timedelta(minutes=10)))
    return recent >= limit


NUMBER_TRIES = 3


async def organization_flag(session: AsyncSession, name: str) -> bool:
    row = await session.get(Setting, "organization")
    return bool(row and row.value.get(name))


async def number_match(session: AsyncSession) -> bool:
    return await organization_flag(session, "number_match")


async def start_push(session: AsyncSession, user: User, req: AuthRequest, devices, number: bool = False) -> None:
    """Открывает push-транзакцию: challenge, срок, очередь доставки на все активные устройства, события для long-poll и worker.
    number — экран входа покажет число. Если его не умеет спросить ни один телефон сотрудника, вход идёт как без сверки."""
    req.user_id, req.status = user.id, "pending"
    if number and any(d.number_match for d in devices) and await number_match(session):
        req.number = 10 + secrets.randbelow(90)
    req.method, req.challenge = "push", b64url(secrets.token_bytes(32))
    req.expires_at = _now() + timedelta(seconds=settings().push_timeout)
    session.add(req)
    await session.flush()
    for device in devices:
        session.add(PushOutbox(auth_request_id=req.id, device_id=device.id))
    await events.notify(session, f"user:{user.id}")
    await events.notify(session, "push")
    audit(session, "auth.push_sent", actor=req.login, target=req.resource_name, ip=req.source_ip, request_id=str(req.id), devices=len(devices))


WAITING = {"push": "Подтвердите вход в приложении MFA Gate", "telegram": "Подтвердите вход в Telegram", "max": "Подтвердите вход в MAX",
           "express": "Подтвердите вход в eXpress"}


WAYS = {"push": "запрос на телефон", "telegram": "Telegram", "max": "MAX", "express": "eXpress", "sms": "код по SMS"}


def choice_text(methods: tuple[str, ...]) -> str:
    """Вопрос «как подтвердить» текстом; номера понимает answer_challenge. Без способов, кроме кода, — просьба ввести код."""
    ways = [f"{n} — {label}" for n, label in enumerate((WAYS[m] for m in methods if m != "totp"), 1)]
    return " или ".join((["Введите код из приложения"] if "totp" in methods else []) + [", ".join(ways)] if ways else ["Введите код из приложения-аутентификатора"])


async def user_methods(session: AsyncSession, user: User, allowed, rp: str | None = None) -> list[str]:
    """Способы, которые у сотрудника подключены и разрешены, по порядку предпочтения. rp — вход в браузере: годятся и ключи для этого имени."""
    ready = set((await session.scalars(select(MessengerLink.kind).where(MessengerLink.user_id == user.id))).all())
    if ready:
        row = await session.get(Setting, "messengers", populate_existing=True)
        ready &= set(row.value if row else ())
    if await session.scalar(select(Device.id).where(Device.user_id == user.id, Device.status == "active").limit(1)):
        ready.add("push")
    if await session.scalar(select(TotpFactor.id).where(TotpFactor.user_id == user.id, TotpFactor.status == "active").limit(1)):
        ready.add("totp")
    if "sms" in allowed and sms.numbers(user.phone) and await sms.enabled(session):
        ready.add("sms")
    if rp and await session.scalar(select(SecurityKey.id).where(SecurityKey.user_id == user.id, SecurityKey.rp_id == rp).limit(1)):
        ready.add("webauthn")
    return [m for m in METHODS if m in ready and m in allowed]


async def ask(session: AsyncSession, user: User, req: AuthRequest, method: str, number: bool = False) -> None:
    """Отправляет запрос выбранным способом: на телефон, в мессенджер или код по SMS."""
    if method == "push":
        devices = (await session.scalars(select(Device).where(Device.user_id == user.id, Device.status == "active"))).all()
        return await start_push(session, user, req, devices, number)
    req.user_id, req.status, req.method, req.message_ref = user.id, "pending", method, None
    req.challenge = b64url(secrets.token_bytes(32))
    req.expires_at = _now() + timedelta(seconds=sms.TTL if method == "sms" else settings().push_timeout)
    session.add(req)
    if method == "sms":
        # снаружи исчерпанный предел выглядит как обычная просьба ввести код; причина — только в журнале
        if not await sms.within_limits(session, user, req.source_ip):
            req.message_ref = ""
            audit(session, "auth.sms_limited", actor=req.login, target=req.resource_name, ip=req.source_ip, result="fail", severity="warning", request_id=str(req.id))
        await session.flush()
        return await events.notify(session, "sms")
    await session.flush()
    await events.notify(session, "messenger")
    audit(session, "auth.push_sent", actor=req.login, target=req.resource_name, ip=req.source_ip, request_id=str(req.id), method=method)


async def reenroll_closed(session: AsyncSession, user: User) -> bool:
    # способ входа уже подключался, а разрешения администратора настроить его заново нет
    if user.mfa_enrolled_at is None:
        return False
    return await session.scalar(select(OneTimeToken.id).where(
        OneTimeToken.user_id == user.id, OneTimeToken.purpose == "reenroll", OneTimeToken.used_at.is_(None),
        OneTimeToken.expires_at > _now()).limit(1)) is None


SETUP_MINUTES = 10


async def enroll_denied(session: AsyncSession, user: User, ip: str) -> str | None:
    """Почему нельзя настроить первый фактор по одному паролю (None — можно). ip — адрес сотрудника, пусто — неизвестен."""
    cfg = settings()
    if await reenroll_closed(session, user):
        return "reenroll"
    if not in_networks(ip, cfg.portal_enroll_networks):
        return "network" if ip else "proxy"
    allowed = {g.strip().lower() for g in cfg.portal_enroll_groups.split(",") if g.strip()}
    if allowed and not (allowed & await _groups(session, user)):
        return "group"
    return None


def _code_asked(request_id: uuid.UUID, message: str = sms.PROMPT) -> Outcome:
    return Outcome("challenge", None, request_id, message, ("sms",))


async def _open_request(session: AsyncSession, user: User, req: AuthRequest, method: str, code_ok: bool = False) -> AuthRequest | None:
    """Повтор той же попытки (шлюз заново отправил Access-Request) присоединяется к открытой транзакции без нового push или SMS.
    Только при известном адресе пользователя и полном совпадении канала, клиента и NAS: иначе чужая попытка с тем же
    паролем могла бы «пристроиться» к push жертвы. Остаточный риск — общий NAT (см. docs/threat-model.md).
    code_ok — только запросы с принятым кодом (правило «код и телефон»): без кода к ним не присоединиться."""
    if not req.source_ip:
        return None
    query = select(AuthRequest).where(
        AuthRequest.user_id == user.id, AuthRequest.status == "pending", AuthRequest.method == method, AuthRequest.code_ok.is_(code_ok),
        AuthRequest.resource_id.is_not_distinct_from(req.resource_id), AuthRequest.source_ip == req.source_ip,
        AuthRequest.channel == req.channel, AuthRequest.client_name == req.client_name,
        AuthRequest.api_client_id.is_not_distinct_from(req.api_client_id), AuthRequest.nas_ip.is_not_distinct_from(req.nas_ip),
        AuthRequest.expires_at > _now()).order_by(AuthRequest.created_at.desc()).limit(1)
    return await session.scalar(query.where(AuthRequest.created_at > _now() - timedelta(seconds=sms.RESEND)) if method == "sms" else query)


async def begin(session: AsyncSession, *, login: str, password: str | None, resource: Resource | None, channel: str,
                client_name: str = "", source_ip: str | None = None, nas_ip: str | None = None, otp: str | None = None,
                api_client_id: uuid.UUID | None = None, choose: bool = False, number: bool = False, setup: bool = False,
                prompt: bool = True, directory: LdapDirectory | None = None, device: str | None = None) -> Outcome:
    """Новая попытка входа. password=None — первый фактор уже проверен шлюзом (режим «только второй фактор» REST API).
    choose — клиент умеет спросить: если доступно несколько способов, выбирает сотрудник (answer_challenge), а не сервер.
    number — клиент покажет сотруднику число для сверки. setup — вместо отказа «нет способа» клиент покажет, где его настроить.
    prompt=False — переспросить код клиент не может; directory — пароль проверяет только этот каталог."""
    # id задаётся сразу: ответ (в том числе отказ) ссылается на транзакцию до записи в БД
    req = AuthRequest(id=uuid.uuid4(), login=login.strip().lower(), channel=channel, client_name=client_name, source_ip=source_ip, nas_ip=nas_ip,
                      resource_id=resource.id if resource else None, resource_name=resource.name if resource else "", status="pending",
                      api_client_id=api_client_id, device=device)

    def reject(reason: str) -> Outcome:
        session.add(req)
        _finish(session, req, "rejected", reason)
        return Outcome("reject", reason, req.id, public_message(reason))

    if resource is not None and not resource.enabled:
        return reject("resource_disabled")
    if password is None:
        user, reason = await trusted_identity(session, req.login)
        if not reason and user is not None:
            reason = await lock_user(session, user)
    else:
        user, reason = await primary(session, login, password, directory)
    if user is not None:
        req.user_id = user.id
    if reason:
        if user is not None and reason in ("user_disabled", "directory_denied"):
            forget(user)
        return reject(reason)

    # Calling-Station-Id присылает только RADIUS; в source_ip он попадает как адрес, поэтому в других каналах устройство неизвестно
    decision = (await rules(session, user, source_ip, device=source_ip if req.channel == "radius" else None))[1](resource.id if resource else None)
    req.policy_id = decision.policy.id if decision.policy else None
    if decision.action == "deny":
        return reject("policy_deny")
    if decision.action == "allow":
        session.add(req)
        _finish(session, req, "allowed", "policy_allow", "policy")
        await _login_ok(session, user)
        return Outcome("accept", None, req.id)

    if requires_both(decision.policy):   # до запомненного входа, запасных вариантов и «пропустить по паролю»: они правило не закрывают
        return await _both(session, user, req, decision, otp, number, reject)

    # программа по LDAP проверяет один и тот же пароль с кодом несколько раз подряд: одноразовый код второй раз не подошёл бы
    if otp and not (channel == "ldap" and await _remembered(session, user, req, decision)):
        if "totp" in decision.methods and await verify_totp(session, user, otp):
            session.add(req)
            _finish(session, req, "approved", None, "totp")
            await _login_ok(session, user)
            return Outcome("accept", None, req.id)
        await _record_failure(session, user)
        return reject("invalid_otp")

    if await _remembered(session, user, req, decision):
        session.add(req)
        _finish(session, req, "allowed", "remembered", "policy")
        await _login_ok(session, user)
        return Outcome("accept", None, req.id)

    methods = await user_methods(session, user, decision.methods)
    if choose and len(methods) > 1:
        req.method, req.expires_at = "choice", _now() + timedelta(seconds=settings().otp_challenge_timeout)
        session.add(req)
        await session.flush()
        return Outcome("choice", None, req.id, "Выберите способ подтверждения", tuple(methods))

    if methods and methods[0] in WAITING:
        existing = await _open_request(session, user, req, methods[0])
        if existing is not None:
            return Outcome("pending", None, existing.id, WAITING[methods[0]], number=existing.number)
        flooded = await push_flooded(session, user)
        if not flooded:
            await ask(session, user, req, methods[0], number)
            return Outcome("pending", None, req.id, WAITING[methods[0]], number=req.number)
    else:
        flooded = False

    if "totp" in methods and not prompt:
        return reject("push_limited" if flooded else "code_required")
    if "totp" in methods:
        req.method, req.challenge = "totp", b64url(secrets.token_bytes(16))
        req.expires_at = _now() + timedelta(seconds=settings().otp_challenge_timeout)
        session.add(req)
        await session.flush()
        return Outcome("challenge", None, req.id, "Введите одноразовый код")

    if "sms" in methods:
        if not prompt:
            return reject("code_required")
        existing = await _open_request(session, user, req, "sms")
        if existing is None:
            await ask(session, user, req, "sms")
        return _code_asked((existing or req).id)

    if flooded:   # телефон есть, но запросы ему временно не шлём: on_unavailable=allow здесь открыл бы вход именно атакующему
        return reject("push_limited")
    if decision.on_unavailable == "allow":
        session.add(req)
        _finish(session, req, "allowed", "mfa_bypass_unavailable", "policy")
        await _login_ok(session, user)
        return Outcome("accept", None, req.id)
    # только если способа нет вообще никакого и кабинет сейчас разрешил бы настройку: адрес сам прав не даёт, пароль и ограничения кабинет проверит ещё раз
    if setup and not await user_methods(session, user, DEFAULT_METHODS) and await enroll_denied(session, user, source_ip or "") is None \
            and not await session.scalar(select(SecurityKey.id).where(SecurityKey.user_id == user.id).limit(1)):
        req.method, req.expires_at = "setup", _now() + timedelta(minutes=SETUP_MINUTES)
        session.add(req)
        await session.flush()
        return Outcome("setup", None, req.id, f"Откройте {settings().public_url} — войдите и подключите телефон. Затем нажмите ОК в этом окне")
    return reject("no_factor")


async def _both(session: AsyncSession, user: User, req: AuthRequest, decision: Decision, otp: str | None, number: bool, reject) -> Outcome:
    """Правило «код и телефон»: сначала верный код TOTP, потом подтверждение на телефоне. Повтор запроса с тем же паролем и кодом
    (шлюз переспрашивает) присоединяется к открытому запросу, код второй раз не проверяется. Нет кода или нет обоих способов — отказ."""
    methods = await user_methods(session, user, decision.methods)
    if not otp or not {"totp", "push"} <= set(methods):
        return reject("both_required")
    existing = await _open_request(session, user, req, "push", code_ok=True)
    if existing is not None:
        return Outcome("pending", None, existing.id, WAITING["push"], number=existing.number)
    if await push_flooded(session, user):
        return reject("push_limited")
    if not await verify_totp(session, user, otp):
        await _record_failure(session, user)
        return reject("invalid_otp")
    req.code_ok = True
    await ask(session, user, req, "push", number)
    return Outcome("pending", None, req.id, WAITING["push"], number=req.number)


async def refuse(session: AsyncSession, reason: str, *, login: str, resource: Resource, channel: str, client_name: str,
                 source_ip: str | None, nas_ip: str | None, device: str | None = None) -> Outcome:
    """Отказ до второго фактора, который решил не MFA Gate: попадает в историю входов вместе с остальными."""
    user = await find_user(session, login)
    req = AuthRequest(id=uuid.uuid4(), user_id=user.id if user else None, login=login.strip().lower()[:255], channel=channel, client_name=client_name,
                      source_ip=source_ip, nas_ip=nas_ip, device=device, resource_id=resource.id, resource_name=resource.name, status="pending")
    session.add(req)
    _finish(session, req, "rejected", reason)
    return Outcome("reject", reason, req.id, public_message(reason))


async def issue_totp(session: AsyncSession, user: User, name: str) -> dict:
    """Новый неподтверждённый TOTP. Прежние незавершённые попытки не копятся: новый QR заменяет их. Фиксирует вызывающий."""
    await session.execute(delete(TotpFactor).where(TotpFactor.user_id == user.id, TotpFactor.status == "pending"))
    factor_id, secret = uuid.uuid4(), totp.new_secret()
    session.add(TotpFactor(id=factor_id, user_id=user.id, name=name, status="pending",
                           secret_enc=box().encrypt(secret, aad=b"totp:" + str(factor_id).encode())))
    uri = totp.otpauth_uri(settings().server_name, user.login, secret)
    return {"factor_id": str(factor_id), "otpauth": uri, "secret": secret, "qr_svg": totp.qr_svg(uri)}


async def factor_activated(session: AsyncSession, user: User) -> None:
    """Подтверждён новый второй фактор: дальше самостоятельная регистрация по одному паролю закрыта, разрешение на перерегистрацию погашено."""
    user.mfa_enrolled_at = user.mfa_enrolled_at or _now()
    await session.execute(update(OneTimeToken).where(OneTimeToken.user_id == user.id, OneTimeToken.purpose == "reenroll",
                                                     OneTimeToken.used_at.is_(None)).values(used_at=_now()))
    # ссылки привязки, выпущенные самим сотрудником (в том числе в сессии «только пароль»), не переживают подтверждение фактора
    purposes = ("enroll_device", "link_telegram", "link_max", "link_express")
    await session.execute(update(OneTimeToken).where(OneTimeToken.user_id == user.id, OneTimeToken.purpose.in_(purposes),
                                                     OneTimeToken.created_by == user.login, OneTimeToken.used_at.is_(None))
                          .values(used_at=_now()))


async def _login_ok(session: AsyncSession, user: User) -> None:
    user.failed_attempts, user.locked_until, user.last_login_at = 0, None, _now()


async def answer_number(session: AsyncSession, req: AuthRequest) -> Outcome:
    """Сотрудник увидел число и нажал «ОК» в окне шлюза: ждём телефон, а если вход уже подтверждён — принимаем один раз и до срока запроса."""
    if req.status != "approved":
        return Outcome("pending", None, req.id)
    used = await session.scalar(update(AuthRequest).where(AuthRequest.id == req.id, AuthRequest.number.is_not(None), AuthRequest.expires_at > _now())
                                .values(number=None).returning(AuthRequest.id).execution_options(synchronize_session=False))
    return Outcome("accept", None, req.id) if used else Outcome("reject", "push_expired", req.id, REASONS["push_expired"])


async def answer_challenge(session: AsyncSession, request_id: uuid.UUID, otp: str, number: bool = False) -> Outcome:
    """Ответ на запрос второго фактора по ранее созданной транзакции: код TOTP или из SMS, а если предлагался выбор — ещё и название способа.
    После показа адреса кабинета (method=setup) ответом служит что угодно: важно, появился ли способ."""
    req = await session.get(AuthRequest, request_id, with_for_update=True)
    if req is None or req.status != "pending" or req.method not in ("totp", "sms", "choice", "setup"):
        return Outcome("reject", "invalid_otp", request_id, REASONS["invalid_otp"])
    if req.expires_at and req.expires_at <= _now():
        _finish(session, req, "expired", "push_expired")
        return Outcome("reject", "push_expired", req.id, "Время на ввод кода истекло")
    policy = await session.get(Policy, req.policy_id) if req.policy_id else None
    if requires_both(policy):   # запрос открыт до правила «код и телефон»: одного кода для него мало
        _finish(session, req, "rejected", "both_required")
        return Outcome("reject", "both_required", req.id, REASONS["both_required"])
    user = await session.get(User, req.user_id)
    # иначе, открыв заранее много запросов кода, можно перебирать коды и после блокировки
    if user is not None and (reason := await lock_user(session, user)):
        _finish(session, req, "rejected", reason)
        return Outcome("reject", reason, req.id, public_message(reason))
    typed = otp.strip().lower()
    if user is not None and req.method == "sms":
        return await _answer_sms(session, user, req, typed)
    allowed = DEFAULT_METHODS
    if req.method in ("choice", "setup") and req.policy_id and (policy := await session.get(Policy, req.policy_id)):
        allowed = policy.methods or DEFAULT_METHODS
    if user is not None and req.method == "setup":
        methods = await user_methods(session, user, allowed)
        if not methods:
            _finish(session, req, "rejected", "no_factor")
            return Outcome("reject", "no_factor", req.id, REASONS["no_factor"])
        code = "totp" in methods and re.fullmatch(r"\d{6,8}", typed)
        if methods[0] == "sms" and not code:
            await ask(session, user, req, "sms")
            return _code_asked(req.id)
        if methods[0] != "totp" and not code:
            if await push_flooded(session, user):
                _finish(session, req, "rejected", "push_limited")
                return Outcome("reject", "push_limited", req.id, REASONS["push_limited"])
            await ask(session, user, req, methods[0], number)
            return Outcome("pending", None, req.id, WAITING[methods[0]], number=req.number)
        req.method = "totp"
        if not code:   # человек просто нажал «ОК», код ещё не спрашивали
            req.expires_at = _now() + timedelta(seconds=settings().otp_challenge_timeout)
            return Outcome("challenge", None, req.id, "Введите одноразовый код")
    if user is not None and req.method == "choice" and (typed in METHODS or typed in ("1", "2", "3", "4")):
        methods = [m for m in await user_methods(session, user, allowed) if m != "totp"]
        method = methods[int(typed) - 1] if typed.isdigit() and int(typed) <= len(methods) else typed
        if method not in methods or method != "sms" and await push_flooded(session, user):
            reason = "push_limited" if method in methods else "no_factor"
            _finish(session, req, "rejected", reason)
            return Outcome("reject", reason, req.id, public_message(reason))
        await ask(session, user, req, method, number)
        return _code_asked(req.id) if method == "sms" else Outcome("pending", None, req.id, WAITING[method], number=req.number)
    if user is not None and "totp" in allowed and await verify_totp(session, user, otp):
        _finish(session, req, "approved", None, "totp")
        await _login_ok(session, user)
        return Outcome("accept", None, req.id)
    if user is not None:
        await _record_failure(session, user)
    _finish(session, req, "rejected", "invalid_otp")
    return Outcome("reject", "invalid_otp", req.id, REASONS["invalid_otp"])


async def _answer_sms(session: AsyncSession, user: User, req: AuthRequest, typed: str) -> Outcome:
    if not re.fullmatch(r"[0-9]{6}", typed):   # пусто или повтор номера способа: шлюз отправил прежний ответ ещё раз
        return _code_asked(req.id)
    if hmac.compare_digest(typed, sms.code(req.id, req.challenge)):
        _finish(session, req, "approved", None, "sms")
        await _login_ok(session, user)
        return Outcome("accept", None, req.id)
    await _record_failure(session, user)
    req.attempts += 1
    if req.attempts < sms.ATTEMPTS:
        return _code_asked(req.id, sms.WRONG)
    _finish(session, req, "rejected", "invalid_otp")
    return Outcome("reject", "invalid_otp", req.id, REASONS["invalid_otp"])


async def decide(session: AsyncSession, request_id: uuid.UUID, device: Device, decision: str, signature: str, number: int | None = None) -> str:
    """Решение устройства. Возвращает новый статус или код ошибки:
    not_found | bad_signature | already_decided | expired | number_required | wrong_number | number_closed."""
    req = await session.get(AuthRequest, request_id)
    if req is None or req.user_id != device.user_id or req.method != "push" or not req.challenge:
        return "not_found"
    message = decision_message(str(req.id), str(device.id), req.challenge, decision)
    if decision not in ("approve", "deny") or not verify_decision(device.public_key, message, signature):
        audit(session, "device.bad_signature", actor=req.login, target=str(device.id), result="fail", severity="warning", request_id=str(req.id))
        return "bad_signature"
    if req.status not in ("pending", "expired"):
        return "already_decided"
    if req.status == "expired" or req.expires_at and req.expires_at <= _now():
        return "expired"
    if decision == "approve" and req.number is not None:
        if number is None:
            return "number_required"
        # попытка списывается до сравнения: параллельные запросы не дадут лишних
        tries = await session.scalar(update(AuthRequest).where(AuthRequest.id == req.id, AuthRequest.status == "pending", AuthRequest.number_tries < NUMBER_TRIES)
                                     .values(number_tries=AuthRequest.number_tries + 1).returning(AuthRequest.number_tries))
        if tries is None:
            return "already_decided"
        if number != req.number:
            if tries < NUMBER_TRIES:
                return "wrong_number"
            await _settle(session, req, False, device_id=device.id, reason="number_mismatch")
            return "number_closed"
    return await _settle(session, req, decision == "approve", device_id=device.id)


async def decide_messenger(session: AsyncSession, request_id: str, challenge: str, kind: str, account: str, approve: bool) -> str:
    """Нажатие кнопки в мессенджере: только привязанная учётная запись и только свой запрос."""
    req = await session.get(AuthRequest, uuid.UUID(hex=request_id))
    link = await session.scalar(select(MessengerLink).where(MessengerLink.kind == kind, MessengerLink.external_id == account))
    if (req is None or link is None or req.user_id != link.user_id or req.method != kind
            or not req.challenge or not secrets.compare_digest(req.challenge[:16], challenge)):
        return "not_found"
    link.last_used_at = _now()
    return await _settle(session, req, approve)


async def admin_skip(session: AsyncSession, req: AuthRequest, admin: str, ip: str, comment: str) -> str:
    """Администратор пропускает один ожидающий вход без второго фактора; права и чужая ли это запись, проверяет вызывающий."""
    status = await _settle(session, req, True, admin=admin)
    if status == "approved":
        audit(session, "auth.admin_skip", actor=admin, target=req.login, ip=ip, severity="warning", resource=req.resource_name,
              source_ip=req.source_ip, request_id=str(req.id), comment=comment)
    return status


async def _settle(session: AsyncSession, req: AuthRequest, approve: bool, device_id: uuid.UUID | None = None, admin: str | None = None,
                  reason: str = "push_denied") -> str:
    """Атомарно закрывает открытый запрос: повтор и позднее решение ничего не меняют."""
    if approve and not req.code_ok and req.policy_id and requires_both(await session.get(Policy, req.policy_id)):
        approve, reason = False, "both_required"   # телефон без принятого кода не открывает правило «код и телефон», в том числе пропуск админом
    status, reason = ("approved", "admin_skip" if admin else None) if approve else ("denied", reason)
    res = await session.execute(update(AuthRequest)
                                .where(AuthRequest.id == req.id, AuthRequest.status == "pending", AuthRequest.expires_at > _now())
                                .values(status=status, reason=reason, decided_at=_now(), device_id=device_id)
                                .execution_options(synchronize_session=False))
    if res.rowcount != 1:
        return "already_decided"
    await session.refresh(req)
    audit(session, "auth.accept" if status == "approved" else "auth.reject", actor=req.login, target=req.resource_name, ip=req.source_ip,
          result="ok" if status == "approved" else "fail", severity="info" if status == "approved" and not admin else "warning",
          request_id=str(req.id), channel=req.channel, method=req.method, reason=reason, **({"device": str(device_id)} if device_id else {}))
    # channel=first — вход в кабинет до пароля: счётчик блокировки сбрасывает только проверенный пароль
    if status == "approved" and req.user_id and req.channel != "first":
        user = await session.get(User, req.user_id)
        if user is not None:
            await _login_ok(session, user)
    await events.notify(session, f"req:{req.id}")
    return status


async def expire(session: AsyncSession, request_id: uuid.UUID) -> None:
    """Запрос без ответа: фиксируем истечение, чтобы позднее подтверждение уже ничего не открыло."""
    res = await session.execute(update(AuthRequest).where(AuthRequest.id == request_id, AuthRequest.status == "pending")
                                .values(status="expired", reason="push_expired", decided_at=_now())
                                .returning(AuthRequest.login, AuthRequest.resource_name, AuthRequest.source_ip, AuthRequest.channel))
    row = res.first()
    if row:
        audit(session, "auth.reject", actor=row.login, target=row.resource_name, ip=row.source_ip, result="fail",
              request_id=str(request_id), channel=row.channel, reason="push_expired")


async def wait_decision(sessionmaker, request_id: uuid.UUID, deadline: float) -> AuthRequest | None:
    """Ждём решения до deadline (time.monotonic()). Событие будит сразу, опрос раз в 2 с страхует потерю NOTIFY."""
    while True:
        async with sessionmaker() as session:
            req = await session.get(AuthRequest, request_id)
            if req is None or req.status != "pending":
                return req
        left = deadline - time.monotonic()
        if left <= 0:
            return req
        await events.hub.wait(f"req:{request_id}", min(left, 2.0))


async def wait_push(sessionmaker, request_id: uuid.UUID) -> AuthRequest | None:
    """Ждём ответа на push до срока запроса; без ответа запрос закрывается."""
    async with sessionmaker() as session:
        req = await session.get(AuthRequest, request_id)
        left = (req.expires_at - _now()).total_seconds() if req and req.expires_at else 0
    req = await wait_decision(sessionmaker, request_id, time.monotonic() + max(left, 0))
    if req is not None and req.status == "pending":
        async with sessionmaker() as session:
            await expire(session, request_id)
            await session.commit()
            req = await session.get(AuthRequest, request_id)
    return req
