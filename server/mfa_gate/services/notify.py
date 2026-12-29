"""Уведомления: письма сотрудникам, сообщения администраторам, отправка журнала на сервер syslog.

Источник событий — журнал безопасности: код входа ничего не знает об уведомлениях и не ждёт их. Worker читает журнал с сохранённого
места, ставит письма в очередь `notify_outbox` в той же транзакции, в которой сдвигает место, и отправляет очередь отдельно.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..db import sessionmaker
from ..models import AdminSession, AuditEvent, AuthRequest, Device, Heartbeat, MessengerLink, NotifyDigest, NotifyOutbox, SecurityKey, Setting, TotpFactor, User
from ..security.crypto import box
from . import cluster, events, messenger
from .audit import audit
from .delivery import DeliveryError, Mail, Syslog, check_email, letter, smtp_open, smtp_send, syslog_line, syslog_send

log = logging.getLogger("mfa_gate.notify")
BATCH = 100
LEASE = timedelta(minutes=5)     # взятое в работу другой экземпляр не тронет; упавший worker освобождает его этим сроком
GIVE_UP = timedelta(hours=24)
KEEP = timedelta(days=7)         # сколько видна история отправки
PAUSE = 30                       # сервер недоступен: не стучаться на каждое письмо очереди
MONITOR_SECONDS = 30
DENIALS, DENIAL_MINUTES = 3, 10
LOCK_SYSLOG, LOCK_MONITOR = 0x6D666701, 0x6D666702
CHANNELS = {"email": "Почта", **messenger.TITLES}

ADMIN_EVENTS = {
    "locked": "Учётная запись заблокирована после ошибок входа",
    "denied": "Сотрудник раз за разом отклоняет чужие запросы на вход",
    "admin_login": "Вход в панель управления",
    "emergency": "Выдан или использован аварийный код администратора",
    "changes": "Изменены правила входа или администраторы",
    "service": "Каталог или служба перестали отвечать и восстановились",
}

INVITE_SUBJECT = "Настройте вход с подтверждением: {company}"
INVITE_BODY = """Здравствуйте, {name}!

Теперь при входе в рабочие сервисы нужно подтверждение телефоном. Настройте его один раз, это займёт около 5 минут:

1. На рабочем компьютере откройте {url}
2. Введите логин и пароль, с которыми входите в компьютер.
3. Выберите, какой у вас телефон, и следуйте подсказкам на экране.
4. В конце сохраните запасные коды: они помогут, если телефон потеряется.

{note}

Никому не сообщайте коды и не подтверждайте вход, если входите не вы. Если что-то не получается, напишите администратору."""
REENROLL_NOTE = "Администратор разрешил вам настроить вход заново. Разрешение действует 24 часа."
PLACEHOLDERS = {"name": "имя сотрудника", "login": "его логин", "url": "адрес личного кабинета", "company": "название сервера",
                "note": "строка о разрешении настроить вход заново"}
PLACEHOLDER_RE = re.compile(r"\{(\w+)\}")


# ------------------------------------------------------------------------------------------------- настройки
class Messages(BaseModel):
    """Письма сотрудникам."""
    subject: str = Field("", max_length=200, description="Тема приглашения; пусто — стандартная")
    body: str = Field("", max_length=10_000, description="Текст приглашения; пусто — стандартный")
    auto_invite: bool = Field(False, description="Приглашать новых сотрудников без второго фактора")
    security: bool = Field(False, description="Сообщать сотруднику о новом способе входа, запасном коде и отклонённом входе")

    @field_validator("subject", "body")
    @classmethod
    def _known(cls, v: str) -> str:
        if unknown := [n for n in PLACEHOLDER_RE.findall(v) if n not in PLACEHOLDERS]:
            raise ValueError(f"Неизвестная подстановка {{{unknown[0]}}}. Можно: {', '.join(f'{{{n}}}' for n in PLACEHOLDERS)}")
        return v.replace("\r\n", "\n").strip()

    @field_validator("subject")
    @classmethod
    def _line(cls, v: str) -> str:
        if "\n" in v or "\r" in v:
            raise ValueError("Тема письма — одна строка")
        return v

    @field_validator("body")
    @classmethod
    def _link(cls, v: str) -> str:
        if v and "{url}" not in v:
            raise ValueError("В тексте нет {url} — сотрудник не узнает, куда заходить")
        return v


class Alerts(BaseModel):
    """Сообщения администраторам."""
    enabled: bool = False
    events: list[Literal["locked", "denied", "admin_login", "emergency", "changes", "service"]] = list(ADMIN_EVENTS)
    channels: list[Literal["email", "telegram", "max"]] = ["email", "telegram", "max"]
    recipients: list[uuid.UUID] = Field([], max_length=200, description="Кому из администраторов; пусто — всем")
    emails: list[str] = Field([], max_length=20, description="Дополнительные адреса, например общий ящик")
    minutes: int = Field(15, ge=1, le=1440, description="Об одном и том же — не чаще раза в столько минут")

    @field_validator("emails")
    @classmethod
    def _emails(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(check_email(x) for x in v if x.strip()))


KEYS = {Mail: "notify.mail", Messages: "notify.messages", Alerts: "notify.alerts", Syslog: "notify.syslog"}


async def _raw(session: AsyncSession, key: str) -> dict:
    return (await session.execute(select(Setting.value).where(Setting.key == key))).scalar() or {}


async def _put(session: AsyncSession, key: str, value: dict) -> None:
    stmt = insert(Setting).values(key=key, value=value)
    await session.execute(stmt.on_conflict_do_update(index_elements=["key"], set_={"value": stmt.excluded.value}))


async def load[T: BaseModel](session: AsyncSession, model: type[T]) -> T:
    return model(**await _raw(session, KEYS[model]))   # лишний ключ password_enc модель не берёт


async def mail_password(session: AsyncSession) -> str:
    token = (await _raw(session, "notify.mail")).get("password_enc")
    return box().decrypt(token, aad=b"notify:smtp") if token else ""


async def save_mail(session: AsyncSession, cfg: Mail, password: str | None) -> None:
    """password=None — оставить прежний. Очередь пробует отправить сразу: настройки, скорее всего, исправили."""
    keep = (await _raw(session, "notify.mail")).get("password_enc") if password is None and cfg.login else None
    token = box().encrypt(password, aad=b"notify:smtp") if password and cfg.login else keep
    await _put(session, "notify.mail", cfg.model_dump(mode="json") | ({"password_enc": token} if token else {}))
    await session.execute(update(NotifyOutbox).where(NotifyOutbox.status == "queued", NotifyOutbox.channel == "email", NotifyOutbox.attempts > 0)
                          .values(next_at=func.now()))
    await session.execute(delete(Heartbeat).where(Heartbeat.service == "mail"))
    await events.notify(session, "outbox")


def _listening(messages: Messages, alerts: Alerts) -> bool:
    return messages.auto_invite or messages.security or alerts.enabled


async def save(session: AsyncSession, cfg: Messages | Alerts | Syslog) -> None:
    """Включение начинает с текущего места журнала: прошлые события не рассылаются."""
    if isinstance(cfg, Syslog):
        was, now, name = (await load(session, Syslog)).enabled, cfg.enabled, "syslog"
        await session.execute(delete(Heartbeat).where(Heartbeat.service == "syslog"))
    else:
        other = [await load(session, m) for m in (Messages, Alerts)]
        was, name = _listening(*other), "events"
        now = _listening(*(cfg if isinstance(cfg, type(x)) else x for x in other))
    await _put(session, KEYS[type(cfg)], cfg.model_dump(mode="json"))
    await events.notify(session, "outbox")   # worker перестанет ждать после прошлой ошибки
    if now and not was:
        await _put(session, f"notify.at.{name}", {"id": await session.scalar(select(func.coalesce(func.max(AuditEvent.id), 0)))})


# ----------------------------------------------------------------------------------------------- тексты писем
def render(template: str, values: dict[str, str]) -> str:
    """Один проход: подстановка внутри значения (имя «{url}») не раскрывается."""
    out = PLACEHOLDER_RE.sub(lambda m: " ".join(values.get(m[1], "").split()), template)
    return re.sub(r"\n{3,}", "\n\n", out).strip()


def cabinet() -> str:
    return settings().public_url.rstrip("/") + "/"


def invitation(cfg: Messages, name: str, login: str, reenroll: bool = False) -> tuple[str, str]:
    values = {"name": name, "login": login, "url": cabinet(), "company": settings().server_name, "note": REENROLL_NOTE if reenroll else ""}
    return render(cfg.subject or INVITE_SUBJECT, values), render(cfg.body or INVITE_BODY, values)


def _when(at: datetime) -> str:
    return f"{at.astimezone():%d.%m.%Y %H:%M %Z}"


def _facts(e: AuditEvent, *extra: tuple[str, str | None]) -> str:
    rows = [*extra, ("Адрес", e.ip), ("Когда", _when(e.at))]
    return "\n".join(f"{k}: {v}" for k, v in rows if v)


def staff_text(e: AuditEvent) -> tuple[str, str] | None:
    """Письмо сотруднику о событии с его учётной записью."""
    alarm = "Если это были не вы, сразу смените пароль и сообщите администратору."
    factor = {"totp.enrolled": "аппаратный токен с кодами" if e.details.get("kind") == "token" else "коды из приложения-аутентификатора",
              "key.enrolled": f"ключ безопасности «{e.target}»", "device.enrolled": f"телефон «{e.details.get('device_name') or 'без названия'}»",
              "messenger.linked": messenger.TITLES.get((e.target or "").partition(":")[0], "мессенджер")}.get(e.event)
    if factor:
        return "Подключён новый способ входа", f"К вашей учётной записи подключён новый способ входа: {factor}.\n\n{_facts(e)}\n\n{alarm}"
    if e.event == "activesync.pending":
        return ("Новое почтовое устройство ждёт подтверждения",
                f"Почта «{e.target}» получила запрос с нового устройства. Пока вы его не подтвердите в личном кабинете, оно не получит почту.\n\n"
                f"{_facts(e, ('Устройство', e.details.get('device')))}\n\n{alarm}")
    if e.event in ("portal.password_changed", "portal.password_reset"):
        return "Изменён пароль", f"Пароль вашей учётной записи изменён через личный кабинет.\n\n{_facts(e)}\n\n{alarm}"
    if e.event == "portal.backup_code_used":
        return ("Использован запасной код", f"В личный кабинет вошли с вашим запасным кодом. Этот код больше не действует.\n\n{_facts(e)}\n\n{alarm}")
    if e.event == "auth.reject" and e.details.get("reason") == "push_denied":
        return ("Вы отклонили вход", f"Вы отклонили запрос на вход. Кто-то мог узнать ваш пароль.\n\n{_facts(e, ('Куда входили', e.target))}\n\n"
                "Если входили не вы, смените пароль и сообщите администратору. Если нажали по ошибке, просто войдите ещё раз.")
    return None


def admin_text(e: AuditEvent) -> tuple[str, str, str, str] | None:
    """(вид события, объект для объединения повторов, тема, текст) или None — администраторам не интересно."""
    d, who = e.details, ("Кто", e.actor)
    if e.event == "user.locked":
        return "locked", e.target or "", f"Заблокирован вход: {e.target}", \
            f"Учётная запись {e.target} заблокирована на {d.get('minutes')} мин: {d.get('attempts')} неверных попыток подряд.\n\n{_facts(e)}"
    if e.event == "auth.reject" and d.get("reason") in ("push_denied", "push_limited", "number_mismatch"):
        return "denied", e.actor, f"Подозрительные запросы на вход: {e.actor}", \
            (f"{e.actor} не подтверждает запросы на вход, которые приходят один за другим. Вероятно, его пароль известен постороннему: "
             f"свяжитесь с сотрудником и смените пароль.\n\n{_facts(e, ('Куда входили', e.target))}")
    if e.event == "admin.login" and e.result == "ok":
        return "admin_login", f"{e.actor} {e.ip}", f"Вход в панель управления: {e.actor}", f"{e.actor} вошёл в панель управления.\n\n{_facts(e)}"
    if e.event == "admin.emergency_code_issued":
        return "emergency", f"{e.target} issued", f"Выдан аварийный код: {e.target}", \
            f"На сервере выдан аварийный код для входа администратора {e.target}. Он действует {d.get('minutes')} мин.\n\n{_facts(e)}"
    if e.event == "admin.emergency_access":
        return "emergency", f"{e.actor} used", f"Вход по аварийному коду: {e.actor}", f"{e.actor} вошёл в панель управления по аварийному коду.\n\n{_facts(e)}"
    if e.event.startswith("policy."):
        did = {"policy.created": "добавлено", "policy.updated": "изменено", "policy.deleted": "удалено"}.get(e.event, "изменено")
        return "changes", f"policy {e.target}", f"Правило входа {did}: {e.target}", f"Правило входа «{e.target}» {did}.\n\n{_facts(e, who)}"
    if e.event == "admin.created_cli" or (e.event in ("user.created", "user.updated", "user.deleted")
                                          and (d.get("admin_role") or "admin_role" in (d.get("fields") or []))):
        did = {"user.created": "создан", "user.deleted": "удалён", "admin.created_cli": "создан или сброшен командой на сервере"}.get(e.event, "изменён")
        return "changes", f"admin {e.target}", f"Администратор {did}: {e.target}", \
            f"Учётная запись администратора {e.target}: {did}.\n\n{_facts(e, who, ('Роль', d.get('admin_role') or 'снята' if e.event != 'admin.created_cli' else None))}"
    if e.event.startswith("role."):
        did = {"role.created": "создана", "role.deleted": "удалена"}.get(e.event, "изменена")
        return "changes", f"role {e.target}", f"Роль администратора {did}: {e.target}", f"Роль администратора «{e.target}» {did}.\n\n{_facts(e, who)}"
    if e.event == "service.down":
        return "service", e.target or "", f"Не работает: {e.target}", f"{e.target}: {d.get('message')}\n\n{_facts(e)}"
    if e.event == "service.up":
        return "service", e.target or "", f"Снова работает: {e.target}", f"{e.target}: связь восстановлена.\n\n{_facts(e)}"
    return None


# --------------------------------------------------------------------------------------------------- очередь
def enqueue(session: AsyncSession, channel: str, recipient: str, subject: str, body: str, probe: bool = False) -> NotifyOutbox:
    item = NotifyOutbox(channel=channel, recipient=recipient, subject=" ".join(subject.split())[:255], body=body, probe=probe)
    session.add(item)
    return item


def mailbox(user: User) -> str | None:
    try:
        return check_email(user.email or "")
    except ValueError:
        return None


# ни активного телефона, ни кода, ни мессенджера, ни ключа
NO_FACTOR = (~select(Device.id).where(Device.user_id == User.id, Device.status == "active").exists(),
             ~select(TotpFactor.id).where(TotpFactor.user_id == User.id, TotpFactor.status == "active").exists(),
             ~select(MessengerLink.id).where(MessengerLink.user_id == User.id).exists(),
             ~select(SecurityKey.id).where(SecurityKey.user_id == User.id).exists())


def invite(session: AsyncSession, cfg: Messages, user: User, reenroll: bool = False) -> bool:
    """False — у сотрудника нет почты."""
    to = mailbox(user)
    if to:
        enqueue(session, "email", to, *invitation(cfg, user.display_name or user.login, user.login, reenroll))
    return to is not None


async def admin_targets(session: AsyncSession, cfg: Alerts) -> list[tuple[str, str]]:
    """Куда писать: только действующие администраторы и только через подключённые каналы."""
    stmt = select(User).where(User.admin_role.is_not(None), User.status == "active").order_by(User.login)
    if cfg.recipients:
        stmt = stmt.where(User.id.in_(cfg.recipients))
    users = (await session.scalars(stmt)).all()
    out: list[tuple[str, str]] = []
    if "email" in cfg.channels and (await load(session, Mail)).enabled:
        out += {to.lower(): ("email", to) for to in [*(mailbox(u) for u in users), *cfg.emails] if to}.values()
    kinds = [k for k in await _raw(session, "messengers") if k in cfg.channels]
    links = await session.scalars(select(MessengerLink).where(MessengerLink.user_id.in_([u.id for u in users]), MessengerLink.kind.in_(kinds)))
    return out + [(x.kind, x.external_id) for x in links]


async def _alert(session: AsyncSession, cfg: Alerts, key: str, subject: str, body: str, recovery: bool = False) -> None:
    """Первое сообщение уходит сразу, повторы в течение окна придерживаются: последнее из них отправит `_flush`.
    recovery — «снова работает»: после сообщения о сбое его не придерживаем, но дальше сбои и восстановления объединяются."""
    row = await session.get(NotifyDigest, key[:255])
    if row is None:
        session.add(NotifyDigest(key=key[:255], sent_at=datetime.now(UTC), held=0, subject=subject[:255], body=body))
    elif recovery and not row.held and row.subject != subject:
        row.subject = subject[:255]
    elif row.held or row.sent_at > datetime.now(UTC) - timedelta(minutes=cfg.minutes):
        row.held, row.subject, row.body = row.held + 1, subject[:255], body
        return
    else:
        row.sent_at, row.subject = datetime.now(UTC), subject[:255]
    for channel, to in await admin_targets(session, cfg):
        enqueue(session, channel, to, subject, body)


async def _flush(session: AsyncSession, cfg: Alerts) -> None:
    edge = datetime.now(UTC) - timedelta(minutes=cfg.minutes)
    due = (await session.scalars(select(NotifyDigest).where(NotifyDigest.held > 0, NotifyDigest.sent_at <= edge))).all()
    targets = await admin_targets(session, cfg) if due and cfg.enabled else []
    for row in due:
        for channel, to in targets:
            enqueue(session, channel, to, row.subject, row.body + (f"\n\nПовторилось за это время: {row.held}. Показано последнее." if row.held > 1 else ""))
        row.held, row.sent_at = 0, datetime.now(UTC)
    await session.flush()
    await session.execute(delete(NotifyDigest).where(NotifyDigest.held == 0, NotifyDigest.sent_at <= edge))


# ---------------------------------------------------------------------------------------------- чтение журнала
class Horizon:
    """До какой записи журнала можно читать, ничего не пропустив. Номера выдаются раньше фиксации: запись 5 бывает видна, пока 4 ещё пишется.
    Поэтому номер считается готовым, когда завершились все транзакции, открытые в момент, когда мы его увидели."""

    def __init__(self) -> None:
        self.safe, self._mark = 0, None

    async def read(self, session: AsyncSession) -> int:
        top, oldest, next_ = (await session.execute(text(
            "SELECT (SELECT coalesce(max(id), 0) FROM audit_events), pg_snapshot_xmin(s)::text::bigint, pg_snapshot_xmax(s)::text::bigint "
            "FROM pg_current_snapshot() s"))).one()
        if self._mark and oldest >= self._mark[1]:
            self.safe, self._mark = self._mark[0], None
        self._mark = self._mark or (top, next_)
        return self.safe


async def _rows(session: AsyncSession, name: str, safe: int, lock: bool = False) -> tuple[int, list[AuditEvent]] | None:
    """Место и следующие записи; None — читает другой экземпляр или место не задано."""
    stmt = select(Setting.value).where(Setting.key == f"notify.at.{name}")
    at = (await session.execute(stmt.with_for_update(skip_locked=True) if lock else stmt)).scalar()
    if at is None:
        return None
    return at["id"], (await session.scalars(select(AuditEvent).where(AuditEvent.id > at["id"], AuditEvent.id <= safe).order_by(AuditEvent.id).limit(BATCH))).all()


async def _owner(session: AsyncSession, e: AuditEvent) -> User | None:
    """Чья это запись. В журнале входа логин — как его ввели (бывает DOMAIN\\user), поэтому сначала — по запросу."""
    if ref := e.details.get("request_id"):
        return await session.scalar(select(User).join(AuthRequest, AuthRequest.user_id == User.id).where(AuthRequest.id == uuid.UUID(ref)))
    if e.event == "totp.enrolled":   # выпустил администратор: сотрудник — в target
        try:
            if user := await session.get(User, uuid.UUID(e.target)):
                return user
        except ValueError:
            pass
    return await session.scalar(select(User).where(User.login == (e.target if e.event == "user.created" else e.actor)))


async def _event(session: AsyncSession, e: AuditEvent, mail: Mail, messages: Messages, alerts: Alerts) -> None:
    if mail.enabled and messages.security and (found := staff_text(e)):
        user = await _owner(session, e)
        if user and user.status == "active" and (to := mailbox(user)):
            enqueue(session, "email", to, *found)
    if mail.enabled and messages.auto_invite and e.event == "user.created":
        # вошёл в кабинет сам — уже настраивает, письмо только запутает
        here = select(AdminSession.id).where(AdminSession.user_id == User.id, AdminSession.kind == "portal").exists()
        user = await session.scalar(select(User).where(User.login == e.target, User.status == "active", ~here, *NO_FACTOR))
        if user:
            invite(session, messages, user)
    if alerts.enabled and (hit := admin_text(e)) and hit[0] in alerts.events:
        kind, target, subject, body = hit
        if kind == "denied" and e.details.get("reason") != "push_limited":
            user = await _owner(session, e)
            recent = await session.scalar(select(func.count()).select_from(AuthRequest).where(
                AuthRequest.user_id == user.id, AuthRequest.status == "denied", AuthRequest.decided_at > e.at - timedelta(minutes=DENIAL_MINUTES),
                AuthRequest.decided_at <= e.at + timedelta(seconds=5))) if user else 0
            if recent < DENIALS:   # один отказ — обычное дело, о нём знает сам сотрудник
                return
        await _alert(session, alerts, f"{kind}:{target}", subject, body, recovery=e.event == "service.up")


async def read_events(horizon: Horizon) -> bool:
    """True — порция полная, в журнале может быть ещё."""
    async with sessionmaker()() as session:
        messages, alerts = await load(session, Messages), await load(session, Alerts)
        if not _listening(messages, alerts) or (found := await _rows(session, "events", await horizon.read(session), lock=True)) is None:
            return False
        mail, (_, rows) = await load(session, Mail), found
        for e in rows:
            try:
                async with session.begin_nested():
                    await _event(session, e, mail, messages, alerts)
            except Exception:   # одна странная запись не должна остановить уведомления навсегда
                log.exception("событие %s (%s) пропущено", e.id, e.event)
        await _flush(session, alerts)
        if rows:
            await _put(session, "notify.at.events", {"id": rows[-1].id})
            await events.notify(session, "outbox")
        await session.commit()
        return len(rows) == BATCH


# --------------------------------------------------------------------------------------------------- доставка
async def _claim(channel: str, probes_only: bool) -> NotifyOutbox | None:
    async with sessionmaker()() as session:
        stmt = select(NotifyOutbox).where(NotifyOutbox.channel == channel, NotifyOutbox.status == "queued", NotifyOutbox.next_at <= func.now())
        if probes_only:
            stmt = stmt.where(NotifyOutbox.probe)
        item = await session.scalar(stmt.order_by(NotifyOutbox.probe.desc(), NotifyOutbox.id).limit(1).with_for_update(skip_locked=True))
        if item:   # отметка вместо долгой блокировки: пока идёт отправка, соединение с БД свободно
            item.attempts, item.next_at = item.attempts + 1, datetime.now(UTC) + LEASE
            await session.commit()
        return item


async def _done(item: NotifyOutbox, error: DeliveryError | None) -> None:
    now = datetime.now(UTC)
    values: dict = {"status": "sent", "error": None}
    if error:
        failed = error.final or item.probe or item.created_at < now - GIVE_UP
        values = {"status": "failed" if failed else "queued", "error": str(error)[:500], "next_at": now + timedelta(minutes=min(2 ** (item.attempts - 1), 60))}
    if values["status"] != "queued":
        values["body"] = ""   # отправленное не хранится: в истории нужны адрес, тема и итог
    async with sessionmaker()() as session:
        await session.execute(update(NotifyOutbox).where(NotifyOutbox.id == item.id).values(**values))
        await session.commit()


async def _report(service: str, error: str | None) -> None:
    """Состояние для «Проверки системы»."""
    async with sessionmaker()() as session:
        stmt = insert(Heartbeat).values(service=service, seen_at=datetime.now(UTC), info={"error": error})
        await session.execute(stmt.on_conflict_do_update(index_elements=["service"], set_={"seen_at": stmt.excluded.seen_at, "info": stmt.excluded.info}))
        await session.commit()


class Mailer:
    """Одно соединение на всю очередь."""

    def __init__(self) -> None:
        self._smtp, self._key = None, None

    def _send(self, cfg: Mail, password: str, item: NotifyOutbox) -> None:
        if self._smtp is not None:
            try:
                alive = self._key == (cfg, password) and self._smtp.noop()[0] == 250
            except Exception:  # noqa: BLE001 — сервер закрыл простаивавшее соединение
                alive = False
            if not alive:
                self.close()
        if self._smtp is None:
            self._smtp, self._key = smtp_open(cfg, password), (cfg, password)
        try:
            smtp_send(self._smtp, letter(cfg, item.recipient, item.subject, item.body, f"{item.id}.{int(item.created_at.timestamp())}", cabinet()))
        except DeliveryError as exc:
            if exc.shared:
                self.close()
            raise

    async def send(self, item: NotifyOutbox) -> None:
        async with sessionmaker()() as session:
            cfg, password = await load(session, Mail), await mail_password(session)
        if not cfg.enabled:
            raise DeliveryError("Почта выключена", shared=True)
        await asyncio.to_thread(self._send, cfg, password, item)

    def close(self) -> None:
        if self._smtp is not None:
            self._smtp.close()
            self._smtp = None


async def _send_messenger(item: NotifyOutbox) -> None:
    async with sessionmaker()() as session:
        bot = (await messenger.bots(session)).get(item.channel)
    if bot is None:
        raise DeliveryError(f"Бот {messenger.TITLES[item.channel]} отключён", final=True)
    try:
        async with messenger.http_client(item.channel) as http:
            await messenger.send(http, bot, item.recipient, f"{item.subject}\n\n{item.body}"[:4000])
    except messenger.MessengerError as exc:
        raise DeliveryError(str(exc), final=exc.final) from None


async def _send_syslog_probe(_item: NotifyOutbox) -> None:
    async with sessionmaker()() as session:
        cfg = await load(session, Syslog)
    probe = AuditEvent(id=0, at=datetime.now(UTC), event="notifications.probe", severity="info", actor="system", target=None, ip=None, result="ok",
                       details={"message": "Проверочное сообщение MFA Gate"})
    await asyncio.to_thread(syslog_send, cfg, [syslog_line(event_out(probe), cfg.format)])
    await _report("syslog", None)


async def drain(channel: str, send, paused_until: float) -> float:
    """Отправляет всё, что созрело. Возвращает, до какого момента сервер лучше не трогать."""
    while item := await _claim(channel, probes_only=time.monotonic() < paused_until):
        error = None
        try:
            await send(item)
        except DeliveryError as exc:
            error = exc
        except Exception as exc:
            log.exception("сообщение %s не отправлено", item.id)
            error = DeliveryError(f"Внутренняя ошибка: {type(exc).__name__}")
        await _done(item, error)
        if channel == "email" and (error is None or error.shared):
            await _report("mail", str(error) if error else None)
        if error:
            log.warning("%s: не отправлено: %s", channel, error)
        if error is None:
            paused_until = 0.0
        elif error.shared:
            paused_until = time.monotonic() + PAUSE
    return paused_until


# ----------------------------------------------------------------------------------------------------- syslog
def event_out(e: AuditEvent, req: AuthRequest | None = None) -> dict:
    """Запись журнала для syslog; у входов добавлены поля истории входов."""
    out = {"id": e.id, "time": e.at.isoformat(), "event": e.event, "severity": e.severity, "actor": e.actor, "target": e.target, "ip": e.ip,
           "result": e.result, "details": e.details, "product": "MFA Gate", "version": settings().version}
    if req:
        out["auth"] = {"login": req.login, "resource": req.resource_name, "client": req.client_name, "channel": req.channel, "method": req.method, "status": req.status,
                       "reason": req.reason, "ip": req.source_ip, "nas_ip": req.nas_ip, "started_at": req.created_at.isoformat(),
                       "decided_at": req.decided_at.isoformat() if req.decided_at else None}
    return out


async def send_log(horizon: Horizon) -> bool:
    """Следующая порция журнала. Место сдвигается только после успешной отправки; ошибка уходит наверх."""
    async with sessionmaker()() as session:
        cfg = await load(session, Syslog)
        # блокировка-«флажок» не открывает пишущую транзакцию: медленный приёмник не задерживает Horizon других читателей
        if not cfg.enabled or not await session.scalar(select(func.pg_try_advisory_xact_lock(LOCK_SYSLOG))):
            return False
        found = await _rows(session, "syslog", await horizon.read(session))
        if not found or not found[1]:
            return False
        at, rows = found
        ids = [uuid.UUID(ref) for e in rows if (ref := e.details.get("request_id"))]
        reqs = {str(r.id): r for r in (await session.scalars(select(AuthRequest).where(AuthRequest.id.in_(ids)))).all()}
        lines = [syslog_line(event_out(e, reqs.get(e.details.get("request_id"))), cfg.format) for e in rows]
        await asyncio.to_thread(syslog_send, cfg, lines)
        # условие: за время отправки администратор мог выключить и включить отправку, задав новое место
        await session.execute(update(Setting).where(Setting.key == "notify.at.syslog", Setting.value["id"].as_integer() == at).values(value={"id": rows[-1].id}))
        await session.commit()
    await _report("syslog", None)
    return len(rows) == BATCH


async def syslog_waiting(session: AsyncSession) -> int:
    at = (await _raw(session, "notify.at.syslog")).get("id", 0)
    return await session.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.id > at)) or 0


# ------------------------------------------------------------------------------------------- доступность служб
def transitions(state: dict[str, int], bad: dict[str, str]) -> tuple[dict[str, int], list[str], list[str]]:
    """Сбой считается после двух проверок подряд, чтобы не писать о каждом перезапуске. Возвращает (новое состояние, упали, поднялись)."""
    new = {name: min(state.get(name, 0) + 1, 3) for name in bad}
    return new, [n for n, hits in new.items() if hits == 2], [n for n, hits in state.items() if hits >= 2 and n not in bad]


async def monitor() -> None:
    from . import health   # noqa: PLC0415 — health сам показывает состояние уведомлений
    async with sessionmaker()() as session:
        # проверки зависят от настроек и сети узла: чередуясь, два узла сообщали бы то о сбое, то о восстановлении
        if settings().node and await cluster.primary_alive(session):
            return
        alerts = await load(session, Alerts)
        if not alerts.enabled or "service" not in alerts.events or not await session.scalar(select(func.pg_try_advisory_xact_lock(LOCK_MONITOR))):
            return
        saved = await _raw(session, "notify.monitor")
        if saved.get("at", 0) > time.time() - MONITOR_SECONDS + 5:   # только что проверил другой экземпляр
            return
        found = (await health.checks(session))["checks"]
        state, down, up = transitions(saved.get("state", {}), {c["name"]: c["message"] for c in found if c["status"] == "error"})
        messages, known = {c["name"]: c["message"] for c in found}, {c["name"] for c in found}
        for name in down:
            audit(session, "service.down", target=name[:255], result="fail", severity="critical", message=messages[name])
        for name in up:
            if name in known:   # удалённый каталог не «восстановился»
                audit(session, "service.up", target=name[:255])
        await _put(session, "notify.monitor", {"at": time.time(), "state": state})
        await session.commit()


async def housekeeping(session: AsyncSession) -> None:
    now = datetime.now(UTC)
    await session.execute(update(NotifyOutbox).where(NotifyOutbox.status == "queued", NotifyOutbox.created_at < now - GIVE_UP - LEASE)
                          .values(status="failed", body="", error=func.coalesce(NotifyOutbox.error, "Не удалось отправить за сутки")))
    await session.execute(delete(NotifyOutbox).where(NotifyOutbox.status != "queued", NotifyOutbox.created_at < now - KEEP))


# --------------------------------------------------------------------------------------------- работа в worker
async def _mail_loop() -> None:
    mailer, paused, known = Mailer(), 0.0, {}
    while True:
        try:
            async with sessionmaker()() as session:
                raw = await _raw(session, "notify.mail")
            if raw != known:   # настройки исправили: пауза после прошлой ошибки больше не нужна
                paused, known = 0.0, raw
            if raw.get("enabled"):
                paused = await drain("email", mailer.send, paused)
                mailer.close()
        except Exception:
            log.exception("отправка почты завершилась ошибкой")
        await events.hub.wait("outbox", 5)


async def _messenger_loop() -> None:
    while True:
        for kind in messenger.TITLES:
            try:
                await drain(kind, _send_messenger, 0.0)
            except Exception:
                log.exception("отправка уведомлений в %s завершилась ошибкой", messenger.TITLES[kind])
        await events.hub.wait("outbox", 5)


async def _syslog_loop() -> None:
    horizon, pause = Horizon(), 2.0
    while True:
        try:
            await drain("syslog", _send_syslog_probe, 0.0)
            while await send_log(horizon):
                pass
            pause = 2.0
        except DeliveryError as exc:
            log.warning("syslog: %s", exc)
            pause = min(pause * 2, 60.0)
            try:
                await _report("syslog", str(exc))
            except Exception:
                log.exception("состояние syslog не записано")
        except Exception:
            log.exception("отправка в syslog завершилась ошибкой")
        await events.hub.wait("outbox", pause)


async def _events_loop() -> None:
    horizon, checked = Horizon(), 0.0
    while True:
        try:
            while await read_events(horizon):
                pass
            if time.monotonic() - checked > MONITOR_SECONDS:
                checked = time.monotonic()
                await monitor()
        except Exception:
            log.exception("обработка событий завершилась ошибкой")
        await asyncio.sleep(2)


def start() -> list[asyncio.Task]:
    return [asyncio.create_task(loop()) for loop in (_mail_loop, _messenger_loop, _syslog_loop, _events_loop)]
