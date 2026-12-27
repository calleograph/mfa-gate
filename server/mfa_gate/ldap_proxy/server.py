"""Посредник LDAP: программа подключается сюда вместо домена, запросы уходят в каталог, а вход сотрудника подтверждается вторым фактором.

- Программа определяется по адресу (самая узкая сеть); неизвестный адрес — соединение закрывается без ответа.
- До входа разрешено только чтение корневой записи каталога. Анонимный вход, пароль без имени и SASL/NTLM — отказ с записью в журнал.
- Bind сотрудника: имя → запись каталога (services/ldap.resolve) → пароль и второй фактор (authflow.begin) → bind в каталоге под найденным DN,
  а не под присланным именем: иначе каталог мог бы понять имя иначе, и подтвердил бы вход один, а вошёл другой.
- На каждый bind — новое соединение с каталогом: ответы на запросы прежней учётной записи не смешиваются с новыми.
- Любая ошибка — отказ. Программа ушла, не дождавшись, — запрос на телефоне закрывается.
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import os
import ssl
import tempfile
import time
import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert

from ..config import LDAP_PROXY_PORT, LDAP_PROXY_TLS_PORT
from ..db import sessionmaker
from ..models import Heartbeat, LdapDirectory, LdapProxyClient, Resource
from ..services import authflow, events, ldap, ldap_proxy
from ..services.audit import audit
from ..services.policy import norm_name
from . import ber

log = logging.getLogger("mfa_gate.ldap_proxy")
ALIVE = "/tmp/ldap-proxy.alive"  # noqa: S108 — tmpfs контейнера, файл пульса для healthcheck
MAX_CONNECTIONS, MAX_PER_ADDRESS = 1000, 300
MAX_BIND, MAX_REQUEST, MAX_RESPONSE = 64 << 10, 4 << 20, 64 << 20   # до входа программа шлёт только bind и чтение корневой записи
LOGIN_SECONDS, IDLE_SECONDS, STALL_SECONDS = 60, 900, 60
RELOAD_SECONDS = 10
SUCCESS, PROTOCOL_ERROR, METHOD_NOT_SUPPORTED, NEED_TLS, INAPPROPRIATE, INVALID_CREDENTIALS, NOT_ALLOWED, UNAVAILABLE, UNWILLING = \
    0, 2, 7, 13, 48, 49, 50, 52, 53


@dataclass(frozen=True)
class Client:
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    row: LdapProxyClient
    resource: Resource
    directory: LdapDirectory


def _context(value: dict | None = None) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if value:
        with tempfile.NamedTemporaryFile("w", suffix=".pem") as fh:   # права 600; ssl читает ключ только из файла
            fh.write(value["certificate"] + ldap_proxy.private_key(value))
            fh.flush()
            context.load_cert_chain(fh.name)
    return context


class Proxy:
    def __init__(self) -> None:
        self.clients: list[Client] = []
        # новый сертификат — новый контекст: в старом остались бы оба, если типы ключей разные, и сервер мог бы предъявить прежний
        self.context = self.current = _context()
        self.context.sni_callback = self._pick
        self.certificate: dict | None = None
        self.open: Counter[str] = Counter()
        self.noted: dict[tuple, float] = {}
        self.requests = self.dropped = 0

    # ------------------------------------------------------------------------------------------ настройки
    async def reload(self) -> None:
        async with sessionmaker()() as session:
            rows = (await session.execute(select(LdapProxyClient, Resource, LdapDirectory).join(Resource, Resource.id == LdapProxyClient.resource_id)
                                          .join(LdapDirectory, LdapDirectory.id == LdapProxyClient.directory_id)
                                          .where(LdapProxyClient.enabled, LdapDirectory.enabled))).all()
            certificate = await ldap_proxy.load(session)
            await session.commit()
        self.clients = sorted((Client(ipaddress.ip_network(a), *row) for row in rows for a in row[0].addresses), key=lambda c: c.network.prefixlen, reverse=True)
        if certificate != self.certificate:
            self.current, self.certificate = _context(certificate), certificate

    def _pick(self, connection: ssl.SSLObject, _name: str | None, _context: ssl.SSLContext) -> None:
        connection.context = self.current

    def client_for(self, address: str) -> Client | None:
        ip = ipaddress.ip_address(address)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return next((c for c in self.clients if ip.version == c.network.version and ip in c.network), None)

    async def note(self, reason: str, address: str, client: Client | None = None, **details) -> None:
        """Отказ — в журнал, но не чаще раза в минуту на адрес и причину: программа повторяет одну и ту же ошибку при каждом входе."""
        now, key = time.monotonic(), (address, reason)
        self.noted = {k: t for k, t in self.noted.items() if now - t < 60}
        if key in self.noted or len(self.noted) > 1000:
            return
        self.noted[key] = now
        details = {k: v.replace("\0", "") if isinstance(v, str) else v for k, v in details.items()}   # PostgreSQL не хранит нулевой байт
        log.warning("%s (%s): отказ, %s", address, client.row.name if client else "неизвестный адрес", reason)
        async with sessionmaker()() as session:
            audit(session, "ldap_proxy.refused", target=client.row.name if client else None, ip=address, result="fail", severity="warning",
                  reason=reason, **details)
            await session.commit()

    # ---------------------------------------------------------------------------------------- соединения
    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        address = (writer.get_extra_info("peername") or ("0.0.0.0",))[0]  # noqa: S104 — собеседник уже отключился
        self.open[address] += 1
        try:
            client = self.client_for(address)
            if client is None:
                self.dropped += 1
                await self.note("unknown_address", address)
            elif self.open.total() > MAX_CONNECTIONS or self.open[address] > MAX_PER_ADDRESS:
                self.dropped += 1
                await self.note("too_many_connections", address, client)
            else:
                await Connection(self, client, address, reader, writer).run()
        except (OSError, TimeoutError) as exc:   # обрыв и тайм-аут — обычное завершение
            log.debug("%s: %s", address, type(exc).__name__)
        except Exception:
            log.exception("ошибка соединения %s", address)
        finally:
            self.open[address] -= 1
            if not self.open[address]:
                del self.open[address]
            writer.close()
            with contextlib.suppress(OSError, TimeoutError):
                async with asyncio.timeout(5):
                    await writer.wait_closed()
            writer.transport.abort()


class Connection:
    def __init__(self, proxy: Proxy, client: Client, address: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.proxy, self.client, self.address, self.reader, self.writer = proxy, client, address, reader, writer
        self.upstream: asyncio.StreamWriter | None = None
        self.pump: asyncio.Task | None = None
        self.bound = False
        self.active = time.monotonic()

    @property
    def encrypted(self) -> bool:
        return self.writer.get_extra_info("sslcontext") is not None

    async def run(self) -> None:
        async with sessionmaker()() as session:
            await session.execute(update(LdapProxyClient).where(LdapProxyClient.id == self.client.row.id).values(last_seen_at=datetime.now(UTC)))
            await session.commit()
        reading: asyncio.Task | None = None
        login_deadline = time.monotonic() + LOGIN_SECONDS
        try:
            while True:
                reading = reading or asyncio.create_task(ber.read(self.reader, MAX_REQUEST if self.bound else MAX_BIND))
                await asyncio.wait({reading, *([self.pump] if self.pump else [])}, timeout=RELOAD_SECONDS, return_when=asyncio.FIRST_COMPLETED)
                if self.pump and self.pump.done():   # каталог закрыл соединение
                    return
                if not reading.done():
                    now = time.monotonic()
                    # программу выключили или перенастроили; вошедшая молчит слишком долго; не вошедшая тянет время
                    if self._revoked() or now - self.active > IDLE_SECONDS or (not self.bound and now > login_deadline):
                        return
                    continue
                message, reading = reading.result(), None
                self.active = time.monotonic()
                if message is None or message.op == ber.UNBIND or self._revoked():
                    return
                self.proxy.requests += 1
                if message.id == 0:
                    raise ber.BerError("номер сообщения 0")
                if message.op == ber.BIND:
                    reading = await self._bind(message)
                    login_deadline = time.monotonic() + LOGIN_SECONDS
                elif message.op == ber.EXTENDED and ber.extended_name(message.body) == ber.START_TLS:
                    await self._start_tls(message)
                elif self.bound or (message.op == ber.SEARCH and ber.is_root_dse(message.body)):
                    if self.upstream is None:
                        answers, self.upstream = await ldap.open_stream(self.client.directory)
                        self.pump = asyncio.create_task(self._answers(answers))
                    await self._forward(message.raw)
                elif message.op in ber.REPLY_TAG:
                    await self.proxy.note("not_authenticated", self.address, self.client)
                    await self._reply(message, NOT_ALLOWED, "Сначала войдите: анонимные запросы не принимаются")
        except ber.BerError as exc:
            await self.proxy.note("malformed", self.address, self.client, error=str(exc))
            await self._send(ber.result(0, ber.EXTENDED, PROTOCOL_ERROR, str(exc), ber.DISCONNECTION))
        except ldap.LdapError as exc:
            await self.proxy.note("directory_unavailable", self.address, self.client, error=str(exc))
            await self._send(ber.result(0, ber.EXTENDED, UNAVAILABLE, "Каталог недоступен", ber.DISCONNECTION))
        finally:
            if reading is not None:
                reading.cancel()
                await asyncio.gather(reading, return_exceptions=True)
            await self._disconnect()

    def _revoked(self) -> bool:
        """Программу выключили, удалили или перевели на другой каталог или ресурс; прочие изменения действуют со следующего bind."""
        old, new = self.client, self.proxy.client_for(self.address)
        if new is None or (new.row.id, new.directory.id, new.resource.id) != (old.row.id, old.directory.id, old.resource.id):
            return True
        self.client = new
        return False

    # ------------------------------------------------------------------------------------------ пересылка
    async def _send(self, data: bytes) -> None:
        self.writer.write(data)
        async with asyncio.timeout(STALL_SECONDS):
            await self.writer.drain()

    async def _reply(self, message: ber.Message, code: int, text: str = "") -> None:
        name = ber.START_TLS if message.op == ber.EXTENDED and ber.extended_name(message.body) == ber.START_TLS else b""
        await self._send(ber.result(message.id, message.op, code, text, name))

    async def _forward(self, data: bytes) -> None:
        self.upstream.write(data)
        async with asyncio.timeout(STALL_SECONDS):
            await self.upstream.drain()

    async def _answers(self, reader: asyncio.StreamReader) -> None:
        """Ответы каталога — целыми сообщениями: при новом bind поток не должен оборваться на середине ответа."""
        with contextlib.suppress(OSError, TimeoutError, ber.BerError):
            while (message := await ber.read(reader, MAX_RESPONSE)) is not None:
                self.active = time.monotonic()
                await self._send(message.raw)

    async def _disconnect(self) -> None:
        self.bound = False
        if self.pump is not None:
            self.pump.cancel()
            await asyncio.gather(self.pump, return_exceptions=True)
        if self.upstream is not None:
            self.upstream.transport.abort()
        self.pump = self.upstream = None

    async def _start_tls(self, message: ber.Message) -> None:
        if self.encrypted:
            return await self._reply(message, PROTOCOL_ERROR, "Соединение уже зашифровано")
        await self._disconnect()
        # данные, присланные открыто вслед за StartTLS, нельзя принять за зашифрованные; поля нет — тоже отказ
        if getattr(self.reader, "_buffer", b"?"):
            raise ber.BerError("данные до завершения StartTLS")
        await self._reply(message, SUCCESS)
        await self.writer.start_tls(self.proxy.context, ssl_handshake_timeout=10)

    # ----------------------------------------------------------------------------------------------- вход
    async def _bind(self, message: ber.Message) -> asyncio.Task | None:
        """Возвращает уже начатое чтение следующего сообщения: во время ожидания телефона так видно, что программа отключилась."""
        bind = ber.parse_bind(message.body)
        await self._disconnect()
        refusal = None
        if not bind.simple:
            refusal = ("sasl", METHOD_NOT_SUPPORTED, "Поддерживается только простой вход (simple bind): SASL, NTLM и Kerberos выключите в программе")
        elif not bind.password:
            refusal = ("empty_password" if bind.name else "anonymous", UNWILLING if bind.name else INAPPROPRIATE, "Вход без пароля не принимается")
        elif not (self.encrypted or self.client.row.allow_plain):
            refusal = ("not_encrypted", NEED_TLS, "Нужно шифрование: LDAPS или StartTLS")
        elif not self.client.resource.enabled:
            refusal = ("resource_disabled", UNWILLING, authflow.REASONS["resource_disabled"])
        if refusal:
            await self.proxy.note(refusal[0], self.address, self.client, login=bind.name[:255])
            await self._reply(message, *refusal[1:])
            return None

        checking = asyncio.create_task(self._check(bind))
        reading = asyncio.create_task(ber.read(self.reader, MAX_REQUEST))
        try:
            await asyncio.wait({checking, reading}, return_when=asyncio.FIRST_COMPLETED)
            if not checking.done() and ((following := reading.result()) is None or following.op == ber.UNBIND):
                raise ConnectionResetError("программа не дождалась ответа")
            code, text, name, password = await checking
            if code != SUCCESS:
                await self._reply(message, code, text)
                return reading
            answers = await self._connect_as(message, name, password)
            if answers is not None:
                self.bound = True
                self.pump = asyncio.create_task(self._answers(answers))
            return reading
        except BaseException:
            for task in (checking, reading):
                task.cancel()
            await asyncio.gather(checking, reading, return_exceptions=True)
            raise

    async def _connect_as(self, message: ber.Message, name: str, password: bytes) -> asyncio.StreamReader | None:
        """Bind в каталоге; его ответ программа получает как есть. None — каталог отказал."""
        reader, self.upstream = await ldap.open_stream(self.client.directory)
        await self._forward(ber.bind_request(message.id, name, password, message.controls))
        async with asyncio.timeout(self.client.directory.timeout):
            answer = await ber.read(reader, MAX_RESPONSE)
        if answer is None or answer.op != ber.BIND_RESPONSE or answer.id != message.id:
            raise ldap.LdapError("unavailable", "каталог не ответил на вход")
        accepted = ber.result_code(answer) == SUCCESS
        if not accepted:
            await self._disconnect()
            await self.proxy.note("directory_refused", self.address, self.client, login=name[:255], ldap_result=ber.result_code(answer))
        await self._send(answer.raw)
        return reader if accepted else None

    def _is_service(self, *names: str) -> bool:
        return bool({norm_name(n) for n in names} & {norm_name(a) for a in self.client.row.service_accounts})

    async def _check(self, bind: ber.Bind) -> tuple[int, str, str, bytes]:
        """(код, текст, имя для каталога, пароль для каталога)."""
        client = self.client
        denied = lambda code, text: (code, text, "", b"")   # noqa: E731
        if self._is_service(bind.name):   # пароль проверит сам каталог
            return SUCCESS, "", bind.name, bind.password
        try:
            found = await ldap.resolve(client.directory, bind.name)
        except ldap.LdapError as exc:
            await self.proxy.note("directory_unavailable", self.address, client, error=str(exc))
            return denied(UNAVAILABLE, "Каталог недоступен")
        if found and self._is_service(*found):
            return SUCCESS, "", found[0], bind.password
        try:
            password, otp = authflow.split_password(bind.password.decode())
        except UnicodeDecodeError:
            return denied(INVALID_CREDENTIALS, authflow.GENERIC_PRIMARY)
        login = (found[1] if found else bind.name.replace("\0", ""))[:255]
        async with sessionmaker()() as session:
            outcome = await authflow.begin(session, login=login, password=password, otp=otp, resource=client.resource, channel="ldap",
                                           client_name=client.row.name, nas_ip=self.address, prompt=False, directory=client.directory)
            await session.commit()
        if outcome.status == "pending":
            outcome = await self._wait(outcome.request_id)
        if outcome.status != "accept" or not found:
            unavailable = outcome.reason == "directory_unavailable" or outcome.status == "accept"   # принят, но записи не нашли: каталог менялся по ходу
            return denied(UNAVAILABLE if unavailable else INVALID_CREDENTIALS, outcome.message)
        return SUCCESS, "", found[0], password.encode()

    async def _wait(self, request_id: uuid.UUID) -> authflow.Outcome:
        try:
            req = await authflow.wait_push(sessionmaker(), request_id)
        except asyncio.CancelledError:   # запрос больше никому не нужен: не оставляем его висеть на телефоне
            async with sessionmaker()() as session:
                await authflow.expire(session, request_id)
                await session.commit()
            raise
        if req is not None and req.status == "approved":
            return authflow.Outcome("accept", None, request_id)
        reason = req.reason if req is not None else None
        return authflow.Outcome("reject", reason, request_id, authflow.REASONS.get(reason or "", "Вход отклонён"))


async def heartbeat(proxy: Proxy) -> None:
    while True:
        try:
            await proxy.reload()
            async with sessionmaker()() as session:
                info = {"clients": len({c.row.id for c in proxy.clients}), "open": proxy.open.total(), "requests": proxy.requests, "dropped": proxy.dropped}
                stmt = insert(Heartbeat).values(service="ldap-proxy", seen_at=datetime.now(UTC), info=info)
                await session.execute(stmt.on_conflict_do_update(index_elements=["service"], set_={"seen_at": stmt.excluded.seen_at, "info": stmt.excluded.info}))
                await session.commit()
            Path(ALIVE).write_text(str(int(time.time())))
        except Exception as exc:  # noqa: BLE001 — БД недоступна: новые входы отклоняются, открытые соединения работают
            log.warning("heartbeat: %s", type(exc).__name__)
        await asyncio.sleep(RELOAD_SECONDS)


async def serve() -> None:
    os.umask(0o077)
    events.hub.start()
    proxy = Proxy()
    await proxy.reload()
    host = "0.0.0.0"  # noqa: S104 — в контейнере, наружу публикует compose
    servers = [await asyncio.start_server(proxy.handle, host, LDAP_PROXY_PORT),
               await asyncio.start_server(proxy.handle, host, LDAP_PROXY_TLS_PORT, ssl=proxy.context, ssl_handshake_timeout=10)]
    log.info("посредник LDAP слушает %s (LDAP) и %s (LDAPS), адресов программ: %d", LDAP_PROXY_PORT, LDAP_PROXY_TLS_PORT, len(proxy.clients))
    try:
        await heartbeat(proxy)
    finally:
        for server in servers:
            server.close()
