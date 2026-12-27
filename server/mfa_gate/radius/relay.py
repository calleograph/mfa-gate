"""Обмен с другим RADIUS-сервером, который проверяет пароль (NPS и подобные): PAP, CHAP, MS-CHAPv2 и EAP уходят ему без разбора.

Подлинность ответа — Response Authenticator и Message-Authenticator; непроверенный ответ не принимается, ожидание продолжается.
Разговор EAP продолжает тот же сервер, который его начал: его номер дописан к State, поэтому перезапуск и вторая копия MFA Gate разговор не рвут."""
from __future__ import annotations

import asyncio
import logging
import secrets
import time
from dataclasses import dataclass

from ..config import settings
from . import packet as rp

log = logging.getLogger("mfa_gate.radius")
MARK = b"mfa-up-"   # State чужого сервера отличается от своего (16 байт UUID)
DOWN_SECONDS = 60.0
OWN = (rp.MESSAGE_AUTHENTICATOR, rp.PROXY_STATE, rp.STATE)   # у каждого участка пути свои


class Unavailable(Exception):
    pass


@dataclass(frozen=True)
class Upstream:
    hosts: tuple[str, ...]
    port: int
    timeout: int
    secret: bytes


@dataclass(frozen=True)
class Reply:
    packet: rp.Packet
    authenticator: bytes   # Request Authenticator нашего запроса: им зашифрованы ключи в ответе
    secret: bytes
    server: int

    def attributes(self, request: rp.Packet, secret: bytes) -> list[tuple[int, bytes]]:
        """Атрибуты ответа для шлюза, приславшего request."""
        attrs = [(t, v) for t, v in self.packet.attributes if t not in OWN]
        state = self.packet.get(rp.STATE)
        return rp.recrypt(attrs, (self.secret, self.authenticator), (secret, request.authenticator)) + \
            ([(rp.STATE, MARK + str(self.server).encode() + state)] if state is not None else [])


class _Exchange(asyncio.DatagramProtocol):
    def __init__(self, request: bytes, secret: bytes, name: str) -> None:
        self.request, self.secret, self.name = request, secret, name
        self.done: asyncio.Future[rp.Packet | None] = asyncio.get_running_loop().create_future()

    def datagram_received(self, data: bytes, _addr) -> None:
        if self.done.done():
            return
        try:
            pkt = rp.decode(data)
        except rp.PacketError:
            return
        if pkt.identifier != self.request[1] or pkt.code not in (rp.ACCESS_ACCEPT, rp.ACCESS_REJECT, rp.ACCESS_CHALLENGE):
            return
        data = data[:int.from_bytes(data[2:4])]
        signed = rp.verify_response_ma(data, pkt, self.request[4:20], self.secret)
        if not rp.verify_response(data, self.request[4:20], self.secret) or signed is False:
            log.warning("ответ RADIUS-сервера %s отброшен: подпись не сошлась, проверьте общий секрет", self.name)
        elif signed is None and settings().radius_require_message_authenticator:
            log.warning("ответ RADIUS-сервера %s отброшен: нет Message-Authenticator, обновите сервер", self.name)
        else:
            self.done.set_result(pkt)

    def error_received(self, _exc: Exception) -> None:   # порт закрыт: ждать нечего
        if not self.done.done():
            self.done.set_result(None)


class Relay:
    def __init__(self) -> None:
        self.down: dict[tuple[str, int], float] = {}   # молчавший сервер минуту спрашивают последним

    async def ask(self, up: Upstream, request: rp.Packet, password: bytes | None) -> Reply:
        """password — открытый пароль PAP вместо User-Password из request, зашифрованного секретом шлюза."""
        state = request.get(rp.STATE)
        attrs = [(t, v) for t, v in request.attributes if t not in (*OWN, rp.USER_PASSWORD)]
        if password is not None:
            attrs.append((rp.USER_PASSWORD, password))
        if request.get(rp.CHAP_PASSWORD) and request.get(rp.CHAP_CHALLENGE) is None:   # вызовом служил Request Authenticator, а он у нас другой
            attrs.append((rp.CHAP_CHALLENGE, request.authenticator))
        order = sorted(range(len(up.hosts)), key=lambda i: self.down.get((up.hosts[i], up.port), 0) > time.monotonic())
        if state is not None:
            server = int(state[len(MARK):len(MARK) + 1])
            if server >= len(up.hosts):
                raise Unavailable
            order = [server]
            attrs.append((rp.STATE, state[len(MARK) + 1:]))
        for i in order:
            data = rp.encode_request(secrets.randbelow(256), up.secret, attrs)
            pkt = await self._exchange(up.hosts[i], up, data)
            if pkt is not None:
                self.down.pop((up.hosts[i], up.port), None)
                return Reply(pkt, data[4:20], up.secret, i)
            self.down[up.hosts[i], up.port] = time.monotonic() + DOWN_SECONDS
            log.warning("RADIUS-сервер %s:%s не ответил", up.hosts[i], up.port)
        raise Unavailable

    async def _exchange(self, host: str, up: Upstream, data: bytes) -> rp.Packet | None:
        try:
            async with asyncio.timeout(up.timeout):
                transport, protocol = await asyncio.get_running_loop().create_datagram_endpoint(lambda: _Exchange(data, up.secret, host), remote_addr=(host, up.port))
        except (OSError, TimeoutError):   # имя не разрешается, нет маршрута
            return None
        try:
            for _ in range(3):   # тот же пакет: сервер узнаёт повтор и не проверяет пароль заново
                transport.sendto(data)
                await asyncio.wait({protocol.done}, timeout=up.timeout / 3)
                if protocol.done.done():
                    return protocol.done.result()
            return None
        finally:
            transport.close()
