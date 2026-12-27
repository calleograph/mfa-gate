"""Разбор сообщений LDAP на границе доверия (RFC 4511): только конверт, bind, расширенный запрос и начало поиска.

Остальное посредник передаёт каталогу теми же байтами. Каждая длина сверяется с границами родителя; неопределённая длина, длинные теги
и длины больше четырёх байт в LDAP не встречаются — это ошибка, а не повод угадывать."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass

SEQUENCE, INTEGER, OCTETS, ENUM = 0x30, 0x02, 0x04, 0x0A
BIND, BIND_RESPONSE, UNBIND, SEARCH, ABANDON, EXTENDED, EXTENDED_RESPONSE = 0x60, 0x61, 0x42, 0x63, 0x50, 0x77, 0x78
# запрос → тег ответа, которым на него отказывают; у unbind и abandon ответа нет
REPLY_TAG = {BIND: BIND_RESPONSE, SEARCH: 0x65, 0x66: 0x67, 0x68: 0x69, 0x4A: 0x6B, 0x6C: 0x6D, 0x6E: 0x6F, EXTENDED: EXTENDED_RESPONSE}
SIMPLE = 0x80
START_TLS, DISCONNECTION = b"1.3.6.1.4.1.1466.20037", b"1.3.6.1.4.1.1466.20036"


class BerError(ValueError):
    pass


@dataclass(frozen=True)
class Message:
    id: int
    op: int
    body: bytes       # содержимое операции
    controls: bytes   # элемент controls целиком или пусто
    raw: bytes


@dataclass(frozen=True)
class Bind:
    name: str
    simple: bool
    password: bytes


def tlv(data: bytes, pos: int, end: int) -> tuple[int, int, int]:
    """(тег, начало содержимого, его конец) элемента, который целиком лежит в data[pos:end]."""
    if pos + 2 > end:
        raise BerError("обрезанный элемент")
    tag, length, start = data[pos], data[pos + 1], pos + 2
    if tag & 0x1F == 0x1F:
        raise BerError("длинный тег")
    if length & 0x80:
        size = length & 0x7F
        if not 1 <= size <= 4 or start + size > end:
            raise BerError("недопустимая длина")
        length, start = int.from_bytes(data[start:start + size]), start + size
    if start + length > end:
        raise BerError("элемент выходит за границы")
    return tag, start, start + length


def _take(data: bytes, pos: int, end: int, expected: int) -> tuple[bytes, int]:
    tag, start, stop = tlv(data, pos, end)
    if tag != expected:
        raise BerError(f"ожидался тег {expected:#x}, получен {tag:#x}")
    return data[start:stop], stop


def _integer(value: bytes) -> int:
    if not 1 <= len(value) <= 4:
        raise BerError("недопустимое целое")
    return int.from_bytes(value, signed=True)


def encode(tag: int, *content: bytes) -> bytes:
    body = b"".join(content)
    size = len(body)
    if size < 0x80:
        return bytes((tag, size)) + body
    length = size.to_bytes((size.bit_length() + 7) // 8)
    return bytes((tag, 0x80 | len(length))) + length + body


def parse(raw: bytes) -> Message:
    tag, pos, end = tlv(raw, 0, len(raw))
    if tag != SEQUENCE or end != len(raw):
        raise BerError("не сообщение LDAP")
    number, pos = _take(raw, pos, end, INTEGER)
    op, start, stop = tlv(raw, pos, end)
    controls = raw[stop:end]
    if controls:
        ctag, _, cstop = tlv(controls, 0, len(controls))
        if ctag != 0xA0 or cstop != len(controls):
            raise BerError("лишние данные после операции")
    message_id = _integer(number)
    if message_id < 0:
        raise BerError("отрицательный номер сообщения")
    return Message(message_id, op, raw[start:stop], controls, raw)


async def read(reader: asyncio.StreamReader, limit: int) -> Message | None:
    """Следующее сообщение; None — собеседник закрыл соединение между сообщениями. Больше limit не читается ни байта содержимого."""
    try:
        head = await reader.readexactly(2)
    except asyncio.IncompleteReadError as exc:
        if exc.partial:
            raise BerError("обрезанное сообщение") from None
        return None
    try:
        if head[0] != SEQUENCE:
            raise BerError("не LDAP")
        length = head[1]
        if length & 0x80:
            if not 1 <= length & 0x7F <= 4:
                raise BerError("недопустимая длина")
            head += (more := await reader.readexactly(length & 0x7F))
            length = int.from_bytes(more)
        if length > limit:
            raise BerError(f"сообщение больше {limit} байт")
        return parse(head + await reader.readexactly(length))
    except asyncio.IncompleteReadError:
        raise BerError("обрезанное сообщение") from None


def parse_bind(body: bytes) -> Bind:
    end = len(body)
    version, pos = _take(body, 0, end, INTEGER)
    if _integer(version) != 3:
        raise BerError("поддерживается только LDAP версии 3")
    name, pos = _take(body, pos, end, OCTETS)
    tag, start, stop = tlv(body, pos, end)
    if stop != end:
        raise BerError("лишние данные в bind")
    try:
        return Bind(name.decode(), tag == SIMPLE, body[start:stop] if tag == SIMPLE else b"")
    except UnicodeDecodeError:
        raise BerError("имя не в UTF-8") from None


def bind_request(message_id: int, name: str, password: bytes, controls: bytes = b"") -> bytes:
    return encode(SEQUENCE, encode(INTEGER, _number(message_id)),
                  encode(BIND, encode(INTEGER, b"\x03"), encode(OCTETS, name.encode()), encode(SIMPLE, password)), controls)


def extended_name(body: bytes) -> bytes:
    return _take(body, 0, len(body), 0x80)[0]


def is_root_dse(body: bytes) -> bool:
    """Чтение корневой записи: её программы запрашивают до входа, чтобы узнать возможности сервера."""
    base, pos = _take(body, 0, len(body), OCTETS)
    scope, _ = _take(body, pos, len(body), ENUM)
    return not base and scope == b"\0"


def _number(value: int) -> bytes:
    return value.to_bytes(value.bit_length() // 8 + 1)


def result(message_id: int, op: int, code: int, text: str = "", name: bytes = b"") -> bytes:
    """Ответ LDAPResult на операцию op; name — responseName расширенного ответа."""
    extra = encode(0x8A, name) if name else b""
    return encode(SEQUENCE, encode(INTEGER, _number(message_id)),
                  encode(REPLY_TAG[op], encode(ENUM, bytes((code,))), encode(OCTETS), encode(OCTETS, text.encode()), extra))


def result_code(message: Message) -> int:
    return _integer(_take(message.body, 0, len(message.body), ENUM)[0])
