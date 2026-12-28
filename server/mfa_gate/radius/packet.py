"""Кодек RADIUS (RFC 2865 — Access-Request/Accept/Reject/Challenge, RFC 3579 — Message-Authenticator). Только стандартная библиотека."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
import struct
from dataclasses import dataclass, field

ACCESS_REQUEST, ACCESS_ACCEPT, ACCESS_REJECT, ACCESS_CHALLENGE, STATUS_SERVER = 1, 2, 3, 11, 12

USER_NAME, USER_PASSWORD, CHAP_PASSWORD, NAS_IP_ADDRESS = 1, 2, 3, 4
REPLY_MESSAGE, STATE, CLASS, SESSION_TIMEOUT = 18, 24, 25, 27
CALLING_STATION_ID, NAS_IDENTIFIER, PROXY_STATE, CHAP_CHALLENGE = 31, 32, 33, 60
TUNNEL_PASSWORD, EAP_MESSAGE, MESSAGE_AUTHENTICATOR = 69, 79, 80

MAX_PACKET = 4096

# атрибуты, которые группа может передать шлюзу: имя → (тип, код производителя, повторяется ли в одном ответе)
# номера сверены со словарями FreeRADIUS; только строковые атрибуты
VENDOR_SPECIFIC, MIKROTIK = 26, 14988
MICROSOFT, MS_CHAP_MPPE_KEYS, MS_MPPE_KEYS = 311, 12, (16, 17)   # RFC 2548: зашифрованы общим секретом
REPLY_ATTRIBUTES: dict[str, tuple[int, int | None, bool]] = {
    "Filter-Id": (11, None, True), "Class": (CLASS, None, True), "Framed-Pool": (88, None, False),
    "Mikrotik-Group": (3, MIKROTIK, False), "Mikrotik-Address-List": (19, MIKROTIK, True),
    "Fortinet-Group-Name": (1, 12356, True), "Cisco-AVPair": (1, 9, True), "ASA-Group-Policy": (25, 3076, False),
    "PaloAlto-User-Group": (5, 25461, True), "PaloAlto-Admin-Role": (1, 25461, False), "SonicWall-User-Group": (3, 8741, True),
    "CP-Gaia-User-Role": (229, 2620, False), "Juniper-Local-User-Name": (1, 2636, False), "NS-User-Group": (3, 3224, True),
    "Aruba-User-Role": (1, 14823, False), "Citrix-User-Groups": (16, 66, True),
    "Framed-IP-Address": (8, None, False),   # RFC 2865 §5.8: 4 байта, не строка — см. IPV4_ATTRIBUTES
}
IPV4_ATTRIBUTES = frozenset({"Framed-IP-Address"})


class PacketError(ValueError):
    pass


@dataclass
class Packet:
    code: int
    identifier: int
    authenticator: bytes
    attributes: list[tuple[int, bytes]] = field(default_factory=list)

    def get(self, attr: int) -> bytes | None:
        return next((v for t, v in self.attributes if t == attr), None)

    def text(self, attr: int) -> str | None:
        value = self.get(attr)
        return value.decode("utf-8", "replace").replace("\0", "") if value is not None else None


    @property
    def eap(self) -> bytes:
        return b"".join(v for t, v in self.attributes if t == EAP_MESSAGE)


def decode(data: bytes) -> Packet:
    if len(data) < 20 or len(data) > MAX_PACKET:
        raise PacketError("длина пакета вне допустимого диапазона")
    code, identifier, length = struct.unpack("!BBH", data[:4])
    if length < 20 or length > len(data):
        raise PacketError("поле Length не совпадает с размером")
    attrs, pos = [], 20
    while pos < length:
        if pos + 2 > length:
            raise PacketError("обрезанный атрибут")
        atype, alen = data[pos], data[pos + 1]
        if alen < 2 or pos + alen > length:
            raise PacketError("неверная длина атрибута")
        attrs.append((atype, data[pos + 2:pos + alen]))
        pos += alen
    return Packet(code, identifier, data[4:20], attrs)


def parse_reply_attribute(line: str) -> tuple[str, str]:
    """«Filter-Id=staff» → (каноническое имя, значение); ValueError с понятным текстом — для формы группы."""
    raw, sep, value = line.partition("=")
    name = next((n for n in REPLY_ATTRIBUTES if n.lower() == raw.strip().lower()), None)
    value = value.strip()
    if not sep or name is None:
        raise ValueError(f"«{line.strip()}»: нужна запись Имя=значение, имя — одно из: {', '.join(REPLY_ATTRIBUTES)}")
    if not value or len(value.encode()) > 200 or not value.isprintable():
        raise ValueError(f"{name}: значение от 1 до 200 байт, без управляющих символов")
    if name in IPV4_ATTRIBUTES:
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            raise ValueError(f"{name}: нужен IPv4-адрес, например 10.0.0.5") from None
    return name, value


def encode_reply_attributes(lines: list[str], limit: int = 16) -> list[tuple[int, bytes]]:
    """Атрибуты групп пользователя для Access-Accept: без повторов; однозначные (пул, профиль) — только первый."""
    out: list[tuple[int, bytes]] = []
    seen: set[str] = set()
    for line in dict.fromkeys(lines):
        name, value = parse_reply_attribute(line)
        atype, vendor, multiple = REPLY_ATTRIBUTES[name]
        if name in seen and not multiple:
            continue
        seen.add(name)
        data = ipaddress.IPv4Address(value).packed if name in IPV4_ATTRIBUTES else value.encode()
        out.append((atype, data) if vendor is None else (VENDOR_SPECIFIC, struct.pack("!IBB", vendor, atype, len(data) + 2) + data))
    return out[:limit]


def _encode_attrs(attributes: list[tuple[int, bytes]]) -> bytes:
    out = b""
    for atype, value in attributes:
        if len(value) > 253:
            raise PacketError(f"атрибут {atype} длиннее 253 байт")
        out += struct.pack("!BB", atype, len(value) + 2) + value
    return out


def _md5(*parts: bytes) -> bytes:
    return hashlib.md5(b"".join(parts), usedforsecurity=False).digest()


def _chain(value: bytes, secret: bytes, seed: bytes, *, decrypt: bool) -> bytes:
    """Шифр RADIUS (RFC 2865 §5.2, RFC 2868 §3.5): ключ каждого блока зависит от предыдущего зашифрованного."""
    if not value or len(value) % 16:
        raise PacketError("неверная длина зашифрованного значения")
    out, prev = b"", seed
    for i in range(0, len(value), 16):
        block = bytes(a ^ b for a, b in zip(value[i:i + 16], _md5(secret, prev), strict=True))
        out += block
        prev = value[i:i + 16] if decrypt else block
    return out


def decrypt_password_bytes(value: bytes, secret: bytes, authenticator: bytes) -> bytes:
    if len(value) > 128:
        raise PacketError("неверная длина User-Password")
    return _chain(value, secret, authenticator, decrypt=True).rstrip(b"\x00")


def decrypt_password(value: bytes, secret: bytes, authenticator: bytes) -> str:
    return decrypt_password_bytes(value, secret, authenticator).decode("utf-8", "replace")


def encrypt_password(password: str | bytes, secret: bytes, authenticator: bytes) -> bytes:
    raw = password if isinstance(password, bytes) else password.encode()
    return _chain(raw + b"\x00" * (-len(raw) % 16 or (16 if not raw else 0)), secret, authenticator, decrypt=False)


def recrypt(attributes: list[tuple[int, bytes]], old: tuple[bytes, bytes], new: tuple[bytes, bytes]) -> list[tuple[int, bytes]]:
    """Атрибуты ответа, зашифрованные общим секретом, — под другой секрет и запрос. old и new: (секрет, Request Authenticator)."""
    salt = secrets.randbits(15)

    def salted(value: bytes) -> bytes:   # соль + блоки (RFC 2548 §2.4.2, RFC 2868 §3.5); соль в пакете не повторяется, старший бит — всегда 1
        nonlocal salt
        plain = _chain(value[2:], old[0], old[1] + value[:2], decrypt=True)
        salt = (salt + 1) & 0x7FFF
        fresh = (0x8000 | salt).to_bytes(2)
        return fresh + _chain(plain, new[0], new[1] + fresh, decrypt=False)

    def microsoft(value: bytes) -> bytes:
        out, pos = b"", 0
        while pos < len(value):
            size = value[pos + 1] if pos + 1 < len(value) else 0
            if size < 2 or pos + size > len(value):
                raise PacketError("неверный атрибут производителя")
            kind, body = value[pos], value[pos + 2:pos + size]
            if kind in MS_MPPE_KEYS:
                body = salted(body)
            elif kind == MS_CHAP_MPPE_KEYS:
                body = _chain(_chain(body, *old, decrypt=True), *new, decrypt=False)
            out += bytes((kind, size)) + body
            pos += size
        return out

    vendor = struct.pack("!I", MICROSOFT)
    return [(t, v[:1] + salted(v[1:])) if t == TUNNEL_PASSWORD else (t, vendor + microsoft(v[4:])) if t == VENDOR_SPECIFIC and v[:4] == vendor else (t, v)
            for t, v in attributes]


def eap_mschap_name(eap: bytes) -> str | None:
    """Имя, для которого посчитан ответ EAP-MSCHAPv2 вне туннеля; None — другое сообщение. Шлюз его не сверяет с User-Name."""
    if len(eap) < 59 or (eap[0], eap[4], eap[5]) != (2, 26, 2):
        return None
    return eap[59:int.from_bytes(eap[2:4])].decode("utf-8", "replace")


def _with_zeroed_ma(data: bytes) -> bytes | None:
    """Копия пакета с обнулённым значением Message-Authenticator (для HMAC) или None, если атрибута нет."""
    pos, length = 20, struct.unpack("!H", data[2:4])[0]
    while pos < length:
        atype, alen = data[pos], data[pos + 1]
        if atype == MESSAGE_AUTHENTICATOR:
            if alen != 18:
                return None
            return data[:pos + 2] + b"\x00" * 16 + data[pos + 18:]
        pos += alen
    return None


def verify_message_authenticator(data: bytes, packet: Packet, secret: bytes) -> bool | None:
    """True/False — атрибут есть и верен/неверен, None — атрибута нет."""
    value = packet.get(MESSAGE_AUTHENTICATOR)
    if value is None:
        return None
    zeroed = _with_zeroed_ma(data)
    if zeroed is None:
        return False
    return hmac.compare_digest(hmac.new(secret, zeroed[:struct.unpack("!H", data[2:4])[0]], hashlib.md5).digest(), value)


def encode_response(code: int, request: Packet, secret: bytes, attributes: list[tuple[int, bytes]]) -> bytes:
    """Ответ с Message-Authenticator первым атрибутом (RFC 3579 + рекомендация против BlastRADIUS) и Response Authenticator."""
    # Proxy-State возвращается без изменений и в том же порядке (RFC 2865 §5.33): иначе промежуточный RADIUS-прокси отбросит ответ
    proxy_state = [(t, v) for t, v in request.attributes if t == PROXY_STATE]
    attrs = _encode_attrs([(MESSAGE_AUTHENTICATOR, b"\x00" * 16), *attributes, *proxy_state])
    length = 20 + len(attrs)
    header = struct.pack("!BBH", code, request.identifier, length)
    ma = hmac.new(secret, header + request.authenticator + attrs, hashlib.md5).digest()
    attrs = attrs[:2] + ma + attrs[18:]
    return header + _md5(header, request.authenticator, attrs, secret) + attrs


def encode_request(identifier: int, secret: bytes, attributes: list[tuple[int, bytes]], authenticator: bytes | None = None,
                   message_authenticator: bool = True) -> bytes:
    """Access-Request (для тестов, диагностики и CLI-проверки). User-Password передаётся открытым и шифруется здесь."""
    authenticator = authenticator or secrets.token_bytes(16)
    attrs = [(t, encrypt_password(v, secret, authenticator) if t == USER_PASSWORD else v) for t, v in attributes]
    if message_authenticator:
        attrs = [(MESSAGE_AUTHENTICATOR, b"\x00" * 16), *attrs]
    body = _encode_attrs(attrs)
    data = struct.pack("!BBH", ACCESS_REQUEST, identifier, 20 + len(body)) + authenticator + body
    if message_authenticator:
        ma = hmac.new(secret, data, hashlib.md5).digest()
        data = data[:22] + ma + data[38:]
    return data


def decode_ip(value: bytes | None) -> str | None:
    return ".".join(str(b) for b in value) if value is not None and len(value) == 4 else None


def verify_response(data: bytes, request_authenticator: bytes, secret: bytes) -> bool:
    expected = _md5(data[:4], request_authenticator, data[20:], secret)
    return hmac.compare_digest(expected, data[4:20])


def verify_response_ma(data: bytes, packet: Packet, request_authenticator: bytes, secret: bytes) -> bool | None:
    """Message-Authenticator ответа считается от Request Authenticator запроса (RFC 3579 §3.2)."""
    return verify_message_authenticator(data[:4] + request_authenticator + data[20:], packet, secret)


def readdress(response: bytes, first: Packet, second: Packet, secret: bytes) -> bytes:
    """Готовый ответ на first — для того же запроса, который шлюз прислал новым пакетом."""
    done = decode(response)
    attrs = [(t, v) for t, v in done.attributes if t not in (MESSAGE_AUTHENTICATOR, PROXY_STATE)]
    return encode_response(done.code, second, secret, recrypt(attrs, (secret, first.authenticator), (secret, second.authenticator)))
