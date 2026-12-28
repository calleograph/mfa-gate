"""Кодек RADIUS: тестовые векторы RFC 2865 §7.1 и проверка Message-Authenticator."""
import base64

import pytest

from mfa_gate.radius import packet as rp

SECRET = b"xyzzy5461"
# RFC 2865 §7.1: Access-Request от NAS 192.168.1.16, пользователь nemo, пароль arctangent
RFC_REQUEST = bytes.fromhex(
    "0100003 80f403f9473978057bd83d5cb98f4227a01066e656d6f02120dbe708d93d413ce3196e43f782a0aee0406c0a8011005060000 0003".replace(" ", ""))
RFC_ACCEPT_AUTH = bytes.fromhex("86fe220e7624ba2a1005f6bf9b55e0b2")


def test_rfc_request_decodes_and_password_decrypts():
    pkt = rp.decode(RFC_REQUEST)
    assert pkt.code == rp.ACCESS_REQUEST and pkt.identifier == 0
    assert pkt.text(rp.USER_NAME) == "nemo"
    assert rp.decrypt_password(pkt.get(rp.USER_PASSWORD), SECRET, pkt.authenticator) == "arctangent"


def test_password_roundtrip_long_and_unicode():
    auth = bytes(range(16))
    for pw in ["a", "x" * 16, "пароль-с-юникодом-длиннее-16", "y" * 100]:
        assert rp.decrypt_password(rp.encrypt_password(pw, SECRET, auth), SECRET, auth) == pw


def test_rfc_accept_response_authenticator():
    # RFC 2865 §7.1: Access-Accept с Service-Type=Login, Login-Service=Telnet, Login-IP-Host=192.168.1.3 (без Message-Authenticator)
    import hashlib
    req = rp.decode(RFC_REQUEST)
    attrs = bytes.fromhex("06060000000 10f06000000000e06c0a80103".replace(" ", ""))
    header = bytes([2, req.identifier]) + (20 + len(attrs)).to_bytes(2, "big")
    assert hashlib.md5(header + req.authenticator + attrs + SECRET).digest() == RFC_ACCEPT_AUTH


def test_request_message_authenticator_roundtrip_and_tamper():
    data = rp.encode_request(7, SECRET, [(rp.USER_NAME, b"alice"), (rp.USER_PASSWORD, b"secret")])
    pkt = rp.decode(data)
    assert rp.verify_message_authenticator(data, pkt, SECRET) is True
    assert rp.verify_message_authenticator(data, pkt, b"wrong") is False
    tampered = data[:-1] + bytes([data[-1] ^ 1])
    assert rp.verify_message_authenticator(tampered, rp.decode(tampered), SECRET) is False
    plain = rp.encode_request(8, SECRET, [(rp.USER_NAME, b"alice")], message_authenticator=False)
    assert rp.verify_message_authenticator(plain, rp.decode(plain), SECRET) is None


def test_response_is_verifiable_by_client():
    req_data = rp.encode_request(9, SECRET, [(rp.USER_NAME, b"alice"), (rp.USER_PASSWORD, b"pw")])
    req = rp.decode(req_data)
    resp = rp.encode_response(rp.ACCESS_CHALLENGE, req, SECRET, [(rp.STATE, b"s" * 16), (rp.REPLY_MESSAGE, "Код".encode())])
    assert rp.verify_response(resp, req.authenticator, SECRET)
    parsed = rp.decode(resp)
    assert parsed.code == rp.ACCESS_CHALLENGE and parsed.identifier == 9 and parsed.get(rp.STATE) == b"s" * 16
    # Message-Authenticator ответа считается по Request Authenticator (RFC 3579 §3.2)
    import hashlib
    import hmac
    zeroed = resp[:4] + req.authenticator + resp[20:22] + b"\x00" * 16 + resp[38:]
    assert hmac.new(SECRET, zeroed, hashlib.md5).digest() == parsed.get(rp.MESSAGE_AUTHENTICATOR)


@pytest.mark.parametrize("data", [b"", b"\x01" * 19, bytes.fromhex("0100ffff") + b"\x00" * 16,
                                  bytes.fromhex("01000016") + b"\x00" * 16 + b"\x01\x01"])
def test_malformed_packets_rejected(data):
    with pytest.raises(rp.PacketError):
        rp.decode(data)


def test_response_returns_proxy_state_in_order():
    request = rp.decode(rp.encode_request(7, b"secret", [(rp.PROXY_STATE, b"one"), (rp.USER_NAME, b"u"), (rp.PROXY_STATE, b"two")]))
    reply = rp.decode(rp.encode_response(rp.ACCESS_REJECT, request, b"secret", [(rp.REPLY_MESSAGE, b"no")]))
    assert [v for t, v in reply.attributes if t == rp.PROXY_STATE] == [b"one", b"two"]


def test_password_with_code_in_one_field():
    from mfa_gate.services.authflow import split_password
    assert split_password("p,a,ss,123456") == ("p,a,ss", "123456")
    for plain in ("password123456", "password,12345", "password,1234567", ",123456", "123456", "SCRV1:не base64:x", "SCRV1:a:b:c", "SCRV1"):
        assert split_password(plain) == (plain, None)
    b64 = lambda t: base64.b64encode(t.encode()).decode()   # noqa: E731
    assert split_password(f"SCRV1:{b64('пароль:1,2')}:{b64(' 123456 ')}") == ("пароль:1,2", "123456")
    assert split_password(f"SCRV1:{b64('secret')}:") == ("secret", None), "пустой код — подтверждение на телефоне"


def test_group_attributes_for_gateway():
    out = rp.encode_reply_attributes(["Filter-Id=staff", "filter-id = admins", "Framed-Pool=a", "Framed-Pool=b", "Mikrotik-Address-List=vpn-staff"])
    assert out[:3] == [(11, b"staff"), (11, b"admins"), (88, b"a")], "пул — только первый"
    assert out[3] == (26, b"\x00\x00\x3a\x8c" + bytes([19, 11]) + b"vpn-staff")   # RFC 2865 §5.26: Vendor-Id 14988, тип, длина, значение
    vsa = rp.encode_reply_attributes(["Fortinet-Group-Name=staff", "Cisco-AVPair=shell:priv-lvl=15", "cisco-avpair=ip:inacl#1=permit ip any any", "PaloAlto-User-Group=staff"])
    assert [(v[:4].hex(), v[4], v[6:]) for _, v in vsa] == [("00003044", 1, b"staff"), ("00000009", 1, b"shell:priv-lvl=15"), ("00000009", 1, b"ip:inacl#1=permit ip any any"),
                                                           ("00006375", 5, b"staff")]
    for bad in ("Filter-Id", "Filter-Id=", "Session-Timeout=1", "Class=" + "я" * 101, "Class=a\nb"):
        with pytest.raises(ValueError):
            rp.parse_reply_attribute(bad)


def test_employee_attribute_wins_for_single_values_and_adds_to_multi():
    # authflow кладёт атрибуты сотрудника первыми: одиночный (пул) берётся его, многозначный (Filter-Id) складывается с групповым
    out = rp.encode_reply_attributes(["Framed-Pool=own", "Filter-Id=own", "Framed-Pool=group", "Filter-Id=group"])
    assert out == [(88, b"own"), (11, b"own"), (11, b"group")]


def test_reply_lines_validation_is_shared_by_group_and_employee():
    from pydantic import ValidationError

    from mfa_gate.api.manage import GroupIn, UserRadiusIn
    assert UserRadiusIn(radius_attributes=["filter-id = staff"]).radius_attributes == ["Filter-Id=staff"]
    for model in (UserRadiusIn, GroupIn):
        kwargs = {"name": "g"} if model is GroupIn else {}
        with pytest.raises(ValidationError):
            model(**kwargs, radius_attributes=["User-Name=root"])


def test_framed_ip_is_four_bytes_and_first_wins():
    # RFC 2865 §5.8: адрес — 4 байта, не строка; одиночный атрибут берётся первый (у сотрудника он важнее каталога и группы)
    assert rp.encode_reply_attributes(["Framed-IP-Address=10.0.0.5"]) == [(8, bytes([10, 0, 0, 5]))]
    assert rp.encode_reply_attributes(["Framed-IP-Address=10.0.0.1", "framed-ip-address=10.0.0.9"]) == [(8, bytes([10, 0, 0, 1]))]
    for bad in ("Framed-IP-Address=10.0.0", "Framed-IP-Address=::1", "Framed-IP-Address=a.b.c.d", "Framed-IP-Address=256.1.1.1"):
        with pytest.raises(ValueError):
            rp.parse_reply_attribute(bad)
