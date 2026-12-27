"""Сертификат посредника LDAP: свой, загруженный в панели, или самоподписанный — он создаётся один раз и хранится, чтобы программы могли ему доверять."""
from __future__ import annotations

import ipaddress
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..models import Setting
from ..security.crypto import box

KEY, AAD = "ldap_proxy", b"ldap_proxy:key"


class CertificateError(ValueError):
    """field — поле формы: certificate | key."""

    def __init__(self, field: str, message: str):
        super().__init__(message)
        self.field = field


def _self_signed(host: str) -> tuple[str, str]:
    key, now = ec.generate_private_key(ec.SECP256R1()), datetime.now(UTC)
    try:
        san: x509.GeneralName = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        san = x509.DNSName(host)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=365 * 10))
            .add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)   # чтобы его можно было добавить в доверенные корневые
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode(), _pem(key)


def _pem(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def check(certificate: str, key: str) -> tuple[str, str]:
    """Цепочка и ключ в PEM, приведённые к одному виду. Первым в цепочке — сертификат сервера."""
    try:
        chain = x509.load_pem_x509_certificates(certificate.encode())
    except ValueError:
        raise CertificateError("certificate", "Это не сертификат в формате PEM: нужен текст от BEGIN CERTIFICATE до END CERTIFICATE") from None
    try:
        private = serialization.load_pem_private_key(key.encode(), None)
    except TypeError:
        raise CertificateError("key", "Ключ защищён паролем. Сохраните его без пароля и вставьте снова") from None
    except Exception:  # noqa: BLE001 — библиотека различает десяток причин, администратору важно одно
        raise CertificateError("key", "Это не закрытый ключ в формате PEM") from None
    if private.public_key() != chain[0].public_key():
        raise CertificateError("key", "Ключ не подходит к сертификату. Первым в цепочке должен идти сертификат сервера")
    if chain[0].not_valid_after_utc <= datetime.now(UTC):
        raise CertificateError("certificate", "Срок действия сертификата истёк")
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in chain), _pem(private)


async def save(session: AsyncSession, certificate: str, key: str, own: bool) -> None:
    value = {"certificate": certificate, "key_enc": box().encrypt(key, aad=AAD), "own": own}
    stmt = insert(Setting).values(key=KEY, value=value)
    # самоподписанный не вытесняет то, что успел записать другой процесс
    await session.execute(stmt.on_conflict_do_update(index_elements=["key"], set_={"value": stmt.excluded.value}) if own else stmt.on_conflict_do_nothing())


async def reset(session: AsyncSession) -> None:
    await session.execute(delete(Setting).where(Setting.key == KEY))


async def load(session: AsyncSession) -> dict:
    """{certificate, key_enc, own}; нет ни одного — создаёт самоподписанный. Фиксирует вызывающий."""
    row = await session.get(Setting, KEY, populate_existing=True)
    if row is None:
        await save(session, *_self_signed(urlsplit(settings().public_url).hostname or "localhost"), own=False)
        row = await session.get(Setting, KEY, populate_existing=True)
    return row.value


def private_key(value: dict) -> str:
    return box().decrypt(value["key_enc"], aad=AAD)


def describe(value: dict) -> dict:
    cert = x509.load_pem_x509_certificates(value["certificate"].encode())[0]
    names: list[str] = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [*san.get_values_for_type(x509.DNSName), *map(str, san.get_values_for_type(x509.IPAddress))]
    except x509.ExtensionNotFound:
        pass
    return {"own": value["own"], "subject": cert.subject.rfc4514_string(), "names": names, "expires_at": cert.not_valid_after_utc.isoformat(),
            "fingerprint": cert.fingerprint(hashes.SHA256()).hex(":").upper(), "pem": value["certificate"]}
