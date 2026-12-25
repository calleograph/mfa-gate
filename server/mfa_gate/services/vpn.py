"""Настройки встроенного VPN-шлюза, его ключи и профиль для сотрудников (docs/adr/0018).

Профиль один на всех: в нём адрес, сертификат ЦС и ключ tls-crypt, но нет ничего, что пускает без логина, пароля и второго фактора.
Ключи создаются при первом обращении и лежат в БД зашифрованными мастер-ключом — попадают в резервную копию вместе с остальным.
"""
from __future__ import annotations

import ipaddress
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..models import Resource, Setting
from ..security.crypto import box

RESOURCE_NAME = "VPN MFA Gate"
SERVER_CN = "mfa-gate-vpn"
ANY = "0.0.0.0/0"   # маршрут «весь трафик через VPN»
DOMAIN_RE = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))+")


class VpnConfig(BaseModel):
    """Меняется в панели. Значения попадают в конфигурацию OpenVPN и правила nftables, поэтому всё проверяется здесь."""
    pool: str = "10.91.0.0/22"                                      # адреса подключённых сотрудников
    networks: list[str] = Field(default_factory=list, max_length=64)   # куда можно ходить через VPN; 0.0.0.0/0 — весь трафик
    dns: list[str] = Field(default_factory=list, max_length=4)
    domain: str = ""
    session_hours: int = Field(12, ge=1, le=168)                    # сколько переподключаться без пароля и второго фактора

    @field_validator("pool")
    @classmethod
    def _pool(cls, v: str) -> str:
        net = ipaddress.IPv4Network(v.strip())
        if not net.is_private or not 16 <= net.prefixlen <= 28:
            raise ValueError("нужна частная сеть IPv4 от /16 до /28, например 10.91.0.0/22")
        return str(net)

    @field_validator("networks")
    @classmethod
    def _networks(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(str(ipaddress.IPv4Network(n.strip())) for n in v if n.strip()))

    @field_validator("dns")
    @classmethod
    def _dns(cls, v: list[str]) -> list[str]:
        return [str(ipaddress.IPv4Address(a.strip())) for a in v if a.strip()]

    @field_validator("domain")
    @classmethod
    def _domain(cls, v: str) -> str:
        v = v.strip().lower()
        if v and not DOMAIN_RE.fullmatch(v):
            raise ValueError("нужно имя домена, например corp.example.org")
        return v

    @model_validator(mode="after")
    def _overlap(self) -> VpnConfig:
        pool = ipaddress.IPv4Network(self.pool)
        if clash := [n for n in self.networks if n != ANY and ipaddress.IPv4Network(n).subnet_of(pool)]:
            raise ValueError(f"сеть {clash[0]} входит в адреса клиентов {self.pool}")
        return self


async def load(session: AsyncSession) -> VpnConfig:
    row = await session.get(Setting, "vpn", populate_existing=True)
    return VpnConfig(**row.value) if row else VpnConfig()


async def save(session: AsyncSession, cfg: VpnConfig) -> None:
    stmt = insert(Setting).values(key="vpn", value=cfg.model_dump())
    await session.execute(stmt.on_conflict_do_update(index_elements=["key"], set_={"value": stmt.excluded.value}))


async def resource(session: AsyncSession) -> Resource:
    """Ресурс, на который ссылаются политики и история входов. Переименованный находится по сохранённому id, удалённый создаётся заново."""
    row = await session.get(Setting, "vpn_resource")
    found = await session.get(Resource, uuid.UUID(row.value["id"])) if row else None
    if found is None:
        await session.execute(insert(Resource).values(id=uuid.uuid4(), name=RESOURCE_NAME, kind="vpn", description="Встроенный VPN-шлюз", enabled=True)
                              .on_conflict_do_nothing(index_elements=["name"]))
        found = await session.scalar(select(Resource).where(Resource.name == RESOURCE_NAME))
        stmt = insert(Setting).values(key="vpn_resource", value={"id": str(found.id)})
        await session.execute(stmt.on_conflict_do_update(index_elements=["key"], set_={"value": stmt.excluded.value}))
    return found


# ------------------------------------------------------------------------------------------------------- ключи
def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def _new_ca() -> tuple[str, str]:
    key, now = ec.generate_private_key(ec.SECP256R1()), datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(_name("MFA Gate VPN CA")).issuer_name(_name("MFA Gate VPN CA")).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=365 * 25))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return _pem(key), cert.public_bytes(serialization.Encoding.PEM).decode()


def server_certificate(ca_key_pem: str, ca_pem: str) -> tuple[str, str]:
    """Сертификат сервера выпускается при каждом запуске шлюза: срок не надо отслеживать, закрытый ключ живёт только в памяти контейнера."""
    ca_key, ca = serialization.load_pem_private_key(ca_key_pem.encode(), None), x509.load_pem_x509_certificate(ca_pem.encode())
    key, now = ec.generate_private_key(ec.SECP256R1()), datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(_name(SERVER_CN)).issuer_name(ca.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=365 * 5))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=True, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return _pem(key), cert.public_bytes(serialization.Encoding.PEM).decode()


def _new_tls_crypt() -> str:
    raw = secrets.token_hex(256)
    lines = "\n".join(raw[i:i + 32] for i in range(0, 512, 32))
    return f"-----BEGIN OpenVPN Static key V1-----\n{lines}\n-----END OpenVPN Static key V1-----\n"


async def keys(session: AsyncSession) -> dict:
    """{ca, ca_key, tls_crypt}; api и шлюз могут обратиться одновременно — создаёт ключи только один из них."""
    row = await session.get(Setting, "vpn_keys")
    if row is None:
        ca_key, ca = _new_ca()
        value = {"ca": ca, "ca_key": box().encrypt(ca_key, aad=b"vpn:ca_key"), "tls_crypt": box().encrypt(_new_tls_crypt(), aad=b"vpn:tls_crypt")}
        await session.execute(insert(Setting).values(key="vpn_keys", value=value).on_conflict_do_nothing(index_elements=["key"]))
        await session.commit()
        row = await session.get(Setting, "vpn_keys")
    return {"ca": row.value["ca"], **{k: box().decrypt(row.value[k], aad=f"vpn:{k}".encode()) for k in ("ca_key", "tls_crypt")}}


# ----------------------------------------------------------------------------------------------------- профиль
def enabled() -> bool:
    return bool(settings().vpn_host)


def profile(ca: str, tls_crypt: str) -> str:
    cfg = settings()
    name = re.sub(r"[^\w .-]", "", cfg.server_name).strip() or "MFA Gate"
    return f"""# Профиль VPN «{name}»: откройте в программе MFA Gate VPN, логин и пароль — как при входе в рабочий компьютер
client
dev tun
proto {cfg.vpn_proto}
remote {cfg.vpn_host} {cfg.vpn_port}
nobind
persist-tun
resolv-retry infinite
remote-cert-tls server
verify-x509-name {SERVER_CN} name
auth-user-pass
auth-retry interact
setenv CLIENT_CERT 0
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
verb 3
<ca>
{ca.strip()}
</ca>
<tls-crypt>
{tls_crypt.strip()}
</tls-crypt>
"""
