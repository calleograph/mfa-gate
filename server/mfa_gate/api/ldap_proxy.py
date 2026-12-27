"""Раздел «Программы по LDAP»: кто подключается к посреднику LDAP и какой сертификат он предъявляет (ldap_proxy/server.py)."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..db import get_session
from ..models import Heartbeat, LdapDirectory, LdapProxyClient
from ..services import ldap_proxy
from ..services.audit import audit
from .deps import Principal, need
from .manage import _404, _cidr, _dt, client_resource

router = APIRouter(prefix="/api/v1/ldap-proxy", tags=["ldap-proxy"])


def _bad(field: str, message: str) -> HTTPException:
    return HTTPException(422, {"code": "validation", "message": message, "fields": [{"field": field, "message": message}]})


class ProxyClientIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    addresses: list[str] = Field(min_length=1, max_length=100, description="IP-адреса или сети серверов программы")
    directory_id: uuid.UUID
    resource_id: uuid.UUID | None = Field(None, description="Пусто — ресурс с названием программы создаётся сам")
    service_accounts: list[str] = Field([], max_length=50, description="DN или логин: вход без второго фактора")
    allow_plain: bool = Field(False, description="Принимать пароль без LDAPS и StartTLS")
    enabled: bool = True

    @field_validator("addresses")
    @classmethod
    def _addresses(cls, v: list[str]) -> list[str]:
        found = list(dict.fromkeys(_cidr(a) for a in v if a.strip()))
        if not found:
            raise ValueError("нужен хотя бы один адрес")
        return found

    @field_validator("service_accounts")
    @classmethod
    def _accounts(cls, v: list[str]) -> list[str]:
        found = list(dict.fromkeys(a.strip() for a in v if a.strip()))
        if any(len(a) > 1024 for a in found):
            raise ValueError("имя длиннее 1024 символов")
        return found


def client_out(c: LdapProxyClient) -> dict:
    return {"id": str(c.id), "name": c.name, "addresses": c.addresses, "directory_id": str(c.directory_id), "resource_id": str(c.resource_id),
            "service_accounts": c.service_accounts, "allow_plain": c.allow_plain, "enabled": c.enabled, "last_seen_at": _dt(c.last_seen_at),
            "created_at": _dt(c.created_at)}


@router.get("")
async def list_clients(_: Principal = Depends(need("ldap:read")), session: AsyncSession = Depends(get_session)):
    """Включён ли посредник, его порты и сертификат, подключённые программы."""
    rows = (await session.scalars(select(LdapProxyClient).order_by(LdapProxyClient.name))).all()
    out = {"enabled": settings().ldap_proxy, "running": False, "address": settings().published_ldap, "certificate": None,
           "items": [client_out(c) for c in rows], "total": len(rows)}
    if settings().ldap_proxy:
        beat = await session.get(Heartbeat, "ldap-proxy")
        out["running"] = beat is not None and beat.seen_at > datetime.now(UTC) - timedelta(seconds=60)
        out["certificate"] = ldap_proxy.describe(await ldap_proxy.load(session))
        await session.commit()
    return out


async def _save(session: AsyncSession, client: LdapProxyClient, body: ProxyClientIn, p: Principal) -> None:
    directory = _404(await session.get(LdapDirectory, body.directory_id))
    if not directory.bind_dn:   # без неё не узнать, чья запись стоит за присланным именем
        raise _bad("directory_id", "В настройках этого домена не указана учётная запись домена. Укажите её: «Домен (AD)» → «Изменить»")
    for other in (await session.scalars(select(LdapProxyClient).where(LdapProxyClient.id != client.id))).all():
        if both := set(other.addresses) & set(body.addresses):
            raise _bad("addresses", f"Адрес {both.pop()} уже указан у программы «{other.name}»")
    client.resource_id = await client_resource(session, client, body, p, "app", "ldap_proxy")
    for k in ("name", "addresses", "directory_id", "service_accounts", "allow_plain", "enabled"):
        setattr(client, k, getattr(body, k))


def _details(body: ProxyClientIn) -> dict:
    return {"addresses": body.addresses, "service_accounts": body.service_accounts, "allow_plain": body.allow_plain, "enabled": body.enabled,
            "severity": "warning" if body.allow_plain or body.service_accounts else "info"}


@router.post("", status_code=201)
async def create_client(body: ProxyClientIn, p: Principal = Depends(need("ldap:write")), session: AsyncSession = Depends(get_session)):
    client = LdapProxyClient(id=uuid.uuid4())
    await _save(session, client, body, p)
    session.add(client)
    audit(session, "ldap_proxy.created", actor=p.name, target=body.name, ip=p.ip, **_details(body))
    await session.commit()
    return client_out(client)


class CertificateIn(BaseModel):
    certificate: str = Field(max_length=65536, description="PEM: сертификат сервера, за ним промежуточные")
    key: str = Field(max_length=16384, description="Закрытый ключ PEM без пароля; обратно не выдаётся")


@router.put("/certificate")
async def put_certificate(body: CertificateIn, p: Principal = Depends(need("ldap:write")), session: AsyncSession = Depends(get_session)):
    """Свой сертификат. Посредник начнёт предъявлять его в течение 10 секунд, открытые соединения не прерываются."""
    try:
        certificate, key = ldap_proxy.check(body.certificate, body.key)
    except ldap_proxy.CertificateError as exc:
        raise _bad(exc.field, str(exc)) from None
    await ldap_proxy.save(session, certificate, key, own=True)
    return await _certificate_changed(session, p)


@router.delete("/certificate")
async def reset_certificate(p: Principal = Depends(need("ldap:write")), session: AsyncSession = Depends(get_session)):
    """Новый самоподписанный сертификат вместо текущего."""
    await ldap_proxy.reset(session)
    return await _certificate_changed(session, p)


async def _certificate_changed(session: AsyncSession, p: Principal) -> dict:
    out = ldap_proxy.describe(await ldap_proxy.load(session))
    audit(session, "ldap_proxy.certificate", actor=p.name, target=out["subject"], ip=p.ip, severity="warning", own=out["own"], fingerprint=out["fingerprint"])
    await session.commit()
    return out


@router.put("/{client_id}")
async def update_client(client_id: uuid.UUID, body: ProxyClientIn, p: Principal = Depends(need("ldap:write")), session: AsyncSession = Depends(get_session)):
    client = _404(await session.get(LdapProxyClient, client_id))
    await _save(session, client, body, p)
    audit(session, "ldap_proxy.updated", actor=p.name, target=client.name, ip=p.ip, **_details(body))
    await session.commit()
    return client_out(client)


@router.delete("/{client_id}", status_code=204)
async def delete_client(client_id: uuid.UUID, p: Principal = Depends(need("ldap:write")), session: AsyncSession = Depends(get_session)):
    client = _404(await session.get(LdapProxyClient, client_id))
    audit(session, "ldap_proxy.deleted", actor=p.name, target=client.name, ip=p.ip, severity="warning")
    await session.delete(client)
    await session.commit()
