"""Модель данных. Пользователь один на все источники (local/ldap); административная роль — поле пользователя, а не отдельная учётная запись."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (BigInteger, Boolean, DateTime, ForeignKey, Index, Integer, SmallInteger, String, Text, UniqueConstraint, func, text)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


def _id() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


def _created() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = _id()
    login: Mapped[str] = mapped_column(String(255), unique=True, index=True)   # всегда в нижнем регистре
    display_name: Mapped[str] = mapped_column(String(255), default="")
    email: Mapped[str | None] = mapped_column(String(255))
    phone: Mapped[str | None] = mapped_column(String(64))                      # для SMS; несколько номеров — через «;»
    extra: Mapped[dict] = mapped_column(JSONB, default=dict, server_default=text("'{}'::jsonb"))   # свои поля организации
    # «Имя=значение» (packet.REPLY_ATTRIBUTES) сверх групповых; при совпадении одиночного атрибута сотрудника важнее группы
    radius_attributes: Mapped[list] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    # то же из каталога по domain.radius_map: обновляется при каждом чтении; пропавшее в каталоге исчезает
    directory_radius_attributes: Mapped[list] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    source: Mapped[str] = mapped_column(String(16), default="local")          # local | ldap
    directory_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("ldap_directories.id", ondelete="SET NULL"))
    external_id: Mapped[str | None] = mapped_column(String(255), index=True)  # objectGUID / entryUUID
    password_hash: Mapped[str | None] = mapped_column(String(255))            # только для local
    status: Mapped[str] = mapped_column(String(16), default="active")         # active | disabled
    disabled_by_sync: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))   # вернётся в группу — включим сами
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)   # временный пароль первого администратора
    # первый подтверждённый второй фактор; после него самостоятельная регистрация по одному паролю закрыта (только разрешение администратора)
    mfa_enrolled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    admin_role: Mapped[str | None] = mapped_column(String(32))                # superadmin | admin | operator | auditor | AdminRole.id.hex
    directory_groups: Mapped[list] = mapped_column(JSONB, default=list)       # снимок групп каталога с последнего входа
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # отозван фактор, сменён пароль, отключена запись: более ранние подтверждения «не спрашивать повторно» не учитывает
    remember_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()

    groups: Mapped[list[Group]] = relationship(secondary="user_groups", back_populates="users", lazy="selectin")


class Group(Base):
    __tablename__ = "groups"
    id: Mapped[uuid.UUID] = _id()
    name: Mapped[str] = mapped_column(String(255), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    # имя или DN группы каталога: участники каталога считаются членами этой группы без ручного добавления
    directory_group: Mapped[str | None] = mapped_column(String(1024))
    # «Имя=значение» (packet.REPLY_ATTRIBUTES): передаётся VPN-шлюзу в Access-Accept, шлюз назначает по ним права
    radius_attributes: Mapped[list] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    session_minutes: Mapped[int | None] = mapped_column(Integer)               # срок бездействия в личном кабинете; пусто — общий
    created_at: Mapped[datetime] = _created()

    users: Mapped[list[User]] = relationship(secondary="user_groups", back_populates="groups", lazy="raise")


class AdminRole(Base):
    """Своя роль администратора: права из deps.AREAS. group_ids — только сотрудники этих групп; пусто — все.
    Удалённая группа остаётся в списке: ограничение не должно пропасть вместе с ней."""
    __tablename__ = "admin_roles"
    id: Mapped[uuid.UUID] = _id()
    name: Mapped[str] = mapped_column(String(128), unique=True)
    permissions: Mapped[list] = mapped_column(JSONB, default=list)
    group_ids: Mapped[list] = mapped_column(JSONB, default=list)
    created_at: Mapped[datetime] = _created()


class UserGroup(Base):
    __tablename__ = "user_groups"
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    group_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), primary_key=True)


class Device(Base):
    __tablename__ = "devices"
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    platform: Mapped[str] = mapped_column(String(32), default="android")
    app_version: Mapped[str] = mapped_column(String(32), default="")
    status: Mapped[str] = mapped_column(String(16), default="active")          # active | revoked
    secret_hash: Mapped[str] = mapped_column(String(64))                       # SHA-256(device_secret), hex
    public_key: Mapped[str] = mapped_column(Text)                              # SPKI DER, base64url
    push_provider: Mapped[str] = mapped_column(String(16), default="none")     # fcm | hms | unifiedpush | none
    push_token_enc: Mapped[str | None] = mapped_column(Text)
    number_match: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))   # приложение умеет спросить число с экрана входа
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()


class ActiveSyncDevice(Base):
    """Почтовое устройство (Exchange ActiveSync) у сайта с режимом «ActiveSync»: пара сотрудник + DeviceId. Пока не одобрено — «ожидает» (services/webgate.py)."""
    __tablename__ = "activesync_devices"
    __table_args__ = (UniqueConstraint("resource_id", "user_id", "device_id"),)
    id: Mapped[uuid.UUID] = _id()
    resource_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("resources.id", ondelete="CASCADE"))
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    device_id: Mapped[str] = mapped_column(String(64))
    source_ip: Mapped[str | None] = mapped_column(String(64))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()


class TotpFactor(Base):
    __tablename__ = "totp_factors"
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128), default="Аутентификатор")
    secret_enc: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default="pending")         # pending | active
    params: Mapped[dict | None] = mapped_column(JSONB)                         # аппаратный токен: digits, period, algorithm
    last_step: Mapped[int | None] = mapped_column(BigInteger)                  # защита от повтора принятого кода
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()


class SecurityKey(Base):
    """Ключ безопасности WebAuthn: services/webauthn.py. Закрытой части здесь нет, поэтому запись не шифруется."""
    __tablename__ = "security_keys"
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    rp_id: Mapped[str] = mapped_column(String(255))                            # имя сайта, к которому браузер привязал ключ
    credential_id: Mapped[str] = mapped_column(String(64), unique=True)        # SHA-256: сами идентификаторы бывают до килобайта
    public_key: Mapped[str] = mapped_column(Text)
    sign_count: Mapped[int] = mapped_column(BigInteger, default=0)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()


class MessengerLink(Base):
    """Учётная запись Telegram, MAX или eXpress, которой сотрудник подтверждает вход. Одна запись мессенджера — один сотрудник."""
    __tablename__ = "messenger_links"
    __table_args__ = (UniqueConstraint("kind", "external_id"),)
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(16))                              # telegram | max | express
    external_id: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(128), default="")
    chat_id: Mapped[str | None] = mapped_column(String(64))                    # eXpress: личная переписка с ботом, куда шлются запросы
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()


class OneTimeToken(Base):
    """Одноразовые токены: привязка устройства, аварийный вход администратора."""
    __tablename__ = "one_time_tokens"
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    purpose: Mapped[str] = mapped_column(String(32))                           # enroll_device | emergency_admin | backup_code | reenroll | link_* | sso_code | …
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    data: Mapped[dict | None] = mapped_column(JSONB)                           # sso_code: запрос сайта
    created_by: Mapped[str] = mapped_column(String(255), default="system")
    created_at: Mapped[datetime] = _created()


class Resource(Base):
    """Защищаемый ресурс: VPN-шлюз, приложение. К нему привязаны RADIUS- и API-клиенты, на него ссылаются политики."""
    __tablename__ = "resources"
    id: Mapped[uuid.UUID] = _id()
    name: Mapped[str] = mapped_column(String(255), unique=True)
    kind: Mapped[str] = mapped_column(String(32), default="vpn")               # vpn | server | app | other
    description: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = _created()


class SsoApp(Base):
    """Сайт каталога: единый вход (oidc, saml) или публикация через веб-шлюз (web). Название, описание и выключатель — у ресурса."""
    __tablename__ = "sso_apps"
    id: Mapped[uuid.UUID] = _id()
    resource_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("resources.id", ondelete="CASCADE"), unique=True)
    protocol: Mapped[str] = mapped_column(String(8))                           # oidc | saml | web | rdp | ssh
    client_id: Mapped[str] = mapped_column(String(512), unique=True)           # SAML: Entity ID сайта; web: внешнее имя сайта; rdp, ssh: случайное
    secret_hash: Mapped[str | None] = mapped_column(String(64))                # пусто — сайт без сервера, обязателен PKCE
    redirect_uris: Mapped[list] = mapped_column(JSONB, default=list)           # SAML: адреса ACS
    launch_url: Mapped[str] = mapped_column(String(1024), default="")          # куда ведёт плитка в личном кабинете
    name_id: Mapped[str] = mapped_column(String(16), default="login")          # SAML: login | email | id
    attributes: Mapped[dict] = mapped_column(JSONB, default=dict, server_default=text("'{}'::jsonb"))   # SAML: имя у сайта → поле сотрудника; пусто — обычные
    logout_url: Mapped[str] = mapped_column(String(1024), default="", server_default="")   # SAML: куда отвечать на запрос выхода
    groups: Mapped[list] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))   # кому виден и открывается; пусто — всем
    category: Mapped[str] = mapped_column(String(64), default="", server_default="")   # раздел каталога в кабинете
    gateway: Mapped[dict | None] = mapped_column(JSONB)                        # web: services/webgate.py; rdp, ssh: services/desk.py
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()

    resource: Mapped[Resource] = relationship(lazy="joined")


class RadiusClient(Base):
    __tablename__ = "radius_clients"
    id: Mapped[uuid.UUID] = _id()
    resource_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("resources.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    address: Mapped[str] = mapped_column(String(64))                           # IP или CIDR источника запросов
    secret_enc: Mapped[str] = mapped_column(Text)
    nas_identifier: Mapped[str | None] = mapped_column(String(255))            # если задан — обязан совпасть
    # mfa_gate — пароль проверяет MFA Gate; gateway — шлюз уже проверил пароль сам и присылает пустой пароль или OTP;
    # radius — пароль проверяет другой RADIUS-сервер (radius/relay.py)
    first_factor: Mapped[str] = mapped_column(String(16), default="mfa_gate")
    upstream: Mapped[dict | None] = mapped_column(JSONB)                       # radius: host, port, backup, timeout, secret_enc
    # предлагать выбор способа через Access-Challenge; шлюз должен уметь показать запрос
    ask_method: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    # нет ни одного способа подтверждения — вместо отказа показать через Access-Challenge адрес кабинета
    offer_setup: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    # пауза перед Access-Reject, секунды 0–10: отказ уходит позже, остальные пакеты при этом не ждут
    reject_delay: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()


class LdapProxyClient(Base):
    """Программа, которая проверяет вход по LDAP через посредник (ldap_proxy/server.py)."""
    __tablename__ = "ldap_proxy_clients"
    id: Mapped[uuid.UUID] = _id()
    resource_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("resources.id", ondelete="CASCADE"), index=True)
    directory_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("ldap_directories.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    addresses: Mapped[list] = mapped_column(JSONB, default=list)               # IP и CIDR серверов программы
    service_accounts: Mapped[list] = mapped_column(JSONB, default=list)        # DN или логин: вход без второго фактора
    allow_plain: Mapped[bool] = mapped_column(Boolean, default=False)          # принимать пароль без TLS
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()


class ApiClient(Base):
    __tablename__ = "api_clients"
    id: Mapped[uuid.UUID] = _id()
    name: Mapped[str] = mapped_column(String(255))
    key_id: Mapped[str] = mapped_column(String(32), unique=True)
    secret_hash: Mapped[str] = mapped_column(String(64))
    scopes: Mapped[list] = mapped_column(JSONB, default=list)
    resource_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("resources.id", ondelete="SET NULL"))
    allowed_cidrs: Mapped[list] = mapped_column(JSONB, default=list)           # пусто — любой адрес
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()


class LdapDirectory(Base):
    __tablename__ = "ldap_directories"
    id: Mapped[uuid.UUID] = _id()
    name: Mapped[str] = mapped_column(String(255), unique=True)
    kind: Mapped[str] = mapped_column(String(16), default="ad")                # ad | openldap
    hosts: Mapped[list] = mapped_column(JSONB, default=list)                   # несколько контроллеров: перебор при недоступности
    port: Mapped[int] = mapped_column(Integer, default=636)
    encryption: Mapped[str] = mapped_column(String(16), default="ldaps")       # ldaps | starttls | none
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True)
    ca_cert: Mapped[str | None] = mapped_column(Text)                          # PEM, если CA не из системного набора
    bind_dn: Mapped[str] = mapped_column(String(1024), default="")
    bind_password_enc: Mapped[str | None] = mapped_column(Text)
    base_dn: Mapped[str] = mapped_column(String(1024))
    user_filter: Mapped[str] = mapped_column(String(1024), default="(&(objectClass=user)(objectCategory=person))")
    login_attribute: Mapped[str] = mapped_column(String(64), default="sAMAccountName")
    id_attribute: Mapped[str] = mapped_column(String(64), default="objectGUID")
    name_attribute: Mapped[str] = mapped_column(String(64), default="displayName")
    email_attribute: Mapped[str] = mapped_column(String(64), default="mail")
    phone_attribute: Mapped[str] = mapped_column(String(64), default="mobile")
    nested_groups: Mapped[bool] = mapped_column(Boolean, default=True)
    allowed_groups: Mapped[list] = mapped_column(JSONB, default=list)          # пусто — вход разрешён всем найденным
    # «атрибут каталога=Атрибут RADIUS», до 8: значение сотрудника уходит в ответ RADIUS (services/ldap.parse_radius_map)
    radius_map: Mapped[list] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    timeout: Mapped[int] = mapped_column(Integer, default=5)
    priority: Mapped[int] = mapped_column(Integer, default=10)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # личный кабинет: смена пароля (в том числе истёкшего) и сброс забытого — services/ldap.py, api/portal.py
    password_change: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    password_reset: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    # вход по Kerberos: keytab службы HTTP/<имя> (шифруется как bind_password_enc), область домена (realm) — принципалы только из неё
    netbios: Mapped[str] = mapped_column(String(64), default="", server_default="")   # краткое имя домена для ДОМЕН\логин; пусто — первая часть Base DN
    kerberos: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    kerberos_realm: Mapped[str | None] = mapped_column(String(255))
    kerberos_keytab_enc: Mapped[str | None] = mapped_column(Text)
    # синхронизация пользователей с группами (services/dirsync.py); 0 часов — выключена
    sync_groups: Mapped[list] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    sync_hours: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    sync_disable: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    sync_max_loss: Mapped[int] = mapped_column(Integer, default=20, server_default="20")   # %: пропало больше — никого не отключаем
    sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sync_result: Mapped[dict | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = _created()


class Policy(Base):
    """Правила проверяются по возрастанию priority, применяется первое совпавшее. Нет совпадений — MFA обязателен (безопасное умолчание)."""
    __tablename__ = "policies"
    id: Mapped[uuid.UUID] = _id()
    name: Mapped[str] = mapped_column(String(255))
    priority: Mapped[int] = mapped_column(Integer, default=100)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    resource_ids: Mapped[list] = mapped_column(JSONB, default=list)            # пусто — любой ресурс
    groups: Mapped[list] = mapped_column(JSONB, default=list)                  # пусто — любой пользователь
    exclude_groups: Mapped[list] = mapped_column(JSONB, default=list)
    action: Mapped[str] = mapped_column(String(16), default="mfa")             # mfa | allow | deny
    methods: Mapped[list] = mapped_column(JSONB, default=lambda: ["push", "totp"])
    # поведение при невозможности проверить второй фактор (нет push-канала, сбой доставки): deny (умолчание) | allow (журналируется)
    on_unavailable: Mapped[str] = mapped_column(String(16), default="deny")
    networks: Mapped[list] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))   # сети сотрудника, CIDR; пусто — любые
    devices: Mapped[list] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))   # Calling-Station-Id: MAC или имя, из RADIUS; пусто — любые
    weekdays: Mapped[list] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))   # 1 — понедельник … 7; пусто — любые
    time_from: Mapped[str | None] = mapped_column(String(5))                   # «09:00», часовой пояс организации; пусто — круглосуточно
    time_to: Mapped[str | None] = mapped_column(String(5))                     # не включая; меньше начала — до утра следующего дня
    remember_hours: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))   # не спрашивать второй фактор повторно; 0 — всегда
    require_both: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))   # код из приложения И подтверждение на телефоне
    created_at: Mapped[datetime] = _created()


class AuthRequest(Base):
    """Транзакция аутентификации: одна на попытку входа, независимо от числа повторов RADIUS."""
    __tablename__ = "auth_requests"
    __table_args__ = (Index("ix_auth_requests_message", "id", postgresql_where=text("message_ref <> ''")),)
    id: Mapped[uuid.UUID] = _id()
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    login: Mapped[str] = mapped_column(String(255), index=True)
    resource_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("resources.id", ondelete="SET NULL"))
    resource_name: Mapped[str] = mapped_column(String(255), default="")
    channel: Mapped[str] = mapped_column(String(16))                           # radius | ldap | api | admin | …
    client_name: Mapped[str] = mapped_column(String(255), default="")
    api_client_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("api_clients.id", ondelete="SET NULL"))   # результат видит только он
    source_ip: Mapped[str | None] = mapped_column(String(64))                  # адрес пользователя (Calling-Station-Id)
    device: Mapped[str | None] = mapped_column(String(255))                    # устройство: браузер и ОС из User-Agent или Calling-Station-Id (RADIUS)
    nas_ip: Mapped[str | None] = mapped_column(String(64))                     # шлюз RADIUS или программа LDAP
    status: Mapped[str] = mapped_column(String(24), index=True)                # pending | approved | denied | expired | rejected | allowed
    method: Mapped[str | None] = mapped_column(String(16))                     # push | totp | telegram | max | sms | choice | setup | policy
    reason: Mapped[str | None] = mapped_column(String(64))
    challenge: Mapped[str | None] = mapped_column(String(64))
    number: Mapped[int | None] = mapped_column(SmallInteger)                   # число с экрана входа: телефон присылает его вместе с «Подтвердить»
    number_tries: Mapped[int] = mapped_column(SmallInteger, default=0, server_default=text("0"))
    session_ref: Mapped[str | None] = mapped_column(String(64))                # вход в панель: id сессии, которой выдан этот push
    device_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"))
    message_ref: Mapped[str | None] = mapped_column(String(128))               # сообщение в мессенджере; пусто — кнопки уже убраны, а SMS — уже взята в отправку
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")   # неверных кодов из SMS
    code_ok: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))   # правило «код и телефон»: код уже принят, ждём телефон
    policy_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("policies.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class PushOutbox(Base):
    __tablename__ = "push_outbox"
    __table_args__ = (Index("ix_push_outbox_queued", "id", postgresql_where=text("status = 'queued'")),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    auth_request_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("auth_requests.id", ondelete="CASCADE"), index=True)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(16), default="queued")          # queued | sent | failed | skipped
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = _created()


class NotifyOutbox(Base):
    """Письма и сообщения, которые отправляет worker (services/notify.py). Входы сюда не попадают — у них свои очереди."""
    __tablename__ = "notify_outbox"
    __table_args__ = (Index("ix_notify_outbox_queued", "channel", "next_at", postgresql_where=text("status = 'queued'")),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    channel: Mapped[str] = mapped_column(String(16))                           # email | telegram | max | syslog (только проверка)
    recipient: Mapped[str] = mapped_column(String(320))
    subject: Mapped[str] = mapped_column(String(255))
    body: Mapped[str] = mapped_column(Text)
    probe: Mapped[bool] = mapped_column(Boolean, default=False)                # проверка из панели: одна попытка, результат ждёт администратор
    status: Mapped[str] = mapped_column(String(16), default="queued")          # queued | sent | failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)
    next_at: Mapped[datetime] = _created()
    created_at: Mapped[datetime] = _created()


class NotifyDigest(Base):
    """Объединение повторов: когда об этом событии сообщали и сколько повторов с тех пор придержано."""
    __tablename__ = "notify_digest"
    key: Mapped[str] = mapped_column(String(255), primary_key=True)            # событие:объект
    sent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    held: Mapped[int] = mapped_column(Integer, default=0)
    subject: Mapped[str] = mapped_column(String(255))                          # последнее придержанное: уйдёт в конце окна
    body: Mapped[str] = mapped_column(Text)


class AdminSession(Base):
    __tablename__ = "admin_sessions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)              # SHA-256 токена cookie
    kind: Mapped[str] = mapped_column(String(16), default="admin")             # admin | portal | site; expired | reset — кабинет закрыт, пока не сменён пароль
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    mfa_passed: Mapped[bool] = mapped_column(Boolean, default=False)
    method: Mapped[str | None] = mapped_column(String(16))                     # portal: чем подтверждён вход и когда
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resource_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("resources.id", ondelete="CASCADE"))   # site: какой сайт открыт
    parent_id: Mapped[str | None] = mapped_column(String(64), index=True)      # site: сеанс кабинета, из которого вошли; его конец закрывает и сайты
    csrf: Mapped[str] = mapped_column(String(64))
    ip: Mapped[str | None] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    event: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(16), default="info")          # info | warning | critical
    actor: Mapped[str] = mapped_column(String(255), default="system")
    target: Mapped[str | None] = mapped_column(String(255))
    ip: Mapped[str | None] = mapped_column(String(64))
    result: Mapped[str] = mapped_column(String(16), default="ok")
    details: Mapped[dict] = mapped_column(JSONB, default=dict)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict] = mapped_column(JSONB, default=dict)


class EntraEam(Base):
    """Microsoft Entra ID как внешний метод второго фактора. Одна строка (id = 1); нет строки или enabled = false — выключено."""
    __tablename__ = "entra_eam"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    tenant_id: Mapped[str] = mapped_column(String(64), default="", server_default="")          # арендатор, из которого приходят пользователи
    client_id: Mapped[str] = mapped_column(String(64), default="", server_default="")          # приложение, которое Entra выдаёт как client_id
    match_claim: Mapped[str] = mapped_column(String(32), default="preferred_username", server_default="preferred_username")   # claim подсказки
    match_field: Mapped[str] = mapped_column(String(8), default="email", server_default="email")   # login | email сотрудника
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class RateLimit(Base):
    """Счётчик попыток в окне времени — общий для всех экземпляров api (в памяти процесса лимит умножался бы)."""
    __tablename__ = "rate_limits"
    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    hits: Mapped[int] = mapped_column(Integer, default=0)


class PowSpent(Base):
    """Погашенные задачи проверки браузера: каждая принимается один раз до истечения срока."""
    __tablename__ = "pow_spent"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class SamlRequest(Base):
    """Запрос входа в кабинет через внешний SAML-поставщик: погасится при ответе (один раз), срок — несколько минут."""
    __tablename__ = "saml_requests"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)              # SHA-256 ID запроса
    browser: Mapped[str] = mapped_column(String(64))                           # SHA-256 cookie браузера, который начал вход
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class SamlAssertion(Base):
    """Принятые утверждения внешнего поставщика: повтор того же ответа отклоняется. Живёт до конца срока утверждения."""
    __tablename__ = "saml_assertions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)              # SHA-256 издателя и ID утверждения
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class Heartbeat(Base):
    __tablename__ = "heartbeats"
    service: Mapped[str] = mapped_column(String(32), primary_key=True)          # radius | ldap-proxy | worker | bot-* | mail | syslog
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    info: Mapped[dict] = mapped_column(JSONB, default=dict)


__all__ = ["Base", "User", "Group", "AdminRole", "UserGroup", "Device", "TotpFactor", "OneTimeToken", "Resource", "SsoApp", "RadiusClient", "LdapProxyClient",
           "ApiClient",
           "LdapDirectory", "Policy", "AuthRequest", "PushOutbox", "NotifyOutbox", "NotifyDigest", "AdminSession", "AuditEvent", "Setting", "RateLimit",
           "PowSpent", "SamlRequest", "SamlAssertion", "Heartbeat", "EntraEam"]
