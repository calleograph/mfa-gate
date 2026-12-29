"""Настройки из окружения (префикс MFA_GATE_). Секреты — только из окружения или файлов *_FILE (Docker secrets), в БД и Git не хранятся."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

INTERNAL_PORT = 8081   # внутренний порт в контейнере; на хосте — MFA_GATE_INTERNAL_PORT (deploy/compose.internal.yml)
WEB_PORT, WEB_CONTROL_PORT, DESK_PORT = 8082, 8083, 8084   # для контейнера web (docs/adr/0023): кабинет и настройки с проверкой входа; на хост не публикуются
METRICS_PORT = 8085   # /metrics; на хосте — MFA_GATE_METRICS_PORT (deploy/compose.metrics.yml)

LDAP_PROXY_PORT, LDAP_PROXY_TLS_PORT = 1389, 1636   # посредник LDAP в контейнере; на хосте — MFA_GATE_LDAP_PROXY_PORT и MFA_GATE_LDAP_PROXY_TLS_PORT


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MFA_GATE_", extra="ignore")

    database_url: str = "postgresql+asyncpg://mfagate:mfagate@postgres:5432/mfagate"
    node: str = Field("", pattern=r"^([a-z0-9][a-z0-9-]{0,19})?$")   # имя второго узла; пусто — основной, он обновляет схему базы
    master_key: str = ""              # base64 от 32 байт; шифрует TOTP-секреты, секреты RADIUS/LDAP, push-токены
    master_key_file: str = ""         # альтернатива master_key: путь к файлу с ключом
    public_url: str = "http://localhost:8080"   # внутренний адрес портала сотрудника и панели (/admin/)
    device_url: str = ""          # внешний адрес Device API для телефонов (в QR привязки); пусто — как public_url
    server_name: str = "MFA Gate"
    version: str = "0.11.0"

    # сколько ждать ответа на push; шлюзу нужен RADIUS-таймаут больше этого значения (рекомендуется >= 60 с)
    push_timeout: int = 45
    otp_challenge_timeout: int = 120
    radius_host: str = "0.0.0.0"  # noqa: S104
    radius_port: int = 1812
    radius_require_message_authenticator: bool = True

    enrollment_ttl_hours: int = 24
    # первая регистрация фактора в портале по одному паролю: только из этих сетей и для этих групп (пусто — без ограничения)
    portal_enroll_networks: str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"
    portal_enroll_groups: str = ""
    # вход в кабинет: сначала логин и подтверждение (телефон или код), потом пароль; вход «пароль первым» тогда закрыт
    portal_mfa_first: bool = False
    admin_session_minutes: int = 30
    cookie_secure: str = "auto"   # auto — Secure, если запрос пришёл по HTTPS (в том числе через reverse proxy); true | false
    admin_networks: str = ""      # из каких сетей открывается панель; пусто — из любых (ограничивает прокси или межсетевой экран)
    trusted_proxies: str = "auto"   # X-Forwarded-For/Proto принимаются только от них; auto — loopback и шлюз сети контейнера

    # блокировки после ошибок первого/второго фактора
    lockout_threshold: int = 8
    lockout_minutes: int = 15
    push_limit: int = 5           # неподтверждённых push на пользователя за 10 минут, дальше — код или отказ; 0 — без ограничения

    # встроенный VPN-шлюз (docs/adr/0018); пустой адрес — выключен
    vpn_host: str = ""            # внешний адрес, к которому подключаются клиенты; попадает в профиль
    vpn_port: int = 1194
    vpn_proto: Literal["udp", "tcp"] = "udp"

    # вход в кабинет через внешний SAML 2.0 поставщик (services/saml_login.py): пустые поля — выключен; пароль проверяет поставщик, второй фактор нет
    portal_saml_idp_entity_id: str = ""
    portal_saml_idp_sso_url: str = ""
    portal_saml_idp_cert: str = ""        # сертификат подписи поставщика, base64 без заголовков (как в его метаданных)
    portal_saml_login_attribute: str = ""   # атрибут с логином сотрудника; пусто — NameID

    # веб-шлюз к внутренним сайтам (docs/adr/0023); пустой адрес — выключен
    key_domain: str = ""          # общий домен ключей безопасности для внутреннего и внешнего адресов: example.org; пусто — у каждого адреса свои
    web_url: str = ""             # внешний адрес кабинета, куда сайты отправляют сотрудника входить: https://gate.example.org
    web_tls: Literal["acme", "files", "internal", "off"] = "acme"   # off — HTTPS завершает прокси перед шлюзом

    # рабочие столы и терминалы в браузере (docs/adr/0024), работают через веб-шлюз
    desktops: bool = False
    guacd: str = "guacd:4822"

    ldap_proxy: bool = False      # посредник LDAP: второй фактор для программ, которые умеют проверять вход только по LDAP

    push_fcm_credentials_file: str = ""   # service account JSON для FCM HTTP v1; пусто — FCM выключен
    push_hms_app_id: str = ""
    push_hms_client_secret: str = ""
    push_unifiedpush_hosts: str = ""      # разрешённые хосты распределителей UnifiedPush, через запятую; пусто — выключено

    # Telegram, MAX и eXpress (services/messenger.py): токены и адрес CTS задаются в панели
    messenger_proxy: str = ""     # HTTP-прокси до мессенджеров, если прямого доступа нет: http://proxy.example.org:3128
    telegram_api: str = "https://api.telegram.org"
    max_api: str = "https://platform-api2.max.ru"
    express_api: str = ""         # BotX API eXpress; пусто — https://<адрес CTS из панели> (в тестах — поддельный сервер)

    audit_retention_days: int = 365
    auth_request_retention_days: int = 180

    published_http: str = ""      # адрес:порт хоста для HTTP и RADIUS — только для экрана «Адреса»
    published_internal: str = ""  # адрес:порт хоста внутреннего порта; задан — кабинет, панель и REST API только на нём (docs/adr/0022)
    published_radius: str = ""
    published_web: str = ""
    published_ldap: str = ""      # адреса портов посредника LDAP: LDAPS и LDAP, через запятую
    published_metrics: str = ""   # адрес:порт хоста для Prometheus; пусто — метрики выключены

    log_level: str = "INFO"
    docs_enabled: bool = True
    static_dir: str = str(Path(__file__).resolve().parent.parent / "web")

    @model_validator(mode="after")
    def _load_key_file(self) -> Settings:
        if not self.master_key and self.master_key_file:
            self.master_key = Path(self.master_key_file).read_text().strip()
        self.device_url = (self.device_url or self.public_url).rstrip("/")
        self.web_url = self.web_url.rstrip("/")
        return self


@lru_cache
def settings() -> Settings:
    return Settings()
