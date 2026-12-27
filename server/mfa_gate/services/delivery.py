"""Отправка наружу: почта (SMTP) и журнал (syslog). Только сеть и форматы, стандартная библиотека; вызовы блокирующие — worker держит их в потоке."""
from __future__ import annotations

import fcntl
import html
import ipaddress
import json
import re
import smtplib
import socket
import ssl
import struct
import termios
import time
from datetime import UTC, datetime
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import format_datetime
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator, model_validator

from ..config import settings

TIMEOUT = 10
HOST_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?|[0-9A-Fa-f:]{2,45}")
EMAIL_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


class DeliveryError(Exception):
    """final — повторять бесполезно (нет такого ящика); shared — виноват сервер, остальные сообщения тоже не уйдут."""

    def __init__(self, message: str, *, final: bool = False, shared: bool = False):
        super().__init__(message)
        self.final, self.shared = final, shared


def check_email(value: str) -> str:
    value = value.strip()
    if not EMAIL_RE.fullmatch(value):
        raise ValueError(f"«{value[:100]}» — не адрес почты вида name@example.org")
    return value


def check_ca(value: str) -> str:
    try:
        if value.strip():
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=value.strip())
    except (ssl.SSLError, ValueError, TypeError):   # TypeError — в тексте есть кириллица
        raise ValueError("Нужен сертификат в виде текста: -----BEGIN CERTIFICATE-----…") from None
    return value.strip()


class Endpoint(BaseModel):
    """Общее для почты и syslog: куда подключаться и чему доверять."""
    enabled: bool = False
    host: str = Field("", max_length=253)
    port: int = Field(0, ge=0, le=65535)
    verify_tls: bool = True
    ca_cert: str = Field("", max_length=65536, description="Сертификат своего центра сертификации, PEM")

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        v = v.strip()
        if v and not HOST_RE.fullmatch(v):
            raise ValueError("Нужно имя сервера или IP-адрес, без https:// и порта: mail.example.org")
        return v

    @field_validator("ca_cert")
    @classmethod
    def _ca(cls, v: str) -> str:
        return check_ca(v)

    @model_validator(mode="after")
    def _required(self):
        if self.enabled and not self.host:
            raise ValueError("Укажите сервер")
        if self.enabled and not self.port:
            raise ValueError("Укажите порт")
        return self


class Mail(Endpoint):
    port: int = Field(587, ge=1, le=65535)
    security: Literal["starttls", "tls", "none"] = "starttls"
    login: str = Field("", max_length=320)
    sender: str = Field("", max_length=320, description="Адрес отправителя")
    sender_name: str = Field("", max_length=100, description="Имя отправителя; пусто — название сервера")

    @field_validator("sender")
    @classmethod
    def _sender(cls, v: str) -> str:
        return check_email(v) if v.strip() else ""

    @field_validator("sender_name", "login")
    @classmethod
    def _one_line(cls, v: str) -> str:
        if any(ord(c) < 32 or ord(c) == 127 for c in v):
            raise ValueError("Недопустимые символы")
        return v.strip()

    @model_validator(mode="after")
    def _from(self):
        if self.enabled and not self.sender:
            raise ValueError("Укажите адрес отправителя")
        return self


class Syslog(Endpoint):
    port: int = Field(514, ge=1, le=65535)
    transport: Literal["udp", "tcp", "tls"] = "udp"
    format: Literal["json", "cef"] = "json"


def tls_context(cfg: Endpoint) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if cfg.ca_cert:
        context.load_verify_locations(cadata=cfg.ca_cert)
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT   # в сертификатах своих центров часто нет расширений, которых требует строгий режим
    if not cfg.verify_tls:
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    return context


def explain(exc: Exception, host: str, port: int) -> str:
    """Сетевая ошибка → что случилось и что проверить."""
    where = f"{host}:{port}"
    if isinstance(exc, socket.gaierror):
        return f"Имя сервера {host} не найдено. Проверьте адрес и DNS"
    if isinstance(exc, ConnectionRefusedError):
        return f"{where} отказал в соединении. Проверьте порт и запущена ли служба"
    if isinstance(exc, TimeoutError):
        return f"{where} не ответил за {TIMEOUT} секунд. Проверьте адрес, порт и межсетевой экран"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return f"Сертификату {where} нельзя доверять: {exc.verify_message}. Добавьте сертификат своего центра сертификации или исправьте имя сервера"
    if isinstance(exc, ssl.SSLError):
        return f"{where} не договорился о шифровании ({exc.reason or 'ошибка TLS'}). Проверьте, что вид шифрования подходит к порту"
    return f"Нет связи с {where}: {getattr(exc, 'strerror', None) or type(exc).__name__}"


# ---------------------------------------------------------------------------------------------------- почта
def to_html(text: str, link: str = "") -> str:
    """HTML-версия письма из простого текста: всё экранируется, ссылкой становится только адрес кабинета."""
    out = html.escape(text)
    if link:
        safe = html.escape(link)
        out = out.replace(safe, f'<a href="{safe}">{safe}</a>')
    paragraphs = "".join(f"<p>{p}</p>" for p in out.replace("\n", "<br>").split("<br><br>") if p.strip())
    return ('<!doctype html><html lang="ru"><head><meta charset="utf-8"></head><body style="margin:0;padding:24px;font:16px/1.5 Arial,sans-serif;color:#1a2233">'
            f'<div style="max-width:600px">{paragraphs}</div></body></html>')


def letter(cfg: Mail, to: str, subject: str, text: str, ref: str, link: str = "") -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = Address(cfg.sender_name or settings().server_name, addr_spec=cfg.sender)
    msg["To"] = Address(addr_spec=check_email(to))
    msg["Subject"] = " ".join(subject.split())   # перевод строки в теме — это чужой заголовок
    msg["Date"] = format_datetime(datetime.now(UTC))
    msg["Message-ID"] = f"<{ref}@{cfg.sender.rpartition('@')[2]}>"   # при повторе тот же: почтовая система уберёт дубль
    msg["Auto-Submitted"] = "auto-generated"   # автоответчики не отвечают
    msg.set_content(text)
    msg.add_alternative(to_html(text, link), subtype="html")
    return msg


def _said(code: int, text: bytes | str) -> str:
    return f"{code} {text.decode(errors='replace') if isinstance(text, bytes) else text}".replace("\n", " ")[:200]


def smtp_open(cfg: Mail, password: str) -> smtplib.SMTP:
    host = urlsplit(settings().public_url).hostname or "localhost"
    try:
        name = f"[{ipaddress.ip_address(host)}]"
    except ValueError:
        name = host
    smtp = None
    try:
        if cfg.security == "tls":
            smtp = smtplib.SMTP_SSL(cfg.host, cfg.port, local_hostname=name, timeout=TIMEOUT, context=tls_context(cfg))
        else:
            smtp = smtplib.SMTP(cfg.host, cfg.port, local_hostname=name, timeout=TIMEOUT)
        if cfg.security == "starttls":
            smtp.starttls(context=tls_context(cfg))
        if cfg.login:
            smtp.login(cfg.login, password)
        return smtp
    except Exception as exc:
        if smtp is not None:
            smtp.close()
        if isinstance(exc, smtplib.SMTPAuthenticationError):
            message = f"Почтовый сервер не принял логин или пароль ({_said(exc.smtp_code, exc.smtp_error)})"
        elif isinstance(exc, smtplib.SMTPNotSupportedError):
            message = ("Сервер не поддерживает вход по паролю на этом порту. Включите шифрование или очистите логин" if "AUTH" in str(exc)
                       else "Сервер не поддерживает STARTTLS на этом порту. Выберите «TLS» (обычно порт 465) или «Без шифрования»")
        elif isinstance(exc, smtplib.SMTPServerDisconnected):
            message = f"{cfg.host}:{cfg.port} разорвал соединение. Проверьте, что вид шифрования подходит к порту: 587 — STARTTLS, 465 — TLS"
        elif isinstance(exc, smtplib.SMTPResponseException):
            message = f"Почтовый сервер ответил ошибкой: {_said(exc.smtp_code, exc.smtp_error)}"
        elif isinstance(exc, UnicodeError):
            message = "Логин и пароль почты должны состоять из латинских букв, цифр и знаков"
        elif isinstance(exc, (OSError, smtplib.SMTPException)):
            message = explain(exc, cfg.host, cfg.port)
        else:
            raise
        raise DeliveryError(message, shared=True) from None


def smtp_send(smtp: smtplib.SMTP, msg: EmailMessage) -> None:
    try:
        smtp.send_message(msg)
    except smtplib.SMTPRecipientsRefused as exc:
        code, text = next(iter(exc.recipients.values()))
        raise DeliveryError(f"Сервер не принял адрес получателя: {_said(code, text)}", final=code >= 500) from None
    except smtplib.SMTPSenderRefused as exc:
        raise DeliveryError(f"Сервер не принял адрес отправителя: {_said(exc.smtp_code, exc.smtp_error)}", shared=True) from None
    except smtplib.SMTPResponseException as exc:
        raise DeliveryError(f"Сервер не принял письмо: {_said(exc.smtp_code, exc.smtp_error)}", final=exc.smtp_code >= 500) from None
    except (OSError, smtplib.SMTPException) as exc:
        raise DeliveryError(f"Связь с почтовым сервером прервалась ({type(exc).__name__})", shared=True) from None


# --------------------------------------------------------------------------------------------------- syslog
SEVERITY = {"info": (6, 3), "warning": (4, 6), "critical": (2, 9)}   # уровень syslog и CEF
FACILITY = 10   # authpriv: события безопасности
MAX_BYTES = 8192


def _cef_value(value) -> str:
    return str(value).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "").replace("\n", "\\n")


def _cef(event: dict) -> str:
    head = "|".join(str(x).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")
                    for x in ("MFA Gate", "MFA Gate", event["version"], event["event"], event["event"], SEVERITY.get(event["severity"], (6, 3))[1]))
    login = event.get("auth") or {}
    ext = {"rt": int(datetime.fromisoformat(event["time"]).timestamp() * 1000), "externalId": event["id"], "suser": event["actor"], "outcome": event["result"],
           "app": login.get("channel"), "dvc": login.get("nas_ip"), "reason": login.get("reason")}
    try:
        ip = ipaddress.ip_address(event["ip"] or "")
        ext |= {"src": ip} if ip.version == 4 else {"c6a2": ip, "c6a2Label": "Source IPv6 Address"}
    except ValueError:   # Calling-Station-Id бывает и не адресом
        ext["shost"] = event["ip"]
    fields = (("target", event["target"]), ("method", login.get("method")), ("client", login.get("client")), ("status", login.get("status")))
    for n, (label, value) in enumerate(fields, 1):
        if value:
            ext |= {f"cs{n}Label": label, f"cs{n}": value}
    if event["details"]:
        ext["msg"] = json.dumps(event["details"], ensure_ascii=False)
    return f"CEF:0|{head}|" + " ".join(f"{k}={_cef_value(v)}" for k, v in ext.items() if v not in (None, ""))


def syslog_line(event: dict, fmt: str) -> bytes:
    """Сообщение RFC 5424. event — словарь с полями журнала (services/notify.py)."""
    def body() -> bytes:
        return (_cef(event) if fmt == "cef" else json.dumps(event, ensure_ascii=False)).encode()
    data = body()
    if len(data) > MAX_BYTES:   # обрезанный JSON не прочитает никто: лучше без подробностей
        event = event | {"details": {"truncated": True}}
        data = body()[:MAX_BYTES]
    ascii_ = lambda v, n: re.sub(r"[^!-~]", "", v)[:n] or "-"   # noqa: E731
    pri = FACILITY * 8 + SEVERITY.get(event["severity"], (6, 3))[0]
    at = datetime.fromisoformat(event["time"]).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    host = ascii_(urlsplit(settings().public_url).hostname or "", 255)
    return f"<{pri}>1 {at} {host} mfa-gate - {ascii_(event['event'], 32)} - ".encode() + data


def syslog_send(cfg: Syslog, lines: list[bytes]) -> None:
    """Отправляет порцию. TCP: успех — только когда приёмник подтвердил все байты и не оборвал соединение; иначе порция уйдёт ещё раз."""
    sock = None
    try:
        if cfg.transport == "udp":
            family, kind, proto, _, addr = socket.getaddrinfo(cfg.host, cfg.port, type=socket.SOCK_DGRAM)[0]
            sock = socket.socket(family, kind, proto)
            sock.connect(addr)
            for line in lines:
                sock.send(line)
        else:
            sock = socket.create_connection((cfg.host, cfg.port), timeout=TIMEOUT)
            if cfg.transport == "tls":
                sock = tls_context(cfg).wrap_socket(sock, server_hostname=cfg.host)
            sock.sendall(b"".join(b"%d " % len(line) + line for line in lines))   # RFC 6587, обрамление длиной
            deadline = time.monotonic() + TIMEOUT
            while struct.unpack("i", fcntl.ioctl(sock.fileno(), termios.TIOCOUTQ, b"\0" * 4))[0]:   # байты, которые приёмник ещё не подтвердил
                if time.monotonic() > deadline:
                    raise TimeoutError
                time.sleep(0.01)
        sock.settimeout(0.2)
        try:   # отказ приходит чуть позже отправки: UDP — «порт закрыт», TCP — разрыв, TLS — недоверие
            if sock.recv(1) == b"" and cfg.transport != "udp":
                raise DeliveryError(f"{cfg.host}:{cfg.port} закрыл соединение, не приняв сообщения. Проверьте, разрешён ли на нём адрес этого сервера")
        except TimeoutError:
            pass
    except OSError as exc:   # сюда же: ssl.SSLError, socket.gaierror
        raise DeliveryError(explain(exc, cfg.host, cfg.port)) from None
    finally:
        if sock is not None:
            sock.close()
