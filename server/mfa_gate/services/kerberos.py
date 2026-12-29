"""Вход по Kerberos (SPNEGO, заголовок Authorization: Negotiate): билет проверяет служба HTTP по keytab домена.

Пароль проверяет KDC, второй фактор остаётся обязательным (api/portal.py). Ошибка или сомнение — KerberosError, вход закрыт."""
from __future__ import annotations

import os
import tempfile


class KerberosError(Exception):
    pass


def _credentials(path: str):
    import gssapi  # noqa: PLC0415 — библиотека нужна только здесь (как ldap3 в authflow), её собирают из исходников

    return gssapi.Credentials(usage="accept", store={"keytab": f"FILE:{path}"}, mechs=[gssapi.MechType.kerberos])


def accept(keytab: bytes, token: bytes) -> tuple[str, bytes]:
    """Принципал клиента (user@REALM) и ответный токен взаимной проверки (пустой, если не нужен).
    Keytab живёт в файле только на время проверки: файл создаётся с правами 0600 и удаляется сразу после неё."""
    import gssapi  # noqa: PLC0415
    from gssapi.exceptions import GSSError  # noqa: PLC0415

    fd, path = tempfile.mkstemp(prefix="mfa-krb-", suffix=".keytab")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(keytab)
        ctx = gssapi.SecurityContext(usage="accept", creds=_credentials(path))
        out = ctx.step(token)
        if not ctx.complete:
            raise KerberosError("не завершено за один шаг")
        principal = str(ctx.initiator_name)
    except GSSError as exc:   # истёкший или подделанный билет, чужой ключ, повтор — одинаково: отказ
        raise KerberosError(str(exc)) from exc
    finally:
        os.unlink(path)
    return principal, out or b""


def check_keytab(keytab: bytes) -> None:
    """Keytab, который не принимает служба, сохранять нельзя: иначе вход молча не работает."""
    from gssapi.exceptions import GSSError  # noqa: PLC0415

    fd, path = tempfile.mkstemp(prefix="mfa-krb-", suffix=".keytab")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(keytab)
        _credentials(path)
    except GSSError as exc:
        raise KerberosError("в keytab нет ключа службы HTTP с таким шифрованием") from exc
    finally:
        os.unlink(path)
