"""Встроенный VPN-шлюз: OpenVPN под управлением MFA Gate (docs/adr/0018).

OpenVPN шифрует и раздаёт адреса, а решение о входе принимает этот процесс через management-интерфейс — тем же authflow, что и RADIUS:
- логин и пароль → push: клиент ждёт в состоянии «подключение» (client-pending-auth), пока сотрудник не ответит на телефоне;
- логин и пароль → код (или выбор «код либо телефон», если доступны оба): отказ с динамическим запросом CRV1, клиент открывает окно для ответа и подключается повторно;
- смена ключей раз в час и переподключение после обрыва — по токену OpenVPN (auth-gen-token) без пароля и кода, но с проверкой, что
  сотрудник не отключён и политика его не запрещает.
Правила nftables пускают клиентов только в сети из настроек; сеть с базой данных закрыта всегда.
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import logging
import os
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import make_url

from ..config import settings
from ..db import sessionmaker
from ..models import Heartbeat, Policy
from ..services import authflow, events, vpn
from ..services.audit import audit
from ..services.policy import evaluate

log = logging.getLogger("mfa_gate.vpn")
RUN = Path("/tmp/vpn")  # noqa: S108 — tmpfs контейнера: ключ сервера не попадает на диск
CHECK_SECONDS = 15.0      # как быстро отключаются заблокированные сотрудники и применяются новые настройки
ALIVE = "/tmp/vpn.alive"  # noqa: S108


def server_config(cfg: vpn.VpnConfig, proto: str, port: int) -> str:
    pool = ipaddress.IPv4Network(cfg.pool)
    push = []
    if vpn.ANY in cfg.networks:
        push.append("redirect-gateway def1 bypass-dhcp")
    push += [f"route {n.network_address} {n.netmask}" for n in map(ipaddress.IPv4Network, cfg.networks) if str(n) != vpn.ANY]
    if vpn.ANY not in cfg.networks:   # DNS вне разрешённых сетей иначе был бы недоступен
        push += [f"route {a} 255.255.255.255" for a in cfg.dns if not any(ipaddress.IPv4Address(a) in ipaddress.IPv4Network(n) for n in cfg.networks)]
    push += [f"dhcp-option DNS {a}" for a in cfg.dns]
    if cfg.domain:
        push.append(f"dhcp-option DOMAIN {cfg.domain}")
    lines = [
        f"port {port}", f"proto {'tcp-server' if proto == 'tcp' else 'udp'}", "dev tun0", "dev-type tun", "topology subnet",
        f"server {pool.network_address} {pool.netmask}", "duplicate-cn", "username-as-common-name", "verify-client-cert none",
        f"ca {RUN}/ca.crt", f"cert {RUN}/server.crt", f"key {RUN}/server.key", f"tls-crypt {RUN}/tls-crypt.key", "dh none",
        "tls-version-min 1.2", "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
        f"management {RUN}/mgmt.sock unix", "management-client-auth",
        f"auth-gen-token {cfg.session_hours * 3600} external-auth", "reneg-sec 3600",
        # OpenVPN обрывает рукопожатие через hand-window: ответ на push должен успеть
        f"hand-window {settings().push_timeout + 30}",
        "keepalive 10 60", "persist-key", "persist-tun", "disable-dco", "verb 2",
    ]
    if proto == "udp":
        lines.append("explicit-exit-notify 1")
    return "\n".join(lines + [f'push "{p}"' for p in push]) + "\n"


def firewall(cfg: vpn.VpnConfig, own_subnets: list[str]) -> str:
    """own_subnets — сети Docker самого контейнера: в них база данных, туда клиентам нельзя даже при «весь трафик»."""
    allowed = ", ".join(str(n) for n in ipaddress.collapse_addresses(map(ipaddress.IPv4Network, [*cfg.networks, *cfg.dns])))
    accept = f'iifname "tun0" ip daddr {{ {allowed} }} accept' if allowed else ""
    return f"""table inet mfagate
delete table inet mfagate
table inet mfagate {{
  chain forward {{
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    tcp flags syn tcp option maxseg size set rt mtu
    iifname "tun0" ip daddr {{ {", ".join(own_subnets)} }} drop
    {accept}
  }}
  chain input {{
    type filter hook input priority 0; policy accept;
    iifname "tun0" icmp type echo-request accept
    iifname "tun0" drop
  }}
  chain postrouting {{
    type nat hook postrouting priority 100;
    ip saddr {cfg.pool} oifname != "tun0" masquerade
  }}
}}
"""


async def _run(*cmd: str, stdin: str | None = None) -> str:
    proc = await asyncio.create_subprocess_exec(*cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, err = await proc.communicate(stdin.encode() if stdin is not None else None)
    if proc.returncode:
        raise RuntimeError(f"{cmd[0]}: {err.decode(errors='replace').strip()[:300]}")
    return out.decode()


async def own_subnets() -> list[str]:
    """Сети контейнера. Выход клиентов обязан идти не через сеть базы: иначе сервис на этом же хосте увидел бы их с адреса, которому доверяет."""
    routes = json.loads(await _run("ip", "-j", "-4", "route", "show"))
    default = next((r["dev"] for r in routes if r["dst"] == "default"), None)
    db_host = make_url(settings().database_url).host
    db_ip = (await asyncio.get_running_loop().getaddrinfo(db_host, None))[0][4][0]
    db_dev = json.loads(await _run("ip", "-j", "route", "get", db_ip))[0]["dev"]
    if default is None or default == db_dev:
        raise SystemExit("VPN: внешняя сеть контейнера совпала с сетью базы данных — проверьте сети сервиса vpn в compose.yml")
    return [r["dst"] for r in routes if r.get("scope") == "link" and r["dev"] != "tun0"]


WAYS = {"push": "запрос на телефон", "telegram": "Telegram", "max": "MAX"}


def challenge(request_id: uuid.UUID, login: str, methods: tuple[str, ...]) -> str:
    """Динамический запрос OpenVPN: R — нужен ответ, E — показывать вводимое (код не секрет дольше 30 секунд).
    Способы дописаны к транзакции: клиент MFA Gate рисует по ним кнопки, другие клиенты возвращают строку как есть и видят текст."""
    ways = [f"{n} — {label}" for n, label in enumerate((WAYS[m] for m in methods if m != "totp"), 1)]   # номера понимает answer_challenge
    text = " или ".join((["Введите код из приложения"] if "totp" in methods else []) + [", ".join(ways)] if ways else ["Введите код из приложения-аутентификатора"])
    return f"CRV1:R,E:{request_id.hex}.{','.join(methods)}:{base64.b64encode(login.encode()).decode()}:{text}"


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ") + '"'


class Gateway:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader, self.writer = reader, writer
        self.clients: dict[str, dict] = {}        # подключённые: cid → {login, ip, address, since}
        self.pending: dict[str, asyncio.Task] = {}   # cid → проверка; клиент ушёл — ждать ответа на push больше незачем

    def send(self, line: str) -> None:
        self.writer.write(line.encode() + b"\n")

    async def read(self) -> None:
        """Сообщения management-интерфейса; >CLIENT идёт блоком строк ENV до END."""
        event, env = None, {}
        while line := (await self.reader.readline()).decode(errors="replace").rstrip("\r\n"):
            if not line.startswith(">CLIENT:"):
                if line.startswith("ERROR"):
                    log.warning("OpenVPN: %s", line)
                continue
            body = line.removeprefix(">CLIENT:")
            if not body.startswith("ENV,"):
                event, env = body.split(","), {}
            elif body != "ENV,END":
                key, _, value = body.removeprefix("ENV,").partition("=")
                env[key] = value
            elif event:
                self._dispatch(event, env)
                event = None
        raise RuntimeError("OpenVPN закрыл management-интерфейс")

    def _dispatch(self, event: list[str], env: dict[str, str]) -> None:
        kind, cid = event[0], event[1]
        if kind in ("CONNECT", "REAUTH"):
            if old := self.pending.pop(cid, None):
                old.cancel()
            task = self.pending[cid] = asyncio.create_task(self._decide(cid, event[2], env))
            task.add_done_callback(lambda t: self.pending.pop(cid, None) if self.pending.get(cid) is t else None)
        elif kind == "ESTABLISHED":
            self.clients[cid] = {"login": env.get("username", "").lower(), "ip": _peer(env), "address": env.get("ifconfig_pool_remote_ip", ""),
                                 "since": datetime.now(UTC).isoformat()}
            self._spawn(self._audit("vpn.connected", self.clients[cid]))
        elif kind == "DISCONNECT":
            if task := self.pending.pop(cid, None):
                task.cancel()
            if client := self.clients.pop(cid, None):
                self._spawn(self._audit("vpn.disconnected", client, seconds=int(env.get("time_duration") or 0),
                                        received=int(env.get("bytes_received") or 0), sent=int(env.get("bytes_sent") or 0)))

    _tasks: set[asyncio.Task] = set()

    def _spawn(self, coro) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _audit(self, action: str, client: dict, **details) -> None:
        try:
            async with sessionmaker()() as session:
                audit(session, action, actor=client["login"], target=client["address"], ip=client["ip"], **details)
                await session.commit()
        except Exception:
            log.exception("не удалось записать аудит")

    async def _decide(self, cid: str, kid: str, env: dict[str, str]) -> None:
        """Любой сбой — отказ: OpenVPN без ответа держал бы клиента до истечения рукопожатия."""
        try:
            denied = await self._authenticate(cid, kid, env)
        except Exception:
            log.exception("ошибка проверки входа")
            denied = "Внутренняя ошибка, попробуйте ещё раз"
        if denied is None:
            self.send(f"client-auth-nt {cid} {kid}")
        else:
            self.send(f"client-deny {cid} {kid} mfa-gate {_quote(denied)}")

    async def _authenticate(self, cid: str, kid: str, env: dict[str, str]) -> str | None:
        """None — пустить, иначе текст для клиента."""
        smaker, login, password, ip = sessionmaker(), env.get("username", "").strip(), env.get("password", ""), _peer(env)
        state = env.get("session_state", "")
        if state.startswith("Authenticated"):   # подпись, логин и срок токена проверил OpenVPN
            async with smaker() as session:
                reason = await still_allowed(session, login, fresh=True)
                if reason:
                    audit(session, "auth.reject", actor=login.lower(), target=vpn.RESOURCE_NAME, ip=ip, result="fail", channel="vpn", reason=reason)
                await session.commit()
            return authflow.public_message(reason) if reason else None
        if state and state != "Initial":   # токен просрочен или выдан до перезапуска: SESSION велит клиенту забыть его и спросить пароль
            return "SESSION: Сеанс истёк, войдите заново"
        if not login or not password:
            return "Нет имени или пароля"

        async with smaker() as session:
            resource = await vpn.resource(session)
            await session.commit()
            if password.startswith("CRV1::"):   # ответ на запрос кода: CRV1::<транзакция>::<код>
                try:
                    request_id, code = uuid.UUID(hex=password.split("::")[1].partition(".")[0]), password.split("::", 2)[2].strip()
                except (ValueError, IndexError):
                    return "Неизвестная транзакция"
                req = await session.get(authflow.AuthRequest, request_id)
                if req is None or req.login != login.lower() or req.resource_id != resource.id:
                    return "Неизвестная транзакция"
                outcome = await authflow.answer_challenge(session, request_id, code)
            else:
                password, otp = authflow.split_password(password)
                outcome = await authflow.begin(session, login=login, password=password, otp=otp, resource=resource, channel="vpn", choose=True,
                                               client_name=" ".join(filter(None, (env.get("IV_GUI_VER"), env.get("IV_PLAT"))))[:255], source_ip=ip)
            await session.commit()
        if outcome.status == "accept":
            return None
        if outcome.status == "reject":
            return outcome.message
        if outcome.status in ("challenge", "choice"):
            return challenge(outcome.request_id, login, outcome.methods or ("totp",))
        self.send(f"client-pending-auth {cid} {kid} INFO {settings().push_timeout + 20}")
        try:
            req = await authflow.wait_push(smaker, outcome.request_id)
        except asyncio.CancelledError:   # сотрудник нажал «Отключиться»: поздний ответ на телефоне уже ничего не откроет
            self._spawn(self._expire(outcome.request_id))
            raise
        return None if req is not None and req.status == "approved" else authflow.REASONS.get((req and req.reason) or "", "Вход отклонён")

    async def _expire(self, request_id: uuid.UUID) -> None:
        async with sessionmaker()() as session:
            await authflow.expire(session, request_id)
            await session.commit()

    async def drop_denied(self) -> None:
        """Отключённый сотрудник, запрет политики или выключенный ресурс рвут уже открытое соединение, а не ждут смены ключей."""
        async with sessionmaker()() as session:
            verdicts = {login: await still_allowed(session, login) for login in {c["login"] for c in self.clients.values()}}
        for cid, client in list(self.clients.items()):
            if verdicts.get(client["login"]):
                log.info("отключение %s: %s", client["login"], verdicts[client["login"]])
                self.send(f"client-kill {cid} HALT")


def _peer(env: dict[str, str]) -> str:
    return env.get("untrusted_ip") or env.get("trusted_ip") or env.get("untrusted_ip6") or env.get("trusted_ip6") or ""


async def still_allowed(session, login: str, fresh: bool = False) -> str | None:
    """Можно ли сотруднику оставаться в VPN. fresh — перечитать каталог; его недоступность не рвёт уже подтверждённые сеансы."""
    resource = await vpn.resource(session)
    if not resource.enabled:
        return "resource_disabled"
    user = await authflow.find_user(session, login)
    if fresh:
        found, reason = await authflow.trusted_identity(session, login)
        if reason and reason != "directory_unavailable":
            return reason
        user = found or user
    if user is None:
        return "unknown_user"
    if user.status != "active":
        return "user_disabled"
    policies = (await session.scalars(select(Policy).where(Policy.enabled))).all()
    return "policy_deny" if evaluate(policies, resource.id, await authflow._groups(session, user)).action == "deny" else None


async def _beat(info: dict) -> None:
    async with sessionmaker()() as session:
        stmt = insert(Heartbeat).values(service="vpn", seen_at=datetime.now(UTC), info=info)
        await session.execute(stmt.on_conflict_do_update(index_elements=["service"], set_={"seen_at": stmt.excluded.seen_at, "info": stmt.excluded.info}))
        await session.commit()
    Path(ALIVE).write_text(str(int(time.time())))


async def _watch(gateway: Gateway, active: vpn.VpnConfig) -> None:
    """Пульс, отключение заблокированных и применение новых настроек (возврат = нужен перезапуск OpenVPN)."""
    while True:
        try:
            await gateway.drop_denied()
            async with sessionmaker()() as session:
                current = await vpn.load(session)
            if current != active:
                log.info("настройки изменены — перезапуск OpenVPN")
                return
            await _beat({"clients": sorted(gateway.clients.values(), key=lambda c: c["since"], reverse=True)})
        except Exception as exc:  # noqa: BLE001 — БД недоступна: открытые туннели работают, новые входы отклоняются
            log.warning("проверка подключённых: %s", type(exc).__name__)
        await events.hub.wait("vpn", CHECK_SECONDS)


async def _session(cfg: vpn.VpnConfig) -> None:
    app = settings()
    await _run("nft", "-f", "-", stdin=firewall(cfg, await own_subnets()))
    async with sessionmaker()() as session:
        material = await vpn.keys(session)
        await vpn.resource(session)
        await session.commit()
    RUN.mkdir(mode=0o700, exist_ok=True)
    key, cert = vpn.server_certificate(material["ca_key"], material["ca"])
    for name, text in (("ca.crt", material["ca"]), ("server.crt", cert), ("server.key", key), ("tls-crypt.key", material["tls_crypt"]),
                       ("server.conf", server_config(cfg, app.vpn_proto, app.vpn_port))):
        path = RUN / name
        path.touch(mode=0o600)
        path.write_text(text)
    sock = RUN / "mgmt.sock"
    sock.unlink(missing_ok=True)
    proc = await asyncio.create_subprocess_exec("openvpn", "--config", str(RUN / "server.conf"))
    tasks: list[asyncio.Task] = []
    try:
        for _ in range(100):
            if sock.exists() or proc.returncode is not None:
                break
            await asyncio.sleep(0.1)
        reader, writer = await asyncio.open_unix_connection(str(sock))
        gateway = Gateway(reader, writer)
        log.info("VPN слушает %s/%s, сети: %s", app.vpn_port, app.vpn_proto, ", ".join(cfg.networks) or "не заданы")
        tasks = [asyncio.create_task(gateway.read()), asyncio.create_task(_watch(gateway, cfg)), asyncio.create_task(proc.wait())]
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
        if proc.returncode is not None:
            raise SystemExit(f"OpenVPN завершился с кодом {proc.returncode}")
    finally:
        for task in tasks:
            task.cancel()
        if proc.returncode is None:
            proc.terminate()
            await proc.wait()


async def serve() -> None:
    if not vpn.enabled():
        raise SystemExit("VPN: не задан MFA_GATE_VPN_HOST — включите шлюз командой mfagatectl vpn on <адрес>")
    os.umask(0o077)
    events.hub.start()
    while True:
        async with sessionmaker()() as session:
            cfg = await vpn.load(session)
        await _session(cfg)
