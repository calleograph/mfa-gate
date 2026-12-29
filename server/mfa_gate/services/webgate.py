"""Веб-шлюз: внутренние сайты наружу только после входа в кабинет (docs/adr/0023).

Трафик, HTTPS и сертификаты — забота Caddy (контейнер web). Здесь только настройки для него и решение «пускать ли»:
перед каждым запросом Caddy спрашивает `check`, а каждые PULL_SECONDS забирает `caddy_config`.
"""
from __future__ import annotations

import base64
import ipaddress
import re
import ssl
import time
import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, parse_qsl, quote, unquote, urlsplit

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import DESK_PORT, WEB_CONTROL_PORT, WEB_PORT, settings
from ..models import ActiveSyncDevice, AdminSession, LdapDirectory, OneTimeToken, Resource, SsoApp, User
from ..security.crypto import new_token, same_hash, sha256_hex
from . import authflow, limits, sso
from .audit import audit
from .policy import norm_name

PULL_SECONDS = 5
CACHE_SECONDS = 10            # столько живёт решение «пускать» без повторного чтения базы: страница — это сотни запросов
PREFIX = "/.mfa-gate"         # служебные адреса на каждом сайте: вход и выход
ENTER = PREFIX + "/enter"
IDENTITY = ("X-Remote-User", "X-Remote-Name", "X-Remote-Email", "X-Remote-Groups")   # их сайт получает только от шлюза
# X_Remote_User многие серверы приложений читают как X-Remote-User: снаружи нельзя прислать ни один из вариантов
FORGED = [a + s1 + b + s2 + c for a, b, c in (h.split("-") for h in IDENTITY) for s1 in "-_" for s2 in "-_"]
HOST_RE = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]")
PATH_RE = re.compile(r"/[\w\-./~%]*\*?", re.ASCII)
# адреса, которые разные серверы читают по-разному: по ним нельзя решать, что страница открыта без входа
AMBIGUOUS = r"(?i)^[^?]*(\\|%5c|%2f|%2e|%25|%00|\.\.|//|;)"
# выход из разрешённого раздела: IIS читает обратную черту как прямую, Tomcat отбрасывает «;…» после двух точек
ESCAPES = r"(?i)^[^?]*(\\|%5c|%00|(\.|%2e){2}(;|%3b))"
# Exchange ActiveSync: почтовая программа шлёт логин и пароль сама, второго фактора в протоколе нет — его заменяет одобренное устройство
AS_PATH = "/Microsoft-Server-ActiveSync"
AS_NEW_PER_USER = 5           # новых устройств одному сотруднику в час: дальше запросы отклоняются без записи
AS_PENDING = 5                # ожидающих устройств сотрудника с одного адреса
AS_PENDING_TOTAL = 20         # и всего
AS_NEW_PER_IP = 20            # и новых устройств с одного адреса в час
AS_DENIED = "Устройство ждёт подтверждения в личном кабинете MFA Gate"
# ответ на OPTIONS даёт сам шлюз: без пароля Exchange не обращается никогда, версии протокола не секрет (MS-ASHTTP)
AS_VERSIONS = "14.1,14.0,12.1,12.0,2.5"
AS_COMMANDS = ("Sync,SendMail,SmartForward,SmartReply,GetAttachment,GetHierarchy,CreateCollection,DeleteCollection,MoveCollection,FolderSync,"
               "FolderCreate,FolderDelete,FolderUpdate,MoveItems,GetItemEstimate,MeetingResponse,Search,Settings,Ping,ItemOperations,Provision,"
               "ResolveRecipients,ValidateCert")
DEVICE_RE = re.compile(r"[\w.\-]{1,64}", re.ASCII)


def enabled() -> bool:
    return bool(settings().web_url)


def origin(host: str) -> str:
    """Внешний адрес сайта: та же схема и тот же порт, что у кабинета."""
    u = urlsplit(settings().web_url)
    return f"{u.scheme}://{host}" + (f":{u.port}" if u.port else "")


def web_host() -> str:
    return (urlsplit(settings().web_url).hostname or "").lower()


def tile_url(app: SsoApp) -> str | None:
    """Куда ведёт плитка каталога; None — вход без адреса сайта (SAML из кабинета)."""
    if app.protocol == "web":
        return origin(app.client_id) + app.launch_url
    if app.protocol in ("rdp", "ssh"):   # работает только на внешнем адресе: оттуда же открывается WebSocket
        return f"{settings().web_url}/#/desk/{app.resource_id}"
    return app.launch_url or None


def check_upstream(value: str) -> str:
    """Внутренний адрес сайта без пути; ValueError — с объяснением."""
    try:
        u = urlsplit(value.strip().rstrip("/"))
        host, port = u.hostname, u.port
    except ValueError:
        host, port, u = None, None, None
    if not host or u.scheme not in ("http", "https") or u.path or u.query or u.fragment or u.username or not re.fullmatch(r"[\w.\-:]+", host, re.ASCII):
        raise ValueError("Внутренний адрес сайта — вида https://mail.example.org или http://192.0.2.10:8080, без пути")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip and (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast):
        raise ValueError("Этот адрес указывает на сам шлюз или служебную сеть")
    return f"{u.scheme}://{f'[{host}]' if ':' in host else host}" + (f":{port}" if port else "")


# ------------------------------------------------------------------------------------------------- настройки Caddy
def _to_api(port: int, service: str = "api") -> dict:
    """Запрос к MFA Gate: адрес сотрудника определил Caddy, присланное снаружи не доходит."""
    return {"handler": "reverse_proxy", "upstreams": [{"dial": f"{service}:{port}"}],
            "headers": {"request": {"set": {"X-Forwarded-For": ["{http.vars.client_ip}"], "X-Forwarded-Proto": [urlsplit(settings().web_url).scheme]},
                                    "delete": ["Forwarded", "X-Real-Ip"]}}}


def _auth(site: str, activesync: bool = False) -> dict:
    """Проверка входа. Ответ 2xx — запрос идёт дальше с именем сотрудника, любой другой возвращается браузеру.
    Запрос к проверке уходит методом GET без тела (как у Caddy forward_auth): тело ActiveSync уйдёт Exchange."""
    ask = _to_api(WEB_CONTROL_PORT)
    ask["rewrite"] = {"method": "GET", "uri": "/gate/check-activesync" if activesync else "/gate/check"}
    ask["headers"]["request"]["set"] |= {"X-Gate-Site": [site], "X-Gate-Uri": ["{http.request.orig_uri}"], "X-Gate-Method": ["{http.request.method}"]}
    ask["headers"]["request"]["delete"] += ["Connection", "Upgrade", "Authorization"]
    if activesync:   # логин и пароль — только в этом заголовке; проверка пароля — у Exchange, здесь пароль не разбирается и не хранится
        ask["headers"]["request"]["set"]["X-Gate-Auth"] = ["{http.request.header.Authorization}"]
    copy = [{"handle": [{"handler": "headers", "request": {"set": {h: ["{http.reverse_proxy.header." + h + "}"]}}}],
             "match": [{"not": [{"vars": {"{http.reverse_proxy.header." + h + "}": [""]}}]}]} for h in IDENTITY]
    ask["handle_response"] = [{"match": {"status_code": [2]}, "routes": copy}]
    return ask


def _upstream(app: SsoApp) -> dict:
    g, u = app.gateway, urlsplit(app.gateway["upstream"])
    port = u.port or (443 if u.scheme == "https" else 80)
    dial = f"[{u.hostname}]:{port}" if ":" in u.hostname else f"{u.hostname}:{port}"
    inner = re.escape(u.netloc if u.port else u.hostname)
    out = {"handler": "reverse_proxy", "upstreams": [{"dial": dial}], "flush_interval": -1,
           "headers": {
               "request": {"set": {"X-Forwarded-For": ["{http.vars.client_ip}"], "X-Real-Ip": ["{http.vars.client_ip}"], "X-Forwarded-Host": ["{http.request.hostport}"],
                                   "X-Forwarded-Proto": [urlsplit(settings().web_url).scheme]}
                           | ({"Host": ["{http.reverse_proxy.upstream.hostport}" if u.port else u.hostname]} if g.get("inner_host") else {})},
               # сайт отправляет браузер на своё внутреннее имя — снаружи оно не открывается
               "response": {"replace": {"Location": [{"search_regexp": f"^https?://{inner}(:\\d+)?(/|$)", "replace": origin(app.client_id) + "$2"}]}}}}
    if u.scheme == "https":
        tls: dict = {"server_name": u.hostname}
        if not g.get("verify_tls", True):
            tls["insecure_skip_verify"] = True
        elif g.get("ca_cert"):
            tls["ca"] = {"provider": "inline", "trusted_ca_certs": [base64.b64encode(der).decode() for der in pem_certs(g["ca_cert"])]}
        out["transport"] = {"protocol": "http", "tls": tls}
    return out


def pem_certs(text: str) -> list[bytes]:
    return [ssl.PEM_cert_to_DER_cert(m) for m in re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", text, re.S)]


def _site_route(app: SsoApp) -> dict:
    g, site = app.gateway, str(app.resource_id)
    # имя сотрудника и пропуск шлюза: первое нельзя прислать снаружи, второе незачем видеть сайту
    clean = {"handler": "headers", "request": {"delete": FORGED, "replace": {"Cookie": [
        {"search_regexp": r"(?:__Host-)?mfa_gate_[a-z]+=[^;]*;?\s*", "replace": ""}]}}}
    strip = {"handler": "headers", "request": {"delete": FORGED}}
    routes = []
    if g.get("open_paths"):
        routes.append({"match": [{"path": g["open_paths"], "not": [{"vars_regexp": {"{http.request.orig_uri}": {"pattern": AMBIGUOUS}}}]}],
                       "handle": [clean, _upstream(app)], "terminal": True})
    if g.get("activesync"):
        plain = [{"path": [AS_PATH], "not": [{"vars_regexp": {"{http.request.orig_uri}": {"pattern": AMBIGUOUS}}}]}]
        # OPTIONS отвечает шлюз: Authorization на Exchange не уходит ни для одного неодобренного запроса
        routes.append({"match": [*plain, {"method": ["OPTIONS"]}], "terminal": True, "handle": [{"handler": "static_response", "status_code": 200, "body": "",
                       "headers": {"MS-ASProtocolVersions": [AS_VERSIONS], "MS-ASProtocolCommands": [AS_COMMANDS], "Allow": ["OPTIONS,POST"]}}]})
        routes.append({"match": plain, "handle": [clean, _auth(site, activesync=True), _upstream(app)], "terminal": True})
    routes.append({"handle": [strip, _auth(site)]})
    if g.get("paths"):
        routes.append({"match": [{"not": [{"path": g["paths"]}]}, {"vars_regexp": {"{http.request.orig_uri}": {"pattern": ESCAPES}}}], "terminal": True,
                       "handle": [{"handler": "static_response", "status_code": 404, "body": "Not found"}]})
    routes.append({"handle": [{**clean, "request": {k: v for k, v in clean["request"].items() if k == "replace"}}, _upstream(app)]})
    return {"match": [{"host": [app.client_id]}], "handle": [{"handler": "subroute", "routes": routes}], "terminal": True}


def caddy_config(apps: list[SsoApp]) -> dict:
    cfg = settings()
    http_only = cfg.web_tls == "off"
    hosts = [web_host(), *(a.client_id for a in apps)]
    server: dict = {
        "listen": [":80"] if http_only else [":443"],
        "routes": [*([{"match": [{"host": [web_host()], "path": ["/desk/ws"]}], "handle": [_to_api(DESK_PORT, "desk")], "terminal": True}] if cfg.desktops else []),
                   {"match": [{"host": [web_host()]}], "handle": [_to_api(WEB_PORT)], "terminal": True}, *map(_site_route, apps),
                   {"handle": [{"handler": "static_response", "status_code": 404, "body": "Not found"}]}],
        "logs": {}, "protocols": ["h1", "h2"], "read_header_timeout": 10_000_000_000,
    }
    if http_only:   # адрес сотрудника знает прокси перед шлюзом: берём последний адрес, который добавил не доверенный узел
        server |= {"automatic_https": {"disable": True}, "trusted_proxies": {"source": "static", "ranges": [
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7"]}, "trusted_proxies_strict": 1}
        # без этого заголовка все пришли бы с адреса прокси, то есть «из сети компании», и смогли бы сами настроить второй фактор
        server["routes"].insert(0, {"match": [{"header": {"X-Forwarded-For": None}}], "terminal": True, "handle": [
            {"handler": "static_response", "status_code": 502, "body": "The proxy in front must send X-Forwarded-For"}]})
    out = {"admin": {"disabled": True, "config": {"persist": False, "load": {"module": "http", "url": f"http://api:{WEB_CONTROL_PORT}/gate/config"},
                                                  "load_delay": PULL_SECONDS * 1_000_000_000}},
           "logging": {"logs": {"default": {"level": "WARN", "exclude": ["http.log.access"]}, "access": {"include": ["http.log.access"], "encoder": {"format": "json"}}}},
           "apps": {"http": {"servers": {"web": server, "health": {"listen": ["127.0.0.1:2020"], "routes": [
               {"handle": [{"handler": "static_response", "body": "ok"}]}]}}}}}
    if not http_only:
        issuer = {"module": "internal"} if cfg.web_tls == "internal" else {"module": "acme"}
        tls: dict = {"automation": {"policies": [{"subjects": hosts, "issuers": [issuer]}]}}
        if cfg.web_tls == "files":
            tls = {"certificates": {"load_folders": ["/certs"]}}
            server["automatic_https"] = {"disable_certificates": True}
        out["apps"]["tls"] = tls
        if cfg.web_tls == "internal":
            out["apps"]["pki"] = {"certificate_authorities": {"local": {"install_trust": False}}}
    return out


async def sites(session: AsyncSession) -> list[SsoApp]:
    return list((await session.scalars(select(SsoApp).join(Resource, Resource.id == SsoApp.resource_id)
                                       .where(SsoApp.protocol == "web", Resource.enabled).order_by(SsoApp.client_id))).all())


# ------------------------------------------------------------------------------------------------- решение о входе
def visible(app: SsoApp, groups: set[str]) -> bool:
    """Открыт ли сайт группам сотрудника. Одно правило для каталога и для самого входа."""
    return not app.groups or bool({norm_name(g) for g in app.groups} & groups)


def _cookie(name: str) -> str:
    return ("__Host-" if settings().web_url.startswith("https:") else "") + name


def _set_cookie(name: str, value: str, seconds: int) -> tuple[str, str]:
    secure = "; Secure" if settings().web_url.startswith("https:") else ""
    # Lax: на сайт приходят по ссылкам из почты и из кабинета, и они должны открываться сразу
    return "set-cookie", f"{_cookie(name)}={value}; Path=/; Max-Age={seconds}; HttpOnly; SameSite=Lax{secure}"


# сайт, сеанс и адрес → (до какого момента верить, заголовки). shortcut: память процесса; отозванный доступ действует ещё до CACHE_SECONDS
_passes: dict[tuple[str, str, str], tuple[float, dict[str, str]]] = {}


async def _pass(session: AsyncSession, app: SsoApp, token: str, ip: str) -> dict[str, str] | None:
    """Заголовки с именем сотрудника, если его сеанс на этом сайте действует и правила по-прежнему пускают."""
    row = await session.get(AdminSession, sha256_hex(token))
    if row is None or row.kind != "site" or row.resource_id != app.resource_id or row.expires_at <= datetime.now(UTC):
        return None
    user = await session.get(User, row.user_id)
    if user is None or user.status != "active":
        return None
    groups, decide = await authflow.rules(session, user, ip)
    decision = decide(app.resource_id)
    # с другого адреса или в другое время сайт может требовать другой способ: кабинет спросит его заново
    if not visible(app, groups) or decision.action == "deny" or (decision.action == "mfa" and row.method not in decision.methods) \
            or authflow.requires_both(decision.policy):
        return None
    if not app.gateway.get("send_user"):
        return {}
    values = (user.login, user.display_name or user.login, user.email or "", ",".join(await sso.user_groups(session, user)))
    return {k: quote(v, safe=" @.,_-+") for k, v in zip(IDENTITY, values, strict=True) if v}   # заголовок — только ASCII


Reply = tuple[int, list[tuple[str, str]], str]


async def check(session: AsyncSession, site: str, uri: str, method: str, cookies: dict[str, str], navigation: bool, ip: str) -> Reply:
    token = cookies.get(_cookie("mfa_gate_site"), "")
    key = (site, sha256_hex(token), ip)
    known = _passes.get(key)
    if known and known[0] > time.monotonic() and not uri.startswith(PREFIX):
        return 200, list(known[1].items()), ""
    try:
        app = await session.scalar(select(SsoApp).where(SsoApp.resource_id == uuid.UUID(site), SsoApp.protocol == "web"))
    except ValueError:
        app = None
    if app is None or not app.resource.enabled:
        return 404, [], "Not found"
    if uri.startswith(ENTER + "?"):
        return await _enter(session, app, uri, cookies, ip)
    if uri.split("?")[0] == PREFIX + "/logout":
        for known_key in [k for k in _passes if k[:2] == key[:2]]:   # и для других адресов этого сеанса
            del _passes[known_key]
        row = await session.get(AdminSession, sha256_hex(token)) if token else None
        if row is not None and row.kind == "site":
            await session.delete(row)
            await session.commit()
        return 303, [("location", settings().web_url + "/"), _set_cookie("mfa_gate_site", "", 0)], ""
    headers = await _pass(session, app, token, ip) if token else None
    if headers is not None:
        if len(_passes) > 5000:
            _passes.clear()
        # часы в правилах заданы с точностью до минуты: решение не переживает её конец
        _passes[key] = (time.monotonic() + min(CACHE_SECONDS, 60 - time.time() % 60), headers)
        return 200, list(headers.items()), ""
    if not navigation:
        return 401, [], "Сеанс закончился: обновите страницу"
    # метка браузера: одноразовый код из чужой ссылки здесь не сработает, и человека не впустят под чужим именем
    mark = cookies.get(_cookie("mfa_gate_try"), "")
    if not re.fullmatch(r"[\w-]{20,64}", mark, re.ASCII):
        mark = new_token(16)
    back = uri if method == "GET" and uri.startswith("/") and len(uri) < 4000 else "/"
    request = sso.seal(app, ENTER, state=back, mark=sha256_hex(mark))
    return 303, [("location", f"{settings().web_url}/#/sso/{request}"), _set_cookie("mfa_gate_try", mark, sso.REQUEST_MINUTES * 60)], ""


async def _enter(session: AsyncSession, app: SsoApp, uri: str, cookies: dict[str, str], ip: str) -> Reply:
    """Возврат из кабинета с одноразовым кодом: код меняется на сеанс этого сайта."""
    home = origin(app.client_id)
    code = parse_qs(urlsplit(uri).query).get("code", [""])[0]
    row = await session.scalar(update(OneTimeToken).where(
        OneTimeToken.token_hash == sha256_hex(code), OneTimeToken.purpose == "sso_code", OneTimeToken.used_at.is_(None),
        OneTimeToken.expires_at > datetime.now(UTC)).values(used_at=datetime.now(UTC)).returning(OneTimeToken))
    data = row.data if row else {}
    if not data or data["app"] != str(app.resource_id) or not same_hash(cookies.get(_cookie("mfa_gate_try"), ""), data.get("mark") or ""):
        await session.commit()
        return 303, [("location", home + "/")], ""   # код устарел или чужой: вход начнётся заново
    token, hours = new_token(), app.gateway.get("session_hours", 8)
    session.add(AdminSession(id=sha256_hex(token), kind="site", user_id=row.user_id, resource_id=app.resource_id, parent_id=data.get("parent"), mfa_passed=True,
                             method=data.get("method"), csrf="", ip=ip, expires_at=datetime.now(UTC) + timedelta(hours=hours)))
    audit(session, "site.opened", actor=row.created_by, target=app.resource.name, ip=ip)
    await session.commit()
    return 303, [("location", home + data.get("state", "/")), _set_cookie("mfa_gate_site", token, hours * 3600), _set_cookie("mfa_gate_try", "", 0)], ""


# ------------------------------------------------------------------------------------------------- ActiveSync
def basic_login(authorization: str) -> str | None:
    """Логин из Basic-авторизации. Пароль сюда не попадает: его проверяет Exchange, мы только сверяем устройство."""
    scheme, _, token = authorization.strip().partition(" ")
    if scheme.lower() != "basic" or not token:
        return None
    try:
        raw = base64.b64decode(token.strip(), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    login, sep, _ = raw.partition(":")
    return login.strip() or None if sep else None


def activesync_request(uri: str) -> tuple[str | None, str | None] | None:
    """(DeviceId, User) из адреса — так, как их прочитает Exchange. None — адрес неоднозначен: отказ.
    Параметры: имена без учёта регистра; два DeviceId или два User — отказ. Base64 (MS-ASHTTP): DeviceId — байт 4 — длина, дальше сам
    идентификатор; User в этой форме не разбирается и берётся из Basic."""
    query = unquote(uri.partition("?")[2])   # не unquote_plus: «+» в base64 — не пробел
    if not query:
        return None, None
    pairs = parse_qsl(query, keep_blank_values=True)
    names = {k.lower() for k, _ in pairs}
    if "&" in query or names & {"cmd", "deviceid", "user"}:
        devices = [v for k, v in pairs if k.lower() == "deviceid"]
        users = [v for k, v in pairs if k.lower() == "user"]
        if len(devices) > 1 or len(users) > 1 or (devices and not DEVICE_RE.fullmatch(devices[0])):
            return None
        return (devices[0] if devices else None), (users[0] if users else None)
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", query, re.ASCII):
        return None
    try:
        blob = base64.b64decode(query, validate=True)
    except ValueError:
        return None
    if len(blob) < 5 or len(blob) < 5 + blob[4]:
        return None
    device = blob[5:5 + blob[4]].decode("ascii", "replace")
    return (device if DEVICE_RE.fullmatch(device) else None), None


async def _new_device_allowed(session: AsyncSession, user: User, ip: str) -> bool:
    """Счётчики считают только новые записи: повтор того же устройства их не трогает. Предел на сотрудника — отдельно для каждого адреса:
    посторонний, знающий логин, не тратит его за настоящий телефон."""
    by_user = await limits.hit(session, f"activesync:user:{user.id}:{ip}", 3600)
    by_ip = await limits.hit(session, f"activesync:ip:{ip}", 3600)
    return by_user <= AS_NEW_PER_USER and by_ip <= AS_NEW_PER_IP


async def _same_account(session: AsyncSession, user: User, login: str) -> bool:
    """Exchange получит строку логина как есть, поэтому «чужой-домен\\ivan» и «ivan@чужой» не должны сводиться к ivan."""
    login = login.strip().lower()
    if login in (user.login.lower(), (user.email or "").lower()):
        return True
    directory = await session.get(LdapDirectory, user.directory_id) if user.directory_id else None
    if directory is None:
        return False
    labels = [part[3:] for part in directory.base_dn.lower().replace(" ", "").split(",") if part.startswith("dc=")]
    if not labels:
        return False
    short = (directory.netbios or labels[0]).lower()   # NetBIOS-имя домена не обязано совпадать с первой частью DNS-имени
    return login in (f"{short}\\{user.login}".lower(), f"{user.login}@{'.'.join(labels)}".lower())


def stale_pending(rows: list, ip: str, now: datetime) -> list:
    """Какие ожидающие записи убрать перед новой с адреса ip: старше суток, лишние этого же адреса и, при переполнении, самые новые у
    адреса, приславшего больше всех. Одиночную запись настоящего телефона чужой адрес не вытесняет."""
    rows = sorted(rows, key=lambda r: r.created_at, reverse=True)
    drop = [r for r in rows if r.created_at <= now - timedelta(days=1)]
    live = [r for r in rows if r not in drop]
    drop += [r for r in live if r.source_ip == ip][AS_PENDING - 1:]
    live = [r for r in live if r not in drop]
    while len(live) >= AS_PENDING_TOTAL:
        crowd = Counter(r.source_ip for r in live)
        victim = max(live, key=lambda r: (crowd[r.source_ip], r.created_at))
        live.remove(victim)
        drop.append(victim)
    return drop


async def _trim_pending(session: AsyncSession, user: User, ip: str) -> None:
    rows = (await session.scalars(select(ActiveSyncDevice).where(ActiveSyncDevice.user_id == user.id, ActiveSyncDevice.approved_at.is_(None)))).all()
    for row in stale_pending(rows, ip, datetime.now(UTC)):
        await session.delete(row)


async def check_activesync(session: AsyncSession, site: str, uri: str, authorization: str, ip: str) -> Reply:
    """Пускать ли запрос ActiveSync: одобрена ли пара (сотрудник из Basic, DeviceId). Неизвестное устройство — «ожидает», без пароля."""
    try:
        app = await session.scalar(select(SsoApp).where(SsoApp.resource_id == uuid.UUID(site), SsoApp.protocol == "web"))
    except ValueError:
        app = None
    if app is None or not app.resource.enabled or not (app.gateway or {}).get("activesync"):
        return 404, [], "Not found"
    login = basic_login(authorization)
    if login is None:
        return 401, [("www-authenticate", 'Basic realm="MFA Gate"')], ""
    request = activesync_request(uri)
    device, as_user = request if request else (None, None)
    if device is None:   # POST без DeviceId и любой неразборчивый адрес: без записи и без Exchange
        return 403, [], AS_DENIED
    user = await authflow.find_user(session, login)
    if user is None:
        return 403, [], AS_DENIED
    reason = await authflow.lock_user(session, user) or ("password_change_required" if user.must_change_password else None)
    if not reason and (not await _same_account(session, user, login) or (as_user is not None and as_user.lower() != login.lower())):
        # User в адресе должен совпадать с логином из Basic: иначе Exchange откроет чужой ящик по делегированию
        reason = "login_form"
    if not reason:
        groups, decide = await authflow.rules(session, user, ip)
        decision = decide(app.resource_id)
        if not visible(app, groups) or decision.action == "deny" or authflow.requires_both(decision.policy):
            reason = "policy_deny"
    if reason:
        if await limits.hit(session, f"activesync:refused:{user.id}", 3600) == 1:   # в журнал — раз в час: телефоны повторяют часто
            audit(session, "activesync.refused", actor=user.login, target=app.resource.name, ip=ip, result="fail", severity="warning",
                  reason=reason, login=login[:128])
        await session.commit()
        return 403, [], AS_DENIED
    row = await session.scalar(select(ActiveSyncDevice).where(ActiveSyncDevice.resource_id == app.resource_id, ActiveSyncDevice.user_id == user.id,
                                                              ActiveSyncDevice.device_id == device))
    if row is not None and row.approved_at is not None:
        return 200, [], ""
    if row is None:
        if await _new_device_allowed(session, user, ip):
            await _trim_pending(session, user, ip)
            session.add(ActiveSyncDevice(resource_id=app.resource_id, user_id=user.id, device_id=device, source_ip=ip))
            audit(session, "activesync.pending", actor=user.login, target=app.resource.name, ip=ip, device=device)
        await session.commit()   # и отказ тоже: счётчики должны помнить попытку
    return 403, [], AS_DENIED


async def owned_activesync(session: AsyncSession, user: User, device_id: uuid.UUID) -> ActiveSyncDevice | None:
    return await session.scalar(select(ActiveSyncDevice).where(ActiveSyncDevice.id == device_id, ActiveSyncDevice.user_id == user.id))


def activesync_out(row: ActiveSyncDevice, resource: str) -> dict:
    return {"id": str(row.id), "resource": resource, "device_id": row.device_id, "source_ip": row.source_ip, "approved": row.approved_at is not None,
            "created_at": row.created_at.isoformat(), "approved_at": row.approved_at.isoformat() if row.approved_at else None}
