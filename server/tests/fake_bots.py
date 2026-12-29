"""Поддельные Bot API Telegram, MAX и BotX (eXpress) для тестов: сообщения копятся, события кладёт тест.

Форматы — из описаний Telegram и MAX; BotX (eXpress) — по открытому клиентскому коду BotX: подпись при получении токена, Bearer JWT HS256
для вызовов, прямые сообщения по group_chat_id. Поддельный BotX проверяет JWT бота, как настоящий CTS.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

def _enc(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _dec(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


TOKENS = {"telegram": "123456:good-token", "max": "good-max-token"}
EXPRESS = {"token": "express-secret-key-0123", "bot_id": "7d1b6c2e-3f4a-4b5c-8d6e-9f0a1b2c3d4e", "host": "cts.example.org"}
EXPRESS_CHATS = uuid.UUID("0b8f8c5e-1d2a-4f3b-9c4d-5e6f7a8b9c0d")   # личная переписка сотрудника с ботом: отдельная для каждого


class FakeBots:
    def __init__(self, host: str, port: int) -> None:
        self.lock, self.next_id = threading.Condition(), 100
        self.updates: dict[str, list[dict]] = {"telegram": [], "max": []}
        self.messages: dict[str, list[dict]] = {"telegram": [], "max": [], "express": []}   # {"id", "to", "text", "buttons"}
        self.blocked: set[int] = set()
        self.polling: dict[str, int] = {"telegram": 0, "max": 0}
        self.deliver = None   # eXpress присылает события сам: тест подключает отправку на Device API
        self.overlaps = 0   # одновременные опросы: настоящий Telegram отвечает на них 409
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self) -> None:
                url = urlsplit(self.path)
                size = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(size)) if size else {}
                query = {k: v[0] for k, v in parse_qs(url.query).items()}
                kind = next((k for k in ("max", "express") if url.path.startswith(f"/{k}/")), "telegram")
                status, out = getattr(fake, f"_{kind}")(self.command, url.path, self.headers.get("authorization"), query, body)
                data = json.dumps(out).encode()
                try:
                    self.send_response(status)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:   # клиент ушёл, не дождавшись опроса
                    pass

            do_GET = do_POST = do_PUT = do_DELETE = _serve

            def log_message(self, *_args) -> None:
                pass

        self.server = ThreadingHTTPServer((host, port), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    # ---- действия человека
    def _push(self, kind: str, item: dict) -> None:
        with self.lock:
            self.next_id += 1
            self.updates[kind].append(item | {"update_id": self.next_id})
            self.lock.notify_all()

    def start(self, kind: str, account: int, payload: str) -> None:
        who = {"first_name": "Тест", "last_name": str(account)}
        if kind == "express":
            self.deliver(self._express_event(account, f"/start {payload}".strip(), {}))
        elif kind == "telegram":
            self._push(kind, {"message": {"message_id": 1, "from": {"id": account} | who, "chat": {"id": account, "type": "private"}, "text": f"/start {payload}".strip()}})
        else:
            self._push(kind, {"update_type": "bot_started", "chat_id": 1, "user": {"user_id": account} | who, "payload": payload})

    def press(self, kind: str, account: int, data: str) -> None:
        who = {"first_name": "Тест"}
        if kind == "express":
            self.deliver(self._express_event(account, "/mfa", {"v": data}))
        elif kind == "telegram":
            self._push(kind, {"callback_query": {"id": "cb1", "from": {"id": account} | who, "data": data}})
        else:
            self._push(kind, {"update_type": "message_callback", "callback": {"callback_id": "cb1", "payload": data, "user": {"user_id": account} | who}})

    def wait(self, kind: str, account: int, test, timeout: float = 8) -> dict:
        """Последнее сообщение этому человеку, для которого test(message) верно."""
        deadline = time.monotonic() + timeout
        to = self.chat_of(account) if kind == "express" else account
        with self.lock:
            while True:
                for m in reversed(self.messages[kind]):
                    if m["to"] == to and test(m):
                        return m
                left = deadline - time.monotonic()
                assert left > 0, f"{kind}: нет ожидаемого сообщения, есть {self.messages[kind][-3:]}"
                self.lock.wait(left)

    @staticmethod
    def chat_of(account: int | str) -> str:
        """Личная переписка сотрудника с eXpress-ботом; account — любое значение, по нему же строится user_huid."""
        return str(uuid.uuid5(EXPRESS_CHATS, str(account)))

    def express_jwt(self, claims: dict | None = None, key: str = EXPRESS["token"]) -> str:
        """JWT, который подписывает CTS для бота: iss — bot_id, aud — адрес CTS."""
        now = int(time.time())
        head = _enc(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        body = _enc(json.dumps(claims or {"iss": EXPRESS["bot_id"], "aud": EXPRESS["host"], "iat": now, "nbf": now, "exp": now + 60, "version": 2}).encode())
        sig = hmac.new(key.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
        return f"{head}.{body}.{_enc(sig)}"

    def _express_event(self, account: int, body: str, data: dict) -> dict:
        huid = str(uuid.uuid5(EXPRESS_CHATS, f"user-{account}"))
        sender = {"user_huid": huid, "host": EXPRESS["host"], "group_chat_id": self.chat_of(account), "chat_type": "chat", "username": f"Тест {account}"}
        return {"bot_id": EXPRESS["bot_id"], "sync_id": str(uuid.uuid4()), "proto_version": 4, "from": sender,
                "command": {"body": body, "command_type": "user", "data": data, "metadata": {}}, "attachments": [], "entities": []}

    def _verified(self, auth: str | None) -> bool:
        """Как CTS: подпись секретом бота, bot_id в iss, адрес CTS в aud, срок не истёк."""
        try:
            head, body, sig = auth.split()[-1].split(".")
            expected = hmac.new(EXPRESS["token"].encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
            claims = json.loads(_dec(body))
        except (AttributeError, ValueError):
            return False
        return hmac.compare_digest(expected, _dec(sig)) and claims.get("iss") == EXPRESS["bot_id"] \
            and claims.get("aud") == EXPRESS["host"] and claims.get("exp", 0) > time.time()

    def _express(self, method: str, path: str, auth, query: dict, body: dict) -> tuple[int, dict]:
        call = path.removeprefix("/express")
        if call == f"/api/v2/botx/bots/{EXPRESS['bot_id']}/token":   # получение токена подписывается секретом, а не JWT
            want = hmac.new(EXPRESS["token"].encode(), EXPRESS["bot_id"].encode(), hashlib.sha256).hexdigest().upper()
            if query.get("signature") != want:
                return 401, {"status": "error", "reason": "bot_not_found"}
            return 200, {"status": "ok", "result": "legacy-token"}
        if not self._verified(auth):
            return 401, {"status": "error", "reason": "unverified_request"}
        if call == "/api/v4/botx/notifications/direct":
            chat = body["group_chat_id"]
            if any(self.chat_of(a) == chat for a in self.blocked):
                return 404, {"status": "error", "reason": "chat_not_found", "errors": [], "error_data": {}}
            note = body["notification"]
            buttons = [b["data"]["v"] for row in note.get("keyboard", []) for b in row]
            sync = str(uuid.uuid4())
            with self.lock:
                self.messages["express"].append({"id": sync, "to": chat, "text": note["body"], "buttons": buttons})
                self.lock.notify_all()
            return 200, {"status": "ok", "result": {"sync_id": sync}}
        if call == "/api/v3/botx/events/edit_event":
            self._edit("express", body["sync_id"], body["payload"]["body"])
            return 200, {"status": "ok", "result": {}}
        return 404, {"status": "error", "reason": "not_found"}

    # ---- общее
    def _long_poll(self, kind: str, since: int, timeout: float) -> list[dict]:
        with self.lock:
            fresh = lambda: [u for u in self.updates[kind] if u["update_id"] >= since]   # noqa: E731
            self.overlaps += self.polling[kind] > 0
            self.polling[kind] += 1
            self.lock.wait_for(fresh, min(timeout, 5))
            self.polling[kind] -= 1
            return fresh()

    def _add(self, kind: str, account: int, text: str, buttons: list) -> int:
        with self.lock:
            self.next_id += 1
            self.messages[kind].append({"id": str(self.next_id), "to": account, "text": text, "buttons": buttons})
            self.lock.notify_all()
            return self.next_id

    def _edit(self, kind: str, ref: str, text: str) -> None:
        with self.lock:
            next(m for m in self.messages[kind] if m["id"] == str(ref)).update(text=text, buttons=[])
            self.lock.notify_all()

    def _telegram(self, _method: str, path: str, _auth, query: dict, body: dict) -> tuple[int, dict]:
        token, _, call = path.removeprefix("/bot").rpartition("/")
        if token != TOKENS["telegram"]:
            return 401, {"ok": False, "error_code": 401, "description": "Unauthorized"}
        if call == "getMe":
            return 200, {"ok": True, "result": {"id": 1, "username": "example_bot"}}
        if call == "getUpdates":
            return 200, {"ok": True, "result": self._long_poll("telegram", int(query.get("offset", 0)), float(query["timeout"]))}
        if call == "sendMessage":
            if body["chat_id"] in self.blocked:
                return 403, {"ok": False, "error_code": 403, "description": "Forbidden: bot was blocked by the user"}
            buttons = [b["callback_data"] for row in body.get("reply_markup", {}).get("inline_keyboard", []) for b in row]
            assert all(len(b.encode()) <= 64 for b in buttons), "Telegram принимает не больше 64 байт в callback_data"
            return 200, {"ok": True, "result": {"message_id": self._add("telegram", body["chat_id"], body["text"], buttons)}}
        if call == "editMessageText":
            self._edit("telegram", body["message_id"], body["text"])
        return 200, {"ok": True, "result": True}

    def _max(self, method: str, path: str, auth, query: dict, body: dict) -> tuple[int, dict]:
        call = path.removeprefix("/max/")
        if auth != TOKENS["max"]:
            return 401, {"code": "verify.token", "message": "Invalid access_token"}
        if call == "me":
            return 200, {"user_id": 1, "username": "example_max_bot"}
        if call == "subscriptions":
            return 200, {"subscriptions": []} if method == "GET" else {"success": True}
        if call == "updates":
            items = self._long_poll("max", int(query.get("marker", 0)), float(query["timeout"]))
            return 200, {"updates": items, "marker": items[-1]["update_id"] + 1 if items else int(query.get("marker", 0))}
        if call == "messages" and method == "POST":
            account = int(query["user_id"])
            if account in self.blocked:
                return 403, {"code": "chat.denied", "message": "chat.denied"}
            buttons = [b["payload"] for a in body.get("attachments", []) for row in a["payload"]["buttons"] for b in row]
            return 200, {"message": {"body": {"mid": str(self._add("max", account, body["text"], buttons))}}}
        if call == "messages":
            self._edit("max", query["message_id"], body["text"])
        return 200, {"success": True}
