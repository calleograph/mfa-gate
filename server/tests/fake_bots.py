"""Поддельные Bot API Telegram и MAX для сквозных тестов: сообщения копятся, события кладёт тест. Форматы — из официальных описаний."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

TOKENS = {"telegram": "123456:good-token", "max": "good-max-token"}


class FakeBots:
    def __init__(self, host: str, port: int) -> None:
        self.lock, self.next_id = threading.Condition(), 100
        self.updates: dict[str, list[dict]] = {"telegram": [], "max": []}
        self.messages: dict[str, list[dict]] = {"telegram": [], "max": []}   # {"id", "to", "text", "buttons"}
        self.blocked: set[int] = set()
        self.polling: dict[str, int] = {"telegram": 0, "max": 0}
        self.overlaps = 0   # одновременные опросы: настоящий Telegram отвечает на них 409
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self) -> None:
                url = urlsplit(self.path)
                size = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(size)) if size else {}
                query = {k: v[0] for k, v in parse_qs(url.query).items()}
                kind = "max" if url.path.startswith("/max/") else "telegram"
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
        if kind == "telegram":
            self._push(kind, {"message": {"message_id": 1, "from": {"id": account} | who, "chat": {"id": account, "type": "private"}, "text": f"/start {payload}".strip()}})
        else:
            self._push(kind, {"update_type": "bot_started", "chat_id": 1, "user": {"user_id": account} | who, "payload": payload})

    def press(self, kind: str, account: int, data: str) -> None:
        who = {"first_name": "Тест"}
        if kind == "telegram":
            self._push(kind, {"callback_query": {"id": "cb1", "from": {"id": account} | who, "data": data}})
        else:
            self._push(kind, {"update_type": "message_callback", "callback": {"callback_id": "cb1", "payload": data, "user": {"user_id": account} | who}})

    def wait(self, kind: str, account: int, test, timeout: float = 8) -> dict:
        """Последнее сообщение этому человеку, для которого test(message) верно."""
        deadline = time.monotonic() + timeout
        with self.lock:
            while True:
                for m in reversed(self.messages[kind]):
                    if m["to"] == account and test(m):
                        return m
                left = deadline - time.monotonic()
                assert left > 0, f"{kind}: нет ожидаемого сообщения, есть {self.messages[kind][-3:]}"
                self.lock.wait(left)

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
