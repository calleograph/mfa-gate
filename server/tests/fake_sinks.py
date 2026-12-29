"""Поддельные почтовый сервер, приёмник syslog и SMS-шлюз на средствах стандартной библиотеки."""
from __future__ import annotations

import contextlib
import base64
import datetime
import ipaddress
import json
import re
import socket
import socketserver
import ssl
import tempfile
import threading
import time
from email import message_from_bytes, policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def certificate(host: str) -> tuple[str, ssl.SSLContext]:
    """Самоподписанный сертификат на IP-адрес: (PEM для доверия, контекст сервера)."""
    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sink.example.org")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(host))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.TemporaryDirectory() as tmp:
        (path := Path(tmp, "s.pem")).write_bytes(pem + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        context.load_cert_chain(path)
    return pem.decode(), context


class _Sink:
    def __init__(self) -> None:
        self.items: list = []
        self.lock = threading.Condition()

    def add(self, item) -> None:
        with self.lock:
            self.items.append(item)
            self.lock.notify_all()

    def wait(self, test, timeout: float = 20):
        """Первое подходящее сообщение."""
        deadline = time.monotonic() + timeout
        with self.lock:
            while True:
                for item in self.items:
                    if test(item):
                        return item
                left = deadline - time.monotonic()
                assert left > 0, f"не пришло; есть {self.items[-5:]}"
                self.lock.wait(left)


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address, daemon_threads = True, True


class FakeSmtp(_Sink):
    """security: none | starttls | tls. В items — разобранные письма; у каждого .rcpt."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0, security: str = "none", password: str = "") -> None:
        super().__init__()
        self.pem, context = certificate(host) if security != "none" else ("", None)
        self.password, self.refuse, self.sessions, self.raw = password, {}, 0, []   # refuse: адрес → (код, текст)
        fake = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                sock = context.wrap_socket(self.request, server_side=True) if security == "tls" else self.request
                secure, authed, rcpt = security == "tls", not fake.password, ""
                fake.sessions += 1
                f = sock.makefile("rb")
                say = lambda line: sock.sendall(line.encode() + b"\r\n")   # noqa: E731
                say("220 fake ESMTP")
                while line := f.readline():
                    verb, _, arg = line.decode().strip().partition(" ")
                    verb = verb.upper()
                    if verb == "EHLO":
                        say("250-fake\r\n" + ("250-STARTTLS\r\n" if security == "starttls" and not secure else "") + ("250-AUTH PLAIN\r\n" if fake.password else "") + "250 8BITMIME")
                    elif verb == "STARTTLS":
                        say("220 go")
                        sock, secure = context.wrap_socket(sock, server_side=True), True
                        f = sock.makefile("rb")
                    elif verb == "AUTH":
                        authed = base64.b64decode(arg.split()[1]).split(b"\0")[2].decode() == fake.password
                        say("235 ok" if authed else "535 5.7.8 Authentication failed")
                    elif verb == "MAIL":
                        say("250 ok" if authed else "530 5.7.0 Authentication required")
                    elif verb == "RCPT":
                        rcpt = arg[arg.index("<") + 1:arg.index(">")]
                        say("{} {}".format(*fake.refuse.get(rcpt, (250, "ok"))))
                    elif verb == "DATA":
                        say("354 go")
                        data = b""
                        while (chunk := f.readline()) != b".\r\n":
                            data += chunk.removeprefix(b".") if chunk.startswith(b"..") else chunk
                        fake.raw.append(data)
                        msg = message_from_bytes(data, policy=policy.default)
                        msg.rcpt = rcpt
                        say("250 queued")
                        fake.add(msg)
                    elif verb == "QUIT":
                        say("221 bye")
                        return
                    else:
                        say("250 ok")

        self.server = _Server((host, port), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class FakeSyslog(_Sink):
    """transport: udp | tcp | tls. В items — сообщения без обрамления."""

    def __init__(self, transport: str, host: str = "127.0.0.1", port: int = 0) -> None:
        super().__init__()
        self.pem, context = certificate(host) if transport == "tls" else ("", None)
        fake = self
        if transport == "udp":
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.bind((host, port))
            self.port = self.sock.getsockname()[1]

            def listen() -> None:
                try:
                    while data := self.sock.recv(65535):
                        fake.add(data)
                except OSError:
                    pass
            thread = threading.Thread(target=listen, daemon=True)
            thread.start()

            def stop() -> None:
                # close() при потоке в recv оставляет порт открытым: сначала разбудить поток
                with contextlib.suppress(OSError):
                    self.sock.shutdown(socket.SHUT_RDWR)
                thread.join(5)
                self.sock.close()
            self.stop = stop
            return

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                try:
                    f = (context.wrap_socket(self.request, server_side=True) if context else self.request).makefile("rb")
                    while True:
                        size = b""
                        while (c := f.read(1)).isdigit():
                            size += c
                        if not size:
                            return
                        fake.add(f.read(int(size)))
                except OSError:   # клиент не доверяет сертификату
                    pass

        server = _Server((host, port), Handler)
        self.port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.stop = lambda: (server.shutdown(), server.server_close())


class FakeSms(_Sink):
    """HTTPS-шлюз SMS. В items — (номер, текст) по полям to и text; reply — (код, заголовки, тело) ответа, None — молчать."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        super().__init__()
        self.pem, context = certificate(host)
        self.reply, self.requests = (200, {}, '{"status":"ok"}'), []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self) -> None:
                raw = self.rfile.read(int(self.headers.get("content-length") or 0)).decode()
                url = urlsplit(self.path)
                data = json.loads(raw) if "json" in self.headers.get("content-type", "") else dict(parse_qsl(raw or url.query))
                fake.requests.append({"method": self.command, "path": url.path, "headers": dict(self.headers), "data": data})
                fake.add((data.get("to"), data.get("text")))
                if fake.reply is None:
                    time.sleep(15)
                    return
                status, headers, body = fake.reply
                self.send_response(status)
                for k, v in {"content-length": str(len(body.encode())), **headers}.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body.encode())

            do_GET = do_POST = do_PUT = _serve

            def log_message(self, *_args) -> None:
                pass

        self.server = ThreadingHTTPServer((host, port), Handler)
        self.server.daemon_threads = True
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://{host}:{self.server.server_port}/send"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def code(self, phone: str, timeout: float = 15) -> str:
        """Код из последнего ещё не прочитанного сообщения на номер."""
        text = self.wait(lambda m: m[0] == phone and m[1] and "Код" in m[1], timeout)[1]
        with self.lock:
            self.items[:] = [m for m in self.items if m[0] != phone]
        return re.search(r"\d{6}", text)[0]

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
