"""The console's local web server (BUILD_PLAN 24.4). Read-only, loopback only.

- Binds 127.0.0.1; the port is random unless given.
- Every request needs the per-run token in its path; it lives in memory only.
- The Host header must name this server (DNS rebinding); a cross-site fetch is refused.
- GET and HEAD only. Every other method is 405.
- Paths never come from the request: the server knows its few files and the bundle.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from typing import Any

from reflex_responder.console.bundle import build, dumps

STATIC = ("index.html", "app.js", "style.css", "tokens.css", "mark.svg")
TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Frame-Options": "DENY",
}


def static(name: str) -> bytes:
    return files("reflex_responder.console").joinpath("static", name).read_bytes()


class Console:
    """What the server serves: the static page and one folder's bundle, rebuilt on each fetch
    so a rerun of Sense shows on reload."""

    def __init__(self, root: Path, policy: Path | None = None, token: str | None = None) -> None:
        self.root = root
        self.policy = policy
        self.token = token or secrets.token_urlsafe(24)
        self.port = 0

    def bundle(self) -> bytes:
        return dumps(build(self.root, self.policy)).encode("utf-8")

    def allowed_hosts(self) -> set[str]:
        return {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/{self.token}/"


def handler(console: Console) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "reflex-console"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:
            return  # the token is in every path: never log requests

        def _send(self, status: int, body: bytes = b"", kind: str = "text/plain") -> None:
            self.send_response(status)
            for k, v in HEADERS.items():
                self.send_header(k, v)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _refuse(self, status: HTTPStatus) -> None:
            self._send(status, status.phrase.encode())

        def _route(self) -> None:
            if self.headers.get("Host") not in console.allowed_hosts():
                self._refuse(HTTPStatus.MISDIRECTED_REQUEST)
                return
            if self.headers.get("Sec-Fetch-Site") == "cross-site":
                self._refuse(HTTPStatus.FORBIDDEN)
                return
            path = self.path.split("?", 1)[0]
            m = re.fullmatch(r"/([A-Za-z0-9_-]+)/([a-z.]*)", path)
            if not m or not hmac.compare_digest(m.group(1), console.token):
                self._refuse(HTTPStatus.NOT_FOUND)
                return
            name = m.group(2) or "index.html"
            if name == "bundle.json":
                self._send(HTTPStatus.OK, console.bundle(), TYPES[".json"])
            elif name in STATIC:
                self._send(HTTPStatus.OK, static(name), TYPES[Path(name).suffix])
            else:
                self._refuse(HTTPStatus.NOT_FOUND)

        def do_GET(self) -> None:
            self._route()

        def do_HEAD(self) -> None:
            self._route()

        def _no(self) -> None:
            self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
            self.send_header("Allow", "GET, HEAD")
            for k, v in HEADERS.items():
                self.send_header(k, v)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = _no  # noqa: N815

    return Handler


def serve(console: Console, port: int = 0, ready: Callable[[str], None] | None = None) -> None:
    """Serve until interrupted. ``ready`` gets the URL once the port is bound."""
    server = ThreadingHTTPServer(("127.0.0.1", port), handler(console))
    console.port = server.server_address[1]
    if ready:
        ready(console.url)
    try:
        server.serve_forever()
    finally:
        server.server_close()


# -- Export: the console as one file -------------------------------------------------------------


def _sha256(text: str) -> str:
    return base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode()


def export(root: Path, policy: Path | None = None, home: str | None = None) -> str:
    """One self-contained HTML file: the page, its style and script inline, the bundle inside as
    inert JSON. Its CSP allows exactly that script and style, by hash, and nothing else.
    ``home``, a relative path, adds a link back (the showroom's races)."""
    page = static("index.html").decode("utf-8")
    style = static("tokens.css").decode("utf-8") + "\n" + static("style.css").decode("utf-8")
    script = static("app.js").decode("utf-8")
    data = json.dumps(build(root, policy), sort_keys=True).replace("<", "\\u003c")
    mark = static("mark.svg").decode("utf-8")
    icon = "data:image/svg+xml;base64," + base64.b64encode(mark.encode()).decode()
    csp = (
        f"default-src 'none'; script-src 'sha256-{_sha256(script)}'; "
        f"style-src 'sha256-{_sha256(style)}'; img-src data:; base-uri 'none'; "
        "form-action 'none'"
    )
    head = (
        f'<meta http-equiv="Content-Security-Policy" content="{csp}">\n'
        f'<link rel="icon" href="{icon}">\n<style>{style}</style>'
    )
    page = re.sub(r"<!-- head -->.*?<!-- /head -->", lambda _: head, page, flags=re.S)
    if home is not None:
        if not re.fullmatch(r"[A-Za-z0-9._/-]+", home) or "//" in home or ":" in home:
            raise ValueError("home must be a relative path")
        page = page.replace('<html lang="en">', f'<html lang="en" data-home="{home}">', 1)
    tail = f'<script type="application/json" id="bundle">{data}</script>\n<script>{script}</script>'
    return re.sub(r"<!-- tail -->.*?<!-- /tail -->", lambda _: tail, page, flags=re.S)
