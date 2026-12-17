"""One-time .p12 downloads, served only to the local network on the add-on's own port (design S3).

The bytes live in memory only. Tokens are stored as SHA-256 hashes, live 15 minutes, and each format can
be fetched once.
"""

from __future__ import annotations

import hashlib
import html
import ipaddress
import secrets
import threading
import logging
import time
from dataclasses import dataclass, field

from aiohttp import web

_LOGGER = logging.getLogger(__name__)

TTL_SECONDS = 15 * 60
FORMATS = ("profile", "zip")

# Addresses that are never routed on the internet. CGNAT (100.64/10) is deliberately not included.
_PRIVATE_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
]
# Home Assistant's internal Docker network. A request "from" here was relayed by Docker (or another add-on),
# so its real origin is unknown: refuse it rather than guess.
_DOCKER_NET = ipaddress.ip_network("172.30.32.0/23")
_PROXY_HEADERS = ("Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Real-IP", "Via")


def is_private_address(addr: str | None) -> bool:
    if not addr:
        return False
    try:
        ip = ipaddress.ip_address(addr.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip in _DOCKER_NET:
        return False
    return any(ip in net for net in _PRIVATE_NETS)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class Pending:
    device_id: str
    label: str
    filename: str
    p12: bytes | None
    zip: bytes | None
    expires: float
    fetched: set = field(default_factory=set)

    def remaining(self) -> list[str]:
        return [f for f in FORMATS if f not in self.fetched]


class DownloadStore:
    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._items: dict[str, Pending] = {}

    def add(self, device_id: str, label: str, filename: str, p12: bytes, zip_bytes: bytes) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._purge()
            # One pending download per device: a new issue replaces the old link.
            for h, p in list(self._items.items()):
                if p.device_id == device_id:
                    del self._items[h]
            self._items[_hash(token)] = Pending(
                device_id, label, filename, p12, zip_bytes, self._clock() + TTL_SECONDS
            )
        return token

    def peek(self, token: str) -> Pending | None:
        with self._lock:
            self._purge()
            return self._items.get(_hash(token))

    def take(self, token: str, fmt: str) -> tuple[Pending, bytes] | None:
        """Hand out one format once. Returns None if unknown, expired or already fetched."""
        if fmt not in FORMATS:
            return None
        with self._lock:
            self._purge()
            h = _hash(token)
            item = self._items.get(h)
            if item is None or fmt in item.fetched:
                return None
            data = item.p12 if fmt == "profile" else item.zip
            item.fetched.add(fmt)
            if fmt == "profile":
                item.p12 = None
            else:
                item.zip = None
            if not item.remaining():
                del self._items[h]
            return item, data

    def cancel_device(self, device_id: str) -> bool:
        with self._lock:
            hit = [h for h, p in self._items.items() if p.device_id == device_id]
            for h in hit:
                del self._items[h]
            return bool(hit)

    def pending_for(self, device_id: str) -> dict | None:
        with self._lock:
            self._purge()
            for p in self._items.values():
                if p.device_id == device_id:
                    return {
                        "expires_in": int(p.expires - self._clock()),
                        "remaining": p.remaining(),
                    }
        return None

    def purge(self) -> None:
        """Drop expired downloads (and their bytes) now."""
        with self._lock:
            self._purge()

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def _purge(self) -> None:
        now = self._clock()
        for h in [h for h, p in self._items.items() if p.expires <= now]:
            del self._items[h]


# LAN web server -------------------------------------------------------------------------------

_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
}

_TOKEN_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def _refuse(status: int, text: str) -> web.Response:
    return web.Response(status=status, text=text, headers=_SECURITY_HEADERS)


@web.middleware
async def lan_only(request: web.Request, handler):
    if any(h in request.headers for h in _PROXY_HEADERS):
        return _refuse(403, "Downloads only work directly on your home network, not through a proxy.")
    if not is_private_address(request.remote):
        _LOGGER.warning("Refused a download request from %s (not a home-network address)", request.remote)
        return _refuse(403, "Downloads only work on your home network.")
    resp = await handler(request)
    resp.headers.update(_SECURITY_HEADERS)
    return resp


def _valid_token(token: str) -> bool:
    return 20 <= len(token) <= 64 and set(token) <= _TOKEN_CHARS


_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Certificate for {label}</title>
<style>body{{font:17px/1.45 -apple-system,system-ui,sans-serif;margin:20px;max-width:34em;color:#1c1c1e}}
a.b{{display:block;padding:14px;margin:12px 0;border-radius:12px;background:#03a9f4;color:#fff;
text-decoration:none;text-align:center;font-weight:600}}a.b.done{{background:#bbb;pointer-events:none}}
a.b.second{{background:#fff;color:#03a9f4;border:2px solid #03a9f4}}ol{{padding-left:1.3em}}li{{margin:6px 0}}
.box{{background:#f2f2f7;border-radius:12px;padding:4px 16px;margin:16px 0}}small{{color:#666}}
@media (prefers-color-scheme:dark){{body{{background:#000;color:#eee}}.box{{background:#1c1c1e}}
a.b.second{{background:#000}}small{{color:#999}}}}</style></head><body>
<h1>Certificate for {label}</h1>
<p>This lets the Home Assistant app on this device connect when you're away from home. Have the 12-digit
password from Home Assistant's screen ready. These buttons work once, for {minutes} more minutes.</p>
<div class="box"><h2>1. Home Assistant app</h2>
<ol><li>Tap the button below. If asked, choose <b>Download</b>.{zip_button}</li>
<li>Open the <b>Files</b> app → <b>Downloads</b> and tap <b>{filename}.p12.zip</b> to unzip it.</li>
<li>Open the <b>Home Assistant</b> app → <b>Settings</b> → <b>Companion app</b> → your server →
<b>Client Certificate</b> → <b>Import</b>.</li>
<li>Choose <b>{filename}.p12</b> and type the 12-digit password.</li>
<li>Back in <b>Files</b> → <b>Downloads</b>, delete <b>{filename}.p12.zip</b> and <b>{filename}.p12</b>. The app keeps
its own copy, and a file left there can end up in iCloud.</li></ol></div>
<div class="box"><h2>2. Safari (optional)</h2>
<p>Only if you also open Home Assistant in Safari or another browser on this device.</p>{profile_button}
<ol><li>Tap <b>Allow</b>, then open <b>Settings</b> → <b>Profile Downloaded</b> → <b>Install</b>, and type
the same password. "Not Signed" is normal.</li>
<li>Force-quit Safari afterwards, so it stops reusing the old connection.</li></ol></div>
<p><small>Served by your Home Assistant, only on your home network. The file isn't kept after it's
downloaded.</small></p>
</body></html>"""


def _button(token: str, fmt: str, text: str, done: bool, cls: str = "") -> str:
    if done:
        return f'<a class="b done">{html.escape(text)} (already downloaded)</a>'
    return f'<a class="b {cls}" href="/d/{token}/{fmt}">{html.escape(text)}</a>'


def make_lan_app(store: DownloadStore, on_fetch=None) -> web.Application:
    app = web.Application(middlewares=[lan_only], client_max_size=1024)

    async def landing(request: web.Request) -> web.Response:
        token = request.match_info["token"]
        item = store.peek(token) if _valid_token(token) else None
        if item is None:
            return _refuse(404, "This link has expired or was already used. Issue the certificate again.")
        page = _PAGE.format(
            label=html.escape(item.label),
            minutes=max(1, int((item.expires - store._clock()) // 60)),
            filename=html.escape(item.filename),
            zip_button=_button(token, "zip", "Download for the Home Assistant app", "zip" in item.fetched),
            profile_button=_button(token, "profile", "Install for Safari", "profile" in item.fetched, "second"),
        )
        return web.Response(text=page, content_type="text/html")

    async def fetch(request: web.Request) -> web.Response:
        token, fmt = request.match_info["token"], request.match_info["fmt"]
        got = store.take(token, fmt) if _valid_token(token) else None
        if got is None:
            return _refuse(404, "This link has expired or was already used. Issue the certificate again.")
        item, data = got
        if on_fetch:
            on_fetch(item.device_id, fmt)
        if fmt == "profile":
            return web.Response(
                body=data,
                content_type="application/x-pkcs12",
                headers={"Content-Disposition": f'attachment; filename="{item.filename}.p12"'},
            )
        return web.Response(
            body=data,
            content_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{item.filename}.p12.zip"'},
        )

    async def root(_request: web.Request) -> web.Response:
        return _refuse(404, "Nothing here. Scan the QR code shown in Home Assistant.")

    # No HEAD: a link checker's HEAD must not use up a one-time download.
    app.router.add_get("/", root, allow_head=False)
    app.router.add_get("/d/{token}", landing, allow_head=False)
    app.router.add_get("/d/{token}/{fmt}", fetch, allow_head=False)
    return app
