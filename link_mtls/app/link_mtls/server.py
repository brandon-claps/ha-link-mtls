"""The ingress panel: a small JSON API plus static page. Admin-only, Supervisor-proxy-only (design S4)."""

from __future__ import annotations

import base64
import binascii
import logging
import time
from pathlib import Path

from aiohttp import web

from . import crypto
from .ha import HAError
from .manager import Manager, NotLocal, check_local_request, current_user

_LOGGER = logging.getLogger(__name__)

INGRESS_PROXY = "172.30.32.2"
WEB_DIR = Path(__file__).parent / "web"
MAX_BODY = 1024 * 1024  # uploads are a CA key, a certificate or a .p12: all far below 1 MiB

_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"
    ),
}


class AdminCache:
    def __init__(self, manager: Manager, ttl: float = 60):
        self.manager = manager
        self.ttl = ttl
        self._cache: dict[str, tuple[dict | None, float]] = {}

    async def check(self, user_id: str) -> dict | None:
        """The user if they're an administrator, else None."""
        hit = self._cache.get(user_id)
        if hit and hit[1] > time.monotonic():
            return hit[0]
        user = await self.manager.ha.admin_user(user_id)
        self._cache[user_id] = (user, time.monotonic() + self.ttl)
        return user


def make_panel_app(manager: Manager, allowed_remotes: tuple[str, ...] = (INGRESS_PROXY,)) -> web.Application:
    admins = AdminCache(manager)

    @web.middleware
    async def guard(request: web.Request, handler):
        try:
            resp = await _guarded(request, handler)
        except web.HTTPException as exc:  # e.g. body too large, not found
            resp = web.Response(status=exc.status, text=exc.text or exc.reason)
        resp.headers.update(_SECURITY_HEADERS)
        return resp

    async def _guarded(request: web.Request, handler):
        if request.remote not in allowed_remotes:
            return web.Response(status=403, text="Open this through the Home Assistant sidebar.")
        user_id = request.headers.get("X-Remote-User-Id")
        if not user_id:
            return web.Response(status=403, text="Open this through the Home Assistant sidebar.")
        if request.method != "GET" and request.content_type != "application/json":
            return _json_error("Requests must be JSON", 415)
        # Every request, reads included: status shows device names and Home Assistant's HTTP settings.
        try:
            user = await admins.check(user_id)
        except HAError as err:
            _LOGGER.warning("Couldn't check administrator rights: %s", err)
            return _json_error(
                "Your Home Assistant may still be starting up, or we couldn't confirm you're an administrator. "
                "Try again in a minute; if it keeps happening, see this add-on's log.", 503)
        if user is None:
            return _json_error("Only Home Assistant administrators can use this", 403)
        current_user.set(user.get("name") or user.get("username") or "an administrator")
        return await handler(request)

    app = web.Application(middlewares=[guard], client_max_size=MAX_BODY)
    r = app.router

    async def index(_req):
        return web.FileResponse(WEB_DIR / "index.html")

    async def status(_req):
        return web.json_response(await manager.status())

    async def job(req):
        view = manager.collect_job(req.match_info["id"])
        return web.json_response(view) if view else _json_error("No such job", 404)

    def job_started(job):
        return web.json_response({"job": job.id}, status=202)

    async def create_ca(req):
        b = await _body(req)
        args = (_choice(b, "key_type", crypto.KEY_TYPES), _str(b, "name"), _int(b, "days"), _str(b, "passphrase"))
        return job_started(manager.start_job("create_ca", lambda: manager.create_ca(*args)))

    async def import_ca(req):
        b = await _body(req)
        args = (_file(b, "cert"), _file(b, "key"), _str(b, "key_passphrase", ""), _str(b, "passphrase"))
        return job_started(manager.start_job("import_ca", lambda: manager.import_ca(*args)))

    async def issue(req):
        b = await _body(req)
        targets = b.get("targets")
        if not isinstance(targets, list) or not all(
            isinstance(x, dict) and isinstance(x.get("name"), str)
            and isinstance(x.get("ha_device_id"), (str, type(None)))
            for x in targets
        ):
            raise crypto.CryptoError("Bad device list")
        targets = [{"name": x["name"], "ha_device_id": x.get("ha_device_id")} for x in targets]
        args = (targets, _int(b, "days"), _str(b, "passphrase"))
        return job_started(manager.start_job("issue", lambda: manager.issue_many(*args)))

    async def refreshed(result):
        if manager.on_change:
            await manager.on_change()
        return web.json_response(result)

    async def link(req):
        b = await _body(req)
        ha_id = b.get("ha_device_id")
        if not isinstance(ha_id, (str, type(None))):
            raise crypto.CryptoError("Bad device")
        await manager.link_device(req.match_info["id"], ha_id)
        return await refreshed({"ok": True})

    async def home_only(req):
        b = await _body(req)
        manager.set_home_only(req.match_info["ha_id"], bool(b.get("on")), _str(b, "name", ""))
        return web.json_response({"ok": True})

    async def snooze(req):
        b = await _body(req)
        return await refreshed({"until": manager.snooze(req.match_info["id"], _int(b, "days"))})

    async def settings(req):
        b = await _body(req)
        manager.set_remind_days(_int(b, "remind_days"))
        return await refreshed({"ok": True})

    async def import_device(req):
        b = await _body(req)
        return web.json_response(await manager.import_device(_file(b, "file")))

    async def forget(req):
        manager.forget_device(req.match_info["id"])
        return web.json_response({"ok": True})

    async def cancel(req):
        return web.json_response({"cancelled": manager.downloads.cancel_device(req.match_info["id"])})

    async def revoke_all(req):
        b = await _body(req)
        keep = b.get("keep") or []
        if not isinstance(keep, list) or not all(isinstance(k, str) for k in keep):
            raise crypto.CryptoError("Bad device list")
        args = (
            keep,
            _choice(b, "key_type", crypto.KEY_TYPES),
            _str(b, "name"),
            _int(b, "ca_days"),
            _int(b, "device_days"),
            _str(b, "old_passphrase", ""),
            _str(b, "passphrase"),
        )
        return job_started(manager.start_job("revoke_all", lambda: manager.revoke_all(*args)))

    async def require(req):
        b = await _body(req)
        on = bool(b.get("on"))
        if on:
            try:
                check_local_request(
                    req.headers.get("X-Forwarded-For"), req.headers.get("X-Forwarded-Host"),
                    bool(b.get("local_confirmed")),
                )
            except NotLocal as err:
                return web.json_response(
                    {"error": str(err), "can_confirm": err.can_confirm}, status=409, headers=_SECURITY_HEADERS
                )
        return web.json_response(await manager.require_client_certificates(on))

    async def confirm(_req):
        await manager.confirm_http()
        return web.json_response({"ok": True})

    async def restart(_req):
        await manager.restart_core()
        return web.json_response({"ok": True})

    def wrap(fn):
        async def handler(req):
            try:
                return await fn(req)
            except crypto.CryptoError as err:
                return _json_error(str(err), 400)
            except HAError as err:
                return _json_error(f"Home Assistant: {err}", 502)

        return handler

    r.add_get("/", index)
    r.add_static("/static", WEB_DIR, show_index=False, follow_symlinks=False)
    r.add_get("/api/status", wrap(status))
    r.add_get("/api/jobs/{id}", wrap(job))
    r.add_post("/api/ca/create", wrap(create_ca))
    r.add_post("/api/ca/import", wrap(import_ca))
    r.add_post("/api/devices/issue", wrap(issue))
    r.add_post("/api/devices/import", wrap(import_device))
    r.add_post("/api/devices/{id}/forget", wrap(forget))
    r.add_post("/api/devices/{id}/cancel-download", wrap(cancel))
    r.add_post("/api/devices/{id}/link", wrap(link))
    r.add_post("/api/devices/{id}/snooze", wrap(snooze))
    r.add_post("/api/app-devices/{ha_id}/home-only", wrap(home_only))
    r.add_post("/api/settings", wrap(settings))
    r.add_post("/api/revoke-all", wrap(revoke_all))
    r.add_post("/api/http/require", wrap(require))
    r.add_post("/api/http/confirm", wrap(confirm))
    r.add_post("/api/restart", wrap(restart))
    return app


def _json_error(message: str, status: int) -> web.Response:
    return web.json_response({"error": message}, status=status, headers=_SECURITY_HEADERS)


async def _body(req: web.Request) -> dict:
    try:
        body = await req.json()
    except web.HTTPRequestEntityTooLarge as err:
        raise crypto.CryptoError("That file is too large") from err
    except ValueError as err:
        raise crypto.CryptoError("Bad request body") from err
    if not isinstance(body, dict):
        raise crypto.CryptoError("Bad request body")
    return body


def _str(b: dict, key: str, default: str | None = None) -> str:
    v = b.get(key, default)
    if not isinstance(v, str):
        raise crypto.CryptoError(f"Missing {key}")
    return v


def _int(b: dict, key: str) -> int:
    v = b.get(key)
    if isinstance(v, str) and v.strip().isdigit():
        v = int(v)
    if not isinstance(v, int) or isinstance(v, bool):
        raise crypto.CryptoError(f"{key} must be a number")
    return v


def _choice(b: dict, key: str, choices) -> str:
    v = b.get(key)
    if v not in choices:
        raise crypto.CryptoError(f"{key} must be one of {', '.join(choices)}")
    return v


def _file(b: dict, key: str) -> bytes:
    v = b.get(key)
    if not isinstance(v, str) or not v:
        raise crypto.CryptoError(f"Choose a file for {key}")
    try:
        return base64.b64decode(v, validate=True)
    except (binascii.Error, ValueError) as err:
        raise crypto.CryptoError(f"Couldn't read the {key} file") from err
