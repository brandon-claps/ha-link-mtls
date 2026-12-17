"""Talking to the Supervisor and to Home Assistant Core through the Supervisor's proxy."""

from __future__ import annotations

import asyncio
import json as jsonlib
import logging
import os
from typing import Any

import aiohttp

_LOGGER = logging.getLogger(__name__)


class HAError(Exception):
    """Home Assistant refused or couldn't be reached."""

    def __init__(self, message: str, code: str | None = None):
        super().__init__(message)
        self.code = code


class HA:
    def __init__(self, session: aiohttp.ClientSession, base: str | None = None, token: str | None = None):
        self.session = session
        self.base = (base or os.environ.get("SUPERVISOR_URL", "http://supervisor")).rstrip("/")
        self.token = token if token is not None else os.environ.get("SUPERVISOR_TOKEN", "")
        self._ws_lock = asyncio.Lock()

    @property
    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token}"}

    async def _request(self, method: str, path: str, json: Any = None) -> Any:
        try:
            async with self.session.request(
                method, f"{self.base}{path}", json=json, headers=self._headers,
                timeout=aiohttp.ClientTimeout(total=30),
            ) as resp:
                if resp.status >= 400:
                    raise HAError(f"{method} {path} failed with HTTP {resp.status}", f"http_{resp.status}")
                text = await resp.text()
                return jsonlib.loads(text) if text.strip() else None
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as err:
            raise HAError(f"{method} {path} failed: {err}") from err

    # Supervisor -------------------------------------------------------------------------------

    async def self_info(self) -> dict:
        body = await self._request("GET", "/addons/self/info")
        return body.get("data", body) if isinstance(body, dict) else {}

    async def lan_addresses(self) -> list[str]:
        """IPv4 addresses of the host's primary interface first, then the others."""
        body = await self._request("GET", "/network/info")
        data = body.get("data", body)
        out: list[str] = []
        for iface in sorted(data.get("interfaces", []), key=lambda i: not i.get("primary")):
            ipv4 = iface.get("ipv4") or {}
            addrs = ipv4.get("address") or ipv4.get("ip_address") or []
            if isinstance(addrs, str):
                addrs = [addrs]
            out += [a.split("/", 1)[0] for a in addrs if a]
        return out

    # Core REST --------------------------------------------------------------------------------

    async def core_config(self) -> dict:
        return await self._request("GET", "/core/api/config")

    async def call_service(self, domain: str, service: str, data: dict | None = None) -> None:
        await self._request("POST", f"/core/api/services/{domain}/{service}", json=data or {})

    async def notify(self, notification_id: str, title: str, message: str) -> None:
        await self.call_service(
            "persistent_notification",
            "create",
            {"notification_id": notification_id, "title": title, "message": message},
        )

    async def dismiss(self, notification_id: str) -> None:
        await self.call_service("persistent_notification", "dismiss", {"notification_id": notification_id})

    async def set_state(self, entity_id: str, state: str, attributes: dict) -> None:
        await self._request(
            "POST", f"/core/api/states/{entity_id}", json={"state": state, "attributes": attributes}
        )

    async def has_state(self, entity_id: str) -> bool:
        """Whether Home Assistant currently has this entity (False after a restart wiped it)."""
        try:
            await self._request("GET", f"/core/api/states/{entity_id}")
        except HAError as err:
            if err.code == "http_404":
                return False
            raise
        return True

    async def restart_core(self) -> None:
        await self.call_service("homeassistant", "restart")

    # Core WebSocket ---------------------------------------------------------------------------

    async def ws(self, command: dict) -> Any:
        """Run one WebSocket command and return its result."""
        url = self.base.replace("http", "ws", 1) + "/core/websocket"
        async with self._ws_lock:
            try:
                async with self.session.ws_connect(url, timeout=aiohttp.ClientWSTimeout(ws_close=10)) as ws:
                    hello = await ws.receive_json(timeout=10)
                    if hello.get("type") != "auth_required":
                        raise HAError("Unexpected WebSocket greeting")
                    await ws.send_json({"type": "auth", "access_token": self.token})
                    auth = await ws.receive_json(timeout=10)
                    if auth.get("type") != "auth_ok":
                        raise HAError("Home Assistant refused the add-on's WebSocket login", "auth")
                    await ws.send_json({"id": 1, **command})
                    while True:
                        msg = await ws.receive_json(timeout=30)
                        if msg.get("id") == 1 and msg.get("type") == "result":
                            break
            except (aiohttp.ClientError, asyncio.TimeoutError, TypeError, ValueError) as err:
                raise HAError(f"WebSocket command {command.get('type')} failed: {err}") from err
        if not msg.get("success"):
            err = msg.get("error") or {}
            raise HAError(err.get("message", "Command failed"), err.get("code"))
        return msg.get("result")

    async def http_config(self) -> dict:
        return await self.ws({"type": "http/config"})

    async def http_configure(self, config: dict) -> dict:
        return await self.ws({"type": "http/config/configure", "config": config})

    async def http_promote(self) -> None:
        await self.ws({"type": "http/config/promote"})

    async def admin_user(self, user_id: str) -> dict | None:
        """The Home Assistant user if they're an active administrator (or the owner), else None."""
        users = await self.ws({"type": "config/auth/list"})
        for user in users or []:
            if user.get("id") == user_id:
                admin = user.get("is_owner") or "system-admin" in (user.get("group_ids") or [])
                return user if user.get("is_active", True) and admin else None
        return None

    async def is_admin(self, user_id: str) -> bool:
        return await self.admin_user(user_id) is not None

    async def app_devices(self) -> list[dict]:
        """Phones, tablets and computers registered through the Home Assistant app (mobile_app)."""
        entries = await self.ws({"type": "config_entries/get", "domain": "mobile_app"})
        entry_ids = {e.get("entry_id") for e in entries or []}
        devices = await self.ws({"type": "config/device_registry/list"})
        out = []
        for d in devices or []:
            if d.get("disabled_by") or not entry_ids & set(d.get("config_entries") or []):
                continue
            out.append(
                {
                    "id": d["id"],
                    # Certificate names are at most 64 characters; the registry allows longer.
                    "name": (d.get("name_by_user") or d.get("name") or "Unnamed device").strip()[:64],
                    "model": d.get("model"),
                    "manufacturer": d.get("manufacturer"),
                }
            )
        return out
