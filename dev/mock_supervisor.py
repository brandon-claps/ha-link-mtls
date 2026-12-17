"""A stand-in Supervisor + Core + ingress proxy for running the add-on on a laptop.

    python dev/mock_supervisor.py            # listens on :8180
    open http://127.0.0.1:8180/ingress/      # the panel, as an admin, under an ingress-like prefix

Not a test of Home Assistant itself: the real thing is the dev HA instance.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging

import aiohttp
from aiohttp import web

PANEL = "http://127.0.0.1:8099"
LOG = logging.getLogger("mock")

http_cfg = {
    "stable": {"server_port": 8123, "ip_ban_enabled": True, "created_at": "2026-12-01T00:00:00+00:00",
               "error": None, "error_message": None},
    "pending": None,
    "revert_at": None,
    "active_config_type": "stable",
    "default": {"server_port": 8123},
}
notifications: dict = {}
states: dict = {}


async def self_info(_r):
    return web.json_response({"result": "ok", "data": {"slug": "local_link_mtls", "network": {"8765/tcp": 8765}}})


async def network_info(_r):
    return web.json_response({"result": "ok", "data": {"interfaces": [
        {"interface": "en0", "primary": True, "ipv4": {"address": ["127.0.0.1/8"]}}]}})


async def service(r: web.Request):
    domain, svc = r.match_info["domain"], r.match_info["service"]
    body = await r.json()
    LOG.info("service %s.%s %s", domain, svc, json.dumps(body)[:300])
    if (domain, svc) == ("persistent_notification", "create"):
        notifications[body["notification_id"]] = body
    if (domain, svc) == ("homeassistant", "restart") and http_cfg["pending"]:
        http_cfg["revert_at"] = (dt.datetime.now(dt.UTC) + dt.timedelta(minutes=5)).isoformat()
        http_cfg["active_config_type"] = "pending"
    return web.json_response([])


async def set_state(r: web.Request):
    states[r.match_info["entity"]] = await r.json()
    return web.json_response({})


async def get_state(r: web.Request):
    entity = r.match_info["entity"]
    if entity not in states:
        raise web.HTTPNotFound()
    return web.json_response({"entity_id": entity, **states[entity]})


async def debug(_r):
    return web.json_response({"notifications": notifications, "states": states, "http": http_cfg})


async def websocket(r: web.Request):
    ws = web.WebSocketResponse()
    await ws.prepare(r)
    await ws.send_json({"type": "auth_required"})
    await ws.receive_json()
    await ws.send_json({"type": "auth_ok"})
    async for msg in ws:
        m = json.loads(msg.data)
        LOG.info("ws %s", m.get("type"))
        res, ok = None, True
        if m["type"] == "http/config":
            res = http_cfg
        elif m["type"] == "http/config/configure":
            http_cfg["pending"] = m["config"]
            res = {"restart": True}
            await asyncio.sleep(0.2)
            http_cfg["revert_at"] = (dt.datetime.now(dt.UTC) + dt.timedelta(minutes=5)).isoformat()
            http_cfg["active_config_type"] = "pending"
        elif m["type"] == "http/config/promote":
            http_cfg["stable"], http_cfg["pending"], http_cfg["revert_at"] = http_cfg["pending"], None, None
            http_cfg["active_config_type"] = "stable"
        elif m["type"] == "config/auth/list":
            res = [{"id": "admin-user", "name": "Alex", "is_owner": True, "is_active": True,
                    "group_ids": ["system-admin"]}]
        elif m["type"] == "config_entries/get":
            res = [{"entry_id": "e1", "domain": "mobile_app", "title": "Alex's iPhone"},
                   {"entry_id": "e2", "domain": "mobile_app", "title": "Kid's iPhone"},
                   {"entry_id": "e3", "domain": "mobile_app", "title": "Alex's iPad"},
                   {"entry_id": "e4", "domain": "mobile_app", "title": "Sam's iPhone"}]
        elif m["type"] == "config/device_registry/list":
            res = [{"id": "d1", "name": "Alex's iPhone", "model": "iPhone17,1", "config_entries": ["e1"]},
                   {"id": "d2", "name": "Kid's iPhone", "model": "iPhone15,4", "config_entries": ["e2"]},
                   {"id": "d3i", "name": "Alex's iPad", "model": "iPad14,5", "config_entries": ["e3"]},
                   {"id": "d4", "name": "Sam's iPhone", "model": "iPhone16,2", "config_entries": ["e4"]},
                   {"id": "d3", "name": "Kitchen light", "config_entries": ["zz"]}]
        else:
            ok = False
        await ws.send_json({"id": m["id"], "type": "result", "success": ok, "result": res,
                            **({} if ok else {"error": {"code": "unknown_command", "message": "Unknown command"}})})
    return ws


async def ingress(r: web.Request):
    """Forward to the panel with the headers Supervisor's ingress adds."""
    path = r.match_info.get("tail", "")
    headers = {k: v for k, v in r.headers.items() if k.lower() not in ("host", "content-length")}
    headers.update({"X-Remote-User-Id": "admin-user", "X-Ingress-Path": "/ingress"})
    async with aiohttp.ClientSession() as s, s.request(
        r.method, f"{PANEL}/{path}", params=r.query, data=await r.read(), headers=headers
    ) as resp:
        body = await resp.read()
        out = {k: v for k, v in resp.headers.items() if k.lower() in ("content-type", "content-security-policy", "cache-control")}
        return web.Response(status=resp.status, body=body, headers=out)


FRAME = """<!doctype html><html style="--primary-color:#ff9800;--primary-background-color:#111111;
--card-background-color:#1c1c1c;--primary-text-color:#e1e1e1;--secondary-text-color:#9b9b9b;
--divider-color:rgba(225,225,225,.12);--error-color:#ef5350;--success-color:#43a047;--warning-color:#ffa600">
<head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Mock HA</title></head>
<body style="margin:0;background:#111"><iframe src="/ingress/" style="border:0;width:100vw;height:100vh"></iframe>
</body></html>"""


async def frame(_r):
    """A stand-in for Home Assistant's page around the ingress iframe, with a dark theme (orange accent)."""
    return web.Response(text=FRAME, content_type="text/html")


app = web.Application()
app.router.add_get("/frame", frame)
app.router.add_get("/addons/self/info", self_info)
app.router.add_get("/network/info", network_info)
app.router.add_get("/core/api/config", lambda _r: web.json_response({"time_zone": "America/New_York"}))
app.router.add_post("/core/api/services/{domain}/{service}", service)
app.router.add_post("/core/api/states/{entity}", set_state)
app.router.add_get("/core/api/states/{entity}", get_state)
app.router.add_get("/core/websocket", websocket)
app.router.add_get("/debug", debug)
app.router.add_route("*", "/ingress/{tail:.*}", ingress)

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    web.run_app(app, host="127.0.0.1", port=8180)
