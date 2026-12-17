"""Entry point: the ingress panel (port 8099) and the LAN download server (port 8765)."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path

import aiohttp
from aiohttp import web

from .downloads import DownloadStore, make_lan_app
from .ha import HA, HAError
from .manager import Manager
from .reminders import Reminders
from .server import INGRESS_PROXY, make_panel_app
from .state import State

_LOGGER = logging.getLogger("link_mtls")

DATA_DIR = Path(os.environ.get("LINK_MTLS_DATA", "/data"))
HA_CONFIG_DIR = Path(os.environ.get("LINK_MTLS_HA_CONFIG", "/homeassistant"))
PANEL_PORT = int(os.environ.get("LINK_MTLS_PANEL_PORT", "8099"))
LAN_PORT = 8765  # container port; the host port is set in the add-on's Network settings


def load_options() -> dict:
    try:
        return json.loads((DATA_DIR / "options.json").read_text())
    except (OSError, ValueError):
        return {}


async def main() -> None:
    options = load_options()
    logging.basicConfig(
        level=getattr(logging, str(options.get("log_level", "info")).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    state = State(DATA_DIR / "state.json")
    downloads = DownloadStore()

    if not os.environ.get("SUPERVISOR_TOKEN"):
        _LOGGER.error("No SUPERVISOR_TOKEN in the environment: Home Assistant will refuse every request")
    else:
        _LOGGER.info("Supervisor token present")
    async with aiohttp.ClientSession() as session:
        ha = HA(session)
        host_port = LAN_PORT
        panel_path = "/"
        try:
            info = await ha.self_info()
            network = info.get("network") or {}
            if f"{LAN_PORT}/tcp" in network:
                # None when the user turned the port off: downloads are then disabled.
                host_port = network[f"{LAN_PORT}/tcp"]
            panel_path = f"/app/{info.get('slug')}" if info.get("slug") else "/"
        except (HAError, ValueError, TypeError) as err:
            _LOGGER.warning("Couldn't read the add-on's own info: %s", err)

        manager = Manager(
            state, downloads, ha, HA_CONFIG_DIR, download_port=host_port,
            download_host=(options.get("download_host") or "").strip() or None,
        )
        reminders = Reminders(state, ha, panel_path)

        async def after_change():
            try:
                await reminders.check()
            except Exception:  # noqa: BLE001
                _LOGGER.exception("Reminder refresh failed")

        manager.on_change = after_change

        allowed = (INGRESS_PROXY,) + (("127.0.0.1", "::1") if os.environ.get("LINK_MTLS_DEV") else ())
        panel = web.AppRunner(make_panel_app(manager, allowed), access_log=None)
        lan = web.AppRunner(
            make_lan_app(downloads, on_fetch=lambda dev, fmt: _LOGGER.info("Download %s fetched for %s", fmt, dev)),
            access_log=None,
        )
        await panel.setup()
        await lan.setup()
        await web.TCPSite(panel, "0.0.0.0", PANEL_PORT).start()
        await web.TCPSite(lan, "0.0.0.0", LAN_PORT).start()
        _LOGGER.info("Panel on :%s, LAN downloads on :%s (host port %s)", PANEL_PORT, LAN_PORT, host_port)
        async def purge_downloads():
            while True:
                await asyncio.sleep(60)
                downloads.purge()
                manager.purge_jobs()

        asyncio.get_running_loop().create_task(purge_downloads())
        await reminders.run_forever()


if __name__ == "__main__":
    asyncio.run(main())
