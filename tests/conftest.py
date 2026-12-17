import datetime as dt
from pathlib import Path

import pytest

from link_mtls import crypto, keystore
from link_mtls.downloads import DownloadStore
from link_mtls.ha import HAError
from link_mtls.manager import Manager
from link_mtls.state import State

PASS = "correct horse battery"


class FakeHA:
    """Stands in for the Supervisor and Core."""

    def __init__(self):
        self.notifications = {}
        self.states = {}
        self.configured = []
        self.promoted = 0
        self.restarts = 0
        self.admins = {"admin-user"}
        self.app = [
            {"id": "dev-iphone", "name": "Alex's iPhone", "model": "iPhone17,1", "manufacturer": "Apple"},
            {"id": "dev-kid", "name": "Kid's iPhone", "model": "iPhone15,4", "manufacturer": "Apple"},
        ]
        self.app_fails = False
        self.tz = "America/New_York"
        self.http = {
            "stable": {
                "server_port": 8123,
                "ip_ban_enabled": True,
                "use_x_forwarded_for": True,
                "trusted_proxies": ["172.30.33.0/24"],
                "created_at": "2026-12-01T00:00:00+00:00",
                "error": None,
                "error_message": None,
            },
            "pending": None,
            "revert_at": None,
            "active_config_type": "stable",
            "default": {"server_port": 8123},
        }
        self.ws_fails = False
        self.states_fail = False

    async def lan_addresses(self):
        return ["192.168.1.10"]

    async def self_info(self):
        return {"slug": "abc123_link_mtls", "network": {"8765/tcp": 8765}}

    async def notify(self, nid, title, message):
        self.notifications[nid] = (title, message)

    async def dismiss(self, nid):
        self.notifications.pop(nid, None)

    async def set_state(self, entity_id, state, attributes):
        self.states[entity_id] = (state, attributes)

    async def has_state(self, entity_id):
        if self.states_fail:
            raise HAError("Home Assistant is starting", "http_502")
        return entity_id in self.states

    async def restart_core(self):
        self.restarts += 1

    async def http_config(self):
        if self.ws_fails:
            raise HAError("refused", "unauthorized")
        return self.http

    async def http_configure(self, config):
        self.configured.append(config)
        self.http["pending"] = config
        return {"restart": True}

    async def http_promote(self):
        self.promoted += 1

    async def admin_user(self, user_id):
        return {"id": user_id, "name": "Alex"} if user_id in self.admins else None

    async def is_admin(self, user_id):
        return user_id in self.admins

    async def app_devices(self):
        if self.app_fails:
            raise HAError("Unauthorized", "unauthorized")
        return list(self.app)

    async def core_config(self):
        return {"time_zone": self.tz}


@pytest.fixture
def fake_ha():
    return FakeHA()


@pytest.fixture
def manager(tmp_path: Path, fake_ha):
    (tmp_path / "ha").mkdir()
    return Manager(
        State(tmp_path / "state.json"), DownloadStore(), fake_ha, tmp_path / "ha", download_port=8765
    )


@pytest.fixture(scope="session")
def p384_ca():
    key = crypto.generate_key("p384")
    cert = crypto.create_ca(key, "Test CA", 1825)
    return key, cert


@pytest.fixture
def fast_kdf(monkeypatch):
    """Cheaper Argon2id for tests that aren't about the KDF."""
    monkeypatch.setattr(keystore, "DEFAULT_PARAMS", {"memory_kib": 8 * 1024, "iterations": 1, "lanes": 1})
    monkeypatch.setattr(crypto, "P12_KDF_ROUNDS", 2048)


def utc(*a):
    return dt.datetime(*a, tzinfo=dt.UTC)
