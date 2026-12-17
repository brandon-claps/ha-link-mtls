"""The device list, batch issuing, home-only, snooze, settings, history and the lockout guard."""

import pytest

from link_mtls import crypto
from link_mtls.manager import NotLocal, check_local_request, host_looks_local
from link_mtls.server import make_panel_app

from .test_panel import ADMIN, PASS, wait_job


@pytest.fixture
async def panel(aiohttp_client, manager, fast_kdf):
    client = await aiohttp_client(make_panel_app(manager, allowed_remotes=("127.0.0.1", "::1")))
    await manager.create_ca("p384", "CA", 1825, PASS)
    return client


async def status(panel):
    return await (await panel.get("/api/status", headers=ADMIN)).json()


async def test_issue_for_several_app_devices_and_renew(panel, manager):
    r = await panel.post("/api/devices/issue", json={"targets": [
        {"name": "Alex's iPhone", "ha_device_id": "dev-iphone"},
        {"name": "Alex's laptop", "ha_device_id": None},
    ], "days": 365, "passphrase": PASS}, headers=ADMIN)
    v = await wait_job(panel, r)
    assert v["status"] == "done", v
    issued = v["result"]["issued"]
    assert [i["name"] for i in issued] == ["Alex's iPhone", "Alex's laptop"]
    assert issued[0]["password"] != issued[1]["password"] and all(i["qr_svg"] for i in issued)

    st = await status(panel)
    assert [(d["kind"], d["name"], bool(d["cert"])) for d in st["devices"]] == [
        ("app", "Alex's iPhone", True), ("app", "Kid's iPhone", False), ("other", "Alex's laptop", True),
    ]
    old_id = st["devices"][0]["cert"]["id"]

    # Renew: same app device, new certificate, still one row.
    r = await panel.post("/api/devices/issue", json={"targets": [
        {"name": "Alex's iPhone", "ha_device_id": "dev-iphone"}], "days": 730, "passphrase": PASS}, headers=ADMIN)
    assert (await wait_job(panel, r))["status"] == "done"
    st = await status(panel)
    assert st["devices"][0]["cert"]["id"] != old_id
    assert len([d for d in st["devices"] if d["cert"]]) == 2
    actions = [(h["action"], h["subject"], h["user"]) for h in st["history"]]
    assert actions[0] == ("renewed", "Alex's iPhone", "Alex")  # newest first, with who did it
    assert ("issued", "Alex's laptop", "Alex") in actions


async def test_issue_validation(manager, fast_kdf):
    await manager.create_ca("p384", "CA", 1825, PASS)
    with pytest.raises(crypto.CryptoError, match="at least one"):
        await manager.issue_many([], 365, PASS)
    with pytest.raises(crypto.CryptoError, match="twice"):
        await manager.issue_many([{"name": "A"}, {"name": "a"}], 365, PASS)
    with pytest.raises(crypto.CryptoError, match="At most"):
        await manager.issue_many([{"name": f"D{i}"} for i in range(21)], 365, PASS)
    with pytest.raises(crypto.CryptoError, match="Wrong CA passphrase"):
        await manager.issue_many([{"name": "A"}], 365, "wrong wrong wrong")
    assert manager.state.devices() == []


async def test_bad_issue_body(panel):
    for body in ({"targets": "x", "days": 1, "passphrase": PASS},
                 {"targets": [{"name": 3}], "days": 1, "passphrase": PASS},
                 {"targets": [{"name": "A", "ha_device_id": 5}], "days": 1, "passphrase": PASS}):
        r = await panel.post("/api/devices/issue", json=body, headers=ADMIN)
        assert r.status == 400, body


async def test_home_only_and_issuing_clears_it(panel, manager):
    r = await panel.post("/api/app-devices/dev-kid/home-only", json={"on": True, "name": "Kid's iPhone"}, headers=ADMIN)
    assert r.status == 200
    st = await status(panel)
    kid = next(d for d in st["devices"] if d["ha_device_id"] == "dev-kid")
    assert kid["home_only"] is True and kid["cert"] is None
    assert st["history"][0]["action"] == "home_only_on"
    # Issuing for it anyway (a deliberate choice) lifts "home only".
    await manager.issue("Kid's iPhone", 30, PASS, "dev-kid")
    st = await status(panel)
    assert next(d for d in st["devices"] if d["ha_device_id"] == "dev-kid")["home_only"] is False


async def test_imported_certificate_matches_by_name_or_link(panel, manager):
    from link_mtls import keystore

    ca = manager.state.ca_cert()
    key = keystore.open_key(manager.state.sealed_ca_key(), PASS, crypto.cert_info(ca).fingerprint_sha256)
    _, by_name = crypto.issue_device(ca, key, "alex's iphone", 365)
    _, other = crypto.issue_device(ca, key, "Old phone", 365)
    manager.state.add_device(by_name, "imported", "now")
    dev = manager.state.add_device(other, "imported", "now")
    st = await status(panel)
    assert st["devices"][0]["name"] == "Alex's iPhone" and st["devices"][0]["cert"]["name"] == "alex's iphone"
    assert st["devices"][-1]["kind"] == "other"

    r = await panel.post(f"/api/devices/{dev['id']}/link", json={"ha_device_id": "dev-kid"}, headers=ADMIN)
    assert r.status == 200
    st = await status(panel)
    assert next(d for d in st["devices"] if d["ha_device_id"] == "dev-kid")["cert"]["name"] == "Old phone"
    r = await panel.post(f"/api/devices/{dev['id']}/link", json={"ha_device_id": "no-such"}, headers=ADMIN)
    assert r.status == 400


async def test_app_devices_unavailable(panel, fake_ha, manager):
    fake_ha.app_fails = True
    manager._app_devices = None
    st = await status(panel)
    assert st["app_devices_error"] and st["devices"] == []
    await manager.issue("Typed name", 30, PASS)
    st = await status(panel)
    assert [(d["kind"], d["name"]) for d in st["devices"]] == [("other", "Typed name")]


async def test_snooze_and_settings_endpoints(panel, manager):
    await manager.issue("Phone", 10, PASS)
    st = await status(panel)
    cid = st["devices"][-1]["cert"]["id"]
    r = await panel.post(f"/api/devices/{cid}/snooze", json={"days": 7}, headers=ADMIN)
    assert r.status == 200 and "until" in await r.json()
    st = await status(panel)
    assert st["devices"][-1]["cert"]["snoozed_until"]
    assert (await panel.post(f"/api/devices/{cid}/snooze", json={"days": 30}, headers=ADMIN)).status == 400
    assert (await panel.post("/api/devices/ca/snooze", json={"days": 1}, headers=ADMIN)).status == 200
    r = await panel.post("/api/settings", json={"remind_days": 45}, headers=ADMIN)
    assert r.status == 200 and (await status(panel))["settings"]["remind_days"] == 45
    assert (await panel.post("/api/settings", json={"remind_days": 1}, headers=ADMIN)).status == 400


@pytest.mark.parametrize("host,local", [
    ("192.168.1.10:8123", True), ("homeassistant.local:8123", True), ("homeassistant:8123", True),
    ("[fd00::1]:8123", True), ("10.0.0.5", True), ("ha.home.arpa", True),
    ("abc123.ui.nabu.casa", False), ("ha.example.com", False), ("8.8.8.8", False), ("", False), (None, False),
])
def test_host_looks_local(host, local):
    assert host_looks_local(host) is local


def test_check_local_request():
    check_local_request("192.168.1.50", "192.168.1.10:8123", False)
    check_local_request(None, None, False)  # no headers (not through ingress): nothing to go on
    with pytest.raises(NotLocal) as e:
        check_local_request("1.1.1.1, 192.168.1.5", "ha.example.com", True)
    assert e.value.can_confirm is False  # a public client address can't be waved through
    with pytest.raises(NotLocal) as e:
        check_local_request("192.168.1.50", "ha.example.com", False)
    assert e.value.can_confirm is True
    check_local_request("192.168.1.50", "ha.example.com", True)  # the user says that name is local


async def test_require_refuses_remote(panel, fake_ha):
    r = await panel.post("/api/http/require", json={"on": True},
                         headers={**ADMIN, "X-Forwarded-For": "8.8.4.4", "X-Forwarded-Host": "x.ui.nabu.casa"})
    assert r.status == 409 and (await r.json())["can_confirm"] is False
    r = await panel.post("/api/http/require", json={"on": True},
                         headers={**ADMIN, "X-Forwarded-For": "192.168.1.50", "X-Forwarded-Host": "ha.mydomain.net"})
    assert r.status == 409 and (await r.json())["can_confirm"] is True
    r = await panel.post("/api/http/require", json={"on": True, "local_confirmed": True},
                         headers={**ADMIN, "X-Forwarded-For": "192.168.1.50", "X-Forwarded-Host": "ha.mydomain.net"})
    assert r.status == 200 and fake_ha.configured
    # Turning it off is never blocked: that's the way out.
    r = await panel.post("/api/http/require", json={"on": False},
                         headers={**ADMIN, "X-Forwarded-For": "8.8.4.4", "X-Forwarded-Host": "x.ui.nabu.casa"})
    assert r.status == 200


async def test_revoke_all_keeps_app_link(manager, fast_kdf):
    await manager.create_ca("p384", "CA", 1825, PASS)
    await manager.issue("Alex's iPhone", 365, PASS, "dev-iphone")
    keep = [d["id"] for d in manager.state.devices()]
    await manager.revoke_all(keep, "p384", "CA 2", 365, 300, "", PASS + "2")  # lost passphrase: left empty
    assert manager.state.devices()[0]["ha_device_id"] == "dev-iphone"
    assert manager.state.data["history"][-1]["action"] == "revoked_all"


async def test_same_name_devices_dont_replace_each_other(manager, fake_ha, fast_kdf):
    """Two app devices both called "iPhone" (iOS's default name)."""
    await manager.create_ca("p384", "CA", 1825, PASS)
    fake_ha.app = [{"id": "a", "name": "iPhone", "model": None}, {"id": "b", "name": "iPhone", "model": None}]
    manager._app_devices = None
    await manager.issue_many([{"name": "iPhone", "ha_device_id": "a"}, {"name": "iPhone", "ha_device_id": "b"}], 365, PASS)
    assert sorted(d["ha_device_id"] for d in manager.state.devices()) == ["a", "b"]
    await manager.issue("iPhone", 365, PASS, "b")  # renew b only
    assert sorted(d["ha_device_id"] for d in manager.state.devices()) == ["a", "b"]
    assert [h["action"] for h in manager.state.data["history"][-3:]] == ["issued", "issued", "renewed"]
    st = await manager.status()
    assert all(r["cert"] for r in st["devices"])


async def test_renewing_an_imported_cert_matched_by_name(manager, fast_kdf):
    from link_mtls import keystore

    await manager.create_ca("p384", "CA", 1825, PASS)
    ca = manager.state.ca_cert()
    key = keystore.open_key(manager.state.sealed_ca_key(), PASS, crypto.cert_info(ca).fingerprint_sha256)
    _, old = crypto.issue_device(ca, key, "alex's iphone", 365)  # made by hand, different case
    manager.state.add_device(old, "imported", "now")
    await manager.issue("Alex's iPhone", 365, PASS, "dev-iphone")
    assert [(d["name"], d["ha_device_id"]) for d in manager.state.devices()] == [("Alex's iPhone", "dev-iphone")]


def test_ipv6_global_address_can_be_confirmed():
    with pytest.raises(NotLocal) as e:
        check_local_request("2600:1700:abcd::5, 172.30.32.1", "homeassistant.local:8123", False)
    assert e.value.can_confirm is True
    check_local_request("2600:1700:abcd::5, 172.30.32.1", "homeassistant.local:8123", True)
    with pytest.raises(NotLocal) as e:
        check_local_request("::ffff:8.8.8.8", "homeassistant.local:8123", True)
    assert e.value.can_confirm is False


async def test_ca_snooze_shows_in_status(manager, fast_kdf):
    await manager.create_ca("p384", "CA", 1825, PASS)
    assert (await manager.status())["ca"]["snoozed_until"] is None
    manager.snooze("ca", 7)
    assert (await manager.status())["ca"]["snoozed_until"]


async def test_long_registry_names_are_cut_to_fit():
    from link_mtls.ha import HA

    class WS(HA):
        async def ws(self, command):
            if command["type"] == "config_entries/get":
                return [{"entry_id": "e"}]
            return [{"id": "x", "name": "N" * 100, "config_entries": ["e"]},
                    {"id": "y", "name": "Off", "config_entries": ["e"], "disabled_by": "user"},
                    {"id": "z", "name": "Light", "config_entries": ["other"]}]

    devices = await WS(session=None, base="http://x", token="t").app_devices()
    assert [(d["id"], len(d["name"])) for d in devices] == [("x", 64)]


async def test_revoke_offers_restart_only_when_ha_uses_the_ca(manager, fake_ha, fast_kdf):
    from link_mtls.manager import CORE_CA_PATH

    await manager.create_ca("p384", "CA", 1825, PASS)
    fake_ha.http["stable"].pop("ssl_peer_certificate", None)
    r = await manager.revoke_all([], "p384", "CA 2", 365, 300, PASS, PASS)
    assert r["restart_needed"] is False
    fake_ha.http["stable"]["ssl_peer_certificate"] = CORE_CA_PATH
    r = await manager.revoke_all([], "p384", "CA 3", 365, 300, PASS, PASS)
    assert r["restart_needed"] is True
