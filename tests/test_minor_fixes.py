"""Sensors come back after a Home Assistant restart; batches are all-or-nothing; stale records are cleaned up."""

import pytest

from link_mtls import crypto
from link_mtls.state import State

from .conftest import PASS


async def test_sensors_come_back_after_home_assistant_restarts(manager, fake_ha, fast_kdf):
    from link_mtls.reminders import Reminders

    await manager.create_ca("p384", "CA", 1825, PASS)
    await manager.issue("Alex's iPad", 365, PASS)
    rem = Reminders(manager.state, fake_ha)
    await rem.check()
    published = set(fake_ha.states)
    assert published == {"sensor.link_mtls_ca_expires", "sensor.link_mtls_alex_s_ipad_expires"}

    assert await rem.restore_sensors() is False  # nothing lost: nothing to do

    fake_ha.states_fail = True  # Home Assistant restarting: its API answers with errors
    fake_ha.states.clear()
    assert await rem.restore_sensors() is False

    fake_ha.states_fail = False  # back up, without our sensors
    assert await rem.restore_sensors() is True
    assert set(fake_ha.states) == published


async def test_a_batch_that_cant_be_saved_leaves_nothing_behind(manager, fake_ha, fast_kdf, monkeypatch):
    await manager.create_ca("p384", "CA", 1825, PASS)
    first = await manager.issue("Alex's iPhone", 365, PASS, "dev-iphone")
    manager.set_home_only("dev-kid", True)
    on_disk = manager.state.path.read_text()

    def disk_full(self):
        if not self._batch:
            raise OSError(28, "No space left on device")

    monkeypatch.setattr(State, "save", disk_full)
    with pytest.raises(OSError):
        await manager.issue_many(
            [{"name": "Alex's iPhone", "ha_device_id": "dev-iphone"},  # a renewal
             {"name": "Kid's iPhone", "ha_device_id": "dev-kid"},
             {"name": "Work laptop"}],
            365, PASS,
        )
    # As if nothing happened: the old certificate is still the active one, no new ones, no downloads.
    assert [d["id"] for d in manager.state.devices()] == [first["device_id"]]
    assert manager.state.data["home_only"] == ["dev-kid"]
    assert manager.downloads.pending_for(first["device_id"]) is not None  # its own download, untouched
    assert all(manager.downloads.pending_for(d["id"]) is None
               for d in manager.state.devices(include_retired=True) if d["id"] != first["device_id"])
    assert manager.state.path.read_text() == on_disk
    assert State(manager.state.path).data == manager.state.data


async def test_revoke_all_that_cant_be_saved_keeps_the_old_ca(manager, fake_ha, fast_kdf, monkeypatch):
    await manager.create_ca("p384", "CA", 1825, PASS)
    dev = await manager.issue("Alex's iPhone", 365, PASS, "dev-iphone")
    old_ca = manager.state.data["ca"]["cert_pem"]
    old_file = manager.ca_file.read_text()

    def disk_full(self):
        if not self._batch:
            raise OSError(28, "No space left on device")

    monkeypatch.setattr(State, "save", disk_full)
    with pytest.raises(OSError):
        await manager.revoke_all([dev["device_id"]], "p384", "CA 2", 365, 300, PASS, PASS)
    assert manager.state.data["ca"]["cert_pem"] == old_ca
    assert manager.ca_file.read_text() == old_file  # Home Assistant's file wasn't switched either
    assert [d["id"] for d in manager.state.devices()] == [dev["device_id"]]
    assert manager.downloads.pending_for(dev["device_id"]) is not None


async def test_snoozes_for_gone_certificates_are_dropped(manager, fake_ha, fast_kdf):
    from link_mtls.reminders import Reminders

    await manager.create_ca("p384", "CA", 1825, PASS)
    keep = await manager.issue("Alex's iPad", 365, PASS)
    gone = await manager.issue("Old laptop", 365, PASS)
    manager.snooze(keep["device_id"], 7)
    manager.snooze(gone["device_id"], 7)
    manager.snooze("ca", 1)
    manager.forget_device(gone["device_id"])

    await Reminders(manager.state, fake_ha).check()
    assert set(manager.state.data["snooze"]) == {
        manager.state.device(keep["device_id"])["fingerprint"],
        crypto.cert_info(manager.state.ca_cert()).fingerprint_sha256,
    }


async def test_home_only_marks_for_deleted_app_devices_are_dropped(manager, fake_ha, fast_kdf):
    manager.set_home_only("dev-kid", True)
    manager.set_home_only("dev-gone", True)

    fake_ha.app = []  # the app integration not loaded yet: keep everything
    manager._app_devices = None
    await manager.status()
    assert manager.state.data["home_only"] == ["dev-gone", "dev-kid"]

    fake_ha.app_fails = True  # can't list devices: keep everything
    manager._app_devices = None
    await manager.status()
    assert manager.state.data["home_only"] == ["dev-gone", "dev-kid"]

    fake_ha.app_fails = False
    fake_ha.app = [{"id": "dev-kid", "name": "Kid's iPhone", "model": "iPhone15,4", "manufacturer": "Apple"}]
    manager._app_devices = None
    rows = (await manager.status())["devices"]
    assert manager.state.data["home_only"] == ["dev-kid"]
    assert [r["home_only"] for r in rows] == [True]
