import datetime as dt

import pytest

from link_mtls import crypto, keystore
from link_mtls.manager import days_left
import zoneinfo

from link_mtls.reminders import Reminders

from .conftest import utc

PASS = "correct horse battery"
NY = zoneinfo.ZoneInfo("America/New_York")


def test_days_left_rounds_down():
    now = utc(2026, 12, 16, 9)
    assert days_left(utc(2027, 2, 14, 8), now) == 59
    assert days_left(utc(2026, 12, 16, 10), now) == 0
    assert days_left(utc(2026, 12, 16, 8), now) == -1


async def _setup(manager, fake_ha, days=730):
    await manager.create_ca("p384", "CA", 1825, PASS)
    ca = manager.state.ca_cert()
    key = keystore.open_key(manager.state.sealed_ca_key(), PASS, crypto.cert_info(ca).fingerprint_sha256)
    _, cert = crypto.issue_device(ca, key, "Alex's iPad", days)
    dev = manager.state.add_device(cert, "imported", "now")
    rem = Reminders(manager.state, fake_ha, "/app/abc_link_mtls")
    rem.tz = NY
    return rem, dev, cert.not_valid_after_utc


def at_local(day: dt.datetime, hour: int) -> dt.datetime:
    """`day`'s calendar date at `hour` o'clock in New York, as UTC."""
    local = day.astimezone(NY)
    return local.replace(hour=hour, minute=0, second=0, microsecond=0).astimezone(dt.UTC)


async def test_daily_reminder_from_30_days(manager, fake_ha, fast_kdf):
    rem, dev, expiry = await _setup(manager, fake_ha)
    nid = "link_mtls_alex_s_ipad"

    assert await rem.check(expiry - dt.timedelta(days=100)) == []
    assert "sensor.link_mtls_alex_s_ipad_expires" in fake_ha.states
    assert fake_ha.states["sensor.link_mtls_alex_s_ipad_expires"][1]["device_class"] == "timestamp"
    assert await rem.check(expiry - dt.timedelta(days=31, hours=1)) == []

    first = at_local(expiry - dt.timedelta(days=29), 15)
    assert await rem.check(first) == [nid]
    title, msg = fake_ha.notifications[nid]
    assert "expires in" in title and "/app/abc_link_mtls" in msg and "Snooze" in msg
    assert await rem.check(first + dt.timedelta(hours=3)) == []  # same day: once
    next_day = first + dt.timedelta(days=1)
    assert await rem.check(at_local(next_day, 8)) == []  # not before 9:00 local
    assert await rem.check(at_local(next_day, 9)) == [nid]

    # Dismissed by the user? It comes back the next day all the same.
    fake_ha.notifications.pop(nid)
    assert await rem.check(at_local(next_day + dt.timedelta(days=1), 10)) == [nid]

    # Expired: still daily, worded as expired.
    assert await rem.check(at_local(expiry + dt.timedelta(days=2), 10)) == [nid]
    assert "has expired" in fake_ha.notifications[nid][0]


async def test_snooze_and_renew_dismiss(manager, fake_ha, fast_kdf, monkeypatch):
    from link_mtls import manager as mgr

    rem, dev, expiry = await _setup(manager, fake_ha)
    nid = "link_mtls_alex_s_ipad"
    now = at_local(expiry - dt.timedelta(days=20), 10)
    assert await rem.check(now) == [nid]

    monkeypatch.setattr(mgr, "utcnow", lambda: now)
    until = manager.snooze(dev["id"], 7)
    assert until.startswith((now + dt.timedelta(days=7)).date().isoformat())
    assert await rem.check(now + dt.timedelta(minutes=10)) == []
    assert nid not in fake_ha.notifications  # dismissed straight away
    assert await rem.check(at_local(now + dt.timedelta(days=5), 10)) == []
    assert await rem.check(now + dt.timedelta(days=7, minutes=10)) == [nid]  # snooze over: right back
    with pytest.raises(crypto.CryptoError):
        manager.snooze(dev["id"], 3)

    # Renewing replaces the certificate (same sensor, same slug); the reminder goes away.
    monkeypatch.undo()
    await manager.issue("Alex's iPad", 1500, PASS)  # the test's clock is ~2 years ahead
    assert await rem.check(now + dt.timedelta(days=8)) == []
    assert nid not in fake_ha.notifications
    assert "sensor.link_mtls_alex_s_ipad_expires" in fake_ha.states
    assert [h["action"] for h in manager.state.data["history"]][-2:] == ["snoozed", "renewed"]


async def test_ca_reminder_starts_at_90_days(manager, fake_ha, fast_kdf):
    await manager.create_ca("p384", "CA", 1825, PASS)
    rem = Reminders(manager.state, fake_ha)
    expiry = manager.state.ca_cert().not_valid_after_utc
    assert await rem.check(expiry - dt.timedelta(days=95)) == []
    assert await rem.check(expiry - dt.timedelta(days=89)) == ["link_mtls_ca"]
    assert "Revoke all" in fake_ha.notifications["link_mtls_ca"][1]


async def test_remind_days_setting(manager, fake_ha, fast_kdf):
    rem, dev, expiry = await _setup(manager, fake_ha)
    assert await rem.check(expiry - dt.timedelta(days=45)) == []
    manager.set_remind_days(60)
    assert await rem.check(expiry - dt.timedelta(days=45)) == ["link_mtls_alex_s_ipad"]
    manager.set_remind_days(14)
    assert await rem.check(expiry - dt.timedelta(days=45, minutes=-10)) == []
    assert "link_mtls_alex_s_ipad" not in fake_ha.notifications  # outside the shorter window: dismissed
    for bad in (3, 365):
        with pytest.raises(crypto.CryptoError):
            manager.set_remind_days(bad)


async def test_ha_client_turns_text_errors_into_haerror(aiohttp_server):
    import aiohttp
    from aiohttp import web

    from link_mtls.ha import HA, HAError

    async def unauthorized(_r):
        return web.Response(status=401, text="401: Unauthorized")

    async def not_json(_r):
        return web.Response(text="not json")

    app = web.Application()
    app.router.add_get("/network/info", unauthorized)
    app.router.add_get("/addons/self/info", not_json)
    server = await aiohttp_server(app)
    async with aiohttp.ClientSession() as session:
        ha = HA(session, base=str(server.make_url("")), token="t")
        with pytest.raises(HAError):
            await ha.lan_addresses()
        with pytest.raises(HAError):
            await ha.self_info()


async def test_snooze_ending_overnight_waits_for_morning(manager, fake_ha, fast_kdf, monkeypatch):
    from link_mtls import manager as mgr

    rem, dev, expiry = await _setup(manager, fake_ha)
    night = at_local(expiry - dt.timedelta(days=20), 2)  # snoozed at 2 AM
    monkeypatch.setattr(mgr, "utcnow", lambda: night)
    manager.snooze(dev["id"], 1)
    monkeypatch.undo()
    assert await rem.check(night + dt.timedelta(days=1, minutes=10)) == []  # ended at 2 AM: not yet
    assert await rem.check(at_local(night + dt.timedelta(days=1), 9)) == ["link_mtls_alex_s_ipad"]


async def test_legacy_notifications_dismissed_once(manager, fake_ha, fast_kdf):
    rem, dev, _ = await _setup(manager, fake_ha)
    fake_ha.notifications["link_mtls_alex_s_ipad_60"] = ("old", "old")
    manager.state.data["reminders_sent"] = {f"{dev['fingerprint']}:60": "2026-12-01T00:00:00+00:00"}
    await rem.dismiss_legacy()
    assert "link_mtls_alex_s_ipad_60" not in fake_ha.notifications
    assert manager.state.data["reminders_sent"] == {}


async def test_time_zone_retried_until_known(manager, fake_ha, fast_kdf):
    from link_mtls.ha import HAError

    rem = Reminders(manager.state, fake_ha)
    real = fake_ha.core_config

    async def down():
        raise HAError("starting")

    fake_ha.core_config = down
    await rem.check()
    assert rem.tz == dt.UTC
    fake_ha.core_config = real
    await rem.check()
    assert str(rem.tz) == "America/New_York"
