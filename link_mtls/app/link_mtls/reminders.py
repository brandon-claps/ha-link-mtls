"""Expiry reminders (persistent notifications) and expiry sensors, inside Home Assistant."""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import zoneinfo

from . import crypto
from .ha import HA, HAError
from .manager import days_left, utcnow
from .state import State

_LOGGER = logging.getLogger(__name__)

CA_REMIND_DAYS = 90  # a new CA means re-issuing every device, so start earlier
REPEAT_FROM_HOUR = 9  # repeats come once per local day, not before 9:00 in Home Assistant's time zone
CHECK_EVERY = dt.timedelta(minutes=10)
# Sensors set from outside Home Assistant vanish when it restarts. Look for that this often, and put them back.
SENSOR_PROBE_EVERY = dt.timedelta(minutes=1)


def window_for(kind: str, remind_days: int) -> int:
    return max(CA_REMIND_DAYS, remind_days) if kind == "ca" else remind_days


def _items(state: State) -> list[dict]:
    items = []
    ca = state.ca_cert()
    if ca is not None:
        info = crypto.cert_info(ca)
        items.append(
            {
                "kind": "ca",
                "name": info.subject_cn,
                "slug": "ca",
                "fingerprint": info.fingerprint_sha256,
                "not_after": info.not_after,
            }
        )
    for d in state.devices():
        items.append(
            {
                "kind": "device",
                "name": d["name"],
                "slug": d["slug"],
                "fingerprint": d["fingerprint"],
                "not_after": dt.datetime.fromisoformat(d["not_after"]),
            }
        )
    return items


def notification_id(item: dict) -> str:
    return f"link_mtls_{item['slug']}"


def message_for(item: dict, days: int, panel: str) -> tuple[str, str]:
    date = item["not_after"].date().isoformat()
    what = "certificate authority (CA)" if item["kind"] == "ca" else f"certificate for {item['name']}"
    if days < 0:
        title = f"Remote-access {what} has expired"
        lead = f"The {what} expired on {date}."
    elif days == 0:
        title = f"Remote-access {what} expires today"
        lead = f"The {what} expires on {date}."
    else:
        title = f"Remote-access {what} expires in {days} day{'s' if days != 1 else ''}"
        lead = f"The {what} expires on {date}."
    if item["kind"] == "ca":
        fix = (
            "When it expires, no device can use Home Assistant Link remotely. "
            f"Use **Revoke all** in [Link Certificates]({panel}) to make a new CA and new certificates."
        )
    else:
        fix = (
            f"After that, {item['name']} can't use Home Assistant Link remotely (at home it still works). "
            f"Renew it in [Link Certificates]({panel}) and import the new one on the device."
        )
    return title, f"{lead} {fix}\n\nThis reminder comes back daily. To pause it, use Snooze in [Link Certificates]({panel})."


class Reminders:
    def __init__(self, state: State, ha: HA, panel_path: str = "/"):
        self.state = state
        self.ha = ha
        self.panel_path = panel_path
        self._published: set[str] = set()
        self.tz: dt.tzinfo = dt.UTC
        self._tz_loaded = False
        self._lock = asyncio.Lock()  # a snooze's refresh and the periodic check never interleave

    def _new_day(self, last: dt.datetime, now: dt.datetime) -> bool:
        here, before = now.astimezone(self.tz), last.astimezone(self.tz)
        return here.date() > before.date() and here.hour >= REPEAT_FROM_HOUR

    async def load_timezone(self) -> None:
        """Home Assistant's time zone, for "once a day after 9:00". Retried on every check until it works."""
        try:
            self.tz = zoneinfo.ZoneInfo((await self.ha.core_config())["time_zone"])
            self._tz_loaded = True
        except (HAError, KeyError, TypeError, ValueError, zoneinfo.ZoneInfoNotFoundError) as err:
            _LOGGER.warning("Using UTC for reminder times for now; couldn't read Home Assistant's time zone: %s", err)

    async def dismiss_legacy(self) -> None:
        """Version 0.1 used one notification per threshold (link_mtls_<slug>_<60|14|0>). Clear those once."""
        sent = self.state.data.get("reminders_sent") or {}
        if not sent:
            return
        slugs = {d["fingerprint"]: d["slug"] for d in self.state.devices(include_retired=True)}
        ca = self.state.ca_cert()
        if ca is not None:
            slugs[crypto.cert_info(ca).fingerprint_sha256] = "ca"
        for key in sent:
            fp, _, threshold = key.rpartition(":")
            if fp in slugs:
                try:
                    await self.ha.dismiss(f"link_mtls_{slugs[fp]}_{threshold}")
                except HAError:
                    pass
        with self.state.lock:
            self.state.data["reminders_sent"] = {}
            self.state.save()

    async def check(self, now: dt.datetime | None = None) -> list[str]:
        """Create or refresh due reminders, dismiss ones no longer due, refresh sensors.

        Returns the notification ids created this time.
        """
        async with self._lock:
            if not self._tz_loaded:
                await self.load_timezone()
            return await self._check(now or utcnow())

    async def _check(self, now: dt.datetime) -> list[str]:
        self.state.prune_snoozes()
        remind_days = int(self.state.data["settings"]["remind_days"])
        open_ = dict(self.state.data["reminders_open"])
        due, sent = set(), []
        for item in _items(self.state):
            days = days_left(item["not_after"], now)
            if days > window_for(item["kind"], remind_days):
                continue
            snoozed = self.state.snoozed_until(item["fingerprint"])
            if snoozed and dt.datetime.fromisoformat(snoozed) > now:
                continue
            if snoozed and now.astimezone(self.tz).hour < REPEAT_FROM_HOUR:
                continue  # a snooze that ran out overnight: wait for the morning
            nid = notification_id(item)
            due.add(nid)
            last = open_.get(nid)
            if last and not self._new_day(dt.datetime.fromisoformat(last), now):
                continue
            title, msg = message_for(item, days, self.panel_path)
            try:
                await self.ha.notify(nid, title, msg)
            except HAError as err:
                _LOGGER.warning("Couldn't create reminder %s: %s", nid, err)
                continue
            self.state.set_reminder_open(nid, now.isoformat())
            sent.append(nid)
        for nid in set(open_) - due:  # renewed, removed, snoozed, or the window was shortened
            try:
                await self.ha.dismiss(nid)
            except HAError as err:
                _LOGGER.debug("Couldn't dismiss %s: %s", nid, err)
                continue
            self.state.set_reminder_open(nid, None)
        await self.publish_sensors(now)
        return sent

    async def publish_sensors(self, now: dt.datetime) -> None:
        current = set()
        for item in _items(self.state):
            entity = f"sensor.link_mtls_{item['slug']}_expires"
            current.add(entity)
            attrs = {
                "device_class": "timestamp",
                "friendly_name": (
                    "Link mTLS CA expires" if item["kind"] == "ca" else f"Link mTLS {item['name']} expires"
                ),
                "icon": "mdi:certificate",
                "days_left": days_left(item["not_after"], now),
                "kind": item["kind"],
                "snoozed_until": self.state.snoozed_until(item["fingerprint"]),
            }
            try:
                await self.ha.set_state(entity, item["not_after"].isoformat(), attrs)
            except HAError as err:
                _LOGGER.debug("Couldn't publish %s: %s", entity, err)
        for gone in self._published - current:
            try:
                await self.ha.set_state(gone, "unavailable", {"friendly_name": "Link mTLS (removed)"})
            except HAError:
                pass
        self._published = current

    async def restore_sensors(self, now: dt.datetime | None = None) -> bool:
        """If Home Assistant lost the sensors (it restarted), publish them again. Returns whether it did."""
        async with self._lock:
            if not self._published:
                return False
            try:
                if await self.ha.has_state(min(self._published)):
                    return False
            except HAError:
                return False  # Home Assistant is still starting: try again next time
            _LOGGER.info("Home Assistant restarted; publishing the expiry sensors again")
            await self.publish_sensors(now or utcnow())
            return True

    async def run_forever(self) -> None:
        await self.dismiss_legacy()
        loop = asyncio.get_running_loop()
        next_check = loop.time()
        while True:
            try:
                if loop.time() >= next_check:
                    next_check = loop.time() + CHECK_EVERY.total_seconds()
                    await self.check()
                else:
                    await self.restore_sensors()
            except Exception:  # noqa: BLE001 - keep reminding even after a surprise
                _LOGGER.exception("Reminder check failed")
            await asyncio.sleep(SENSOR_PROBE_EVERY.total_seconds())
