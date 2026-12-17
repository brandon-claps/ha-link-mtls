"""Persistent state in /data/state.json: public certificates, the sealed CA key, reminder bookkeeping.

Nothing secret is stored in clear: the CA key is sealed (keystore.py), device keys are never stored.
"""

from __future__ import annotations

import contextlib
import copy
import json
import os
import re
import secrets
import threading
from pathlib import Path
from typing import Any

from cryptography import x509

from . import crypto

VERSION = 1
DEFAULT_REMIND_DAYS = 30
HISTORY_MAX = 200


def slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
    return s[:40] or "device"


class State:
    """A small JSON document, written atomically. All access goes through one lock."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.lock = threading.RLock()
        self._batch = 0  # inside batch(): saves wait for the end
        self.data: dict[str, Any] = {
            "version": VERSION,
            "ca": None,  # {"cert_pem", "key": sealed blob, "created"}
            "devices": [],  # see add_device
            "reminders_sent": {},  # "<fingerprint>:<threshold>" -> iso time
            "ca_history": [],  # fingerprints of retired CAs
            "settings": {"remind_days": DEFAULT_REMIND_DAYS},
            "home_only": [],  # HA device ids deliberately without a certificate
            "snooze": {},  # fingerprint -> iso time the reminder is snoozed until
            "reminders_open": {},  # notification id -> iso time it was last (re)created
            "history": [],  # newest last; see log()
        }
        if self.path.exists():
            self.data.update(json.loads(self.path.read_text()))
        self.data["settings"] = {"remind_days": DEFAULT_REMIND_DAYS, **(self.data.get("settings") or {})}

    def save(self) -> None:
        with self.lock:
            if self._batch:
                return  # batch() saves once at the end
            tmp = self.path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(self.data, f, indent=1, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)

    @contextlib.contextmanager
    def batch(self):
        """Several changes saved as one write: all of them land on disk, or none do.

        If anything inside fails, or the final save does, the document goes back to how it was.
        No awaiting inside: the lock is held throughout.
        """
        with self.lock:
            before = copy.deepcopy(self.data)
            self._batch += 1
            try:
                yield
            except BaseException:
                self._batch -= 1
                self.data = before
                raise
            self._batch -= 1
            try:
                self.save()
            except BaseException:
                if not self._batch:
                    self.data = before
                raise

    # CA ---------------------------------------------------------------------------------------

    @property
    def has_ca(self) -> bool:
        return bool(self.data.get("ca"))

    def ca_cert(self) -> x509.Certificate | None:
        ca = self.data.get("ca")
        return x509.load_pem_x509_certificate(ca["cert_pem"].encode()) if ca else None

    def set_ca(self, cert: x509.Certificate, sealed_key: dict, now_iso: str) -> None:
        with self.lock:
            old = self.ca_cert()
            if old is not None:
                self.data["ca_history"].append(crypto.cert_info(old).fingerprint_sha256)
            self.data["ca"] = {"cert_pem": crypto.cert_pem(cert), "key": sealed_key, "created": now_iso}
            self.save()

    def sealed_ca_key(self) -> dict:
        return self.data["ca"]["key"]

    # Devices ----------------------------------------------------------------------------------

    def devices(self, include_retired: bool = False) -> list[dict]:
        devs = self.data["devices"]
        return [d for d in devs if include_retired or d["status"] == "active"]

    def device(self, device_id: str) -> dict | None:
        return next((d for d in self.data["devices"] if d["id"] == device_id), None)

    def add_device(
        self, cert: x509.Certificate, source: str, now_iso: str, ha_device_id: str | None = None
    ) -> dict:
        """Record a certificate (issued here or imported).

        Replaces (renews) what renewal_targets() names.
        """
        info = crypto.cert_info(cert)
        with self.lock:
            for d in self.data["devices"]:
                if d["fingerprint"] == info.fingerprint_sha256 and d["status"] == "active":
                    raise crypto.CryptoError("That certificate is already listed")
            for d in self.renewal_targets(info.subject_cn, ha_device_id):
                d["status"] = "replaced"
            dev = {
                "id": secrets.token_hex(6),
                "slug": self._unique_slug(info.subject_cn),
                "name": info.subject_cn,
                "serial": info.serial_hex,
                "fingerprint": info.fingerprint_sha256,
                "not_before": info.not_before.isoformat(),
                "not_after": info.not_after.isoformat(),
                "key_type": info.key_type,
                "cert_pem": crypto.cert_pem(cert),
                "source": source,  # "issued" | "imported"
                "status": "active",
                "created": now_iso,
                "ha_device_id": ha_device_id,  # the HA app's device, if known
            }
            self.data["devices"].append(dev)
            self.save()
            return dev

    def renewal_targets(self, name: str, ha_device_id: str | None) -> list[dict]:
        """The active certificates a new one for (name, HA device) replaces.

        The same HA app device; or, for a certificate not tied to any app device, the same name (any case).
        Two different devices that happen to share a name ("iPhone") never replace each other.
        """
        out = []
        for d in self.devices():
            if ha_device_id is not None and d.get("ha_device_id") == ha_device_id:
                out.append(d)
            elif not d.get("ha_device_id") and d["name"].casefold() == name.casefold():
                out.append(d)
        return out

    def _unique_slug(self, name: str) -> str:
        base = slugify(name)
        taken = {d["slug"] for d in self.devices()} | {"ca"}  # "ca" is the CA's own sensor/notifications
        slug, n = base, 2
        while slug in taken:
            slug, n = f"{base}_{n}", n + 1
        return slug

    def retire_device(self, device_id: str, status: str = "removed") -> dict:
        with self.lock:
            dev = self.device(device_id)
            if dev is None or dev["status"] != "active":
                raise crypto.CryptoError("No such certificate")
            dev["status"] = status
            self.save()
            return dev

    def retire_all(self, status: str) -> None:
        with self.lock:
            for d in self.devices():
                d["status"] = status
            self.save()

    def link_device(self, device_id: str, ha_device_id: str | None) -> None:
        with self.lock:
            dev = self.device(device_id)
            if dev is None or dev["status"] != "active":
                raise crypto.CryptoError("No such certificate")
            if ha_device_id:
                for d in self.devices():
                    if d.get("ha_device_id") == ha_device_id and d["id"] != device_id:
                        d["ha_device_id"] = None
            dev["ha_device_id"] = ha_device_id or None
            self.save()

    def set_home_only(self, ha_device_id: str, on: bool) -> None:
        with self.lock:
            ids = set(self.data["home_only"])
            ids.add(ha_device_id) if on else ids.discard(ha_device_id)
            self.data["home_only"] = sorted(ids)
            self.save()

    def set_setting(self, key: str, value) -> None:
        with self.lock:
            self.data["settings"][key] = value
            self.save()

    # History ----------------------------------------------------------------------------------

    def log(self, now_iso: str, action: str, subject: str = "", user: str | None = None, detail: str = "") -> None:
        with self.lock:
            self.data["history"].append(
                {"time": now_iso, "action": action, "subject": subject, "user": user, "detail": detail}
            )
            del self.data["history"][:-HISTORY_MAX]
            self.save()

    # Reminders --------------------------------------------------------------------------------

    def snoozed_until(self, fingerprint: str) -> str | None:
        return self.data["snooze"].get(fingerprint)

    def snooze(self, fingerprint: str, until_iso: str) -> None:
        with self.lock:
            self.data["snooze"][fingerprint] = until_iso
            self.save()

    def prune_snoozes(self) -> int:
        """Drop snoozes for certificates that are gone (renewed, removed, revoked). Returns how many."""
        with self.lock:
            live = {d["fingerprint"] for d in self.devices()}
            ca = self.ca_cert()
            if ca is not None:
                live.add(crypto.cert_info(ca).fingerprint_sha256)
            stale = [fp for fp in self.data["snooze"] if fp not in live]
            for fp in stale:
                del self.data["snooze"][fp]
            if stale:
                self.save()
            return len(stale)

    def prune_home_only(self, app_device_ids: set[str]) -> int:
        """Drop "home only" marks for Home Assistant app devices that no longer exist. Returns how many."""
        with self.lock:
            keep = [i for i in self.data["home_only"] if i in app_device_ids]
            gone = len(self.data["home_only"]) - len(keep)
            if gone:
                self.data["home_only"] = keep
                self.save()
            return gone

    def set_reminder_open(self, nid: str, when_iso: str | None) -> None:
        with self.lock:
            if when_iso is None:
                self.data["reminders_open"].pop(nid, None)
            else:
                self.data["reminders_open"][nid] = when_iso
            self.save()
