"""What the panel can do: the CA, devices, downloads, HA's settings. One instance per add-on."""

from __future__ import annotations

import asyncio
import contextvars
import datetime as dt
import ipaddress
import logging
import time
import secrets
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from . import crypto, keystore, qr
from .downloads import DownloadStore
from .ha import HA, HAError
from .state import State, slugify

_LOGGER = logging.getLogger(__name__)

# Where Core sees the CA certificate, and where this container sees the same file.
CORE_CA_PATH = "/config/mtls/ca.crt"

_META_KEYS = ("created_at", "error", "error_message")

# The Home Assistant user behind the current request (set by the panel), for the history log.
current_user: contextvars.ContextVar[str | None] = contextvars.ContextVar("current_user", default=None)

MAX_BATCH = 20  # devices per "Issue for selected"
SNOOZE_CHOICES = (1, 7)
APP_DEVICES_TTL = 60  # seconds


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC).replace(microsecond=0)


@dataclass
class Job:
    id: str
    kind: str
    status: str = "running"  # running | done | failed
    result: Any = None
    error: str | None = None
    started: dt.datetime = field(default_factory=utcnow)
    finished: dt.datetime | None = None


# Finished results that nobody collected (they may hold passwords) are dropped after this long.
JOB_RESULT_TTL = dt.timedelta(minutes=15)


class Manager:
    def __init__(
        self,
        state: State,
        downloads: DownloadStore,
        ha: HA,
        ha_config_dir: Path,
        download_port: int | None,
        download_host: str | None = None,
    ):
        self.state = state
        self.downloads = downloads
        self.ha = ha
        self.ca_file = Path(ha_config_dir) / "mtls" / "ca.crt"
        self.download_port = download_port
        self.download_host = download_host or None
        self.jobs: dict[str, Job] = {}
        self._signing = asyncio.Lock()  # one CA operation at a time
        self.on_change: Callable[[], Awaitable[None]] | None = None
        self._app_devices: tuple[float, list[dict], str | None] | None = None

    def log(self, action: str, subject: str = "", detail: str = "") -> None:
        self.state.log(utcnow().isoformat(), action, subject, current_user.get(), detail)

    # Status -----------------------------------------------------------------------------------

    async def status(self) -> dict:
        now = utcnow()
        ca = self.state.ca_cert()
        ca_view = None
        if ca is not None:
            info = crypto.cert_info(ca)
            ca_view = {
                "name": info.subject_cn,
                "key_type": info.key_type,
                "not_after": info.not_after.isoformat(),
                "days_left": days_left(info.not_after, now),
                "fingerprint": info.fingerprint_sha256,
                "installed": self._ca_file_matches(),
                "snoozed_until": self._active_snooze(info.fingerprint_sha256, now),
            }
        app_devices, app_error = await self.app_devices()
        rows = self._device_rows(app_devices, now)
        return {
            "ca": ca_view,
            "devices": rows,
            "app_devices_error": app_error,
            "settings": dict(self.state.data["settings"]),
            "history": list(reversed(self.state.data["history"][-100:])),
            "http": await self.http_status(),
            "download_base": await self.download_base(),
            "key_types": list(crypto.KEY_TYPES),
            "core_ca_path": CORE_CA_PATH,
        }

    async def app_devices(self) -> tuple[list[dict], str | None]:
        """The Home Assistant app's devices, cached briefly. On failure: what's cached, and why."""
        cached = self._app_devices
        if cached and cached[0] > time.monotonic():
            return cached[1], cached[2]
        try:
            devices, error = await self.ha.app_devices(), None
            if devices:  # an empty list can just mean the app integration hasn't loaded yet
                self.state.prune_home_only({d["id"] for d in devices})
        except HAError as err:
            _LOGGER.warning("Couldn't list the Home Assistant app's devices: %s", err)
            devices, error = (cached[1] if cached else []), str(err)
        self._app_devices = (time.monotonic() + APP_DEVICES_TTL, devices, error)
        return devices, error

    def _cert_view(self, d: dict, now: dt.datetime) -> dict:
        return {
            "id": d["id"],
            "name": d["name"],
            "source": d["source"],
            "key_type": d["key_type"],
            "not_after": d["not_after"],
            "days_left": days_left(dt.datetime.fromisoformat(d["not_after"]), now),
            "download": self.downloads.pending_for(d["id"]),
            "snoozed_until": self._active_snooze(d["fingerprint"], now),
        }

    def _active_snooze(self, fingerprint: str, now: dt.datetime) -> str | None:
        until = self.state.snoozed_until(fingerprint)
        return until if until and dt.datetime.fromisoformat(until) > now else None

    def _device_rows(self, app_devices: list[dict], now: dt.datetime) -> list[dict]:
        """App devices (each with its certificate, if any), then certificates for anything else."""
        certs = self.state.devices()
        by_app: dict[str, dict] = {}
        app_ids = {a["id"] for a in app_devices}
        for c in certs:
            if c.get("ha_device_id") in app_ids:
                by_app[c["ha_device_id"]] = c
        for c in certs:  # imported ones: match by name
            if c.get("ha_device_id") in app_ids:
                continue
            for a in app_devices:
                if a["id"] not in by_app and a["name"].casefold() == c["name"].casefold():
                    by_app[a["id"]] = c
                    break
        home_only = set(self.state.data["home_only"])
        rows = []
        for a in sorted(app_devices, key=lambda a: a["name"].casefold()):
            c = by_app.get(a["id"])
            rows.append({
                "kind": "app", "ha_device_id": a["id"], "name": a["name"], "model": a.get("model"),
                "home_only": a["id"] in home_only, "cert": self._cert_view(c, now) if c else None,
            })
        linked = {c["id"] for c in by_app.values()}
        for c in sorted(certs, key=lambda c: c["name"].casefold()):
            if c["id"] not in linked:
                rows.append({"kind": "other", "ha_device_id": None, "name": c["name"], "model": None,
                             "home_only": False, "cert": self._cert_view(c, now)})
        return rows

    def _ca_file_matches(self) -> bool:
        ca = self.state.ca_cert()
        try:
            on_disk = crypto.load_cert(self.ca_file.read_bytes())
        except (OSError, crypto.CryptoError):
            return False
        return ca is not None and on_disk.fingerprint(crypto.hashes.SHA256()) == ca.fingerprint(
            crypto.hashes.SHA256()
        )

    def _ca_file_is_ours(self) -> bool:
        """The file holds this add-on's current or a retired CA (so overwriting loses nothing)."""
        try:
            on_disk = crypto.cert_info(crypto.load_cert(self.ca_file.read_bytes())).fingerprint_sha256
        except (OSError, crypto.CryptoError):
            return False
        ca = self.state.ca_cert()
        ours = set(self.state.data.get("ca_history", []))
        if ca is not None:
            ours.add(crypto.cert_info(ca).fingerprint_sha256)
        return on_disk in ours

    async def download_base(self) -> str | None:
        if not self.download_port:
            return None
        host = self.download_host
        if not host:
            try:
                addrs = await self.ha.lan_addresses()
            except HAError as err:
                _LOGGER.warning("Couldn't read the LAN address: %s", err)
                addrs = []
            host = next((a for a in addrs if not a.startswith("172.30.")), None)
        if not host:
            return None
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"http://{host}:{self.download_port}"

    async def http_status(self) -> dict:
        """Where HA's client-certificate settings stand, as far as the API tells us."""
        try:
            cfg = await self.ha.http_config()
        except HAError as err:
            return {"available": False, "error": str(err)}
        stable = cfg.get("stable") or {}
        pending = cfg.get("pending")
        return {
            "available": True,
            "peer_path": stable.get("ssl_peer_certificate"),
            "required_remote": bool(stable.get("ssl_peer_certificate_remote")),
            "ours": stable.get("ssl_peer_certificate") == CORE_CA_PATH and self._ca_file_matches(),
            "pending": None
            if not pending
            else {
                "peer_path": pending.get("ssl_peer_certificate"),
                "required_remote": bool(pending.get("ssl_peer_certificate_remote")),
                "error": pending.get("error"),
                "error_message": pending.get("error_message"),
            },
            "revert_at": cfg.get("revert_at"),
            "active": cfg.get("active_config_type"),
            "own_tls": "ssl_certificate" in stable,
        }

    # Jobs -------------------------------------------------------------------------------------

    def purge_jobs(self) -> None:
        cutoff = utcnow() - JOB_RESULT_TTL
        for old in [j for j in self.jobs.values() if j.finished and j.finished < cutoff]:
            del self.jobs[old.id]

    def start_job(self, kind: str, coro_fn: Callable[[], Awaitable[Any]]) -> Job:
        self.purge_jobs()
        job = Job(id=secrets.token_hex(8), kind=kind)
        self.jobs[job.id] = job

        async def run():
            try:
                job.result = await coro_fn()
                job.status = "done"
            except crypto.CryptoError as err:
                job.status, job.error = "failed", str(err)
            except HAError as err:
                job.status, job.error = "failed", f"Home Assistant: {err}"
            except Exception:  # noqa: BLE001 - never lose a job silently
                _LOGGER.exception("Job %s failed", kind)
                job.status, job.error = "failed", "Unexpected error; see the add-on log"
            job.finished = utcnow()
            if self.on_change:
                await self.on_change()

        asyncio.get_running_loop().create_task(run())
        return job

    def collect_job(self, job_id: str) -> dict | None:
        """Report a job. A finished job's result (which may hold passwords) is handed out once."""
        self.purge_jobs()
        job = self.jobs.get(job_id)
        if job is None:
            return None
        view = {"id": job.id, "kind": job.kind, "status": job.status, "error": job.error}
        if job.status != "running":
            view["result"] = job.result
            del self.jobs[job_id]
        return view

    # CA ---------------------------------------------------------------------------------------

    async def create_ca(self, key_type: str, name: str, days: int, passphrase: str) -> dict:
        keystore.check_passphrase(passphrase)
        async with self._signing:
            self._refuse_if_has_ca()
            await self._check_ca_file_replaceable(None)
            key = await asyncio.to_thread(crypto.generate_key, key_type)
            cert = crypto.create_ca(key, name, days)
            sealed = await asyncio.to_thread(
                keystore.seal_key, key, passphrase, crypto.cert_info(cert).fingerprint_sha256
            )
            del key
            self.state.set_ca(cert, sealed, utcnow().isoformat())
            self.write_ca_file()
        self.log("ca_created", crypto.cert_info(cert).subject_cn, crypto.KEY_LABELS.get(key_type, key_type))
        return {"ca": crypto.cert_info(cert).subject_cn}

    async def import_ca(self, cert_data: bytes, key_data: bytes, key_passphrase: str, new_passphrase: str) -> dict:
        keystore.check_passphrase(new_passphrase)
        cert = crypto.load_cert(cert_data)
        info = crypto.cert_info(cert)
        if not info.is_ca:
            raise crypto.CryptoError("That certificate isn't a CA (basicConstraints CA:TRUE is missing)")
        if info.not_after <= utcnow():
            raise crypto.CryptoError("That CA has expired")
        async with self._signing:
            self._refuse_if_has_ca()
            await self._check_ca_file_replaceable(info.fingerprint_sha256)
            key = await asyncio.to_thread(crypto.load_private_key_pem, key_data, key_passphrase)
            crypto.key_type_of(key)
            if not crypto.key_matches_cert(key, cert):
                raise crypto.CryptoError("That key doesn't belong to that certificate")
            sealed = await asyncio.to_thread(keystore.seal_key, key, new_passphrase, info.fingerprint_sha256)
            del key
            self.state.set_ca(cert, sealed, utcnow().isoformat())
            self.write_ca_file()
        self.log("ca_imported", info.subject_cn)
        return {"ca": info.subject_cn}

    def _refuse_if_has_ca(self) -> None:
        if self.state.has_ca:
            raise crypto.CryptoError("A CA already exists. Use Revoke all to replace it.")

    async def _check_ca_file_replaceable(self, new_fingerprint: str | None) -> None:
        """Refuse to put a different CA where Home Assistant already trusts one this add-on didn't make.

        Replacing it would lock every existing device out at the next restart (the guide's own path is the
        same file). If HA isn't using the file, it's kept as a backup and replaced.
        """
        try:
            on_disk = crypto.cert_info(crypto.load_cert(self.ca_file.read_bytes())).fingerprint_sha256
        except FileNotFoundError:
            return
        except (OSError, crypto.CryptoError):
            on_disk = "unreadable"
        if on_disk == new_fingerprint or self._ca_file_is_ours():
            return
        try:
            stable = (await self.ha.http_config()).get("stable") or {}
            in_use = stable.get("ssl_peer_certificate") == CORE_CA_PATH
        except HAError:
            in_use = True  # can't tell: be careful
        if in_use:
            raise crypto.CryptoError(
                f"Home Assistant already trusts a CA in {CORE_CA_PATH} that this add-on didn't make. "
                "Import that CA instead (Import an existing CA), or turn off \"SSL peer certificate path\" "
                "in Settings → System → Network first."
            )

    def write_ca_file(self) -> None:
        """Put the CA certificate where HA's "SSL peer certificate path" points."""
        ca = self.state.ca_cert()
        if ca is None:
            return
        self.ca_file.parent.mkdir(parents=True, exist_ok=True)
        if self.ca_file.exists() and not self._ca_file_is_ours():
            backup = self.ca_file.with_name(f"ca.crt.replaced-{utcnow():%Y%m%d-%H%M%S}")
            shutil.copy2(self.ca_file, backup)
            _LOGGER.info("Kept the previous %s as %s", self.ca_file, backup.name)
        tmp = self.ca_file.with_suffix(".tmp")
        tmp.write_text(crypto.cert_pem(ca))
        tmp.chmod(0o644)
        tmp.replace(self.ca_file)

    async def _unlock(self, passphrase: str):
        ca = self.state.ca_cert()
        if ca is None:
            raise crypto.CryptoError("Create or import a CA first")
        fp = crypto.cert_info(ca).fingerprint_sha256
        key = await asyncio.to_thread(keystore.open_key, self.state.sealed_ca_key(), passphrase, fp)
        return ca, key

    # Devices ----------------------------------------------------------------------------------

    async def issue(self, label: str, days: int, passphrase: str, ha_device_id: str | None = None) -> dict:
        """One device (kept for callers and tests); see issue_many."""
        result = await self.issue_many([{"name": label, "ha_device_id": ha_device_id}], days, passphrase)
        return result["issued"][0]

    async def issue_many(self, targets: list[dict], days: int, passphrase: str) -> dict:
        """New certificates for several devices with one passphrase. A device that has one is renewed."""
        crypto.check_device_days(days)
        if not targets:
            raise crypto.CryptoError("Choose at least one device")
        if len(targets) > MAX_BATCH:
            raise crypto.CryptoError(f"At most {MAX_BATCH} devices at a time")
        clean, seen = [], set()
        for t in targets:
            name = crypto.check_label(t.get("name") or "")
            ha_id = t.get("ha_device_id") or None
            key = ha_id or f"name:{name.casefold()}"
            if key in seen:
                raise crypto.CryptoError(f"\"{name}\" is chosen twice")
            seen.add(key)
            clean.append((name, ha_id))
        async with self._signing:
            ca, ca_key = await self._unlock(passphrase)
            prepared = [await self._prepare_device(ca, ca_key, name, days, ha_id) for name, ha_id in clean]
            del ca_key
            # All the certificates are recorded in one write, or none are: never half a batch.
            with self.state.batch():
                recorded = []
                for prep in prepared:
                    renewing = bool(self.state.renewal_targets(prep["label"], prep["ha_device_id"]))
                    dev = self._record_device(prep)
                    self.log("renewed" if renewing else "issued", prep["label"], f"until {dev['not_after'][:10]}")
                    recorded.append(dev)
            issued = [await self._deliver(prep, dev) for prep, dev in zip(prepared, recorded)]
        return {"issued": issued}

    async def _prepare_device(self, ca, ca_key, label: str, days: int, ha_device_id: str | None = None) -> dict:
        """Everything for one device, in memory only."""
        key, cert = await asyncio.to_thread(crypto.issue_device, ca, ca_key, label, days)
        password = crypto.generate_password()
        p12 = await asyncio.to_thread(crypto.build_p12, key, cert, label, password)
        del key
        filename = slugify(label).replace("_", "-")
        return {"label": label, "cert": cert, "password": password, "p12": p12, "filename": filename,
                "zip": crypto.zip_p12(p12, f"{filename}.p12"), "ha_device_id": ha_device_id}

    def _record_device(self, prep: dict) -> dict:
        """Write one prepared certificate to the state (call inside state.batch())."""
        dev = self.state.add_device(prep["cert"], "issued", utcnow().isoformat(), prep.get("ha_device_id"))
        if dev.get("ha_device_id"):
            self.state.set_home_only(dev["ha_device_id"], False)
        return dev

    async def _deliver(self, prep: dict, dev: dict) -> dict:
        """The one-time download and what the panel shows, for a certificate already recorded."""
        label, password = prep["label"], prep["password"]
        token = self.downloads.add(dev["id"], label, prep["filename"], prep["p12"], prep["zip"])
        base = await self.download_base()
        return {
            "device_id": dev["id"],
            "name": label,
            "not_after": dev["not_after"],
            "password": password,
            "url": f"{base}/d/{token}" if base else None,
            "path": f"/d/{token}",
            "qr_svg": qr.svg(f"{base}/d/{token}") if base else None,
        }

    async def import_device(self, data: bytes) -> dict:
        """List a certificate this CA signed elsewhere. Only the public .crt: no private keys travel here."""
        cert = crypto.load_cert(data)
        info = crypto.cert_info(cert)
        if info.is_ca:
            raise crypto.CryptoError("That's a CA certificate, not a device certificate")
        if not info.client_auth:
            raise crypto.CryptoError("That certificate isn't for client authentication")
        ca = self.state.ca_cert()
        if ca is None or not crypto.verify_issued_by(cert, ca):
            raise crypto.CryptoError(
                "That certificate wasn't issued by this add-on's CA, so Home Assistant won't accept it"
            )
        dev = self.state.add_device(cert, "imported", utcnow().isoformat())
        self.log("listed", dev["name"], f"until {dev['not_after'][:10]}")
        return {"device_id": dev["id"], "name": dev["name"]}

    def forget_device(self, device_id: str) -> None:
        self.downloads.cancel_device(device_id)
        dev = self.state.retire_device(device_id, "removed")
        self.log("removed", dev["name"])

    async def link_device(self, device_id: str, ha_device_id: str | None) -> None:
        if ha_device_id:
            app_ids = {a["id"] for a in (await self.app_devices())[0]}
            if ha_device_id not in app_ids:
                raise crypto.CryptoError("That Home Assistant app device isn't registered any more; reload")
        self.state.link_device(device_id, ha_device_id)

    def set_home_only(self, ha_device_id: str, on: bool, name: str = "") -> None:
        self.state.set_home_only(ha_device_id, on)
        self.log("home_only_on" if on else "home_only_off", name)

    def snooze(self, device_id: str, days: int) -> str:
        """Pause the expiry reminder for a certificate ("ca" for the CA). Returns when it ends."""
        if days not in SNOOZE_CHOICES:
            raise crypto.CryptoError("Snooze for 1 or 7 days")
        if device_id == "ca":
            ca = self.state.ca_cert()
            if ca is None:
                raise crypto.CryptoError("No CA yet")
            fingerprint, name = crypto.cert_info(ca).fingerprint_sha256, "CA"
        else:
            dev = self.state.device(device_id)
            if dev is None or dev["status"] != "active":
                raise crypto.CryptoError("No such certificate")
            fingerprint, name = dev["fingerprint"], dev["name"]
        until = (utcnow() + dt.timedelta(days=days)).isoformat()
        self.state.snooze(fingerprint, until)
        self.log("snoozed", name, f"{days} day{'s' if days > 1 else ''}")
        return until

    def set_remind_days(self, days: int) -> None:
        if not 7 <= days <= 120:
            raise crypto.CryptoError("Remind between 7 and 120 days ahead")
        self.state.set_setting("remind_days", days)
        self.log("settings", "Reminders", f"start {days} days ahead")

    async def revoke_all(
        self, keep_ids: list[str], key_type: str, name: str, ca_days: int, device_days: int,
        old_passphrase: str, new_passphrase: str,
    ) -> dict:
        """New CA, new certificates for the devices kept, new ca.crt. Old certificates die at HA's restart."""
        # Check everything first: nothing changes until the new CA and every certificate exist in memory.
        keystore.check_passphrase(new_passphrase)
        crypto.check_device_days(device_days)
        crypto.check_ca_days(ca_days)
        name = crypto.check_label(name)
        if key_type not in crypto.KEY_TYPES:
            raise crypto.CryptoError("Unsupported key type")
        keep = [d for d in self.state.devices() if d["id"] in set(keep_ids)]
        if len(keep) != len(set(keep_ids)):
            raise crypto.CryptoError("Some of the selected devices aren't listed any more; reload")
        async with self._signing:
            if self.state.has_ca and old_passphrase:
                # Proves the person revoking holds the current passphrase. Left empty only if it's lost.
                await self._unlock(old_passphrase)
            key = await asyncio.to_thread(crypto.generate_key, key_type)
            cert = crypto.create_ca(key, name, ca_days)
            sealed = await asyncio.to_thread(
                keystore.seal_key, key, new_passphrase, crypto.cert_info(cert).fingerprint_sha256
            )
            prepared = [
                await self._prepare_device(cert, key, d["name"], device_days, d.get("ha_device_id")) for d in keep
            ]
            del key
            # Commit: from here on only local writes. The new CA and every certificate land in one write.
            with self.state.batch():
                self.state.retire_all("revoked")
                self.state.set_ca(cert, sealed, utcnow().isoformat())
                recorded = [self._record_device(p) for p in prepared]
            self.downloads.clear()
            self.write_ca_file()
            issued = [await self._deliver(p, d) for p, d in zip(prepared, recorded)]
        self.log("revoked_all", crypto.cert_info(cert).subject_cn, f"re-issued {len(issued)}")
        return {"ca": crypto.cert_info(cert).subject_cn, "issued": issued, "restart_needed": await self._ha_uses_ca_file()}

    async def _ha_uses_ca_file(self) -> bool:
        """Whether Home Assistant's "SSL peer certificate path" points at our file (so a restart loads the new CA)."""
        try:
            stable = (await self.ha.http_config()).get("stable") or {}
        except HAError:
            return True  # can't tell: offer the restart
        return stable.get("ssl_peer_certificate") == CORE_CA_PATH

    # HA settings ------------------------------------------------------------------------------

    async def require_client_certificates(self, on: bool) -> dict:
        """Stage the HTTP config change; HA restarts and reverts by itself unless it's confirmed.

        The panel checks first that it's being used on the local address (see check_local_request).
        """
        if on:
            if not self.state.has_ca:
                raise crypto.CryptoError("Create or import a CA first")
            self.write_ca_file()
        cfg = await self.ha.http_config()
        base = {k: v for k, v in (cfg.get("stable") or cfg.get("default") or {}).items() if k not in _META_KEYS}
        if on:
            base["ssl_peer_certificate"] = CORE_CA_PATH
            base["ssl_peer_certificate_remote"] = True
        else:
            base["ssl_peer_certificate_remote"] = False
            if base.get("ssl_peer_certificate") == CORE_CA_PATH:
                # Also stops a self-served HTTPS address from asking for certificates locally.
                base.pop("ssl_peer_certificate", None)
        try:
            result = await self.ha.http_configure(base)
        except HAError as err:
            if err.code is not None:
                raise  # Home Assistant answered and refused
            # The connection dropped: most likely the restart the command itself starts.
            _LOGGER.info("No reply to http/config/configure (%s); assuming Home Assistant is restarting", err)
            self.log("require_on" if on else "require_off", "", "restarting")
            return {"restart": True, "unconfirmed": True}
        self.log("require_on" if on else "require_off")
        return {"restart": bool((result or {}).get("restart"))}

    async def confirm_http(self) -> None:
        await self.ha.http_promote()
        self.log("require_confirmed")

    async def restart_core(self) -> None:
        await self.ha.restart_core()
        self.log("restart")


class NotLocal(crypto.CryptoError):
    """The panel seems to be open through the remote address."""

    def __init__(self, message: str, can_confirm: bool):
        super().__init__(message)
        self.can_confirm = can_confirm


_LOCAL_SUFFIXES = (".local", ".lan", ".home", ".internal", ".home.arpa", ".localdomain")


def host_looks_local(host: str | None) -> bool:
    """A private address, or a name that can only resolve at home (homeassistant, *.local, ...)."""
    if not host:
        return False
    h = host.strip().lower()
    if h.startswith("["):
        h = h[1:].split("]", 1)[0]
    elif h.count(":") == 1:
        h = h.split(":", 1)[0]
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "." not in h or h.endswith(_LOCAL_SUFFIXES)
    return ip.is_private or ip.is_loopback or ip.is_link_local


def check_local_request(forwarded_for: str | None, forwarded_host: str | None, confirmed: bool) -> None:
    """Refuse to turn the requirement on from the remote address (design: lockout guard).

    Home Assistant's ingress adds X-Forwarded-For (the browser's address as it saw it, after any proxies it
    trusts) and X-Forwarded-Host (the address in the browser).
    """
    for part in (forwarded_for or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            ip = ipaddress.ip_address(part.split("%", 1)[0])
        except ValueError:
            continue
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            continue
        if isinstance(ip, ipaddress.IPv4Address):
            raise NotLocal(
                f"This page is open from {part}, which isn't on your home network. Turn the requirement on "
                "from your local address, so a mistake can't lock you out.", can_confirm=False)
        if not confirmed:
            # Home networks with IPv6 give devices public addresses too, so this alone can't tell.
            raise NotLocal(
                f"This page is open from the IPv6 address {part}. That can be your home network or the "
                "internet.", can_confirm=True)
    if not confirmed and forwarded_host is not None and not host_looks_local(forwarded_host):
        raise NotLocal(
            f"You're using Home Assistant at {forwarded_host}, which doesn't look like your local address. "
            "Turn the requirement on from the local address (for example http://homeassistant.local:8123).",
            can_confirm=True)


def days_left(not_after: dt.datetime, now: dt.datetime) -> int:
    """Whole days until expiry, rounded down; negative once expired."""
    return (not_after - now) // dt.timedelta(days=1)
