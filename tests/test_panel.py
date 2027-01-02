"""The ingress panel API end to end, with a fake Home Assistant."""

import asyncio
import base64
import io
import zipfile

import pytest
from cryptography.hazmat.primitives.serialization import pkcs12

from link_mtls import crypto
from link_mtls.manager import CORE_CA_PATH
from link_mtls.server import make_panel_app
from link_mtls.downloads import make_lan_app

PASS = "correct horse battery"
ADMIN = {"X-Remote-User-Id": "admin-user"}


@pytest.fixture
async def panel(aiohttp_client, manager, fast_kdf):
    return await aiohttp_client(make_panel_app(manager, allowed_remotes=("127.0.0.1", "::1")))


async def wait_job(client, resp):
    assert resp.status == 202, await resp.text()
    job = (await resp.json())["job"]
    for _ in range(600):
        view = await (await client.get(f"/api/jobs/{job}", headers=ADMIN)).json()
        if view["status"] != "running":
            return view
        await asyncio.sleep(0.05)
    raise AssertionError("job never finished")


async def test_guard(aiohttp_client, manager):
    locked = await aiohttp_client(make_panel_app(manager))  # only 172.30.32.2 allowed
    assert (await locked.get("/api/status", headers=ADMIN)).status == 403


async def test_requires_ingress_user_json_and_admin(panel):
    assert (await panel.get("/api/status")).status == 403
    r = await panel.post("/api/ca/create", data="key_type=p384", headers={**ADMIN, "Content-Type": "application/x-www-form-urlencoded"})
    assert r.status == 415
    r = await panel.post("/api/ca/create", json={}, headers={"X-Remote-User-Id": "kid"})
    assert r.status == 403
    r = await panel.get("/api/status", headers={"X-Remote-User-Id": "kid"})
    assert r.status == 403 and r.headers["Cache-Control"] == "no-store"
    r = await panel.get("/api/status", headers=ADMIN)
    assert r.status == 200
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]


async def test_full_flow(panel, manager, fake_ha, tmp_path, aiohttp_client):
    # Create CA
    r = await panel.post("/api/ca/create", json={"key_type": "p384", "name": "Home CA", "days": 1825, "passphrase": PASS}, headers=ADMIN)
    assert (await wait_job(panel, r))["status"] == "done"
    ca_file = tmp_path / "ha" / "mtls" / "ca.crt"
    assert ca_file.exists()
    st = await (await panel.get("/api/status", headers=ADMIN)).json()
    assert st["ca"]["installed"] and st["ca"]["key_type"] == "p384"
    assert st["download_base"] == "http://192.168.1.10:8765"
    assert "BEGIN" not in (tmp_path / "state.json").read_text().split('"key"')[1][:400]  # key is sealed

    # Second CA refused
    r = await panel.post("/api/ca/create", json={"key_type": "p384", "name": "x", "days": 100, "passphrase": PASS}, headers=ADMIN)
    assert (await wait_job(panel, r))["status"] == "failed"

    # Wrong passphrase
    r = await panel.post("/api/devices/issue", json={"targets": [{"name": "Phone"}], "days": 730, "passphrase": "nope nope nope"}, headers=ADMIN)
    v = await wait_job(panel, r)
    assert v["status"] == "failed" and "Wrong CA passphrase" in v["error"]

    # Issue
    r = await panel.post("/api/devices/issue", json={
        "targets": [{"name": "Alex's iPhone", "ha_device_id": "dev-iphone"}], "days": 730, "passphrase": PASS}, headers=ADMIN)
    v = await wait_job(panel, r)
    assert v["status"] == "done", v
    res = v["result"]["issued"][0]
    assert res["url"].startswith("http://192.168.1.10:8765/d/") and res["qr_svg"].startswith("<svg")
    password = res["password"]
    assert f"type the {len(password)} digits" in await (await panel.get("/", headers=ADMIN)).text()
    # The job result (with the password) is handed out once only.
    job_again = await panel.get(f"/api/jobs/{v['id']}", headers=ADMIN)
    assert job_again.status == 404
    # The password is nowhere on disk.
    assert password not in (tmp_path / "state.json").read_text()

    # Download over the LAN app, then open with the password
    lan = await aiohttp_client(make_lan_app(manager.downloads))
    zipped = await (await lan.get(res["path"] + "/zip")).read()
    with zipfile.ZipFile(io.BytesIO(zipped)) as zf:
        p12 = zf.read("alex-s-iphone.p12")
    key, cert, _ = pkcs12.load_key_and_certificates(p12, password.encode())
    assert crypto.verify_issued_by(cert, manager.state.ca_cert())
    assert (await lan.get(res["path"] + "/zip")).status == 404

    st = await (await panel.get("/api/status", headers=ADMIN)).json()
    rows = {d["name"]: d for d in st["devices"]}
    assert list(rows) == ["Alex's iPhone", "Kid's iPhone"]  # the HA app's devices, one with a certificate
    assert rows["Alex's iPhone"]["cert"]["download"]["remaining"] == ["profile"]
    assert rows["Kid's iPhone"]["cert"] is None

    # Register a certificate made elsewhere by the same CA (public .crt only)
    ca_key = __import__("link_mtls.keystore", fromlist=["x"]).open_key(
        manager.state.sealed_ca_key(), PASS, st["ca"]["fingerprint"])
    k2, c2 = crypto.issue_device(manager.state.ca_cert(), ca_key, "Sam's iPhone", 365)
    other = crypto.cert_pem(c2).encode()
    r = await panel.post("/api/devices/import", json={"file": base64.b64encode(other).decode()}, headers=ADMIN)
    assert r.status == 200, await r.text()
    r = await panel.post("/api/devices/import", json={"file": base64.b64encode(other).decode()}, headers=ADMIN)
    assert r.status == 400  # already listed

    # A certificate from another CA is refused
    ok, oc = crypto.generate_key("p384"), None
    oca = crypto.create_ca(ok, "Other", 30)
    _, oc = crypto.issue_device(oca, ok, "Stranger", 30)
    r = await panel.post("/api/devices/import", json={"file": base64.b64encode(crypto.cert_pem(oc).encode()).decode()}, headers=ADMIN)
    assert r.status == 400 and "wasn't issued by" in (await r.json())["error"]

    # Require client certificates: staged through HA's API, never promoted by the add-on itself
    r = await panel.post("/api/http/require", json={"on": True}, headers=ADMIN)
    assert (await r.json()) == {"restart": True}
    sent = fake_ha.configured[-1]
    assert sent["ssl_peer_certificate"] == CORE_CA_PATH and sent["ssl_peer_certificate_remote"] is True
    assert sent["trusted_proxies"] == ["172.30.33.0/24"]  # the rest of the config is kept
    assert not {"created_at", "error", "error_message"} & set(sent)
    assert fake_ha.promoted == 0
    st = await (await panel.get("/api/status", headers=ADMIN)).json()
    assert st["http"]["pending"]["required_remote"] is True
    r = await panel.post("/api/http/confirm", json={}, headers=ADMIN)
    assert r.status == 200 and fake_ha.promoted == 1

    # Revoke all, keeping one device
    st = await (await panel.get("/api/status", headers=ADMIN)).json()
    old_fp = st["ca"]["fingerprint"]
    keep = [d["cert"]["id"] for d in st["devices"] if d["name"] == "Sam's iPhone"]
    r = await panel.post("/api/revoke-all", json={
        "keep": keep, "key_type": "p384", "name": "Home CA 2", "ca_days": 1825, "device_days": 365,
        "old_passphrase": PASS, "passphrase": PASS + " two"}, headers=ADMIN)
    v = await wait_job(panel, r)
    assert v["status"] == "done", v
    assert [i["name"] for i in v["result"]["issued"]] == ["Sam's iPhone"]
    st = await (await panel.get("/api/status", headers=ADMIN)).json()
    assert st["ca"]["fingerprint"] != old_fp and st["ca"]["name"] == "Home CA 2"
    assert [d["name"] for d in st["devices"] if d["cert"]] == ["Sam's iPhone"]
    assert crypto.load_cert(ca_file.read_bytes()).subject.rfc4514_string() == "CN=Home CA 2"
    assert list((tmp_path / "ha" / "mtls").glob("ca.crt.replaced-*")) == []  # our own file isn't backed up
    assert fake_ha.restarts == 0  # the user restarts when they've saved the passwords
    r = await panel.post("/api/restart", json={}, headers=ADMIN)
    assert fake_ha.restarts == 1


async def test_http_api_unavailable_falls_back(panel, fake_ha):
    fake_ha.ws_fails = True
    st = await (await panel.get("/api/status", headers=ADMIN)).json()
    assert st["http"]["available"] is False


async def test_existing_foreign_ca_file_is_kept(manager, tmp_path, fast_kdf):
    mtls = tmp_path / "ha" / "mtls"
    mtls.mkdir(parents=True)
    (mtls / "ca.crt").write_text("old hand-made CA")
    await manager.create_ca("p384", "CA", 365, PASS)
    assert len(list(mtls.glob("ca.crt.replaced-*"))) == 1


async def test_import_ca_rejects_mismatch_and_non_ca(manager, p384_ca, fast_kdf):
    from cryptography.hazmat.primitives import serialization

    key, cert = p384_ca
    other = crypto.generate_key("p384")
    pem = other.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.BestAvailableEncryption(b"pp-pp-pp-pp-pp"))
    with pytest.raises(crypto.CryptoError, match="doesn't belong"):
        await manager.import_ca(crypto.cert_pem(cert).encode(), pem, "pp-pp-pp-pp-pp", PASS)
    _, dev = crypto.issue_device(cert, key, "Phone", 30)
    with pytest.raises(crypto.CryptoError, match="isn't a CA"):
        await manager.import_ca(crypto.cert_pem(dev).encode(), pem, "pp-pp-pp-pp-pp", PASS)


async def test_revoke_all_validates_before_changing_anything(manager, fast_kdf, tmp_path):
    await manager.create_ca("p384", "CA", 365, PASS)
    await manager.issue("Phone", 30, PASS)
    before_fp = crypto.cert_info(manager.state.ca_cert()).fingerprint_sha256
    before_file = (tmp_path / "ha" / "mtls" / "ca.crt").read_text()
    keep = [d["id"] for d in manager.state.devices()]
    for bad in (0, 5000):
        with pytest.raises(crypto.CryptoError):
            await manager.revoke_all(keep, "p384", "CA2", 365, bad, PASS, PASS)
    assert crypto.cert_info(manager.state.ca_cert()).fingerprint_sha256 == before_fp
    assert (tmp_path / "ha" / "mtls" / "ca.crt").read_text() == before_file
    assert [d["name"] for d in manager.state.devices()] == ["Phone"]


async def test_revoke_all_failure_midway_changes_nothing(manager, fast_kdf, monkeypatch):
    await manager.create_ca("p384", "CA", 365, PASS)
    await manager.issue("A", 30, PASS)
    await manager.issue("B", 30, PASS)
    before_fp = crypto.cert_info(manager.state.ca_cert()).fingerprint_sha256
    real, calls = crypto.issue_device, []

    def flaky(*a, **k):
        calls.append(1)
        if len(calls) == 2:
            raise crypto.CryptoError("boom")
        return real(*a, **k)

    monkeypatch.setattr(crypto, "issue_device", flaky)
    with pytest.raises(crypto.CryptoError, match="boom"):
        await manager.revoke_all([d["id"] for d in manager.state.devices()], "p384", "CA2", 365, 30, PASS, PASS)
    assert crypto.cert_info(manager.state.ca_cert()).fingerprint_sha256 == before_fp
    assert sorted(d["name"] for d in manager.state.devices()) == ["A", "B"]


async def test_foreign_ca_in_use_is_not_replaced(manager, fake_ha, tmp_path, fast_kdf):
    """A common case: a hand-made CA already at /config/mtls/ca.crt, in use by HA."""
    mtls = tmp_path / "ha" / "mtls"
    mtls.mkdir(parents=True)
    key = crypto.generate_key("p384")
    hand_made = crypto.create_ca(key, "My Home Assistant CA", 1825)
    (mtls / "ca.crt").write_text(crypto.cert_pem(hand_made))
    fake_ha.http["stable"]["ssl_peer_certificate"] = CORE_CA_PATH
    with pytest.raises(crypto.CryptoError, match="Import that CA instead"):
        await manager.create_ca("p384", "New", 365, PASS)
    assert crypto.load_cert((mtls / "ca.crt").read_bytes()) == hand_made
    # Importing that same CA is fine.
    from cryptography.hazmat.primitives import serialization
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(b"guide-passphrase"))
    await manager.import_ca(crypto.cert_pem(hand_made).encode(), pem, "guide-passphrase", PASS)
    assert list(mtls.glob("ca.crt.replaced-*")) == []
    st = await manager.status()
    assert st["http"]["ours"] is True


async def test_status_not_ours_when_file_differs(manager, fake_ha, tmp_path, fast_kdf):
    await manager.create_ca("p384", "CA", 365, PASS)
    fake_ha.http["stable"].update(ssl_peer_certificate=CORE_CA_PATH, ssl_peer_certificate_remote=True)
    (tmp_path / "ha" / "mtls" / "ca.crt").write_text("something else")
    assert (await manager.status())["http"]["ours"] is False


async def test_turning_off_drops_our_path_even_with_own_tls(manager, fake_ha, fast_kdf):
    await manager.create_ca("p384", "CA", 365, PASS)
    fake_ha.http["stable"].update(ssl_peer_certificate=CORE_CA_PATH, ssl_peer_certificate_remote=True,
                                  ssl_certificate="/ssl/fullchain.pem")
    await manager.require_client_certificates(False)
    sent = fake_ha.configured[-1]
    assert "ssl_peer_certificate" not in sent and sent["ssl_peer_certificate_remote"] is False
    assert sent["ssl_certificate"] == "/ssl/fullchain.pem"


async def test_configure_reply_lost_to_restart(manager, fake_ha, fast_kdf):
    from link_mtls.ha import HAError

    await manager.create_ca("p384", "CA", 365, PASS)

    async def drop(_cfg):
        raise HAError("connection closed")

    fake_ha.http_configure = drop
    assert await manager.require_client_certificates(True) == {"restart": True, "unconfirmed": True}

    async def refuse(_cfg):
        raise HAError("bad file", "invalid_ssl_peer_certificate")

    fake_ha.http_configure = refuse
    with pytest.raises(HAError):
        await manager.require_client_certificates(True)


async def test_job_results_expire(manager, fast_kdf, monkeypatch):
    import datetime as dt
    from link_mtls import manager as mgr

    job = manager.start_job("x", lambda: asyncio.sleep(0, result={"password": "secret"}))
    await asyncio.sleep(0.05)
    assert manager.jobs[job.id].status == "done"
    later = mgr.utcnow() + dt.timedelta(minutes=16)
    monkeypatch.setattr(mgr, "utcnow", lambda: later)
    assert manager.collect_job(job.id) is None


async def test_concurrent_create_makes_one_ca(manager, fast_kdf):
    results = await asyncio.gather(
        manager.create_ca("p384", "One", 365, PASS), manager.create_ca("p384", "Two", 365, PASS),
        return_exceptions=True,
    )
    assert sum(isinstance(r, crypto.CryptoError) for r in results) == 1


async def test_device_named_ca_gets_own_slug(manager, fast_kdf):
    await manager.create_ca("p384", "CA", 365, PASS)
    await manager.issue("CA", 30, PASS)
    assert manager.state.devices()[0]["slug"] == "ca_2"
