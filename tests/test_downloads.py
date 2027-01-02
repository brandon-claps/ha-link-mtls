from unittest import mock

import pytest
from aiohttp.test_utils import make_mocked_request

from link_mtls.crypto import PASSWORD_DIGITS
from link_mtls.downloads import TTL_SECONDS, DownloadStore, is_private_address, lan_only, make_lan_app


@pytest.mark.parametrize(
    "addr,ok",
    [
        ("192.168.1.40", True), ("10.1.2.3", True), ("172.20.0.5", True), ("127.0.0.1", True),
        ("169.254.1.1", True), ("172.30.32.1", False), ("172.30.33.5", False), ("fd00::1", True), ("fe80::1%en0", True), ("::ffff:192.168.1.5", True),
        ("8.8.8.8", False), ("100.64.0.1", False), ("2001:4860::1", False), ("::ffff:8.8.8.8", False),
        ("", False), (None, False), ("not-an-ip", False),
    ],
)
def test_private_addresses(addr, ok):
    assert is_private_address(addr) is ok


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_each_format_once_then_gone():
    store = DownloadStore()
    token = store.add("dev1", "Phone", "phone", b"P12", b"ZIP")
    assert store.take(token, "profile")[1] == b"P12"
    assert store.take(token, "profile") is None
    assert store.peek(token) is not None
    assert store.take(token, "zip")[1] == b"ZIP"
    assert store.peek(token) is None
    assert store.take(token, "zip") is None


def test_expiry():
    clock = Clock()
    store = DownloadStore(clock)
    token = store.add("dev1", "Phone", "phone", b"P12", b"ZIP")
    clock.t += TTL_SECONDS + 1
    assert store.take(token, "zip") is None
    assert store.pending_for("dev1") is None


def test_new_issue_replaces_old_link_and_cancel():
    store = DownloadStore()
    old = store.add("dev1", "Phone", "phone", b"1", b"1")
    new = store.add("dev1", "Phone", "phone", b"2", b"2")
    assert store.take(old, "zip") is None
    assert store.cancel_device("dev1")
    assert store.take(new, "zip") is None


def test_tokens_not_kept_in_clear():
    store = DownloadStore()
    token = store.add("dev1", "Phone", "phone", b"1", b"1")
    assert token not in store._items


def _req(remote, headers=None):
    transport = mock.Mock()
    transport.get_extra_info.side_effect = lambda name, default=None: (remote, 5555) if name == "peername" else default
    return make_mocked_request("GET", "/d/x", headers=headers or {}, transport=transport)


async def test_middleware_refuses_public_and_proxied():
    async def handler(_r):
        from aiohttp import web

        return web.Response(text="ok")

    assert (await lan_only(_req("8.8.8.8"), handler)).status == 403
    assert (await lan_only(_req("192.168.1.9", {"X-Forwarded-For": "1.2.3.4"}), handler)).status == 403
    assert (await lan_only(_req("192.168.1.9", {"Via": "1.1 nabu"}), handler)).status == 403
    ok = await lan_only(_req("192.168.1.9"), handler)
    assert ok.status == 200 and ok.headers["Cache-Control"] == "no-store"


async def test_lan_app_flow(aiohttp_client):
    store = DownloadStore()
    fetched = []
    client = await aiohttp_client(make_lan_app(store, on_fetch=lambda d, f: fetched.append((d, f))))
    token = store.add("dev1", "Alex's <iPhone>", "alex-s-iphone", b"P12BYTES", b"ZIPBYTES")

    page = await client.get(f"/d/{token}")
    assert page.status == 200
    text = await page.text()
    assert "Alex&#x27;s &lt;iPhone&gt;" in text and "<iPhone>" not in text
    assert text.count(f"{PASSWORD_DIGITS}-digit") == 2

    head = await client.head(f"/d/{token}/profile")
    assert head.status == 405  # a HEAD must not use up the download
    r = await client.get(f"/d/{token}/profile")
    assert r.status == 200 and await r.read() == b"P12BYTES"
    assert r.headers["Content-Type"] == "application/x-pkcs12"
    assert (await client.get(f"/d/{token}/profile")).status == 404
    r = await client.get(f"/d/{token}/zip")
    assert r.status == 200 and r.headers["Content-Type"] == "application/zip"
    assert fetched == [("dev1", "profile"), ("dev1", "zip")]
    assert (await client.get(f"/d/{token}")).status == 404
    assert (await client.get("/d/../../etc/passwd")).status == 404
    assert (await client.get(f"/d/{token}/other")).status == 404


def test_purge_drops_expired_bytes():
    clock = Clock()
    store = DownloadStore(clock)
    store.add("dev1", "Phone", "phone", b"P12", b"ZIP")
    clock.t += TTL_SECONDS + 1
    store.purge()
    assert store._items == {}
