import base64
import json

import pytest

from link_mtls import crypto, keystore

PASS = "correct horse battery"


def test_roundtrip_and_no_plaintext(p384_ca):
    key, cert = p384_ca
    fp = crypto.cert_info(cert).fingerprint_sha256
    blob = keystore.seal_key(key, PASS, fp)
    assert blob["kdf"] == "argon2id" and blob["memory_kib"] == 65536
    dumped = json.dumps(blob)
    assert "PRIVATE KEY" not in dumped and PASS not in dumped
    back = keystore.open_key(blob, PASS, fp)
    assert crypto.key_matches_cert(back, cert)


def test_wrong_passphrase(p384_ca):
    key, cert = p384_ca
    fp = crypto.cert_info(cert).fingerprint_sha256
    blob = keystore.seal_key(key, PASS, fp)
    with pytest.raises(crypto.CryptoError, match="Wrong CA passphrase"):
        keystore.open_key(blob, PASS + "x", fp)


def test_bound_to_ca_fingerprint(p384_ca):
    key, cert = p384_ca
    blob = keystore.seal_key(key, PASS, crypto.cert_info(cert).fingerprint_sha256)
    with pytest.raises(crypto.CryptoError):
        keystore.open_key(blob, PASS, "00" * 32)


def test_tampered_ciphertext(p384_ca):
    key, cert = p384_ca
    fp = crypto.cert_info(cert).fingerprint_sha256
    blob = keystore.seal_key(key, PASS, fp)
    ct = bytearray(base64.b64decode(blob["ciphertext"]))
    ct[10] ^= 1
    blob["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    with pytest.raises(crypto.CryptoError):
        keystore.open_key(blob, PASS, fp)


def test_short_passphrase(p384_ca):
    key, cert = p384_ca
    with pytest.raises(crypto.CryptoError, match="at least 12"):
        keystore.seal_key(key, "short", crypto.cert_info(cert).fingerprint_sha256)


def test_fresh_salt_each_time(p384_ca):
    key, cert = p384_ca
    fp = crypto.cert_info(cert).fingerprint_sha256
    a, b = keystore.seal_key(key, PASS, fp), keystore.seal_key(key, PASS, fp)
    assert a["salt"] != b["salt"] and a["ciphertext"] != b["ciphertext"]
