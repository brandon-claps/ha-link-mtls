"""Certificates and .p12 files, checked with the OpenSSL command line and a real TLS handshake."""

import re
import shutil
import socket
import ssl
import subprocess
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from link_mtls import crypto, keystore

OPENSSL = shutil.which("openssl")
needs_openssl = pytest.mark.skipif(OPENSSL is None, reason="openssl CLI not installed")


def openssl(*args, input=None):
    return subprocess.run([OPENSSL, *args], capture_output=True, text=True, input=input)


def test_ca_profile(p384_ca):
    _, cert = p384_ca
    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc.critical and bc.value.ca
    ku = cert.extensions.get_extension_for_class(x509.KeyUsage)
    assert ku.critical and ku.value.key_cert_sign and ku.value.crl_sign and not ku.value.digital_signature
    assert cert.signature_hash_algorithm.name == "sha384"
    assert crypto.cert_info(cert).is_ca


def test_device_profile(p384_ca):
    ca_key, ca = p384_ca
    key, cert = crypto.issue_device(ca, ca_key, "Alex's iPhone", 730)
    assert crypto.cert_info(cert).subject_cn == "Alex's iPhone"
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    ku = cert.extensions.get_extension_for_class(x509.KeyUsage)
    assert ku.critical and ku.value.digital_signature and not ku.value.key_cert_sign
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    assert crypto.key_type_of(key) == "p384"  # same type as the CA
    assert crypto.verify_issued_by(cert, ca)
    assert 728 <= (cert.not_valid_after_utc - cert.not_valid_before_utc).days <= 731
    assert cert.serial_number > 0 and cert.serial_number.bit_length() <= 159


def test_device_never_outlives_ca():
    key = crypto.generate_key("p384")
    ca = crypto.create_ca(key, "Short CA", 30)
    _, cert = crypto.issue_device(ca, key, "Phone", 730)
    assert cert.not_valid_after_utc == ca.not_valid_after_utc


@pytest.mark.parametrize("bad", ["", "   ", "x" * 65, "a\nb"])
def test_bad_labels(bad):
    with pytest.raises(crypto.CryptoError):
        crypto.check_label(bad)


def test_rejects_unsupported_ca_keys():
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    with pytest.raises(crypto.CryptoError, match="P-256|secp256r1"):
        crypto.key_type_of(ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(crypto.CryptoError, match="RSA 2048"):
        crypto.key_type_of(rsa.generate_private_key(65537, 2048))


def test_password_shape():
    pws = {crypto.generate_password() for _ in range(50)}
    assert all(len(pw) == 16 and pw.isdigit() for pw in pws)
    assert len(pws) == 50
    assert any(pw.startswith("0") for pw in (crypto.generate_password() for _ in range(2000)))  # zero-padded


def test_p12_opens_with_its_password(p384_ca):
    ca_key, ca = p384_ca
    key, cert = crypto.issue_device(ca, ca_key, "Phone", 30)
    pw = crypto.generate_password()
    from cryptography.hazmat.primitives.serialization import pkcs12

    p12 = crypto.build_p12(key, cert, "Phone", pw)
    loaded = pkcs12.load_key_and_certificates(p12, pw.encode())
    assert loaded[1] == cert


@needs_openssl
def test_p12_format_matches_openssl3_defaults(p384_ca, tmp_path):
    ca_key, ca = p384_ca
    key, cert = crypto.issue_device(ca, ca_key, "Sam's iPhone", 730)
    pw = crypto.generate_password()
    p12 = tmp_path / "d.p12"
    p12.write_bytes(crypto.build_p12(key, cert, "Sam's iPhone", pw))
    out = openssl("pkcs12", "-in", str(p12), "-info", "-nokeys", "-passin", f"pass:{pw}")
    assert out.returncode == 0, out.stderr
    info = out.stdout + out.stderr
    assert "MAC: sha256" in info
    assert "AES-256-CBC" in info and "PBKDF2" in info
    assert info.count(f"PBKDF2, AES-256-CBC, Iteration {crypto.P12_KDF_ROUNDS},") == 2  # certificate and key
    # The MAC alone can test a password, so its rounds and the password's length decide how long guessing takes:
    # at least 10 years for all of them at 22 billion SHA-256 a second (one RTX 4090).
    mac_rounds = int(re.search(r"MAC: sha256, Iteration (\d+)", info)[1])
    assert 10**crypto.PASSWORD_DIGITS * mac_rounds / 22e9 > 10 * 365 * 86400
    # The encryption mustn't be the quicker way in: a PBKDF2 round costs two SHA-256, a MAC round one.
    assert 2 * crypto.P12_KDF_ROUNDS > mac_rounds
    assert "friendlyName: Sam's iPhone" in info
    assert openssl("pkcs12", "-in", str(p12), "-noout", "-passin", "pass:wrong-password").returncode != 0


@needs_openssl
def test_chain_verifies_for_client_auth(p384_ca, tmp_path):
    ca_key, ca = p384_ca
    _, cert = crypto.issue_device(ca, ca_key, "Phone", 30)
    (tmp_path / "ca.crt").write_text(crypto.cert_pem(ca))
    (tmp_path / "d.crt").write_text(crypto.cert_pem(cert))
    ok = openssl("verify", "-purpose", "sslclient", "-CAfile", str(tmp_path / "ca.crt"), str(tmp_path / "d.crt"))
    assert ok.returncode == 0, ok.stdout + ok.stderr
    bad = openssl("verify", "-purpose", "sslserver", "-CAfile", str(tmp_path / "ca.crt"), str(tmp_path / "d.crt"))
    assert bad.returncode != 0


def _tls_handshake(tmp_path, ca, client_cert=None, client_key=None):
    """Server set up the way HA does it (CERT_REQUIRED + load_verify_locations(ca.crt))."""
    skey = crypto.generate_key("p384")
    scert = crypto.create_ca(skey, "server.local", 30)  # any self-signed cert will do for the server side
    (tmp_path / "s.crt").write_text(crypto.cert_pem(scert))
    (tmp_path / "s.key").write_bytes(
        skey.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    (tmp_path / "ca.crt").write_text(crypto.cert_pem(ca))
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(tmp_path / "s.crt", tmp_path / "s.key")
    sctx.verify_mode = ssl.CERT_REQUIRED
    sctx.load_verify_locations(tmp_path / "ca.crt")

    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # This test is about the *server* checking the client, as HA does; the throwaway server certificate
    # isn't what's under test, so the client side doesn't check it.
    cctx.check_hostname = False
    cctx.verify_mode = ssl.CERT_NONE
    if client_cert:
        (tmp_path / "c.crt").write_text(crypto.cert_pem(client_cert))
        (tmp_path / "c.key").write_bytes(
            client_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        )
        cctx.load_cert_chain(tmp_path / "c.crt", tmp_path / "c.key")

    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    result = {}

    def serve():
        conn, _ = lsock.accept()
        try:
            with sctx.wrap_socket(conn, server_side=True) as s:
                result["peer"] = s.getpeercert()
                s.sendall(b"ok")
        except (ssl.SSLError, OSError) as err:
            result["error"] = err

    t = threading.Thread(target=serve)
    t.start()
    try:
        with socket.create_connection(lsock.getsockname()) as raw, cctx.wrap_socket(raw) as c:
            c.recv(2)
    except (ssl.SSLError, OSError):
        pass
    t.join(10)
    lsock.close()
    return result


def test_tls_server_accepts_issued_cert(p384_ca, tmp_path):
    ca_key, ca = p384_ca
    key, cert = crypto.issue_device(ca, ca_key, "Phone", 30)
    result = _tls_handshake(tmp_path, ca, cert, key)
    assert "error" not in result, result
    assert dict(x[0] for x in result["peer"]["subject"])["commonName"] == "Phone"


def test_tls_server_refuses_no_cert_and_other_ca(p384_ca, tmp_path):
    _, ca = p384_ca
    assert "error" in _tls_handshake(tmp_path, ca)
    other_key = crypto.generate_key("p384")
    other_ca = crypto.create_ca(other_key, "Other CA", 30)
    key, cert = crypto.issue_device(other_ca, other_key, "Intruder", 30)
    assert "error" in _tls_handshake(tmp_path, ca, cert, key)


@needs_openssl
@pytest.mark.parametrize(
    "keygen",
    [
        pytest.param(["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], id="p384"),
        pytest.param(["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:8192"], id="rsa8192"),
    ],
)
def test_import_guide_made_ca(tmp_path, keygen):
    """A CA made with the guide's own commands can be imported, re-sealed and used."""
    pp = "guide passphrase 123"
    r = openssl("genpkey", *keygen, "-aes-256-cbc", "-pass", f"pass:{pp}", "-out", str(tmp_path / "ca.key"))
    assert r.returncode == 0, r.stderr
    r = openssl(
        "req", "-x509", "-new", "-key", str(tmp_path / "ca.key"), "-passin", f"pass:{pp}", "-days", "1825",
        "-subj", "/CN=My Home Assistant CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-out", str(tmp_path / "ca.crt"),
    )
    assert r.returncode == 0, r.stderr
    cert = crypto.load_cert((tmp_path / "ca.crt").read_bytes())
    with pytest.raises(crypto.CryptoError):
        crypto.load_private_key_pem((tmp_path / "ca.key").read_bytes(), "wrong")
    key = crypto.load_private_key_pem((tmp_path / "ca.key").read_bytes(), pp)
    assert crypto.key_matches_cert(key, cert)
    fp = crypto.cert_info(cert).fingerprint_sha256
    sealed = keystore.seal_key(key, pp, fp)
    again = keystore.open_key(sealed, pp, fp)
    if keygen[1] == "EC":  # RSA 8192 device keys take long; the P-384 run covers issuing
        _, dcert = crypto.issue_device(cert, again, "Alex's iPad", 730)
        assert crypto.verify_issued_by(dcert, cert)
