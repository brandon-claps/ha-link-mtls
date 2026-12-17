"""The CA private key at rest: Argon2id + AES-256-GCM, passphrase never stored (design S1)."""

from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from .crypto import CryptoError

MIN_PASSPHRASE_LEN = 12
FORMAT = "link-mtls-key-v1"

# 64 MiB, 3 passes, 4 lanes: OWASP's second Argon2id profile, fine on a Raspberry Pi 4.
DEFAULT_PARAMS = {"memory_kib": 64 * 1024, "iterations": 3, "lanes": 4}


def check_passphrase(passphrase: str) -> None:
    if len(passphrase or "") < MIN_PASSPHRASE_LEN:
        raise CryptoError(f"The CA passphrase must be at least {MIN_PASSPHRASE_LEN} characters")


def _derive(passphrase: str, salt: bytes, params: dict) -> bytes:
    return Argon2id(
        salt=salt,
        length=32,
        iterations=params["iterations"],
        lanes=params["lanes"],
        memory_cost=params["memory_kib"],
    ).derive(passphrase.encode())


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def seal_key(key, passphrase: str, ca_fingerprint: str, params: dict | None = None) -> dict:
    """Encrypt `key`, binding it to the CA certificate's fingerprint."""
    check_passphrase(passphrase)
    params = dict(params or DEFAULT_PARAMS)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    ct = AESGCM(_derive(passphrase, salt, params)).encrypt(nonce, der, _aad(ca_fingerprint))
    return {
        "format": FORMAT,
        "kdf": "argon2id",
        **params,
        "salt": _b64(salt),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ct),
    }


def open_key(blob: dict, passphrase: str, ca_fingerprint: str):
    """Decrypt the CA key. Wrong passphrase (or a blob from another CA) raises CryptoError."""
    if blob.get("format") != FORMAT or blob.get("kdf") != "argon2id":
        raise CryptoError("The stored CA key is in an unknown format")
    params = {k: int(blob[k]) for k in DEFAULT_PARAMS}
    try:
        der = AESGCM(_derive(passphrase or "", base64.b64decode(blob["salt"]), params)).decrypt(
            base64.b64decode(blob["nonce"]),
            base64.b64decode(blob["ciphertext"]),
            _aad(ca_fingerprint),
        )
    except InvalidTag as err:
        raise CryptoError("Wrong CA passphrase") from err
    return serialization.load_der_private_key(der, password=None)


def _aad(ca_fingerprint: str) -> bytes:
    return f"{FORMAT}|ca-sha256={ca_fingerprint}".encode()
