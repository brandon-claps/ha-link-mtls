"""Certificate authority, device certificates and .p12 packaging.

Every parameter here follows docs/design.md ("Certificate profile", S1, S2).
"""

from __future__ import annotations

import datetime as dt
import io
import secrets
import zipfile
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

KEY_TYPES = ("rsa8192", "p384")
KEY_LABELS = {"rsa8192": "RSA 8192", "p384": "P-384"}
DEFAULT_KEY_TYPE = "rsa8192"

# The .p12 password is typed once on a phone, so it's digits only: 16 of them (about 53 bits). The length is what
# keeps a copy of the file that's left behind in Files or iCloud safe. A guess can be tested against the file's
# integrity check (MAC) alone, which is always 2,048 rounds: cryptography has no setting for it. One RTX 4090 can
# try roughly 10 million a second: about 30 years for every 16-digit password, but only about a day for 12 digits.
PASSWORD_DIGITS = 16
# Rounds for the file's encryption: OpenSSL's default. More would only make the file slower to open on a phone,
# because guessing through the MAC is already cheaper (a round here costs two SHA-256, a MAC round one).
P12_KDF_ROUNDS = 2_048

MAX_LABEL_LEN = 64

# SHA-384 for certificate signatures with both key types (CNSA pairing for P-384). The guide's OpenSSL
# defaults produced SHA-256; SHA-384 is supported by iOS, macOS and OpenSSL alike.
SIGNATURE_HASH = hashes.SHA384


class CryptoError(ValueError):
    """A user-facing problem with keys or certificates."""


@dataclass(frozen=True)
class CertInfo:
    """What the panel and reminders need to know about a certificate."""

    subject_cn: str
    serial_hex: str
    not_before: dt.datetime
    not_after: dt.datetime
    fingerprint_sha256: str
    key_type: str
    is_ca: bool
    client_auth: bool


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC).replace(microsecond=0)


def generate_key(key_type: str):
    """Make a private key of the given type (slow for RSA 8192: seconds to minutes)."""
    if key_type == "rsa8192":
        return rsa.generate_private_key(public_exponent=65537, key_size=8192)
    if key_type == "p384":
        return ec.generate_private_key(ec.SECP384R1())
    raise CryptoError(f"Unsupported key type {key_type!r}; use one of {', '.join(KEY_TYPES)}")


def key_type_of(key) -> str:
    """Name the key type of a private or public key, or raise if the add-on doesn't support it."""
    pub = key.public_key() if hasattr(key, "public_key") else key
    if isinstance(pub, rsa.RSAPublicKey):
        if pub.key_size == 8192:
            return "rsa8192"
        raise CryptoError(f"RSA {pub.key_size} isn't supported; the CA must be RSA 8192 or P-384")
    if isinstance(pub, ec.EllipticCurvePublicKey):
        if isinstance(pub.curve, ec.SECP384R1):
            return "p384"
        raise CryptoError(f"Curve {pub.curve.name} isn't supported; the CA must be RSA 8192 or P-384")
    raise CryptoError("Only RSA 8192 and P-384 keys are supported")


def check_label(label: str) -> str:
    label = (label or "").strip()
    if not label:
        raise CryptoError("Give the device a name")
    if len(label) > MAX_LABEL_LEN:
        raise CryptoError(f"Names can be at most {MAX_LABEL_LEN} characters")
    if any(ord(c) < 32 for c in label):
        raise CryptoError("Names can't contain control characters")
    return label


def check_device_days(days: int) -> int:
    if not isinstance(days, int) or not 1 <= days <= 1825:
        raise CryptoError("Certificate validity must be between 1 and 1825 days")
    return days


def check_ca_days(days: int) -> int:
    if not isinstance(days, int) or not 30 <= days <= 7300:
        raise CryptoError("CA validity must be between 30 and 7300 days")
    return days


def _serial() -> int:
    # 159 random bits: positive, at most 20 octets, as RFC 5280 requires.
    return secrets.randbits(159) | 1


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def create_ca(key, common_name: str, days: int) -> x509.Certificate:
    """Self-signed CA certificate, as in the guide's step 1."""
    common_name = check_label(common_name)
    check_ca_days(days)
    now = _utcnow()
    return (
        x509.CertificateBuilder()
        .subject_name(_name(common_name))
        .issuer_name(_name(common_name))
        .public_key(key.public_key())
        .serial_number(_serial())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, SIGNATURE_HASH())
    )


def issue_device(ca_cert: x509.Certificate, ca_key, label: str, days: int):
    """Make a device key and its client certificate (the guide's step 2). Returns (key, cert)."""
    label = check_label(label)
    check_device_days(days)
    key_type = key_type_of(ca_key)
    now = _utcnow()
    not_after = min(now + dt.timedelta(days=days), ca_cert.not_valid_after_utc)
    if not_after <= now:
        raise CryptoError("The CA has expired; make a new one (Revoke all)")
    key = generate_key(key_type)
    ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(label))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(_serial())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), critical=False
        )
        .sign(ca_key, SIGNATURE_HASH())
    )
    return key, cert


def generate_password() -> str:
    """16 random digits, no separators (the panel shows them in groups of four)."""
    return f"{secrets.randbelow(10 ** PASSWORD_DIGITS):0{PASSWORD_DIGITS}d}"


def build_p12(key, cert: x509.Certificate, label: str, password: str) -> bytes:
    """Password-protected PKCS#12: OpenSSL 3's default format (AES-256, SHA-256)."""
    encryption = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(P12_KDF_ROUNDS)
        .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
        .hmac_hash(hashes.SHA256())
        .build(password.encode())
    )
    return pkcs12.serialize_key_and_certificates(
        name=label.encode(), key=key, cert=cert, cas=None, encryption_algorithm=encryption
    )


def zip_p12(p12: bytes, filename: str) -> bytes:
    """A zip holding the .p12: iOS saves a zip to Files instead of opening it as a profile."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        info = zipfile.ZipInfo(filename, date_time=(2026, 1, 1, 0, 0, 0))
        info.external_attr = 0o600 << 16
        zf.writestr(info, p12)
    return buf.getvalue()


def cert_info(cert: x509.Certificate) -> CertInfo:
    try:
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except IndexError:
        cn = cert.subject.rfc4514_string()
    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        client_auth = ExtendedKeyUsageOID.CLIENT_AUTH in eku
    except x509.ExtensionNotFound:
        client_auth = True  # no EKU means any use, including client auth
    try:
        key_type = key_type_of(cert.public_key())
    except CryptoError:
        key_type = "other"
    return CertInfo(
        subject_cn=str(cn),
        serial_hex=format(cert.serial_number, "x"),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        fingerprint_sha256=cert.fingerprint(hashes.SHA256()).hex(),
        key_type=key_type,
        is_ca=is_ca,
        client_auth=client_auth,
    )


def cert_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def load_cert(data: bytes) -> x509.Certificate:
    """Load one certificate from PEM or DER."""
    try:
        if b"-----BEGIN" in data:
            return x509.load_pem_x509_certificate(data)
        return x509.load_der_x509_certificate(data)
    except ValueError as err:
        raise CryptoError("That file isn't a certificate (.crt / .pem)") from err


def load_private_key_pem(data: bytes, passphrase: str):
    """Load an existing CA key (e.g. `openssl genpkey ... -aes-256-cbc`)."""
    try:
        return serialization.load_pem_private_key(
            data, password=passphrase.encode() if passphrase else None
        )
    except TypeError as err:
        raise CryptoError("That key is encrypted; enter its passphrase") from err
    except ValueError as err:
        raise CryptoError("Couldn't read that key: wrong passphrase or not a PEM private key") from err


def key_matches_cert(key, cert: x509.Certificate) -> bool:
    fmt = serialization.PublicFormat.SubjectPublicKeyInfo
    enc = serialization.Encoding.DER
    return key.public_key().public_bytes(enc, fmt) == cert.public_key().public_bytes(enc, fmt)


def verify_issued_by(cert: x509.Certificate, ca_cert: x509.Certificate) -> bool:
    """True if `cert` was signed by `ca_cert`'s key."""
    try:
        cert.verify_directly_issued_by(ca_cert)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True
