"""Cryptographic operations for Secure Device Authentication System.

Uses Ed25519 signatures over the canonical AUTH_V2 evidence message and SHA-384
firmware measurements (SHA-256 is still used for hashing session tokens at rest).
"""

import re
import secrets
import hashlib
from typing import Any, Tuple
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.exceptions import InvalidSignature


def generate_key_pair() -> Tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey]:
    """Generate a new Ed25519 private/public keypair on the device."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def public_key_to_hex(public_key: ed25519.Ed25519PublicKey) -> str:
    """Export raw 32-byte public key as hex string."""
    from cryptography.hazmat.primitives import serialization
    raw_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    return raw_bytes.hex()


def public_key_from_hex(public_key_hex: str) -> ed25519.Ed25519PublicKey:
    """Load an Ed25519 public key from a 32-byte (64 hex characters) hex string."""
    try:
        raw_bytes = bytes.fromhex(public_key_hex.strip())
        if len(raw_bytes) != 32:
            raise ValueError(f"Invalid public key length: expected 32 bytes, got {len(raw_bytes)}")
        return ed25519.Ed25519PublicKey.from_public_bytes(raw_bytes)
    except Exception as e:
        raise ValueError(f"Failed to parse public key hex: {str(e)}") from e


def private_key_to_hex(private_key: ed25519.Ed25519PrivateKey) -> str:
    """Export raw 32-byte private key as hex string (simulator only)."""
    from cryptography.hazmat.primitives import serialization
    raw_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )
    return raw_bytes.hex()


def private_key_from_hex(private_key_hex: str) -> ed25519.Ed25519PrivateKey:
    """Load an Ed25519 private key from a 32-byte (64 hex characters) hex string."""
    try:
        raw_bytes = bytes.fromhex(private_key_hex.strip())
        if len(raw_bytes) != 32:
            raise ValueError(f"Invalid private key length: expected 32 bytes, got {len(raw_bytes)}")
        return ed25519.Ed25519PrivateKey.from_private_bytes(raw_bytes)
    except Exception as e:
        raise ValueError(f"Failed to parse private key hex: {str(e)}") from e


# --- Authentication protocol v2 (see docs/PROTOCOL.md) -----------------------
PROTOCOL_VERSION = "AUTH_V2"
MEASUREMENT_ALG = "SHA-384"

_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,64}$")
_NONCE_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")
_SIGNATURE_RE = re.compile(r"^[0-9a-f]{128}$")

# Exact byte layout of the signed message. Keys are in sorted (ASCII) order, there is
# no whitespace, all strings are plain ASCII (no escaping can ever be needed), and the
# timestamp is a bare decimal integer. A C device reproduces it with:
#   snprintf(buf, sizeof buf, "{\"device_id\":\"%s\",\"firmware_measurement\":\"%s\","
#            "\"measurement_alg\":\"SHA-384\",\"nonce\":\"%s\","
#            "\"protocol_version\":\"AUTH_V2\",\"timestamp\":%lld}", ...);
_AUTH_V2_TEMPLATE = (
    '{{"device_id":"{device_id}","firmware_measurement":"{firmware_measurement}",'
    '"measurement_alg":"{measurement_alg}","nonce":"{nonce}",'
    '"protocol_version":"{protocol_version}","timestamp":{timestamp}}}'
)


def canonicalize_evidence(
    device_id: str,
    nonce: str,
    firmware_measurement: str,
    protocol_version: str,
    timestamp: int,
    measurement_alg: str = MEASUREMENT_ALG,
) -> bytes:
    """
    Produce the exact AUTH_V2 bytes that the device signs and the server verifies.

    Raises ValueError for anything a conforming device could not have produced
    (wrong version/algorithm, non-lowercase or wrong-length hex, non-integer
    timestamp, characters outside the device-id alphabet). Nothing is normalised:
    the bytes are built from the values exactly as given.
    """
    if protocol_version != PROTOCOL_VERSION:
        raise ValueError(f"Unsupported protocol_version (expected {PROTOCOL_VERSION})")
    if measurement_alg != MEASUREMENT_ALG:
        raise ValueError(f"Unsupported measurement_alg (expected {MEASUREMENT_ALG})")
    if not isinstance(device_id, str) or not _DEVICE_ID_RE.fullmatch(device_id):
        raise ValueError("device_id must be 3-64 chars of [A-Za-z0-9_-]")
    if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
        raise ValueError("nonce must be 64 lowercase hex chars")
    if not isinstance(firmware_measurement, str) or not _SHA384_HEX_RE.fullmatch(firmware_measurement):
        raise ValueError("firmware_measurement must be 96 lowercase hex chars (SHA-384)")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int):
        raise ValueError("timestamp must be an integer")
    message = _AUTH_V2_TEMPLATE.format(
        device_id=device_id,
        firmware_measurement=firmware_measurement,
        measurement_alg=measurement_alg,
        nonce=nonce,
        protocol_version=protocol_version,
        timestamp=timestamp,
    )
    return message.encode("ascii")


def sign_evidence(
    private_key: ed25519.Ed25519PrivateKey,
    device_id: str,
    nonce: str,
    firmware_measurement: str,
    protocol_version: str,
    timestamp: int,
    measurement_alg: str = MEASUREMENT_ALG,
) -> str:
    """Sign canonical AUTH_V2 evidence with the private key; returns lowercase hex."""
    canonical_bytes = canonicalize_evidence(
        device_id=device_id,
        nonce=nonce,
        firmware_measurement=firmware_measurement,
        protocol_version=protocol_version,
        timestamp=timestamp,
        measurement_alg=measurement_alg,
    )
    signature_bytes = private_key.sign(canonical_bytes)
    return signature_bytes.hex()


def verify_signature(
    public_key_hex: str,
    device_id: str,
    nonce: str,
    firmware_measurement: str,
    protocol_version: str,
    timestamp: int,
    signature_hex: str,
    measurement_alg: str = MEASUREMENT_ALG,
) -> bool:
    """
    Verify an Ed25519 signature over the canonical AUTH_V2 bytes using the registered key.
    Returns True if valid, False if the signature is invalid or any input is malformed.
    """
    try:
        if not isinstance(signature_hex, str) or not _SIGNATURE_RE.fullmatch(signature_hex):
            return False
        public_key = public_key_from_hex(public_key_hex)
        sig_bytes = bytes.fromhex(signature_hex)
        canonical_bytes = canonicalize_evidence(
            device_id=device_id,
            nonce=nonce,
            firmware_measurement=firmware_measurement,
            protocol_version=protocol_version,
            timestamp=timestamp,
            measurement_alg=measurement_alg,
        )
        public_key.verify(sig_bytes, canonical_bytes)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def generate_secure_nonce(length_bytes: int = 32) -> str:
    """Generate a cryptographically random single-use nonce."""
    return secrets.token_hex(length_bytes)


def calculate_sha384(data: bytes | str) -> str:
    """SHA-384 hex digest (lowercase) used for AUTH_V2 firmware measurements."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha384(data).hexdigest()


def calculate_sha256(data: bytes | str) -> str:
    """Compute standard SHA-256 hex digest for firmware measurements."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()
