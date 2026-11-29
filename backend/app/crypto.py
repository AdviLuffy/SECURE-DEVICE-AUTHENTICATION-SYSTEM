"""Cryptographic operations for Secure Device Authentication System.

Uses Ed25519 asymmetric cryptography and SHA-256 for deterministic,
side-channel resistant digital signatures and firmware integrity measurements.
"""

import json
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


def canonicalize_evidence(
    device_id: str,
    nonce: str,
    firmware_measurement: str,
    protocol_version: str,
    timestamp: int | float
) -> bytes:
    """
    Produce canonical serialization of authentication evidence fields.
    Both device and server verify this exact byte sequence.
    """
    evidence_dict = {
        "device_id": str(device_id),
        "firmware_measurement": str(firmware_measurement).lower(),
        "nonce": str(nonce),
        "protocol_version": str(protocol_version),
        "timestamp": int(timestamp)
    }
    # Deterministic JSON: sorted keys, compact separators (no whitespace), UTF-8
    canonical_json = json.dumps(evidence_dict, sort_keys=True, separators=(",", ":"))
    return canonical_json.encode("utf-8")


def sign_evidence(
    private_key: ed25519.Ed25519PrivateKey,
    device_id: str,
    nonce: str,
    firmware_measurement: str,
    protocol_version: str,
    timestamp: int | float
) -> str:
    """Sign canonical evidence with private key and return hex signature."""
    canonical_bytes = canonicalize_evidence(
        device_id=device_id,
        nonce=nonce,
        firmware_measurement=firmware_measurement,
        protocol_version=protocol_version,
        timestamp=timestamp
    )
    signature_bytes = private_key.sign(canonical_bytes)
    return signature_bytes.hex()


def verify_signature(
    public_key_hex: str,
    device_id: str,
    nonce: str,
    firmware_measurement: str,
    protocol_version: str,
    timestamp: int | float,
    signature_hex: str
) -> bool:
    """
    Verify Ed25519 signature over canonical evidence bytes using registered public key.
    Returns True if valid, False if signature is invalid or malformed.
    """
    try:
        public_key = public_key_from_hex(public_key_hex)
        sig_bytes = bytes.fromhex(signature_hex.strip())
        canonical_bytes = canonicalize_evidence(
            device_id=device_id,
            nonce=nonce,
            firmware_measurement=firmware_measurement,
            protocol_version=protocol_version,
            timestamp=timestamp
        )
        public_key.verify(sig_bytes, canonical_bytes)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def generate_secure_nonce(length_bytes: int = 32) -> str:
    """Generate a cryptographically random single-use nonce."""
    return secrets.token_hex(length_bytes)


def calculate_sha256(data: bytes | str) -> str:
    """Compute standard SHA-256 hex digest for firmware measurements."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()
