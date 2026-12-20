
"""Cryptographic primitives used by the V1.6 authentication protocol."""

import hashlib
import hmac

from puf_auth.crypto._vendor.ascon import (
    ascon_encrypt as _ascon_encrypt,
    ascon_decrypt as _ascon_decrypt,
)


ASCON_VARIANT = "Ascon-AEAD128"

KEY_SIZE = 16
NONCE_SIZE = 16
TAG_SIZE = 16
SHA256_SIZE = 32


class InvalidTagError(ValueError):
    """Raised when Ascon authentication verification fails."""


def _validate_bytes(name: str, value: bytes) -> None:
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes")


def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest."""

    _validate_bytes("data", data)
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Return the 32-byte HMAC-SHA256 authentication digest."""

    _validate_bytes("key", key)
    _validate_bytes("data", data)

    return hmac.new(key, data, hashlib.sha256).digest()


def ascon_encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    associated_data: bytes,
) -> tuple[bytes, bytes]:
    """
    Encrypt using Ascon-AEAD128.

    Returns:
        A tuple containing (ciphertext, authentication_tag).
    """

    _validate_bytes("key", key)
    _validate_bytes("nonce", nonce)
    _validate_bytes("plaintext", plaintext)
    _validate_bytes("associated_data", associated_data)

    if len(key) != KEY_SIZE:
        raise ValueError("Ascon key must be exactly 16 bytes")

    if len(nonce) != NONCE_SIZE:
        raise ValueError("Ascon nonce must be exactly 16 bytes")

    encrypted_data = _ascon_encrypt(
        key,
        nonce,
        associated_data,
        plaintext,
        variant=ASCON_VARIANT,
    )

    ciphertext = encrypted_data[:-TAG_SIZE]
    authentication_tag = encrypted_data[-TAG_SIZE:]

    return ciphertext, authentication_tag


def ascon_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    authentication_tag: bytes,
    associated_data: bytes,
) -> bytes:
    """
    Authenticate and decrypt using Ascon-AEAD128.

    Raises:
        InvalidTagError: Authentication verification fails.
        TypeError: An input is not bytes.
        ValueError: An input has an invalid length.
    """

    _validate_bytes("key", key)
    _validate_bytes("nonce", nonce)
    _validate_bytes("ciphertext", ciphertext)
    _validate_bytes("authentication_tag", authentication_tag)
    _validate_bytes("associated_data", associated_data)

    if len(key) != KEY_SIZE:
        raise ValueError("Ascon key must be exactly 16 bytes")

    if len(nonce) != NONCE_SIZE:
        raise ValueError("Ascon nonce must be exactly 16 bytes")

    if len(authentication_tag) != TAG_SIZE:
        raise ValueError("Ascon authentication tag must be 16 bytes")

    encrypted_data = ciphertext + authentication_tag

    plaintext = _ascon_decrypt(
        key,
        nonce,
        associated_data,
        encrypted_data,
        variant=ASCON_VARIANT,
    )

    if plaintext is None:
        raise InvalidTagError(
            "Ascon authentication verification failed"
        )

    return plaintext
