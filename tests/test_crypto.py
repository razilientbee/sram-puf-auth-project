
import hashlib
import hmac

import pytest

from puf_auth.crypto.primitives import (
    InvalidTagError,
    ascon_decrypt,
    ascon_encrypt,
    hmac_sha256,
    sha256,
)


def test_sha256():
    assert sha256(b"abc") == hashlib.sha256(b"abc").digest()


def test_hmac_sha256():
    key = b"test-key"
    data = b"test-message"

    assert hmac_sha256(key, data) == hmac.new(
        key, data, hashlib.sha256
    ).digest()


def test_ascon_round_trip():
    key = bytes(range(16))
    nonce = bytes(range(16, 32))
    plaintext = b"V1.6 authentication test"
    associated_data = b"\x04"

    ciphertext, tag = ascon_encrypt(
        key, nonce, plaintext, associated_data
    )

    assert len(tag) == 16
    assert ascon_decrypt(
        key, nonce, ciphertext, tag, associated_data
    ) == plaintext


def test_ascon_known_answer_vector():
    key = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
    nonce = bytes.fromhex("101112131415161718191A1B1C1D1E1F")
    expected = bytes.fromhex("4F9C278211BEC9316BF68F46EE8B2EC6")

    ciphertext, tag = ascon_encrypt(key, nonce, b"", b"")

    assert ciphertext + tag == expected


def test_ascon_rejects_modified_tag():
    key = bytes(range(16))
    nonce = bytes(range(16, 32))

    ciphertext, tag = ascon_encrypt(
        key, nonce, b"message", b"\x04"
    )

    modified_tag = bytes([tag[0] ^ 1]) + tag[1:]

    with pytest.raises(InvalidTagError):
        ascon_decrypt(
            key, nonce, ciphertext, modified_tag, b"\x04"
        )


def test_ascon_rejects_wrong_associated_data():
    key = bytes(range(16))
    nonce = bytes(range(16, 32))

    ciphertext, tag = ascon_encrypt(
        key, nonce, b"message", b"\x04"
    )

    with pytest.raises(InvalidTagError):
        ascon_decrypt(
            key, nonce, ciphertext, tag, b"\x05"
        )


def test_ascon_rejects_invalid_key_length():
    with pytest.raises(ValueError):
        ascon_encrypt(b"short", bytes(16), b"", b"")


def test_ascon_rejects_invalid_nonce_length():
    with pytest.raises(ValueError):
        ascon_encrypt(bytes(16), b"short", b"", b"")
