"""V1.6 challenge generation and configurable binary encoding."""

import secrets
from typing import Sequence

from puf_auth.protocol_common.config import (
    DEFAULT_PROTOCOL_CONFIG,
    ProtocolConfig,
)


def _validate_indices(
    indices: Sequence[int],
    config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG,
) -> None:
    """Validate a complete challenge against the configured PUF domain."""

    if len(indices) != config.challenge_size:
        raise ValueError(
            f"Expected {config.challenge_size} challenge indices; "
            f"received {len(indices)}"
        )

    if any(type(index) is not int for index in indices):
        raise ValueError("Challenge indices must be integers")

    if any(index < 0 or index >= config.n_puf for index in indices):
        raise ValueError(
            f"Challenge indices must be in the range "
            f"0–{config.n_puf - 1}"
        )

    if len(set(indices)) != config.challenge_size:
        raise ValueError("Challenge indices must be unique")


def generate_challenge(
    config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG,
) -> list[int]:
    """Generate unique logical challenge indices securely."""

    return secrets.SystemRandom().sample(
        range(config.n_puf),
        config.challenge_size,
    )


def pack_challenge(
    indices: Sequence[int],
    config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG,
) -> bytes:
    """
    Encode challenge indices using the configured index width.

    Indices are concatenated continuously, MSB-first.
    Zero-padding is added at the end if the bit length is not byte-aligned.
    """

    _validate_indices(indices, config)

    index_bits = config.challenge_index_width

    packed = bytearray()
    accumulator = 0
    bit_count = 0

    for index in indices:
        accumulator = (accumulator << index_bits) | index
        bit_count += index_bits

        while bit_count >= 8:
            bit_count -= 8
            packed.append((accumulator >> bit_count) & 0xFF)
            accumulator &= (1 << bit_count) - 1

    if bit_count:
        packed.append(accumulator << (8 - bit_count))

    if len(packed) != config.packed_challenge_size:
        raise ValueError("Internal challenge encoding size error")

    return bytes(packed)


def unpack_challenge(
    data: bytes,
    config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG,
) -> list[int]:
    """
    Decode a packed challenge.

    Validates encoded length, index range, uniqueness, and zero-padding.
    """

    if not isinstance(data, bytes):
        raise TypeError("Encoded challenge must be bytes")

    if len(data) != config.packed_challenge_size:
        raise ValueError(
            f"Expected {config.packed_challenge_size} encoded bytes; "
            f"received {len(data)}"
        )

    index_bits = config.challenge_index_width
    index_mask = (1 << index_bits) - 1

    indices = []
    accumulator = 0
    bit_count = 0

    for byte in data:
        accumulator = (accumulator << 8) | byte
        bit_count += 8

        while (
            bit_count >= index_bits
            and len(indices) < config.challenge_size
        ):
            bit_count -= index_bits

            index = (accumulator >> bit_count) & index_mask
            indices.append(index)

            accumulator &= (1 << bit_count) - 1

    expected_padding = (
        config.packed_challenge_size * 8
        - config.challenge_size * index_bits
    )

    if len(indices) != config.challenge_size:
        raise ValueError("Invalid challenge encoding")

    if bit_count != expected_padding or accumulator != 0:
        raise ValueError("Invalid challenge padding")

    _validate_indices(indices, config)

    return indices