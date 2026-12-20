
import random

import pytest

from puf_auth.reconciliation.bch import (
    compute_syndrome,
    decode_syndrome,
    generator_polynomial,
    reconcile_response,
)


def flip_bits(response: bytes, positions: list[int]) -> bytes:
    """Return a copy of response with the selected MSB-first bits flipped."""

    result = bytearray(response)

    for position in positions:
        byte_index = position // 8
        bit_position = 7 - (position % 8)
        result[byte_index] ^= 1 << bit_position

    return bytes(result)


def make_reference_response() -> bytes:
    """Create a deterministic 256-bit reference response."""

    return bytes(range(32))


def test_generator_polynomial():
    assert generator_polynomial() == 0x16CE707E26B6F9977


@pytest.mark.parametrize(
    "error_positions",
    [
        [0],
        [0, 254],
        [255],
        [0, 17, 48, 79, 110, 141, 202, 255],
        [],
    ],
    ids=[
        "single_bit",
        "boundary_bits",
        "extension_bit",
        "eight_errors",
        "zero_errors",
    ],
)
def test_deterministic_reconciliation(error_positions):
    reference = make_reference_response()
    device_response = flip_bits(reference, error_positions)

    device_syndrome = compute_syndrome(device_response)
    corrected = reconcile_response(reference, device_syndrome)

    assert corrected == device_response


def test_decode_syndrome_returns_error_positions():
    reference = make_reference_response()
    error_positions = [0, 31, 127, 254, 255]

    device_response = flip_bits(reference, error_positions)
    reference_syndrome = compute_syndrome(reference)
    device_syndrome = compute_syndrome(device_response)

    difference_syndrome = bytes(
        a ^ b
        for a, b in zip(reference_syndrome, device_syndrome)
    )

    decoded_positions = decode_syndrome(difference_syndrome)

    assert decoded_positions == error_positions


def test_randomized_reconciliation_up_to_eight_errors():
    rng = random.Random(20261220)
    reference = make_reference_response()

    for error_count in range(1, 9):
        for _ in range(100):
            error_positions = sorted(
                rng.sample(range(256), error_count)
            )

            device_response = flip_bits(reference, error_positions)
            device_syndrome = compute_syndrome(device_response)

            corrected = reconcile_response(
                reference,
                device_syndrome,
            )

            assert corrected == device_response


def test_compute_syndrome_rejects_invalid_response_type():
    with pytest.raises(TypeError):
        compute_syndrome("not bytes")


@pytest.mark.parametrize(
    "response",
    [
        b"",
        bytes(31),
        bytes(33),
    ],
)
def test_compute_syndrome_rejects_invalid_response_length(response):
    with pytest.raises(ValueError):
        compute_syndrome(response)


def test_decode_syndrome_rejects_invalid_type():
    with pytest.raises(TypeError):
        decode_syndrome("not bytes")


@pytest.mark.parametrize(
    "syndrome",
    [
        b"",
        bytes(8),
        bytes(10),
    ],
)
def test_decode_syndrome_rejects_invalid_length(syndrome):
    with pytest.raises(ValueError):
        decode_syndrome(syndrome)


def test_decode_syndrome_rejects_nonzero_reserved_bits():
    malformed_syndrome = bytes(8) + b"\x01"

    with pytest.raises(ValueError, match="Reserved syndrome bits"):
        decode_syndrome(malformed_syndrome)


def test_reconcile_response_rejects_invalid_device_syndrome_type():
    reference = make_reference_response()

    with pytest.raises(TypeError):
        reconcile_response(reference, "not bytes")


def test_reconcile_response_rejects_invalid_device_syndrome_length():
    reference = make_reference_response()

    with pytest.raises(ValueError):
        reconcile_response(reference, bytes(8))
