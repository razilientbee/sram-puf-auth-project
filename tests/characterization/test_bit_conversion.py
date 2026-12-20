
import numpy as np
import pytest

from puf_characterization.scripts.common.bit_conversion import (
    BitConversionError,
    convert_capture_to_bits,
    convert_captures_to_bits,
)


def test_single_capture_has_expected_shape_and_dtype():
    result = convert_capture_to_bits(bytes(256))

    assert result.shape == (2048,)
    assert result.dtype == np.uint8
    assert np.all(result == 0)


def test_msb_first_bit_order():
    capture = bytes([0x80, 0x01, 0xA5])

    result = convert_capture_to_bits(
        capture,
        expected_byte_count=3,
    )

    expected = np.array(
        [
            1, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 1,
            1, 0, 1, 0, 0, 1, 0, 1,
        ],
        dtype=np.uint8,
    )

    np.testing.assert_array_equal(result, expected)


def test_single_capture_preserves_all_bits():
    capture = bytes(range(256))

    result = convert_capture_to_bits(capture)

    expected = np.unpackbits(
        np.frombuffer(capture, dtype=np.uint8),
        bitorder="big",
    )

    np.testing.assert_array_equal(result, expected)


def test_multiple_captures_have_expected_shape():
    captures = [
        bytes(256),
        bytes([0xFF] * 256),
        bytes(range(256)),
    ]

    result = convert_captures_to_bits(captures)

    assert result.shape == (3, 2048)
    assert result.dtype == np.uint8


def test_multiple_captures_preserve_capture_order():
    captures = [
        bytes([0x00] * 256),
        bytes([0xFF] * 256),
    ]

    result = convert_captures_to_bits(captures)

    assert np.all(result[0] == 0)
    assert np.all(result[1] == 1)


def test_multiple_capture_conversion_matches_single_conversion():
    captures = [
        bytes(range(256)),
        bytes(reversed(range(256))),
    ]

    result = convert_captures_to_bits(captures)

    for index, capture in enumerate(captures):
        expected = convert_capture_to_bits(capture)
        np.testing.assert_array_equal(result[index], expected)


@pytest.mark.parametrize(
    "capture",
    [
        bytearray(256),
        "capture",
        [0] * 256,
        None,
    ],
)
def test_single_capture_rejects_invalid_input(capture):
    with pytest.raises(BitConversionError):
        convert_capture_to_bits(capture)


@pytest.mark.parametrize(
    "expected_byte_count",
    [0, -1, 1.5, True, "256", None],
)
def test_single_capture_rejects_invalid_byte_count(expected_byte_count):
    with pytest.raises(BitConversionError):
        convert_capture_to_bits(
            bytes(256),
            expected_byte_count=expected_byte_count,
        )


def test_single_capture_rejects_incorrect_length():
    with pytest.raises(BitConversionError):
        convert_capture_to_bits(bytes(255))


def test_multiple_capture_conversion_rejects_empty_collection():
    with pytest.raises(BitConversionError):
        convert_captures_to_bits([])


@pytest.mark.parametrize(
    "captures",
    [
        b"\x00" * 256,
        bytearray(256),
        "capture",
        None,
    ],
)
def test_multiple_capture_conversion_rejects_invalid_collection(captures):
    with pytest.raises(BitConversionError):
        convert_captures_to_bits(captures)


def test_multiple_capture_conversion_rejects_inconsistent_lengths():
    captures = [
        bytes(256),
        bytes(255),
    ]

    with pytest.raises(BitConversionError):
        convert_captures_to_bits(captures)


def test_custom_capture_byte_count():
    captures = [
        bytes([0xA5] * 16),
        bytes([0x5A] * 16),
    ]

    result = convert_captures_to_bits(
        captures,
        expected_byte_count=16,
    )

    assert result.shape == (2, 128)
    assert np.all(result[0, 0::8] == 1)
    assert np.all(result[1, 0::8] == 0)
