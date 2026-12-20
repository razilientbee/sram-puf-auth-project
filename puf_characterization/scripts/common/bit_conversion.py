
"""Convert raw SRAM byte captures into consistently ordered bit arrays."""

from collections.abc import Sequence

import numpy as np


DEFAULT_BYTE_COUNT = 256
BITS_PER_BYTE = 8


class BitConversionError(ValueError):
    """Raised when capture data cannot be converted into bits."""


def convert_capture_to_bits(
    capture: bytes,
    expected_byte_count: int = DEFAULT_BYTE_COUNT,
) -> np.ndarray:
    """
    Convert one byte capture into an MSB-first NumPy bit array.

    Returns:
        A one-dimensional uint8 array containing 0 and 1 values.
    """
    if not isinstance(capture, bytes):
        raise BitConversionError("capture must be bytes")

    if (
        isinstance(expected_byte_count, bool)
        or not isinstance(expected_byte_count, int)
        or expected_byte_count <= 0
    ):
        raise BitConversionError(
            "expected_byte_count must be a positive integer"
        )

    if len(capture) != expected_byte_count:
        raise BitConversionError(
            f"expected {expected_byte_count} bytes, got {len(capture)}"
        )

    byte_array = np.frombuffer(capture, dtype=np.uint8)

    return np.unpackbits(byte_array, bitorder="big")


def convert_captures_to_bits(
    captures: Sequence[bytes],
    expected_byte_count: int = DEFAULT_BYTE_COUNT,
) -> np.ndarray:
    """
    Convert multiple captures into a two-dimensional MSB-first bit array.

    Rows represent individual captures.
    Columns represent bit positions in byte and MSB-first order.

    Returns:
        A uint8 array with shape:
        (number_of_captures, expected_byte_count * 8)
    """
    if isinstance(captures, (bytes, bytearray, str)):
        raise BitConversionError(
            "captures must be a sequence of individual byte captures"
        )

    if not isinstance(captures, Sequence):
        raise BitConversionError("captures must be a sequence")

    if len(captures) == 0:
        raise BitConversionError("at least one capture is required")

    converted = [
        convert_capture_to_bits(
            capture,
            expected_byte_count=expected_byte_count,
        )
        for capture in captures
    ]

    return np.stack(converted, axis=0)
