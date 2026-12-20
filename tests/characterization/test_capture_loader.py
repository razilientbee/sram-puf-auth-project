
"""Tests for the ESP32 RTC SLOW SRAM capture loader."""

from pathlib import Path

import pytest

from puf_characterization.scripts.common.capture_loader import (
    CaptureFormatError,
    load_capture,
)


START_MARKER = "RTC_SLOW_CAPTURE_START"
END_MARKER = "RTC_SLOW_CAPTURE_END"


def make_capture(
    values: bytes = bytes(range(256)),
    offsets: list[int] | None = None,
) -> str:
    """Build a marked capture file for testing."""
    if offsets is None:
        offsets = list(range(len(values)))

    lines = [START_MARKER]

    for offset in offsets:
        lines.append(f"{offset:04X}: {values[offset]:02X}")

    lines.append(END_MARKER)
    return "\n".join(lines) + "\n"


def write_capture(tmp_path: Path, content: str) -> Path:
    """Write a temporary capture file."""
    path = tmp_path / "capture.txt"
    path.write_text(content, encoding="ascii")
    return path


def test_load_valid_256_byte_capture(tmp_path):
    path = write_capture(tmp_path, make_capture())

    result = load_capture(path)

    assert isinstance(result, bytes)
    assert len(result) == 256
    assert result == bytes(range(256))


def test_load_capture_with_out_of_order_offsets(tmp_path):
    values = bytes(range(256))
    offsets = list(reversed(range(256)))
    path = write_capture(tmp_path, make_capture(values, offsets))

    result = load_capture(path)

    assert result == values


def test_rejects_missing_start_marker(tmp_path):
    content = make_capture().replace(START_MARKER + "\n", "")
    path = write_capture(tmp_path, content)

    with pytest.raises(CaptureFormatError, match="start marker"):
        load_capture(path)


def test_rejects_missing_end_marker(tmp_path):
    content = make_capture().replace("\n" + END_MARKER, "")
    path = write_capture(tmp_path, content)

    with pytest.raises(CaptureFormatError, match="end marker"):
        load_capture(path)


def test_rejects_duplicate_start_markers(tmp_path):
    content = START_MARKER + "\n" + make_capture()
    path = write_capture(tmp_path, content)

    with pytest.raises(CaptureFormatError, match="start marker"):
        load_capture(path)


def test_rejects_duplicate_end_markers(tmp_path):
    content = make_capture() + END_MARKER + "\n"
    path = write_capture(tmp_path, content)

    with pytest.raises(CaptureFormatError, match="end marker"):
        load_capture(path)


def test_rejects_reversed_markers(tmp_path):
    content = END_MARKER + "\n" + make_capture().replace(
        END_MARKER + "\n", ""
    )
    path = write_capture(tmp_path, content)

    with pytest.raises(CaptureFormatError, match="end marker"):
        load_capture(path)


def test_rejects_malformed_capture_record(tmp_path):
    content = make_capture().replace("0000: 00", "0000 = 00")
    path = write_capture(tmp_path, content)

    with pytest.raises(CaptureFormatError, match="malformed"):
        load_capture(path)


def test_rejects_duplicate_byte_offset(tmp_path):
    content = make_capture().replace(
        "0001: 01",
        "0001: 01\n0001: FF",
    )
    path = write_capture(tmp_path, content)

    with pytest.raises(CaptureFormatError, match="duplicate offset"):
        load_capture(path)


def test_rejects_missing_byte_offset(tmp_path):
    content = make_capture().replace("0001: 01\n", "")
    path = write_capture(tmp_path, content)

    with pytest.raises(CaptureFormatError, match="missing"):
        load_capture(path)


def test_rejects_out_of_range_offset(tmp_path):
    content = make_capture().replace(
        "00FF: FF",
        "0100: FF",
    )
    path = write_capture(tmp_path, content)

    with pytest.raises(CaptureFormatError, match="outside"):
        load_capture(path)


def test_rejects_non_ascii_capture(tmp_path):
    path = tmp_path / "capture.txt"
    path.write_bytes(b"\xff")

    with pytest.raises(CaptureFormatError, match="ASCII"):
        load_capture(path)


def test_rejects_missing_file(tmp_path):
    path = tmp_path / "missing.txt"

    with pytest.raises(FileNotFoundError):
        load_capture(path)


@pytest.mark.parametrize("byte_count", [0, -1, 1.5, True, "256", None])
def test_rejects_invalid_expected_byte_count(tmp_path, byte_count):
    path = write_capture(tmp_path, make_capture())

    with pytest.raises(ValueError, match="positive integer"):
        load_capture(path, expected_byte_count=byte_count)


def test_supports_custom_expected_byte_count(tmp_path):
    values = bytes(range(16))
    path = write_capture(
        tmp_path,
        make_capture(values),
    )

    result = load_capture(path, expected_byte_count=16)

    assert result == values
    assert len(result) == 16
