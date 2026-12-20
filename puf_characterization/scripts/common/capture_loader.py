
"""Load and validate raw ESP32 RTC SLOW SRAM captures."""

from pathlib import Path
import re


START_MARKER = "RTC_SLOW_CAPTURE_START"
END_MARKER = "RTC_SLOW_CAPTURE_END"
DEFAULT_BYTE_COUNT = 256

_DATA_LINE = re.compile(r"^\s*([0-9A-Fa-f]{4})\s*:\s*([0-9A-Fa-f]{2})\s*$")


class CaptureFormatError(ValueError):
    """Raised when a capture file does not match the expected format."""


def load_capture(
    file_path: str | Path,
    expected_byte_count: int = DEFAULT_BYTE_COUNT,
) -> bytes:
    """
    Load one marked UART capture and return its bytes in offset order.

    Expected records have the form:
        AAAA: XX

    where AAAA is the relative byte offset and XX is the byte value.
    """
    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"Capture file not found: {path}")

    if (
        isinstance(expected_byte_count, bool)
        or not isinstance(expected_byte_count, int)
        or expected_byte_count <= 0
    ):
        raise ValueError("expected_byte_count must be a positive integer")

    try:
        lines = path.read_text(encoding="ascii").splitlines()
    except (UnicodeDecodeError, OSError) as exc:
        raise CaptureFormatError(
            f"Unable to read capture as ASCII: {path}"
        ) from exc

    start_positions = [
        i for i, line in enumerate(lines) if line.strip() == START_MARKER
    ]
    end_positions = [
        i for i, line in enumerate(lines) if line.strip() == END_MARKER
    ]

    if len(start_positions) != 1:
        raise CaptureFormatError(
            f"{path}: expected exactly one start marker"
        )

    if len(end_positions) != 1:
        raise CaptureFormatError(
            f"{path}: expected exactly one end marker"
        )

    start = start_positions[0]
    end = end_positions[0]

    if end <= start:
        raise CaptureFormatError(
            f"{path}: end marker must follow start marker"
        )

    captured = {}

    for line_number, line in enumerate(lines[start + 1:end], start + 2):
        if not line.strip():
            continue

        match = _DATA_LINE.fullmatch(line)

        if match is None:
            raise CaptureFormatError(
                f"{path}:{line_number}: malformed capture record"
            )

        offset = int(match.group(1), 16)
        value = int(match.group(2), 16)

        if offset >= expected_byte_count:
            raise CaptureFormatError(
                f"{path}:{line_number}: offset {offset:#06x} "
                f"is outside the expected range"
            )

        if offset in captured:
            raise CaptureFormatError(
                f"{path}:{line_number}: duplicate offset {offset:#06x}"
            )

        captured[offset] = value

    expected_offsets = set(range(expected_byte_count))
    actual_offsets = set(captured)

    missing = sorted(expected_offsets - actual_offsets)

    if missing:
        raise CaptureFormatError(
            f"{path}: missing {len(missing)} byte offsets; "
            f"first missing offsets: {missing[:10]}"
        )

    return bytes(captured[offset] for offset in range(expected_byte_count))
