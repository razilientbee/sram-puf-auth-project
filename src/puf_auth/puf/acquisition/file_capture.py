
"""File-based acquisition of ESP32 RTC SLOW SRAM test captures."""

from pathlib import Path

from puf_characterization.scripts.common.capture_loader import (
    CaptureFormatError,
    load_capture,
)


class FileCaptureAcquisitionError(Exception):
    """Raised when file-based SRAM capture acquisition fails."""


class FileCaptureAcquisition:
    """Acquire one validated raw SRAM capture from a text file."""

    def __init__(self, capture_path: str | Path) -> None:
        self._capture_path = Path(capture_path)

    @property
    def capture_path(self) -> Path:
        """Return the configured capture-file path."""

        return self._capture_path

    def acquire(self) -> bytes:
        """Load and validate one 256-byte raw SRAM capture."""

        try:
            raw_capture = load_capture(
                self._capture_path,
                expected_byte_count=256,
            )
        except (CaptureFormatError, FileNotFoundError, OSError, ValueError) as exc:
            raise FileCaptureAcquisitionError(
                f"Unable to acquire SRAM capture from "
                f"{self._capture_path}: {exc}"
            ) from exc

        if len(raw_capture) != 256:
            raise FileCaptureAcquisitionError(
                "Acquired SRAM capture must contain exactly 256 bytes"
            )

        return raw_capture
