"""Detect exact duplicate raw ESP32 RTC SLOW SRAM capture files."""

from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from typing import Sequence


def analyze_duplicate_files(
    file_paths: Sequence[str | Path],
) -> dict:
    """
    Detect byte-for-byte identical raw capture files.

    The complete file contents are compared, including:
    - Application log messages
    - Capture start and end markers
    - All SRAM byte records
    - Other text and metadata

    Identical SRAM payloads in otherwise different raw files are not
    classified as exact duplicate files.

    No files are modified, removed, or excluded.
    """

    if not file_paths:
        raise ValueError("At least one capture file is required.")

    file_groups = defaultdict(list)
    total_bytes = 0

    for file_path in file_paths:
        path = Path(file_path)

        if not path.is_file():
            raise FileNotFoundError(
                f"Capture file not found: {path}"
            )

        try:
            raw_content = path.read_bytes()
        except OSError as exc:
            raise OSError(
                f"Unable to read capture file: {path}"
            ) from exc

        file_groups[raw_content].append(path.name)
        total_bytes += len(raw_content)

    duplicate_groups = []

    for raw_content, filenames in file_groups.items():
        if len(filenames) > 1:
            duplicate_groups.append({
                "sha256": sha256(raw_content).hexdigest(),
                "file_size_bytes": len(raw_content),
                "file_count": len(filenames),
                "filenames": sorted(filenames),
            })

    duplicate_groups.sort(
        key=lambda group: group["filenames"][0]
    )

    total_files = len(file_paths)
    unique_files = len(file_groups)

    excess_duplicate_files = sum(
        group["file_count"] - 1
        for group in duplicate_groups
    )

    return {
        "total_file_count": total_files,
        "unique_file_count": unique_files,
        "duplicate_group_count": len(duplicate_groups),
        "excess_duplicate_file_count": excess_duplicate_files,
        "total_raw_bytes_read": total_bytes,
        "duplicate_groups": duplicate_groups,
    }
