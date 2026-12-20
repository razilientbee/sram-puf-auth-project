
"""Export SRAM PUF characterization statistics to CSV files."""

import csv
from pathlib import Path
from typing import Any

import numpy as np


class CSVExportError(ValueError):
    """Raised when characterization results cannot be exported."""


def _validate_board_id(board_id: str) -> str:
    if not isinstance(board_id, str) or not board_id.strip():
        raise CSVExportError("board_id must be a non-empty string")

    return board_id.strip()


def _validate_observation_count(observation_count: int) -> int:
    if (
        isinstance(observation_count, bool)
        or not isinstance(observation_count, int)
        or observation_count <= 0
    ):
        raise CSVExportError(
            "observation_count must be a positive integer"
        )

    return observation_count


def _write_csv(
    output_path: Path,
    fieldnames: list[str],
    rows: list[dict[str, Any]],
) -> None:
    """Write a CSV file with deterministic column ordering."""
    try:
        with output_path.open(
            "w",
            newline="",
            encoding="utf-8",
        ) as csv_file:
            writer = csv.DictWriter(
                csv_file,
                fieldnames=fieldnames,
                extrasaction="raise",
            )
            writer.writeheader()
            writer.writerows(rows)

    except (OSError, csv.Error, TypeError, ValueError) as exc:
        raise CSVExportError(
            f"Unable to write CSV file: {output_path}"
        ) from exc


def export_bit_stability(
    bit_stability: dict,
    output_directory: str | Path,
    board_id: str,
) -> Path:
    """Export per-bit stability statistics."""
    board_id = _validate_board_id(board_id)

    required = {
        "observation_count",
        "bit_count",
        "zero_counts",
        "one_counts",
        "majority_values",
        "majority_stability",
        "strict_stability",
    }

    if not isinstance(bit_stability, dict) or not required.issubset(
        bit_stability
    ):
        raise CSVExportError("Invalid bit-stability results")

    bit_count = bit_stability["bit_count"]

    if (
        isinstance(bit_count, bool)
        or not isinstance(bit_count, int)
        or bit_count <= 0
    ):
        raise CSVExportError("Invalid bit_count")

    arrays = [
        bit_stability[field]
        for field in (
            "zero_counts",
            "one_counts",
            "majority_values",
            "majority_stability",
            "strict_stability",
        )
    ]

    if any(len(array) != bit_count for array in arrays):
        raise CSVExportError(
            "Bit-stability arrays have inconsistent lengths"
        )

    observation_count = _validate_observation_count(
        bit_stability["observation_count"]
    )

    rows = []

    for index in range(bit_count):
        rows.append(
            {
                "board_id": board_id,
                "observation_count": observation_count,
                "bit_index": index,
                "zero_count": int(bit_stability["zero_counts"][index]),
                "one_count": int(bit_stability["one_counts"][index]),
                "majority_value": int(
                    bit_stability["majority_values"][index]
                ),
                "majority_stability": float(
                    bit_stability["majority_stability"][index]
                ),
                "strict_stability": int(
                    bit_stability["strict_stability"][index]
                ),
            }
        )

    output_directory = Path(output_directory)
    output_directory.mkdir(parents=True, exist_ok=True)
    output_path = output_directory / "bit_stability.csv"

    _write_csv(
        output_path,
        [
            "board_id",
            "observation_count",
            "bit_index",
            "zero_count",
            "one_count",
            "majority_value",
            "majority_stability",
            "strict_stability",
        ],
        rows,
    )

    return output_path


def export_byte_stability(
    byte_stability: dict,
    output_directory: str | Path,
    board_id: str,
) -> Path:
    """Export per-byte stability statistics."""
    board_id = _validate_board_id(board_id)

    required = {
        "observation_count",
        "byte_count",
        "unique_value_counts",
        "strict_stability",
    }

    if not isinstance(byte_stability, dict) or not required.issubset(
        byte_stability
    ):
        raise CSVExportError("Invalid byte-stability results")

    byte_count = byte_stability["byte_count"]

    if (
        isinstance(byte_count, bool)
        or not isinstance(byte_count, int)
        or byte_count <= 0
    ):
        raise CSVExportError("Invalid byte_count")

    if (
        len(byte_stability["unique_value_counts"]) != byte_count
        or len(byte_stability["strict_stability"]) != byte_count
    ):
        raise CSVExportError(
            "Byte-stability arrays have inconsistent lengths"
        )

    observation_count = _validate_observation_count(
        byte_stability["observation_count"]
    )

    rows = [
        {
            "board_id": board_id,
            "observation_count": observation_count,
            "byte_offset": index,
            "unique_value_count": int(
                byte_stability["unique_value_counts"][index]
            ),
            "strict_stability": int(
                byte_stability["strict_stability"][index]
            ),
        }
        for index in range(byte_count)
    ]

    output_directory = Path(output_directory)
    output_directory.mkdir(parents=True, exist_ok=True)
    output_path = output_directory / "byte_stability.csv"

    _write_csv(
        output_path,
        [
            "board_id",
            "observation_count",
            "byte_offset",
            "unique_value_count",
            "strict_stability",
        ],
        rows,
    )

    return output_path


def export_pairwise_hamming_distances(
    hamming_results: dict,
    output_directory: str | Path,
    board_id: str,
) -> tuple[Path, Path]:
    """Export unique pairwise Hamming distances and summary statistics."""
    board_id = _validate_board_id(board_id)

    if not isinstance(hamming_results, dict):
        raise CSVExportError("hamming_results must be a dictionary")

    required = {
        "distance_matrix",
        "normalized_distance_matrix",
        "summary",
    }

    if not required.issubset(hamming_results):
        raise CSVExportError("Incomplete Hamming-distance results")

    matrix = hamming_results["distance_matrix"]
    normalized = hamming_results["normalized_distance_matrix"]
    summary = hamming_results["summary"]

    if not isinstance(matrix, np.ndarray):
        raise CSVExportError("Distance matrix must be a NumPy array")

    if not isinstance(normalized, np.ndarray):
        raise CSVExportError(
            "Normalized distance matrix must be a NumPy array"
        )

    if not isinstance(summary, dict):
        raise CSVExportError("Invalid Hamming summary")

    required_summary_fields = {
        "pair_count",
        "bit_count",
        "minimum",
        "maximum",
        "mean",
        "standard_deviation",
        "normalized_mean",
    }

    if not required_summary_fields.issubset(summary):
        raise CSVExportError("Hamming summary is incomplete")

    if (
        matrix.ndim != 2
        or matrix.shape[0] != matrix.shape[1]
        or matrix.shape[0] < 2
    ):
        raise CSVExportError("Invalid Hamming-distance matrix")

    if normalized.shape != matrix.shape:
        raise CSVExportError(
            "Normalized Hamming-distance matrix has incorrect shape"
        )

    observation_count = matrix.shape[0]

    output_directory = Path(output_directory)
    output_directory.mkdir(parents=True, exist_ok=True)

    pair_rows = []

    for first in range(observation_count):
        for second in range(first + 1, observation_count):
            pair_rows.append(
                {
                    "board_id": board_id,
                    "observation_count": observation_count,
                    "capture_index_1": first,
                    "capture_index_2": second,
                    "hamming_distance": int(matrix[first, second]),
                    "normalized_distance": float(
                        normalized[first, second]
                    ),
                }
            )

    pair_path = output_directory / "pairwise_hamming_distances.csv"

    _write_csv(
        pair_path,
        [
            "board_id",
            "observation_count",
            "capture_index_1",
            "capture_index_2",
            "hamming_distance",
            "normalized_distance",
        ],
        pair_rows,
    )

    summary_path = output_directory / "hamming_summary.csv"

    summary_rows = [
        {
            "board_id": board_id,
            "observation_count": observation_count,
            "pair_count": summary["pair_count"],
            "bit_count": summary["bit_count"],
            "minimum": summary["minimum"],
            "maximum": summary["maximum"],
            "mean": summary["mean"],
            "standard_deviation": summary["standard_deviation"],
            "normalized_mean": summary["normalized_mean"],
        }
    ]

    _write_csv(
        summary_path,
        [
            "board_id",
            "observation_count",
            "pair_count",
            "bit_count",
            "minimum",
            "maximum",
            "mean",
            "standard_deviation",
            "normalized_mean",
        ],
        summary_rows,
    )

    return pair_path, summary_path


def export_spatial_distribution(
    spatial_results: dict,
    output_directory: str | Path,
    board_id: str,
    observation_count: int,
) -> Path:
    """Export per-block spatial stability statistics."""
    board_id = _validate_board_id(board_id)
    observation_count = _validate_observation_count(observation_count)

    if not isinstance(spatial_results, dict):
        raise CSVExportError("Invalid spatial-distribution results")

    if "blocks" not in spatial_results:
        raise CSVExportError("Spatial results are missing blocks")

    blocks = spatial_results["blocks"]

    if not isinstance(blocks, list) or not blocks:
        raise CSVExportError("Spatial results must contain blocks")

    required_fields = {
        "block_index",
        "byte_start",
        "byte_end_exclusive",
        "bit_start",
        "bit_end_exclusive",
        "byte_count",
        "bit_count",
        "stable_bit_count",
        "variable_bit_count",
        "mean_majority_stability",
        "stable_byte_count",
        "variable_byte_count",
    }

    rows = []

    for block in blocks:
        if not isinstance(block, dict) or not required_fields.issubset(
            block
        ):
            raise CSVExportError("Invalid spatial block")

        rows.append(
            {
                "board_id": board_id,
                "observation_count": observation_count,
                **{
                    field: block[field]
                    for field in required_fields
                },
            }
        )

    output_directory = Path(output_directory)
    output_directory.mkdir(parents=True, exist_ok=True)
    output_path = output_directory / "spatial_distribution.csv"

    fieldnames = [
        "board_id",
        "observation_count",
        "block_index",
        "byte_start",
        "byte_end_exclusive",
        "bit_start",
        "bit_end_exclusive",
        "byte_count",
        "bit_count",
        "stable_bit_count",
        "variable_bit_count",
        "mean_majority_stability",
        "stable_byte_count",
        "variable_byte_count",
    ]

    _write_csv(output_path, fieldnames, rows)

    return output_path
