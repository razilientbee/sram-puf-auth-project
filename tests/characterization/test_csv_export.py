
import csv

import numpy as np
import pytest

from puf_characterization.scripts.common.csv_export import (
    CSVExportError,
    export_bit_stability,
    export_byte_stability,
    export_pairwise_hamming_distances,
    export_spatial_distribution,
)


def read_csv(path):
    with path.open("r", newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def sample_bit_stability():
    return {
        "observation_count": 3,
        "bit_count": 4,
        "zero_counts": np.array([3, 2, 1, 0]),
        "one_counts": np.array([0, 1, 2, 3]),
        "majority_values": np.array([0, 0, 1, 1]),
        "majority_stability": np.array([1.0, 2 / 3, 2 / 3, 1.0]),
        "strict_stability": np.array([1, 0, 0, 1]),
    }


def sample_byte_stability():
    return {
        "observation_count": 3,
        "byte_count": 2,
        "unique_value_counts": np.array([1, 3]),
        "strict_stability": np.array([1, 0]),
    }


def sample_hamming_results():
    matrix = np.array(
        [
            [0, 2, 4],
            [2, 0, 2],
            [4, 2, 0],
        ],
        dtype=np.int64,
    )

    normalized = matrix / 4

    return {
        "distance_matrix": matrix,
        "normalized_distance_matrix": normalized,
        "summary": {
            "pair_count": 3,
            "bit_count": 4,
            "minimum": 2,
            "maximum": 4,
            "mean": 8 / 3,
            "standard_deviation": float(np.std([2, 4, 2])),
            "normalized_mean": 2 / 3,
        },
    }


def sample_spatial_results():
    return {
        "block_size_bytes": 2,
        "block_count": 2,
        "total_byte_count": 4,
        "total_bit_count": 32,
        "blocks": [
            {
                "block_index": 0,
                "byte_start": 0,
                "byte_end_exclusive": 2,
                "bit_start": 0,
                "bit_end_exclusive": 16,
                "byte_count": 2,
                "bit_count": 16,
                "stable_bit_count": 12,
                "variable_bit_count": 4,
                "mean_majority_stability": 0.9,
                "stable_byte_count": 1,
                "variable_byte_count": 1,
            },
            {
                "block_index": 1,
                "byte_start": 2,
                "byte_end_exclusive": 4,
                "bit_start": 16,
                "bit_end_exclusive": 32,
                "byte_count": 2,
                "bit_count": 16,
                "stable_bit_count": 8,
                "variable_bit_count": 8,
                "mean_majority_stability": 0.75,
                "stable_byte_count": 0,
                "variable_byte_count": 2,
            },
        ],
    }


def test_export_bit_stability(tmp_path):
    path = export_bit_stability(
        sample_bit_stability(),
        tmp_path,
        "board_01",
    )

    rows = read_csv(path)

    assert path.name == "bit_stability.csv"
    assert len(rows) == 4
    assert rows[0]["board_id"] == "board_01"
    assert rows[0]["observation_count"] == "3"
    assert rows[0]["bit_index"] == "0"
    assert rows[0]["majority_value"] == "0"
    assert rows[0]["strict_stability"] == "1"


def test_export_byte_stability(tmp_path):
    path = export_byte_stability(
        sample_byte_stability(),
        tmp_path,
        "board_01",
    )

    rows = read_csv(path)

    assert path.name == "byte_stability.csv"
    assert len(rows) == 2
    assert rows[0]["byte_offset"] == "0"
    assert rows[0]["unique_value_count"] == "1"
    assert rows[1]["strict_stability"] == "0"


def test_export_pairwise_hamming_distances(tmp_path):
    pair_path, summary_path = export_pairwise_hamming_distances(
        sample_hamming_results(),
        tmp_path,
        "board_01",
    )

    pair_rows = read_csv(pair_path)
    summary_rows = read_csv(summary_path)

    assert pair_path.name == "pairwise_hamming_distances.csv"
    assert summary_path.name == "hamming_summary.csv"
    assert len(pair_rows) == 3
    assert len(summary_rows) == 1

    assert pair_rows[0]["capture_index_1"] == "0"
    assert pair_rows[0]["capture_index_2"] == "1"
    assert pair_rows[0]["hamming_distance"] == "2"

    assert summary_rows[0]["pair_count"] == "3"
    assert float(summary_rows[0]["mean"]) == pytest.approx(8 / 3)


def test_export_spatial_distribution(tmp_path):
    path = export_spatial_distribution(
        sample_spatial_results(),
        tmp_path,
        "board_01",
        observation_count=3,
    )

    rows = read_csv(path)

    assert path.name == "spatial_distribution.csv"
    assert len(rows) == 2
    assert rows[0]["block_index"] == "0"
    assert rows[0]["stable_bit_count"] == "12"
    assert rows[1]["variable_byte_count"] == "2"


def test_export_creates_missing_output_directory(tmp_path):
    output_directory = tmp_path / "nested" / "board_01"

    path = export_bit_stability(
        sample_bit_stability(),
        output_directory,
        "board_01",
    )

    assert path.is_file()
    assert output_directory.is_dir()


def test_export_trims_board_id(tmp_path):
    path = export_bit_stability(
        sample_bit_stability(),
        tmp_path,
        " board_01 ",
    )

    rows = read_csv(path)

    assert rows[0]["board_id"] == "board_01"


@pytest.mark.parametrize(
    "board_id",
    ["", "   ", None, 123],
)
def test_export_rejects_invalid_board_id(tmp_path, board_id):
    with pytest.raises(CSVExportError):
        export_bit_stability(
            sample_bit_stability(),
            tmp_path,
            board_id,
        )


def test_export_bit_stability_rejects_missing_fields(tmp_path):
    with pytest.raises(CSVExportError):
        export_bit_stability(
            {"observation_count": 3},
            tmp_path,
            "board_01",
        )


def test_export_bit_stability_rejects_inconsistent_lengths(tmp_path):
    data = sample_bit_stability()
    data["zero_counts"] = np.array([3, 2])

    with pytest.raises(CSVExportError):
        export_bit_stability(data, tmp_path, "board_01")


def test_export_byte_stability_rejects_inconsistent_lengths(tmp_path):
    data = sample_byte_stability()
    data["unique_value_counts"] = np.array([1])

    with pytest.raises(CSVExportError):
        export_byte_stability(data, tmp_path, "board_01")


def test_export_hamming_rejects_missing_summary_fields(tmp_path):
    data = sample_hamming_results()
    data["summary"] = {"pair_count": 3}

    with pytest.raises(CSVExportError):
        export_pairwise_hamming_distances(
            data,
            tmp_path,
            "board_01",
        )


def test_export_hamming_rejects_non_array_matrix(tmp_path):
    data = sample_hamming_results()
    data["distance_matrix"] = [[0, 1], [1, 0]]

    with pytest.raises(CSVExportError):
        export_pairwise_hamming_distances(
            data,
            tmp_path,
            "board_01",
        )


def test_export_hamming_rejects_inconsistent_matrix_shapes(tmp_path):
    data = sample_hamming_results()
    data["normalized_distance_matrix"] = np.zeros((2, 2))

    with pytest.raises(CSVExportError):
        export_pairwise_hamming_distances(
            data,
            tmp_path,
            "board_01",
        )


def test_export_spatial_rejects_missing_blocks(tmp_path):
    with pytest.raises(CSVExportError):
        export_spatial_distribution(
            {},
            tmp_path,
            "board_01",
            observation_count=3,
        )


def test_export_spatial_rejects_invalid_block(tmp_path):
    data = sample_spatial_results()
    data["blocks"][0] = {"block_index": 0}

    with pytest.raises(CSVExportError):
        export_spatial_distribution(
            data,
            tmp_path,
            "board_01",
            observation_count=3,
        )


@pytest.mark.parametrize(
    "observation_count",
    [0, -1, 1.5, True, None],
)
def test_export_spatial_rejects_invalid_observation_count(
    tmp_path,
    observation_count,
):
    with pytest.raises(CSVExportError):
        export_spatial_distribution(
            sample_spatial_results(),
            tmp_path,
            "board_01",
            observation_count,
        )
