
"""Generate presentation-ready Board 1 SRAM PUF characterization figures.

Input:
    puf_characterization/data/raw/board_01/
        rtc_slow_256B_100_001.txt ... rtc_slow_256B_100_100.txt

Output:
    puf_characterization/data/analysis_results/board_01/presentation_figures/

The script reuses the existing capture-loading, bit-conversion,
stability, Hamming-distance, spatial-analysis and CSV-export modules.

It does not modify raw captures, reference vectors or Device mappings.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import numpy as np

# ---------------------------------------------------------------------
# Project setup
# ---------------------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

try:
    import matplotlib.pyplot as plt
except ImportError as exc:
    raise SystemExit(
        "Matplotlib is required. Install it using: "
        "python -m pip install matplotlib"
    ) from exc

from puf_auth.puf.reference.persistence import load_reference_vector

from puf_characterization.scripts.common.bit_conversion import (
    convert_captures_to_bits,
)

from puf_characterization.scripts.common.capture_loader import (
    load_capture,
)

from puf_characterization.scripts.common.stability_analysis import (
    calculate_bit_stability,
    calculate_byte_stability,
)

from puf_characterization.scripts.common.hamming_analysis import (
    calculate_pairwise_hamming_distances,
)

from puf_characterization.scripts.common.spatial_analysis import (
    calculate_spatial_distribution,
)

from puf_characterization.scripts.common.csv_export import (
    export_bit_stability,
    export_byte_stability,
    export_pairwise_hamming_distances,
    export_spatial_distribution,
)


# ---------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------

BOARD_ID = "board_01"

EXPECTED_CAPTURE_COUNT = 100
EXPECTED_BYTE_COUNT = 256
EXPECTED_BIT_COUNT = EXPECTED_BYTE_COUNT * 8

BLOCK_SIZE_BYTES = 16

RAW_DIRECTORY = (
    PROJECT_ROOT
    / "puf_characterization/data/raw"
    / BOARD_ID
)

REFERENCE_VECTOR_PATH = (
    PROJECT_ROOT
    / "puf_characterization/data/reference_vectors"
    / BOARD_ID
    / "reference_vector.json"
)

OUTPUT_DIRECTORY = (
    PROJECT_ROOT
    / "puf_characterization/data/analysis_results"
    / BOARD_ID
    / "presentation_figures"
)

CAPTURE_PATTERN = re.compile(
    r"rtc_slow_256B_100_(\d{3})\.txt$"
)

DPI = 300

# Consistent typography across all figures.
plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 11,
    "axes.titlesize": 13,
    "axes.labelsize": 11,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "legend.fontsize": 10,
    "figure.titlesize": 16,
})


# ---------------------------------------------------------------------
# Figure layout and export
# ---------------------------------------------------------------------

def finalize_figure(fig, filename: str) -> None:
    """Apply consistent margins and export a figure in PNG and PDF."""

    fig.tight_layout(
        rect=(0.04, 0.05, 0.96, 0.92),
        pad=2.0,
        h_pad=2.0,
        w_pad=2.0,
    )

    fig.savefig(
        OUTPUT_DIRECTORY / f"{filename}.png",
        dpi=DPI,
        bbox_inches="tight",
        pad_inches=0.30,
    )

    fig.savefig(
        OUTPUT_DIRECTORY / f"{filename}.pdf",
        bbox_inches="tight",
        pad_inches=0.30,
    )

    plt.close(fig)


def annotate_bars(ax, bars, values, total: int) -> None:
    """Place count and percentage labels above bars."""

    for bar, value in zip(bars, values):
        percentage = value / total * 100

        ax.annotate(
            f"{value:,}\n({percentage:.2f}%)",
            xy=(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height(),
            ),
            xytext=(0, 8),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=11,
            clip_on=False,
        )


# ---------------------------------------------------------------------
# Input loading and validation
# ---------------------------------------------------------------------

def load_board_captures() -> tuple[list[bytes], list[str]]:
    """Load exactly the 100 Board 1 characterization captures."""

    if not RAW_DIRECTORY.is_dir():
        raise FileNotFoundError(
            f"Board 1 raw capture directory not found: {RAW_DIRECTORY}"
        )

    indexed_paths = []

    for path in RAW_DIRECTORY.iterdir():
        match = CAPTURE_PATTERN.fullmatch(path.name)

        if match:
            indexed_paths.append((int(match.group(1)), path))

    indexed_paths.sort(key=lambda item: item[0])

    expected_indices = list(range(1, EXPECTED_CAPTURE_COUNT + 1))
    actual_indices = [index for index, _ in indexed_paths]

    if actual_indices != expected_indices:
        raise ValueError(
            "Expected exactly 100 consecutively numbered Board 1 "
            "characterization captures (001–100).\n"
            f"Found indices: {actual_indices}"
        )

    captures = []
    filenames = []

    for _, path in indexed_paths:
        capture = load_capture(
            path,
            expected_byte_count=EXPECTED_BYTE_COUNT,
        )

        if len(capture) != EXPECTED_BYTE_COUNT:
            raise ValueError(
                f"Unexpected capture length in {path.name}"
            )

        captures.append(capture)
        filenames.append(path.name)

    if len(captures) != EXPECTED_CAPTURE_COUNT:
        raise ValueError(
            f"Expected {EXPECTED_CAPTURE_COUNT} captures, "
            f"loaded {len(captures)}"
        )

    print(f"Loaded captures: {len(captures)}")
    print(f"Bytes per capture: {len(captures[0])}")

    return captures, filenames


def load_board_reference() -> tuple[int, ...]:
    """Load and validate the existing Board 1 logical reference vector."""

    reference_data = load_reference_vector(REFERENCE_VECTOR_PATH)

    if reference_data["board_id"] != BOARD_ID:
        raise ValueError("Reference vector belongs to another board")

    reference_bits = tuple(
        int(bit) for bit in reference_data["reference_bits"]
    )

    if len(reference_bits) != 1511:
        raise ValueError(
            f"Expected 1511 reference bits, got {len(reference_bits)}"
        )

    print(f"Reference vector length: {len(reference_bits)}")
    print(
        "Reference selection observations: "
        f"{reference_data['observation_count']}"
    )

    return reference_bits


# ---------------------------------------------------------------------
# CSV and summary exports
# ---------------------------------------------------------------------

def export_summary(
    bit_results: dict,
    byte_results: dict,
    hamming_results: dict,
    reference_bits: tuple[int, ...],
    filenames: list[str],
) -> None:
    """Export characterization metrics and figure descriptions."""

    stable_bit_count = int(
        np.count_nonzero(bit_results["strict_stability"])
    )

    variable_bit_count = EXPECTED_BIT_COUNT - stable_bit_count

    stable_byte_count = int(
        np.count_nonzero(byte_results["strict_stability"])
    )

    variable_byte_count = EXPECTED_BYTE_COUNT - stable_byte_count

    reference_zero_count = reference_bits.count(0)
    reference_one_count = reference_bits.count(1)

    hamming = hamming_results["summary"]

    chart_descriptions = [
        {
            "figure": "01_bit_stability_distribution",
            "title": "Distribution of Bit Stability",
            "graph_type": "Histogram",
            "definition": (
                "A histogram showing the frequency distribution of "
                "majority stability percentages across physical bit positions."
            ),
            "purpose": (
                "To examine the distribution of repeatability across "
                "the captured SRAM bit positions."
            ),
            "indicates": (
                "The concentration of bit positions at different "
                "majority stability levels."
            ),
        },
        {
            "figure": "02_bit_stability_spatial_map",
            "title": "Spatial Distribution of Bit Stability",
            "graph_type": "Heatmap",
            "definition": (
                "A two-dimensional colour map of majority stability "
                "for each byte offset and bit position within a byte."
            ),
            "purpose": (
                "To identify spatial patterns and regions of higher "
                "or lower SRAM bit stability."
            ),
            "indicates": (
                "Whether stability is spatially distributed or "
                "concentrated in particular memory regions."
            ),
        },
        {
            "figure": "03_byte_stability",
            "title": "Byte-Level Stability",
            "graph_type": "Two-panel bar and step plot",
            "definition": (
                "The upper panel shows the number of unique byte values "
                "observed across captures. The lower panel shows whether "
                "each byte remained strictly identical."
            ),
            "purpose": (
                "To assess exact repeatability at byte granularity."
            ),
            "indicates": (
                "How often byte values change and which byte offsets "
                "remain exactly constant."
            ),
        },
        {
            "figure": "04_stable_variable_bits",
            "title": "Strictly Stable and Variable Bit Positions",
            "graph_type": "Bar chart",
            "definition": (
                "A comparison of the number and percentage of strictly "
                "stable and variable physical bit positions."
            ),
            "purpose": (
                "To summarize the proportion of SRAM positions that "
                "remain unchanged across all characterization observations."
            ),
            "indicates": (
                "The strict stability proportion of the captured SRAM region."
            ),
        },
        {
            "figure": "05_spatial_block_analysis",
            "title": "Spatial Block-Level Stability",
            "graph_type": "Two-panel bar chart",
            "definition": (
                "The upper panel shows mean majority stability per "
                "16-byte block. The lower panel shows strictly stable "
                "bit counts per block."
            ),
            "purpose": (
                "To compare stability across fixed-size regions of the "
                "captured SRAM address range."
            ),
            "indicates": (
                "Regional differences in average stability and strict "
                "stable-bit availability."
            ),
        },
        {
            "figure": "06_hamming_distance_distribution",
            "title": "Intra-Device Pairwise Hamming Distance",
            "graph_type": "Histogram",
            "definition": (
                "A frequency distribution of Hamming distances calculated "
                "between all pairs of characterization observations."
            ),
            "purpose": (
                "To quantify response variation between repeated "
                "observations of the same physical device."
            ),
            "indicates": (
                "The distribution, spread and mean of intra-device "
                "Hamming distances."
            ),
        },
        {
            "figure": "07_hamming_distance_matrix",
            "title": "Pairwise Hamming Distance Matrix",
            "graph_type": "Heatmap",
            "definition": (
                "A matrix in which each cell represents the Hamming "
                "distance between a pair of SRAM observations."
            ),
            "purpose": (
                "To visualize pairwise variation across the complete "
                "characterization dataset."
            ),
            "indicates": (
                "The relative similarity and variation among observation pairs."
            ),
        },
        {
            "figure": "08_reference_vector_composition",
            "title": "Selected Logical Reference Vector Composition",
            "graph_type": "Bar chart",
            "definition": (
                "A comparison of the number and percentage of zero and "
                "one values in the selected logical reference vector."
            ),
            "purpose": (
                "To describe the binary composition of the 1,511-bit "
                "logical reference vector."
            ),
            "indicates": (
                "The distribution of binary values in the selected reference."
            ),
        },
    ]

    summary = {
        "board_id": BOARD_ID,
        "dataset": {
            "capture_count": len(filenames),
            "bytes_per_capture": EXPECTED_BYTE_COUNT,
            "bits_per_capture": EXPECTED_BIT_COUNT,
            "first_capture": filenames[0],
            "last_capture": filenames[-1],
        },
        "bit_stability": {
            "strict_stable_bits": stable_bit_count,
            "variable_bits": variable_bit_count,
            "strict_stability_percentage": (
                stable_bit_count / EXPECTED_BIT_COUNT * 100
            ),
            "mean_majority_stability_percentage": (
                float(
                    np.mean(bit_results["majority_stability"])
                ) * 100
            ),
        },
        "byte_stability": {
            "strict_stable_bytes": stable_byte_count,
            "variable_bytes": variable_byte_count,
            "strict_stability_percentage": (
                stable_byte_count / EXPECTED_BYTE_COUNT * 100
            ),
        },
        "intra_device_hamming_distance": {
            "pair_count": hamming["pair_count"],
            "minimum_bits": hamming["minimum"],
            "maximum_bits": hamming["maximum"],
            "mean_bits": hamming["mean"],
            "standard_deviation_bits": (
                hamming["standard_deviation"]
            ),
            "mean_percentage": (
                hamming["normalized_mean"] * 100
            ),
        },
        "reference_vector": {
            "length": len(reference_bits),
            "zero_bits": reference_zero_count,
            "one_bits": reference_one_count,
        },
        "chart_documentation": chart_descriptions,
        "interpretation_note": (
            "The reference vector was selected using the same "
            "100-observation characterization dataset. Its "
            "selection results are not independent validation."
        ),
    }

    summary_path = OUTPUT_DIRECTORY / "characterization_summary.json"

    summary_path.write_text(
        json.dumps(summary, indent=4),
        encoding="utf-8",
    )

    print(f"Summary exported: {summary_path}")


# ---------------------------------------------------------------------
# Plot 1: Distribution of majority bit stability
# ---------------------------------------------------------------------

def plot_bit_stability_distribution(bit_results: dict) -> None:
    stability = bit_results["majority_stability"] * 100

    fig, ax = plt.subplots(figsize=(11, 6))

    ax.hist(
        stability,
        bins=21,
        range=(0, 105),
        edgecolor="black",
        label="Physical bit positions",
    )

    mean_stability = float(np.mean(stability))

    ax.axvline(
        mean_stability,
        linestyle="--",
        linewidth=2,
        label=f"Mean stability: {mean_stability:.2f}%",
    )

    ax.set_title("Board 1: Distribution of Bit Stability", pad=18)
    ax.set_xlabel("Majority stability (%)", labelpad=10)
    ax.set_ylabel("Number of bit positions", labelpad=10)
    ax.set_xlim(0, 105)
    ax.grid(axis="y", alpha=0.3)
    ax.legend(loc="best", frameon=True)

    finalize_figure(fig, "01_bit_stability_distribution")


# ---------------------------------------------------------------------
# Plot 2: Spatial map of bit stability
# ---------------------------------------------------------------------

def plot_bit_stability_map(bit_results: dict) -> None:
    stability = (
        bit_results["majority_stability"]
        .reshape(EXPECTED_BYTE_COUNT, 8)
        * 100
    )

    fig, ax = plt.subplots(figsize=(13, 8))

    image = ax.imshow(
        stability,
        aspect="auto",
        interpolation="nearest",
        vmin=0,
        vmax=100,
    )

    ax.set_title(
        "Board 1: Spatial Distribution of Bit Stability",
        pad=18,
    )
    ax.set_xlabel("Bit position within byte (MSB first)", labelpad=10)
    ax.set_ylabel("Byte offset", labelpad=10)

    ax.set_xticks(range(8))
    ax.set_yticks(np.arange(0, EXPECTED_BYTE_COUNT, 16))
    ax.set_yticklabels(
        [str(value) for value in range(0, EXPECTED_BYTE_COUNT, 16)]
    )

    colorbar = fig.colorbar(image, ax=ax, pad=0.035, shrink=0.92)
    colorbar.set_label("Majority stability (%)", labelpad=12)

    finalize_figure(fig, "02_bit_stability_spatial_map")


# ---------------------------------------------------------------------
# Plot 3: Byte stability
# ---------------------------------------------------------------------

def plot_byte_stability(byte_results: dict) -> None:
    unique_counts = byte_results["unique_value_counts"]
    strict_stability = byte_results["strict_stability"]

    fig, axes = plt.subplots(
        2,
        1,
        figsize=(13, 9),
        sharex=True,
    )

    byte_offsets = np.arange(EXPECTED_BYTE_COUNT)

    axes[0].bar(
        byte_offsets,
        unique_counts,
        width=0.9,
    )

    axes[0].set_title(
        "Unique Byte Values Across Observations",
        pad=12,
    )
    axes[0].set_ylabel("Number of unique values", labelpad=10)
    axes[0].set_ylim(0, max(unique_counts) * 1.15)
    axes[0].set_xlim(0, EXPECTED_BYTE_COUNT - 1)
    axes[0].grid(axis="y", alpha=0.3)

    axes[1].step(
        byte_offsets,
        strict_stability.astype(int),
        where="mid",
        linewidth=1.5,
    )

    axes[1].set_title("Strict Byte Stability", pad=12)
    axes[1].set_ylabel("Stable (1) / Variable (0)", labelpad=10)
    axes[1].set_xlabel("Byte offset", labelpad=10)
    axes[1].set_yticks([0, 1])
    axes[1].set_yticklabels(["Variable", "Stable"])
    axes[1].set_xlim(0, EXPECTED_BYTE_COUNT - 1)
    axes[1].grid(alpha=0.3)

    fig.suptitle(
        "Board 1: Byte-Level Stability",
        fontsize=16,
        y=0.99,
    )

    finalize_figure(fig, "03_byte_stability")


# ---------------------------------------------------------------------
# Plot 4: Stable and variable bit counts
# ---------------------------------------------------------------------

def plot_stable_variable_bits(bit_results: dict) -> None:
    stable = int(
        np.count_nonzero(bit_results["strict_stability"])
    )
    variable = EXPECTED_BIT_COUNT - stable

    values = [stable, variable]

    fig, ax = plt.subplots(figsize=(9, 7))

    bars = ax.bar(
        ["Strictly stable", "Variable"],
        values,
        width=0.58,
        label="Physical bit positions",
    )

    ax.set_title(
        "Board 1: Strictly Stable and Variable Bit Positions",
        pad=20,
    )
    ax.set_ylabel("Number of bit positions", labelpad=10)
    ax.set_ylim(0, max(values) * 1.22)
    ax.grid(axis="y", alpha=0.3)
    ax.legend(loc="upper right")

    annotate_bars(ax, bars, values, EXPECTED_BIT_COUNT)

    finalize_figure(fig, "04_stable_variable_bits")


# ---------------------------------------------------------------------
# Plot 5: Spatial block-level analysis
# ---------------------------------------------------------------------

def plot_spatial_blocks(spatial_results: dict) -> None:
    blocks = spatial_results["blocks"]

    block_indices = [
        block["block_index"] for block in blocks
    ]

    mean_stability = [
        block["mean_majority_stability"] * 100
        for block in blocks
    ]

    stable_bits = [
        block["stable_bit_count"] for block in blocks
    ]

    fig, axes = plt.subplots(
        2,
        1,
        figsize=(13, 9),
        sharex=True,
    )

    axes[0].bar(
        block_indices,
        mean_stability,
    )

    axes[0].set_title(
        "Mean Majority Stability per 16-Byte Block",
        pad=12,
    )
    axes[0].set_ylabel("Mean stability (%)", labelpad=10)
    axes[0].set_ylim(0, 105)
    axes[0].set_xticks(block_indices)
    axes[0].grid(axis="y", alpha=0.3)

    axes[1].bar(
        block_indices,
        stable_bits,
    )

    axes[1].set_title(
        "Strictly Stable Bits per 16-Byte Block",
        pad=12,
    )
    axes[1].set_ylabel("Stable bit count", labelpad=10)
    axes[1].set_xlabel(
        "Block index (16 bytes per block)",
        labelpad=10,
    )
    axes[1].set_xticks(block_indices)
    axes[1].grid(axis="y", alpha=0.3)

    fig.suptitle(
        "Board 1: Spatial Block-Level Stability",
        fontsize=16,
        y=0.99,
    )

    finalize_figure(fig, "05_spatial_block_analysis")


# ---------------------------------------------------------------------
# Plot 6: Intra-device Hamming distance distribution
# ---------------------------------------------------------------------

def plot_hamming_distribution(hamming_results: dict) -> None:
    matrix = hamming_results["distance_matrix"]

    pairwise_distances = matrix[
        np.triu_indices(EXPECTED_CAPTURE_COUNT, k=1)
    ]

    summary = hamming_results["summary"]

    fig, ax = plt.subplots(figsize=(11, 6))

    ax.hist(
        pairwise_distances,
        bins=20,
        edgecolor="black",
        label="Pairwise observation distances",
    )

    ax.axvline(
        summary["mean"],
        linestyle="--",
        linewidth=2,
        label=f"Mean distance: {summary['mean']:.2f} bits",
    )

    ax.set_title(
        "Board 1: Intra-Device Pairwise Hamming Distance",
        pad=18,
    )
    ax.set_xlabel("Hamming distance (bits)", labelpad=10)
    ax.set_ylabel("Number of observation pairs", labelpad=10)
    ax.grid(axis="y", alpha=0.3)
    ax.legend(loc="best")

    finalize_figure(fig, "06_hamming_distance_distribution")


# ---------------------------------------------------------------------
# Plot 7: Pairwise Hamming distance matrix
# ---------------------------------------------------------------------

def plot_hamming_matrix(hamming_results: dict) -> None:
    matrix = hamming_results["distance_matrix"]

    fig, ax = plt.subplots(figsize=(10, 9))

    image = ax.imshow(
        matrix,
        interpolation="nearest",
        aspect="equal",
    )

    ax.set_title(
        "Board 1: Pairwise Hamming Distance Matrix",
        pad=18,
    )
    ax.set_xlabel("Observation index", labelpad=10)
    ax.set_ylabel("Observation index", labelpad=10)

    colorbar = fig.colorbar(image, ax=ax, pad=0.035, shrink=0.92)
    colorbar.set_label("Hamming distance (bits)", labelpad=12)

    finalize_figure(fig, "07_hamming_distance_matrix")


# ---------------------------------------------------------------------
# Plot 8: Reference vector composition
# ---------------------------------------------------------------------

def plot_reference_composition(
    reference_bits: tuple[int, ...],
) -> None:
    zero_count = reference_bits.count(0)
    one_count = reference_bits.count(1)

    values = [zero_count, one_count]
    total = len(reference_bits)

    fig, ax = plt.subplots(figsize=(9, 7))

    bars = ax.bar(
        ["Zero bits", "One bits"],
        values,
        width=0.58,
        label="Reference vector bits",
    )

    ax.set_title(
        "Board 1: Selected Logical Reference Vector Composition",
        pad=22,
    )
    ax.set_ylabel("Number of bits", labelpad=10)
    ax.set_ylim(0, max(values) * 1.25)
    ax.grid(axis="y", alpha=0.3)
    ax.legend(loc="upper right")

    annotate_bars(ax, bars, values, total)

    finalize_figure(fig, "08_reference_vector_composition")


# ---------------------------------------------------------------------
# Main execution
# ---------------------------------------------------------------------

def main() -> None:
    OUTPUT_DIRECTORY.mkdir(parents=True, exist_ok=True)

    print("\nBoard 1 SRAM PUF characterization visualization")
    print("================================================")

    # Load only the original 100-observation characterization dataset.
    captures, filenames = load_board_captures()

    # Convert captures using the existing MSB-first implementation.
    bit_matrix = convert_captures_to_bits(
        captures,
        expected_byte_count=EXPECTED_BYTE_COUNT,
    )

    if bit_matrix.shape != (
        EXPECTED_CAPTURE_COUNT,
        EXPECTED_BIT_COUNT,
    ):
        raise ValueError(
            f"Unexpected bit matrix shape: {bit_matrix.shape}"
        )

    print(f"Bit matrix shape: {bit_matrix.shape}")

    # Calculate metrics using existing analysis modules.
    bit_results = calculate_bit_stability(bit_matrix)
    byte_results = calculate_byte_stability(captures)

    hamming_results = calculate_pairwise_hamming_distances(
        bit_matrix
    )

    spatial_results = calculate_spatial_distribution(
        bit_results,
        byte_results,
        block_size_bytes=BLOCK_SIZE_BYTES,
    )

    # Load the already selected logical reference vector.
    reference_bits = load_board_reference()

    # Export the underlying numerical data.
    export_bit_stability(
        bit_results,
        OUTPUT_DIRECTORY,
        BOARD_ID,
    )

    export_byte_stability(
        byte_results,
        OUTPUT_DIRECTORY,
        BOARD_ID,
    )

    export_pairwise_hamming_distances(
        hamming_results,
        OUTPUT_DIRECTORY,
        BOARD_ID,
    )

    export_spatial_distribution(
        spatial_results,
        OUTPUT_DIRECTORY,
        BOARD_ID,
        EXPECTED_CAPTURE_COUNT,
    )

    export_summary(
        bit_results,
        byte_results,
        hamming_results,
        reference_bits,
        filenames,
    )

    # Generate all eight presentation figures.
    plot_bit_stability_distribution(bit_results)
    plot_bit_stability_map(bit_results)
    plot_byte_stability(byte_results)
    plot_stable_variable_bits(bit_results)
    plot_spatial_blocks(spatial_results)
    plot_hamming_distribution(hamming_results)
    plot_hamming_matrix(hamming_results)
    plot_reference_composition(reference_bits)

    # Print a concise result summary.
    stable_bits = int(
        np.count_nonzero(bit_results["strict_stability"])
    )

    stable_bytes = int(
        np.count_nonzero(byte_results["strict_stability"])
    )

    hamming = hamming_results["summary"]

    print("\nCharacterization summary")
    print("------------------------")
    print(f"Observations: {EXPECTED_CAPTURE_COUNT}")
    print(f"Physical bit positions: {EXPECTED_BIT_COUNT}")

    print(
        f"Strictly stable bits: {stable_bits} "
        f"({stable_bits / EXPECTED_BIT_COUNT * 100:.2f}%)"
    )

    print(
        f"Variable bits: {EXPECTED_BIT_COUNT - stable_bits}"
    )

    print(
        f"Strictly stable bytes: {stable_bytes} "
        f"({stable_bytes / EXPECTED_BYTE_COUNT * 100:.2f}%)"
    )

    print(
        f"Mean majority bit stability: "
        f"{np.mean(bit_results['majority_stability']) * 100:.4f}%"
    )

    print(
        f"Mean intra-device Hamming distance: "
        f"{hamming['mean']:.4f} bits "
        f"({hamming['normalized_mean'] * 100:.4f}%)"
    )

    print(
        f"Pairwise comparisons: {hamming['pair_count']}"
    )

    print(f"\nAll outputs saved to:\n{OUTPUT_DIRECTORY}")


if __name__ == "__main__":
    main()
