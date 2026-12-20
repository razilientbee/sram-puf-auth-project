
"""Build logical-to-physical mappings for SRAM PUF positions."""

from dataclasses import dataclass
from typing import Sequence


class PhysicalMappingError(ValueError):
    """Raised when a physical PUF mapping is invalid."""


@dataclass(frozen=True)
class MappingEntry:
    """Mapping between a logical PUF index and a captured SRAM bit."""

    logical_index: int
    physical_bit_index: int
    byte_offset: int
    bit_position: int


def build_physical_mapping(
    selected_physical_indices: Sequence[int],
    capture_byte_count: int = 256,
) -> tuple[MappingEntry, ...]:
    """
    Build a logical-to-physical mapping from selected bit offsets.

    Physical bit indices are zero-based offsets within the captured
    byte region. Bit positions use MSB-first ordering:

        byte_offset = physical_bit_index // 8
        bit_position = 7 - (physical_bit_index % 8)

    Logical indices are assigned sequentially in the order supplied.
    The supplied physical indices must be strictly increasing.

    Args:
        selected_physical_indices:
            Ordered physical bit offsets selected during reference
            generation.
        capture_byte_count:
            Number of bytes in the captured SRAM region.

    Returns:
        Immutable tuple of MappingEntry objects.
    """
    if not isinstance(selected_physical_indices, Sequence):
        raise PhysicalMappingError(
            "selected_physical_indices must be a sequence"
        )

    if isinstance(selected_physical_indices, (str, bytes, bytearray)):
        raise PhysicalMappingError(
            "selected_physical_indices must contain integer indices"
        )

    if not selected_physical_indices:
        raise PhysicalMappingError(
            "selected_physical_indices cannot be empty"
        )

    if (
        isinstance(capture_byte_count, bool)
        or not isinstance(capture_byte_count, int)
        or capture_byte_count <= 0
    ):
        raise PhysicalMappingError(
            "capture_byte_count must be a positive integer"
        )

    maximum_bit_index = capture_byte_count * 8 - 1

    validated_indices = []

    for index in selected_physical_indices:
        if isinstance(index, bool) or not isinstance(index, int):
            raise PhysicalMappingError(
                "physical bit indices must be integers"
            )

        if index < 0 or index > maximum_bit_index:
            raise PhysicalMappingError(
                f"physical bit index {index} is outside "
                f"the captured region 0–{maximum_bit_index}"
            )

        validated_indices.append(index)

    if len(set(validated_indices)) != len(validated_indices):
        raise PhysicalMappingError(
            "physical bit indices must be unique"
        )

    if validated_indices != sorted(validated_indices):
        raise PhysicalMappingError(
            "physical bit indices must be in ascending order"
        )

    entries = []

    for logical_index, physical_bit_index in enumerate(
        validated_indices
    ):
        byte_offset = physical_bit_index // 8
        bit_position = 7 - (physical_bit_index % 8)

        entries.append(
            MappingEntry(
                logical_index=logical_index,
                physical_bit_index=physical_bit_index,
                byte_offset=byte_offset,
                bit_position=bit_position,
            )
        )

    return tuple(entries)
