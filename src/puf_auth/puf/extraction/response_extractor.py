
"""Extract challenge-selected logical PUF bits from a raw SRAM capture."""

from collections.abc import Sequence

from puf_auth.puf.mapping.physical_mapping import MappingEntry


class ResponseExtractionError(ValueError):
    """Raised when runtime PUF response extraction fails."""


def extract_logical_response(
    raw_capture: bytes,
    mapping: Sequence[MappingEntry | dict[str, int]],
) -> tuple[int, ...]:
    """Apply the established Device mapping to one raw SRAM capture.

    Raw capture bytes and mapped bit positions use MSB-first ordering.
    Returns the complete logical PUF response in logical-index order.
    """

    if not isinstance(raw_capture, bytes):
        raise ResponseExtractionError("raw_capture must be bytes")

    if len(raw_capture) != 256:
        raise ResponseExtractionError(
            "Raw SRAM capture must contain exactly 256 bytes"
        )

    if not isinstance(mapping, Sequence) or not mapping:
        raise ResponseExtractionError("mapping must be a non-empty sequence")

    if len(mapping) != 1511:
        raise ResponseExtractionError(
            "Mapping must contain exactly 1511 logical positions"
        )

    logical_bits: list[int] = []

    for expected_index, entry in enumerate(mapping):
        if isinstance(entry, MappingEntry):
            logical_index = entry.logical_index
            byte_offset = entry.byte_offset
            bit_position = entry.bit_position
        elif isinstance(entry, dict):
            try:
                logical_index = entry["logical_index"]
                byte_offset = entry["byte_offset"]
                bit_position = entry["bit_position"]
            except KeyError as exc:
                raise ResponseExtractionError(
                    "Mapping entry is missing a required field"
                ) from exc
        else:
            raise ResponseExtractionError("Unsupported mapping entry type")

        if logical_index != expected_index:
            raise ResponseExtractionError(
                "Mapping logical indices must be contiguous"
            )

        if not 0 <= byte_offset < len(raw_capture):
            raise ResponseExtractionError(
                "Mapping byte offset is outside the capture"
            )

        if not 0 <= bit_position <= 7:
            raise ResponseExtractionError(
                "Mapping bit position must be between 0 and 7"
            )

        logical_bits.append(
            (raw_capture[byte_offset] >> bit_position) & 1
        )

    return tuple(logical_bits)


def extract_challenge_response(
    logical_bits: Sequence[int],
    challenge_indices: Sequence[int],
) -> bytes:
    """Select challenge-indexed logical bits and pack them MSB-first."""

    if len(logical_bits) != 1511:
        raise ResponseExtractionError(
            "Logical PUF response must contain exactly 1511 bits"
        )

    if len(challenge_indices) != 256:
        raise ResponseExtractionError(
            "Challenge must contain exactly 256 indices"
        )

    if any(type(bit) is not int or bit not in (0, 1) for bit in logical_bits):
        raise ResponseExtractionError("Logical PUF response contains invalid bits")

    if any(
        type(index) is not int or index < 0 or index >= len(logical_bits)
        for index in challenge_indices
    ):
        raise ResponseExtractionError("Challenge contains an invalid index")

    if len(set(challenge_indices)) != len(challenge_indices):
        raise ResponseExtractionError("Challenge indices must be unique")

    selected_bits = [logical_bits[index] for index in challenge_indices]

    response = bytearray(32)

    for position, bit in enumerate(selected_bits):
        if bit:
            response[position // 8] |= 1 << (7 - position % 8)

    return bytes(response)
