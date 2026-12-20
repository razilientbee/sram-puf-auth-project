
"""Deterministic PUF provider for protocol testing."""

from collections.abc import Sequence

from puf_auth.protocol_common.config import (
    DEFAULT_PROTOCOL_CONFIG,
    ProtocolConfig,
)
from puf_auth.puf.provider import PufProvider


class DeterministicPufProvider(PufProvider):
    """Return reproducible PUF responses from a fixed logical bit vector.

    This provider is intended only for software testing. It does not
    perform physical SRAM acquisition or model environmental variation.
    """

    def __init__(
        self,
        reference_bits: Sequence[int],
        config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG,
    ) -> None:
        super().__init__(config)

        if len(reference_bits) != config.n_puf:
            raise ValueError(
                f"Reference vector must contain exactly "
                f"{config.n_puf} bits"
            )

        if any(type(bit) is not int or bit not in (0, 1)
               for bit in reference_bits):
            raise ValueError("Reference vector must contain only integer bits")

        self._reference_bits = tuple(reference_bits)

    @property
    def reference_bits(self) -> tuple[int, ...]:
        """Return the immutable logical reference vector."""

        return self._reference_bits

    def _extract_response(
        self,
        challenge_indices: Sequence[int],
    ) -> bytes:
        """Extract and pack challenge-selected bits in challenge order."""

        selected_bits = [
            self._reference_bits[index]
            for index in challenge_indices
        ]

        response = bytearray(self.config.bch_response_size)

        for position, bit in enumerate(selected_bits):
            if bit:
                response[position // 8] |= 1 << (7 - position % 8)

        return bytes(response)
