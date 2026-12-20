
"""PUF provider interface for the V1.6 authentication protocol."""

from abc import ABC, abstractmethod
from typing import Sequence

from puf_auth.protocol_common.config import (
    DEFAULT_PROTOCOL_CONFIG,
    ProtocolConfig,
)


class PufProviderError(Exception):
    """Raised when PUF response acquisition or extraction fails."""


class PufProvider(ABC):
    """Abstract interface for challenge-selected PUF response extraction."""

    def __init__(
        self,
        config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG,
    ) -> None:
        if not isinstance(config, ProtocolConfig):
            raise TypeError("config must be a ProtocolConfig instance")

        self._config = config

    @property
    def config(self) -> ProtocolConfig:
        """Return the protocol configuration used by this provider."""

        return self._config

    def get_response(
        self,
        challenge_indices: Sequence[int],
    ) -> bytes:
        """Return the 256 challenge-selected PUF bits as 32 bytes."""

        self._validate_challenge(challenge_indices)

        response = self._extract_response(challenge_indices)

        if not isinstance(response, bytes):
            raise PufProviderError("PUF response must be bytes")

        if len(response) != self._config.bch_response_size:
            raise PufProviderError(
                f"PUF response must be exactly "
                f"{self._config.bch_response_size} bytes"
            )

        return response

    def _validate_challenge(
        self,
        challenge_indices: Sequence[int],
    ) -> None:
        """Validate the challenge before accessing the PUF backend."""

        if isinstance(challenge_indices, (bytes, bytearray, str)):
            raise TypeError("challenge_indices must be a sequence of integers")

        if not isinstance(challenge_indices, Sequence):
            raise TypeError("challenge_indices must be a sequence")

        if len(challenge_indices) != self._config.challenge_size:
            raise ValueError(
                f"Challenge must contain exactly "
                f"{self._config.challenge_size} indices"
            )

        if any(type(index) is not int for index in challenge_indices):
            raise TypeError("Challenge indices must be integers")

        if any(
            index < 0 or index >= self._config.n_puf
            for index in challenge_indices
        ):
            raise ValueError("Challenge index outside configured PUF domain")

        if len(set(challenge_indices)) != len(challenge_indices):
            raise ValueError("Challenge indices must be unique")

    @abstractmethod
    def _extract_response(
        self,
        challenge_indices: Sequence[int],
    ) -> bytes:
        """Extract the challenge-selected response from the PUF backend.

        Implementations must return 256 bits packed into 32 bytes,
        preserving the order of challenge_indices.

        The first response bit occupies the most significant bit
        of the first byte.
        """
        raise NotImplementedError
