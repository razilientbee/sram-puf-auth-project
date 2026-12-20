
"""Validated configuration parameters for the V1.6 protocol."""

from dataclasses import dataclass
import math


@dataclass(frozen=True, slots=True)
class ProtocolConfig:
    """Protocol-wide parameters, independent of the physical PUF mapping."""

    # PUF challenge domain
    n_puf: int = 1511
    challenge_size: int = 256

    # Cryptographic parameters
    nonce_size: int = 16
    eid_size: int = 16
    session_key_size: int = 16
    sha256_size: int = 32
    authentication_tag_size: int = 16

    # BCH parameters
    bch_response_size: int = 32
    bch_syndrome_size: int = 9
    bch_correction_capability: int = 8

    # Session timeout: None means no default has been specified.
    session_timeout_seconds: float | None = None

    def __post_init__(self):
        """Validate configuration values."""

        integer_fields = {
            "n_puf": self.n_puf,
            "challenge_size": self.challenge_size,
            "nonce_size": self.nonce_size,
            "eid_size": self.eid_size,
            "session_key_size": self.session_key_size,
            "sha256_size": self.sha256_size,
            "authentication_tag_size": self.authentication_tag_size,
            "bch_response_size": self.bch_response_size,
            "bch_syndrome_size": self.bch_syndrome_size,
            "bch_correction_capability": self.bch_correction_capability,
        }

        for name, value in integer_fields.items():
            if type(value) is not int:
                raise TypeError(f"{name} must be an integer")

            if value <= 0:
                raise ValueError(f"{name} must be positive")

        if self.challenge_size != 256:
            raise ValueError(
                "V1.6 requires exactly 256 challenge indices"
            )

        if self.n_puf < 256:
            raise ValueError(
                "PUF domain must contain at least 256 positions"
            )

        if self.session_timeout_seconds is not None:
            if (
                isinstance(self.session_timeout_seconds, bool)
                or not isinstance(self.session_timeout_seconds, (int, float))
            ):
                raise TypeError(
                    "session_timeout_seconds must be a number or None"
                )

            if (
                not math.isfinite(self.session_timeout_seconds)
                or self.session_timeout_seconds <= 0
            ):
                raise ValueError(
                    "session_timeout_seconds must be finite and positive"
                )

    @property
    def challenge_index_width(self) -> int:
        """Number of bits required to represent a PUF index."""

        return (self.n_puf - 1).bit_length()

    @property
    def packed_challenge_size(self) -> int:
        """Number of bytes required for the packed challenge."""

        total_bits = self.challenge_size * self.challenge_index_width
        return (total_bits + 7) // 8


DEFAULT_PROTOCOL_CONFIG = ProtocolConfig()
