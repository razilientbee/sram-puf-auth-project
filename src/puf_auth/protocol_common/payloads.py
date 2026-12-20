"""Validated payload dataclasses for the V1.6 protocol."""

from dataclasses import dataclass, field

from puf_auth.protocol_common.config import (
    DEFAULT_PROTOCOL_CONFIG,
    ProtocolConfig,
)


def _validate_bytes_field(
    field_name: str,
    value: bytes,
    expected_length: int,
) -> None:
    """Validate a byte field and its expected length."""

    if not isinstance(value, bytes):
        raise TypeError(f"{field_name} must be bytes")

    if len(value) != expected_length:
        raise ValueError(
            f"{field_name} must be exactly {expected_length} bytes; "
            f"received {len(value)} bytes"
        )


def _validate_config(config: ProtocolConfig) -> None:
    if not isinstance(config, ProtocolConfig):
        raise TypeError("config must be a ProtocolConfig instance")


@dataclass(frozen=True, slots=True)
class M1Payload:
    """Device authentication initiation."""

    h_d: bytes
    n_d: bytes
    config: ProtocolConfig = field(
        default=DEFAULT_PROTOCOL_CONFIG,
        repr=False,
        compare=False,
        kw_only=True,
    )

    def __post_init__(self):
        _validate_config(self.config)
        _validate_bytes_field("h_d", self.h_d, self.config.sha256_size)
        _validate_bytes_field("n_d", self.n_d, self.config.nonce_size)


@dataclass(frozen=True, slots=True)
class M2Payload:
    """Verifier authentication challenge."""

    n_v: bytes
    c_v_j: bytes
    a_v: bytes
    config: ProtocolConfig = field(
        default=DEFAULT_PROTOCOL_CONFIG,
        repr=False,
        compare=False,
        kw_only=True,
    )

    def __post_init__(self):
        _validate_config(self.config)
        _validate_bytes_field("n_v", self.n_v, self.config.nonce_size)
        _validate_bytes_field(
            "c_v_j",
            self.c_v_j,
            self.config.packed_challenge_size,
        )
        _validate_bytes_field(
            "a_v",
            self.a_v,
            self.config.sha256_size,
        )


@dataclass(frozen=True, slots=True)
class M3Payload:
    """Device PUF response."""

    n_d2: bytes
    s_d: bytes
    config: ProtocolConfig = field(
        default=DEFAULT_PROTOCOL_CONFIG,
        repr=False,
        compare=False,
        kw_only=True,
    )

    def __post_init__(self):
        _validate_config(self.config)
        _validate_bytes_field("n_d2", self.n_d2, self.config.nonce_size)
        _validate_bytes_field(
            "s_d",
            self.s_d,
            self.config.bch_syndrome_size,
        )


@dataclass(frozen=True, slots=True)
class M4Payload:
    """Verifier session-key confirmation."""

    n_a: bytes
    c_a: bytes
    t_a: bytes
    config: ProtocolConfig = field(
        default=DEFAULT_PROTOCOL_CONFIG,
        repr=False,
        compare=False,
        kw_only=True,
    )

    def __post_init__(self):
        _validate_config(self.config)
        _validate_bytes_field("n_a", self.n_a, self.config.nonce_size)
        _validate_bytes_field(
            "c_a",
            self.c_a,
            self.config.nonce_size,
        )
        _validate_bytes_field(
            "t_a",
            self.t_a,
            self.config.authentication_tag_size,
        )


@dataclass(frozen=True, slots=True)
class M5Payload:
    """Device session-key confirmation."""

    n_b: bytes
    c_b: bytes
    t_b: bytes
    config: ProtocolConfig = field(
        default=DEFAULT_PROTOCOL_CONFIG,
        repr=False,
        compare=False,
        kw_only=True,
    )

    def __post_init__(self):
        _validate_config(self.config)
        _validate_bytes_field("n_b", self.n_b, self.config.nonce_size)
        _validate_bytes_field(
            "c_b",
            self.c_b,
            self.config.nonce_size,
        )
        _validate_bytes_field(
            "t_b",
            self.t_b,
            self.config.authentication_tag_size,
        )


@dataclass(frozen=True, slots=True)
class M6Payload:
    """Credential-update authorization tag."""

    t_c: bytes
    config: ProtocolConfig = field(
        default=DEFAULT_PROTOCOL_CONFIG,
        repr=False,
        compare=False,
        kw_only=True,
    )

    def __post_init__(self):
        _validate_config(self.config)
        _validate_bytes_field(
            "t_c",
            self.t_c,
            self.config.authentication_tag_size,
        )


@dataclass(frozen=True, slots=True)
class M7Payload:
    """Device credential-update confirmation tag."""

    t_d: bytes
    config: ProtocolConfig = field(
        default=DEFAULT_PROTOCOL_CONFIG,
        repr=False,
        compare=False,
        kw_only=True,
    )

    def __post_init__(self):
        _validate_config(self.config)
        _validate_bytes_field(
            "t_d",
            self.t_d,
            self.config.authentication_tag_size,
        )


@dataclass(frozen=True, slots=True)
class M8Payload:
    """Verifier credential-update confirmation tag."""

    t_v: bytes
    config: ProtocolConfig = field(
        default=DEFAULT_PROTOCOL_CONFIG,
        repr=False,
        compare=False,
        kw_only=True,
    )

    def __post_init__(self):
        _validate_config(self.config)
        _validate_bytes_field(
            "t_v",
            self.t_v,
            self.config.authentication_tag_size,
        )