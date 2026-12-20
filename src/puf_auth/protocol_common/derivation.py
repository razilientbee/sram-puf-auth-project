
"""Shared cryptographic derivation functions for the V1.6 protocol."""

from dataclasses import dataclass

from puf_auth.crypto.primitives import hmac_sha256, sha256


KEY_SIZE = 16
NONCE_SIZE = 16
EID_SIZE = 16
SHA256_SIZE = 32
AUTHENTICATOR_SIZE = 32
TAG_SIZE = 16
PUF_RESPONSE_SIZE = 32
MAX_COUNTER = (1 << 64) - 1


def _validate_bytes(name: str, value: bytes, expected_size: int) -> None:
    """Validate a byte-string input and its required length."""

    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes")

    if len(value) != expected_size:
        raise ValueError(
            f"{name} must be exactly {expected_size} bytes"
        )


def _validate_counter(counter: int) -> None:
    """Validate an unsigned 64-bit generation counter."""

    if type(counter) is not int:
        raise TypeError("counter must be an integer")

    if not 0 <= counter <= MAX_COUNTER:
        raise ValueError("counter must be an unsigned 64-bit integer")


def _encode_counter(counter: int) -> bytes:
    """Encode a generation counter as an unsigned 64-bit big-endian value."""

    _validate_counter(counter)
    return counter.to_bytes(8, byteorder="big", signed=False)


@dataclass(frozen=True, slots=True)
class DerivedCredentials:
    """Neutral representation of a derived credential generation."""

    eid_d: bytes
    eid_v: bytes
    counter: int

    def __post_init__(self) -> None:
        _validate_bytes("eid_d", self.eid_d, EID_SIZE)
        _validate_bytes("eid_v", self.eid_v, EID_SIZE)
        _validate_counter(self.counter)


def derive_session_key(
    session_response: bytes,
    n_d: bytes,
    n_v: bytes,
    n_d2: bytes,
    a_v: bytes,
) -> bytes:
    """Derive the 128-bit V1.6 session key."""

    _validate_bytes(
        "session_response", session_response, PUF_RESPONSE_SIZE
    )
    _validate_bytes("n_d", n_d, NONCE_SIZE)
    _validate_bytes("n_v", n_v, NONCE_SIZE)
    _validate_bytes("n_d2", n_d2, NONCE_SIZE)
    _validate_bytes("a_v", a_v, AUTHENTICATOR_SIZE)

    derivation_input = (
        session_response
        + n_d
        + n_v
        + n_d2
        + sha256(a_v)
    )

    return sha256(derivation_input)[:KEY_SIZE]


def derive_next_credentials(
    session_key: bytes,
    eid_d_old: bytes,
    eid_v_old: bytes,
    counter_old: int,
) -> DerivedCredentials:
    """Derive the next Device and Verifier pseudonym generation."""

    _validate_bytes("session_key", session_key, KEY_SIZE)
    _validate_bytes("eid_d_old", eid_d_old, EID_SIZE)
    _validate_bytes("eid_v_old", eid_v_old, EID_SIZE)
    _validate_counter(counter_old)

    if counter_old == MAX_COUNTER:
        raise OverflowError("Credential generation counter exhausted")

    counter_new = counter_old + 1
    encoded_counter = _encode_counter(counter_new)

    eid_d_new = hmac_sha256(
        session_key,
        eid_d_old + encoded_counter,
    )[:EID_SIZE]

    eid_v_new = hmac_sha256(
        session_key,
        eid_v_old + encoded_counter,
    )[:EID_SIZE]

    if eid_d_new == eid_d_old:
        raise ValueError("Derived Device pseudonym equals the old pseudonym")

    if eid_v_new == eid_v_old:
        raise ValueError("Derived Verifier pseudonym equals the old pseudonym")

    return DerivedCredentials(
        eid_d=eid_d_new,
        eid_v=eid_v_new,
        counter=counter_new,
    )


def compute_m6_tag(
    session_key: bytes,
    n_d: bytes,
    n_v: bytes,
    n_d2: bytes,
) -> bytes:
    """Calculate the M6 credential-update authorization tag."""

    _validate_bytes("session_key", session_key, KEY_SIZE)
    _validate_bytes("n_d", n_d, NONCE_SIZE)
    _validate_bytes("n_v", n_v, NONCE_SIZE)
    _validate_bytes("n_d2", n_d2, NONCE_SIZE)

    message_data = b"\x06" + n_d + n_v + n_d2

    return hmac_sha256(session_key, message_data)[:TAG_SIZE]


def compute_m7_tag(
    eid_d_new: bytes,
    eid_v_new: bytes,
    counter_new: int,
) -> bytes:
    """Calculate the M7 Device synchronization authentication value."""

    _validate_bytes("eid_d_new", eid_d_new, EID_SIZE)
    _validate_bytes("eid_v_new", eid_v_new, EID_SIZE)
    encoded_counter = _encode_counter(counter_new)

    message_data = b"\x07" + eid_v_new + encoded_counter

    return hmac_sha256(eid_d_new, message_data)[:TAG_SIZE]


def compute_m8_tag(
    eid_v_new: bytes,
    eid_d_new: bytes,
    counter_new: int,
) -> bytes:
    """Calculate the M8 Verifier synchronization authentication value."""

    _validate_bytes("eid_v_new", eid_v_new, EID_SIZE)
    _validate_bytes("eid_d_new", eid_d_new, EID_SIZE)
    encoded_counter = _encode_counter(counter_new)

    message_data = b"\x08" + eid_d_new + encoded_counter

    return hmac_sha256(eid_v_new, message_data)[:TAG_SIZE]
