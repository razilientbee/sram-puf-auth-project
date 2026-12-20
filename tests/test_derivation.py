
import pytest

from puf_auth.crypto.primitives import hmac_sha256, sha256
from puf_auth.protocol_common.derivation import (
    MAX_COUNTER,
    DerivedCredentials,
    compute_m6_tag,
    compute_m7_tag,
    compute_m8_tag,
    derive_next_credentials,
    derive_session_key,
)


def test_session_key_matches_v16_formula():
    response = bytes(range(32))
    n_d = bytes(range(16))
    n_v = bytes(range(16, 32))
    n_d2 = bytes(range(32, 48))
    a_v = bytes(range(32))

    expected = sha256(
        response + n_d + n_v + n_d2 + sha256(a_v)
    )[:16]

    assert derive_session_key(response, n_d, n_v, n_d2, a_v) == expected


def test_session_key_is_deterministic():
    values = (
        bytes(range(32)),
        bytes(range(16)),
        bytes(range(16, 32)),
        bytes(range(32, 48)),
        bytes(range(32)),
    )

    assert derive_session_key(*values) == derive_session_key(*values)


def test_session_key_changes_when_response_changes():
    values = [
        bytes(range(32)),
        bytes(range(16)),
        bytes(range(16, 32)),
        bytes(range(32, 48)),
        bytes(range(32)),
    ]

    original = derive_session_key(*values)
    values[0] = bytes([values[0][0] ^ 1]) + values[0][1:]

    assert derive_session_key(*values) != original


def test_derive_next_credentials_matches_v16_formula():
    session_key = bytes(range(16))
    eid_d_old = bytes(range(16))
    eid_v_old = bytes(range(16, 32))
    counter_old = 7

    result = derive_next_credentials(
        session_key,
        eid_d_old,
        eid_v_old,
        counter_old,
    )

    counter_new = 8
    encoded_counter = counter_new.to_bytes(8, "big")

    expected_d = hmac_sha256(
        session_key,
        eid_d_old + encoded_counter,
    )[:16]

    expected_v = hmac_sha256(
        session_key,
        eid_v_old + encoded_counter,
    )[:16]

    assert result == DerivedCredentials(
        eid_d=expected_d,
        eid_v=expected_v,
        counter=counter_new,
    )


def test_derived_credentials_are_deterministic():
    values = (
        bytes(range(16)),
        bytes(range(16, 32)),
        bytes(range(32, 48)),
        4,
    )

    assert derive_next_credentials(*values) == derive_next_credentials(*values)


def test_derive_next_credentials_rejects_counter_overflow():
    with pytest.raises(OverflowError):
        derive_next_credentials(
            bytes(16),
            bytes(range(16)),
            bytes(range(16, 32)),
            MAX_COUNTER,
        )


def test_m6_tag_matches_v16_formula():
    session_key = bytes(range(16))
    n_d = bytes(range(16))
    n_v = bytes(range(16, 32))
    n_d2 = bytes(range(32, 48))

    expected = hmac_sha256(
        session_key,
        b"\x06" + n_d + n_v + n_d2,
    )[:16]

    assert compute_m6_tag(session_key, n_d, n_v, n_d2) == expected


def test_m7_tag_matches_v16_formula():
    eid_d = bytes(range(16))
    eid_v = bytes(range(16, 32))
    counter = 9

    expected = hmac_sha256(
        eid_d,
        b"\x07" + eid_v + counter.to_bytes(8, "big"),
    )[:16]

    assert compute_m7_tag(eid_d, eid_v, counter) == expected


def test_m8_tag_matches_v16_formula():
    eid_v = bytes(range(16))
    eid_d = bytes(range(16, 32))
    counter = 9

    expected = hmac_sha256(
        eid_v,
        b"\x08" + eid_d + counter.to_bytes(8, "big"),
    )[:16]

    assert compute_m8_tag(eid_v, eid_d, counter) == expected


def test_device_and_verifier_compute_matching_sync_values():
    session_key = bytes(range(16))
    old_d = bytes(range(16))
    old_v = bytes(range(16, 32))

    device_result = derive_next_credentials(
        session_key, old_d, old_v, 12
    )
    verifier_result = derive_next_credentials(
        session_key, old_d, old_v, 12
    )

    assert device_result == verifier_result

    assert compute_m7_tag(
        device_result.eid_d,
        device_result.eid_v,
        device_result.counter,
    ) == compute_m7_tag(
        verifier_result.eid_d,
        verifier_result.eid_v,
        verifier_result.counter,
    )

    assert compute_m8_tag(
        device_result.eid_v,
        device_result.eid_d,
        device_result.counter,
    ) == compute_m8_tag(
        verifier_result.eid_v,
        verifier_result.eid_d,
        verifier_result.counter,
    )


@pytest.mark.parametrize(
    ("function", "args"),
    [
        (derive_session_key, (b"x", bytes(16), bytes(16), bytes(16), bytes(32))),
        (derive_session_key, (bytes(32), b"x", bytes(16), bytes(16), bytes(32))),
        (derive_session_key, (bytes(32), bytes(16), b"x", bytes(16), bytes(32))),
        (derive_session_key, (bytes(32), bytes(16), bytes(16), b"x", bytes(32))),
        (derive_session_key, (bytes(32), bytes(16), bytes(16), bytes(16), b"x")),
        (derive_next_credentials, (b"x", bytes(16), bytes(16), 0)),
        (derive_next_credentials, (bytes(16), b"x", bytes(16), 0)),
        (derive_next_credentials, (bytes(16), bytes(16), b"x", 0)),
        (compute_m6_tag, (b"x", bytes(16), bytes(16), bytes(16))),
        (compute_m7_tag, (b"x", bytes(16), 0)),
        (compute_m8_tag, (b"x", bytes(16), 0)),
    ],
)
def test_derivation_functions_reject_invalid_lengths(function, args):
    with pytest.raises((TypeError, ValueError)):
        function(*args)


@pytest.mark.parametrize(
    "counter",
    [-1, MAX_COUNTER + 1, True, 1.5],
)
def test_counter_encoding_rejects_invalid_values(counter):
    with pytest.raises((TypeError, ValueError)):
        compute_m7_tag(bytes(16), bytes(16), counter)


def test_derived_credentials_validate_fields():
    with pytest.raises(ValueError):
        DerivedCredentials(bytes(15), bytes(16), 1)

    with pytest.raises(ValueError):
        DerivedCredentials(bytes(16), bytes(15), 1)

    with pytest.raises(ValueError):
        DerivedCredentials(bytes(16), bytes(16), -1)