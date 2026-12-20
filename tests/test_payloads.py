import pytest

from puf_auth.protocol_common.config import ProtocolConfig
from puf_auth.protocol_common.payloads import (
    M1Payload,
    M2Payload,
    M3Payload,
    M4Payload,
    M5Payload,
    M6Payload,
    M7Payload,
    M8Payload,
)


def test_m1_payload():
    payload = M1Payload(b"H" * 32, b"N" * 16)

    assert len(payload.h_d) == 32
    assert len(payload.n_d) == 16


def test_m2_payload():
    payload = M2Payload(
        b"N" * 16,
        b"C" * 352,
        b"A" * 32,
    )

    assert len(payload.c_v_j) == 352


def test_m2_supports_custom_puf_domain():
    config = ProtocolConfig(n_puf=2049)

    payload = M2Payload(
        b"N" * 16,
        b"C" * 384,
        b"A" * 32,
        config=config,
    )

    assert len(payload.c_v_j) == 384


def test_m3_payload():
    payload = M3Payload(b"N" * 16, b"S" * 9)

    assert len(payload.s_d) == 9


def test_m4_payload():
    payload = M4Payload(
        b"N" * 16,
        b"C" * 16,
        b"T" * 16,
    )

    assert len(payload.n_a) == 16
    assert len(payload.c_a) == 16
    assert len(payload.t_a) == 16


def test_m5_payload():
    payload = M5Payload(
        b"N" * 16,
        b"C" * 16,
        b"T" * 16,
    )

    assert len(payload.n_b) == 16


@pytest.mark.parametrize(
    "payload_class, field_name",
    [
        (M6Payload, "t_c"),
        (M7Payload, "t_d"),
        (M8Payload, "t_v"),
    ],
)
def test_credential_update_payloads(payload_class, field_name):
    payload = payload_class(b"T" * 16)

    assert len(getattr(payload, field_name)) == 16


def test_rejects_invalid_field_length():
    with pytest.raises(ValueError):
        M1Payload(b"H" * 31, b"N" * 16)


def test_rejects_non_bytes_field():
    with pytest.raises(TypeError):
        M1Payload("H" * 32, b"N" * 16)


def test_rejects_invalid_m6_tag_length():
    with pytest.raises(ValueError):
        M6Payload(b"T" * 15)


def test_rejects_invalid_configuration_type():
    with pytest.raises(TypeError):
        M2Payload(
            b"N" * 16,
            b"C" * 352,
            b"A" * 32,
            config="invalid",
        )