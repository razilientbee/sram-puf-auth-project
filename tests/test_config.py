import pytest

from puf_auth.protocol_common.config import (
    DEFAULT_PROTOCOL_CONFIG,
    ProtocolConfig,
)


def test_default_configuration():
    config = DEFAULT_PROTOCOL_CONFIG

    assert config.n_puf == 1511
    assert config.challenge_size == 256
    assert config.challenge_index_width == 11
    assert config.packed_challenge_size == 352


def test_derived_parameters_change_with_puf_domain():
    config = ProtocolConfig(n_puf=2048)

    assert config.challenge_index_width == 11
    assert config.packed_challenge_size == 352

    config = ProtocolConfig(n_puf=2049)

    assert config.challenge_index_width == 12
    assert config.packed_challenge_size == 384


def test_rejects_insufficient_puf_domain():
    with pytest.raises(ValueError):
        ProtocolConfig(n_puf=255)


@pytest.mark.parametrize("challenge_size", [0, 255, 257])
def test_rejects_invalid_challenge_size(challenge_size):
    with pytest.raises(ValueError):
        ProtocolConfig(challenge_size=challenge_size)


def test_rejects_non_integer_puf_domain():
    with pytest.raises(TypeError):
        ProtocolConfig(n_puf=1511.5)


def test_timeout_is_unset_by_default():
    assert DEFAULT_PROTOCOL_CONFIG.session_timeout_seconds is None


def test_accepts_configured_timeout():
    config = ProtocolConfig(session_timeout_seconds=30.0)

    assert config.session_timeout_seconds == 30.0


def test_rejects_invalid_timeout():
    with pytest.raises(ValueError):
        ProtocolConfig(session_timeout_seconds=-1)