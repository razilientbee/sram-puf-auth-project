import pytest

from puf_auth.protocol_common.challenge import (
    generate_challenge,
    pack_challenge,
    unpack_challenge,
)
from puf_auth.protocol_common.config import ProtocolConfig


def test_generate_challenge_default_configuration():
    challenge = generate_challenge()

    assert len(challenge) == 256
    assert len(set(challenge)) == 256
    assert all(0 <= index < 1511 for index in challenge)


def test_generate_challenge_custom_configuration():
    config = ProtocolConfig(n_puf=2049)
    challenge = generate_challenge(config)

    assert len(challenge) == 256
    assert len(set(challenge)) == 256
    assert all(0 <= index < 2049 for index in challenge)


def test_default_challenge_round_trip():
    challenge = generate_challenge()

    encoded = pack_challenge(challenge)
    decoded = unpack_challenge(encoded)

    assert len(encoded) == 352
    assert decoded == challenge


def test_custom_domain_challenge_round_trip():
    config = ProtocolConfig(n_puf=2049)
    challenge = generate_challenge(config)

    encoded = pack_challenge(challenge, config)
    decoded = unpack_challenge(encoded, config)

    assert len(encoded) == 384
    assert decoded == challenge


def test_rejects_wrong_challenge_size():
    with pytest.raises(ValueError):
        pack_challenge([0, 1, 2])


def test_rejects_duplicate_indices():
    challenge = list(range(256))
    challenge[-1] = challenge[0]

    with pytest.raises(ValueError):
        pack_challenge(challenge)


def test_rejects_out_of_range_indices():
    challenge = list(range(256))
    challenge[-1] = 1511

    with pytest.raises(ValueError):
        pack_challenge(challenge)


def test_rejects_non_integer_indices():
    challenge = list(range(256))
    challenge[-1] = 1.5

    with pytest.raises(ValueError):
        pack_challenge(challenge)


def test_rejects_boolean_indices():
    challenge = list(range(256))
    challenge[-1] = True

    with pytest.raises(ValueError):
        pack_challenge(challenge)


def test_rejects_wrong_encoded_length():
    with pytest.raises(ValueError):
        unpack_challenge(b"\x00")


def test_rejects_non_bytes_encoded_input():
    with pytest.raises(TypeError):
        unpack_challenge(bytearray(352))


def test_custom_domain_with_nine_bit_indices_round_trip():
    config = ProtocolConfig(n_puf=300)
    challenge = generate_challenge(config)

    encoded = pack_challenge(challenge, config)
    decoded = unpack_challenge(encoded, config)

    assert len(challenge) == 256
    assert config.challenge_index_width == 9
    assert len(encoded) == 288
    assert decoded == challenge
