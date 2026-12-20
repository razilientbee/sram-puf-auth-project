
from collections.abc import Sequence

import pytest

from puf_auth.protocol_common.config import (
    DEFAULT_PROTOCOL_CONFIG,
    ProtocolConfig,
)
from puf_auth.puf.testing import DeterministicPufProvider


def make_reference(
    config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG,
) -> list[int]:
    """Create a reproducible alternating reference vector."""

    return [index % 2 for index in range(config.n_puf)]


def pack_bits(bits: Sequence[int]) -> bytes:
    """Pack bits in MSB-first order."""

    result = bytearray((len(bits) + 7) // 8)

    for position, bit in enumerate(bits):
        if bit:
            result[position // 8] |= 1 << (7 - position % 8)

    return bytes(result)


def test_provider_returns_expected_response() -> None:
    reference = make_reference()
    provider = DeterministicPufProvider(reference)
    challenge = list(range(256))

    response = provider.get_response(challenge)

    expected = pack_bits([reference[index] for index in challenge])
    assert response == expected
    assert len(response) == 32


def test_provider_preserves_challenge_order() -> None:
    reference = make_reference()
    provider = DeterministicPufProvider(reference)

    challenge = list(reversed(range(256)))

    response = provider.get_response(challenge)

    expected = pack_bits([reference[index] for index in challenge])
    assert response == expected


def test_provider_uses_msb_first_bit_order() -> None:
    reference = [0] * DEFAULT_PROTOCOL_CONFIG.n_puf
    reference[0] = 1
    reference[7] = 1

    provider = DeterministicPufProvider(reference)
    challenge = list(range(256))

    response = provider.get_response(challenge)

    assert response[0] == 0b10000001
    assert response[1] == 0


def test_provider_returns_immutable_reference() -> None:
    reference = make_reference()
    provider = DeterministicPufProvider(reference)

    assert isinstance(provider.reference_bits, tuple)
    assert provider.reference_bits == tuple(reference)


def test_provider_is_deterministic() -> None:
    reference = make_reference()
    provider = DeterministicPufProvider(reference)
    challenge = list(range(256))

    first_response = provider.get_response(challenge)
    second_response = provider.get_response(challenge)

    assert first_response == second_response


def test_provider_uses_custom_puf_domain() -> None:
    config = ProtocolConfig(n_puf=300)
    reference = make_reference(config)
    provider = DeterministicPufProvider(reference, config)

    challenge = list(range(256))
    response = provider.get_response(challenge)

    expected = pack_bits([reference[index] for index in challenge])

    assert response == expected
    assert len(response) == 32


@pytest.mark.parametrize(
    "reference",
    [
        [],
        [0] * 1510,
        [0] * 1512,
    ],
)
def test_provider_rejects_incorrect_reference_length(
    reference: list[int],
) -> None:
    with pytest.raises(ValueError):
        DeterministicPufProvider(reference)


@pytest.mark.parametrize(
    "invalid_bit",
    [
        2,
        -1,
        0.0,
        1.0,
        True,
        False,
        None,
        "1",
    ],
)
def test_provider_rejects_invalid_reference_bits(
    invalid_bit: object,
) -> None:
    reference: list[object] = make_reference()
    reference[0] = invalid_bit

    with pytest.raises(ValueError):
        DeterministicPufProvider(reference)  # type: ignore[arg-type]


def test_provider_rejects_invalid_configuration() -> None:
    with pytest.raises(TypeError):
        DeterministicPufProvider(
            make_reference(),
            config=None,  # type: ignore[arg-type]
        )
