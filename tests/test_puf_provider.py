
from collections.abc import Sequence
from pathlib import Path

import pytest

from puf_auth.protocol_common.config import (
    DEFAULT_PROTOCOL_CONFIG,
    ProtocolConfig,
)
from puf_auth.puf.provider import (
    PufProvider,
    PufProviderError,
)


class DummyPufProvider(PufProvider):
    """Test implementation returning a fixed response."""

    def __init__(
        self,
        response: bytes = bytes(32),
        config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG,
    ) -> None:
        super().__init__(config)
        self.response = response
        self.extraction_calls = 0
        self.last_challenge: Sequence[int] | None = None

    def _extract_response(
        self,
        challenge_indices: Sequence[int],
    ) -> bytes:
        self.extraction_calls += 1
        self.last_challenge = challenge_indices
        return self.response


def make_challenge(
    config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG,
) -> list[int]:
    return list(range(config.challenge_size))


def test_provider_accepts_valid_challenge() -> None:
    provider = DummyPufProvider()
    challenge = make_challenge()

    response = provider.get_response(challenge)

    assert response == bytes(32)
    assert provider.extraction_calls == 1
    assert provider.last_challenge == challenge


def test_provider_preserves_challenge_order() -> None:
    provider = DummyPufProvider()
    challenge = list(reversed(make_challenge()))

    provider.get_response(challenge)

    assert provider.last_challenge == challenge


def test_provider_rejects_abstract_instantiation() -> None:
    with pytest.raises(TypeError):
        PufProvider()  # type: ignore[abstract]


@pytest.mark.parametrize(
    "challenge",
    [
        None,
        "invalid",
        b"\x00" * 256,
        bytearray(256),
        123,
    ],
)
def test_provider_rejects_non_sequence_challenge(
    challenge: object,
) -> None:
    provider = DummyPufProvider()

    with pytest.raises(TypeError):
        provider.get_response(challenge)  # type: ignore[arg-type]

    assert provider.extraction_calls == 0


@pytest.mark.parametrize(
    "challenge",
    [
        [],
        list(range(255)),
        list(range(257)),
    ],
)
def test_provider_rejects_wrong_challenge_size(
    challenge: list[int],
) -> None:
    provider = DummyPufProvider()

    with pytest.raises(ValueError):
        provider.get_response(challenge)

    assert provider.extraction_calls == 0


def test_provider_rejects_duplicate_indices() -> None:
    provider = DummyPufProvider()
    challenge = make_challenge()
    challenge[-1] = challenge[0]

    with pytest.raises(ValueError):
        provider.get_response(challenge)

    assert provider.extraction_calls == 0


@pytest.mark.parametrize(
    "invalid_index",
    [
        -1,
        DEFAULT_PROTOCOL_CONFIG.n_puf,
    ],
)
def test_provider_rejects_out_of_range_indices(
    invalid_index: int,
) -> None:
    provider = DummyPufProvider()
    challenge = make_challenge()
    challenge[-1] = invalid_index

    with pytest.raises(ValueError):
        provider.get_response(challenge)

    assert provider.extraction_calls == 0


@pytest.mark.parametrize(
    "invalid_index",
    [
        1.5,
        "1",
        True,
        None,
    ],
)
def test_provider_rejects_non_integer_indices(
    invalid_index: object,
) -> None:
    provider = DummyPufProvider()
    challenge: list[object] = make_challenge()
    challenge[-1] = invalid_index

    with pytest.raises(TypeError):
        provider.get_response(challenge)  # type: ignore[arg-type]

    assert provider.extraction_calls == 0


@pytest.mark.parametrize(
    "response",
    [
        None,
        bytearray(32),
        "0" * 32,
        [0] * 32,
    ],
)
def test_provider_rejects_non_bytes_response(
    response: object,
) -> None:
    provider = DummyPufProvider(
        response=response,  # type: ignore[arg-type]
    )

    with pytest.raises(PufProviderError):
        provider.get_response(make_challenge())


@pytest.mark.parametrize(
    "response",
    [
        b"",
        bytes(31),
        bytes(33),
    ],
)
def test_provider_rejects_incorrect_response_length(
    response: bytes,
) -> None:
    provider = DummyPufProvider(response=response)

    with pytest.raises(PufProviderError):
        provider.get_response(make_challenge())


def test_provider_accepts_custom_puf_domain() -> None:
    config = ProtocolConfig(n_puf=300)
    provider = DummyPufProvider(config=config)
    challenge = list(range(256))

    response = provider.get_response(challenge)

    assert response == bytes(32)
    assert provider.config == config


def test_provider_rejects_invalid_configuration() -> None:
    with pytest.raises(TypeError):
        DummyPufProvider(config=None)  # type: ignore[arg-type]


def test_provider_uses_configured_response_size() -> None:
    config = ProtocolConfig(n_puf=300)
    provider = DummyPufProvider(
        response=bytes(31),
        config=config,
    )

    with pytest.raises(PufProviderError):
        provider.get_response(list(range(256)))
