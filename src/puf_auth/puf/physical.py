"""Physical SRAM PUF provider for the V1.6 authentication protocol."""

from typing import Sequence

from puf_auth.puf.acquisition.file_capture import (
    FileCaptureAcquisition,
    FileCaptureAcquisitionError,
)
from puf_auth.puf.extraction.response_extractor import (
    ResponseExtractionError,
    extract_challenge_response,
    extract_logical_response,
)
from puf_auth.puf.provider import PufProvider, PufProviderError


class PhysicalPufProvider(PufProvider):
    """Extract challenge-selected responses from physical SRAM captures."""

    def __init__(
        self,
        acquisition: FileCaptureAcquisition,
        device_mapping: Sequence[dict],
    ) -> None:
        super().__init__()

        if not isinstance(acquisition, FileCaptureAcquisition):
            raise TypeError(
                "acquisition must be a FileCaptureAcquisition instance"
            )

        if not isinstance(device_mapping, Sequence):
            raise TypeError("device_mapping must be a sequence")

        self._acquisition = acquisition
        self._device_mapping = tuple(device_mapping)

    def _extract_response(
        self,
        challenge_indices: Sequence[int],
    ) -> bytes:
        """Acquire SRAM data and extract the challenge-selected response."""

        try:
            raw_capture = self._acquisition.acquire()

            logical_bits = extract_logical_response(
                raw_capture,
                self._device_mapping,
            )

            return extract_challenge_response(
                logical_bits,
                challenge_indices,
            )

        except (
            FileCaptureAcquisitionError,
            ResponseExtractionError,
            TypeError,
            ValueError,
        ) as exc:
            raise PufProviderError(
                f"Physical SRAM PUF response extraction failed: {exc}"
            ) from exc