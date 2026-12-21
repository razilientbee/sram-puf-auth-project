
from hashlib import sha256
from pathlib import Path

import pytest

from puf_auth.device.credentials import CredentialVersion
from puf_auth.device.credential_store import DeviceCredentialStore
from puf_auth.device.protocol import DeviceProtocol
from puf_auth.device.session import DeviceSession

from puf_auth.puf.acquisition.file_capture import FileCaptureAcquisition
from puf_auth.puf.physical import PhysicalPufProvider
from puf_auth.puf.reference.persistence import (
    load_device_mapping,
    load_reference_vector,
)

from puf_auth.protocol_common.config import DEFAULT_PROTOCOL_CONFIG
from puf_auth.protocol_common.states import DeviceState, VerifierState

from puf_auth.verifier.credentials import (
    VerifierCredentialVersion,
    VerifierDeviceRecord,
)
from puf_auth.verifier.credential_store import VerifierCredentialStore
from puf_auth.verifier.protocol import VerifierProtocol
from puf_auth.verifier.session import VerifierSession


def test_physical_sram_puf_v16_authentication(tmp_path):
    """Verify one complete V1.6 session using a dedicated ESP32 SRAM capture."""

    config = DEFAULT_PROTOCOL_CONFIG

    project_root = Path(__file__).resolve().parents[1]

    reference_path = (
        project_root
        / "puf_characterization/data/reference_vectors/board_01/"
        / "reference_vector.json"
    )

    mapping_path = (
        project_root
        / "puf_characterization/data/reference_vectors/board_01/"
        / "device_logical_to_physical_mapping.csv"
    )

    # This is the original dedicated integration-test capture.
    # It must remain separate from the ten-trial experiment dataset.
    capture_path = (
        project_root
        / "puf_characterization/data/raw/test_acquisition_phase_1/"
        / "board_01/RTC_SLOW_TEST_CAP_001.txt"
    )

    if not capture_path.is_file():
        pytest.skip(
            "Dedicated physical integration capture is unavailable. "
            "The ten-trial experiment uses a separate capture dataset."
        )

    # Load the Verifier reference vector.
    reference_data = load_reference_vector(reference_path)

    assert reference_data["n_puf"] == config.n_puf

    reference_bits = tuple(
        int(bit) for bit in reference_data["reference_bits"]
    )

    # Load the Device-private physical mapping.
    device_mapping = load_device_mapping(mapping_path)

    # Configure physical SRAM acquisition and PUF extraction.
    acquisition = FileCaptureAcquisition(capture_path)

    puf_provider = PhysicalPufProvider(
        acquisition=acquisition,
        device_mapping=device_mapping,
    )

    # Provision matching initial credentials.
    initial_eid_d = bytes.fromhex(
        "00112233445566778899aabbccddeeff"
    )
    initial_eid_v = bytes.fromhex(
        "ffeeddccbbaa99887766554433221100"
    )

    device_credentials = CredentialVersion(
        eid_d=initial_eid_d,
        eid_v=initial_eid_v,
        counter=0,
    )

    device_store = DeviceCredentialStore(
        tmp_path / "device_credentials.json",
        device_credentials,
    )

    device_session = DeviceSession(
        credential_store=device_store,
        puf_provider=puf_provider,
        config=config,
    )

    device_protocol = DeviceProtocol(device_session)

    verifier_credentials = VerifierCredentialVersion(
        eid_d=initial_eid_d,
        eid_v=initial_eid_v,
        counter=0,
    )

    verifier_record = VerifierDeviceRecord(
        active=verifier_credentials,
        reference_bits=reference_bits,
        config=config,
    )

    verifier_store = VerifierCredentialStore(
        tmp_path / "verifier_credentials.json",
        config,
    )

    verifier_store.add_device(verifier_record)

    verifier_session = VerifierSession(
        credential_store=verifier_store,
        h_d=verifier_record.h_d,
        config=config,
    )

    verifier_protocol = VerifierProtocol(verifier_session)

    # M1: Device -> Verifier
    m1 = device_protocol.initiate_authentication()

    # M2: Verifier -> Device
    m2 = verifier_protocol.process_authentication_init(m1)
    device_protocol.process_auth_challenge(m2)

    # M3: Device -> Verifier
    m3 = device_protocol.generate_puf_response()

    # M4: Verifier -> Device
    m4 = verifier_protocol.process_puf_response(m3)
    m5 = device_protocol.process_verifier_confirmation(m4)

    # Verify session-key agreement.
    assert device_session.session_key is not None
    assert verifier_session.session_key is not None
    assert device_session.session_key == verifier_session.session_key

    # M5: Device -> Verifier
    m6 = verifier_protocol.process_device_confirmation(m5)

    # M6: Verifier -> Device
    m7 = device_protocol.process_credential_update_authorization(m6)

    # M7: Device -> Verifier
    m8 = verifier_protocol.process_credential_update_confirmation(m7)

    # M8: Verifier -> Device
    device_protocol.process_verifier_update_confirmation(m8)

    # Verify credential synchronization.
    device_active = device_store.active

    new_h_d = sha256(device_active.eid_d).digest()
    verifier_active = verifier_store.get_record(new_h_d).active

    assert device_active.eid_d == verifier_active.eid_d
    assert device_active.eid_v == verifier_active.eid_v
    assert device_active.counter == verifier_active.counter == 1

    assert not device_store.has_pending
    assert not verifier_store.has_pending(new_h_d)

    # Verify endpoint states.
    assert device_session.state is DeviceState.AUTH_READY
    assert verifier_session.state is VerifierState.AUTH_READY

    # Verify transient session material is cleared.
    assert device_session.session_key is None
    assert verifier_session.session_key is None
