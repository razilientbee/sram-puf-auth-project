"""Run ten consecutive V1.6 authentication trials using physical SRAM captures."""

from hashlib import sha256
import hmac
from pathlib import Path
import tempfile
from typing import Callable, TypeVar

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

from experiments.phase_1.trial_logger import TrialLogger


T = TypeVar("T")


def run_stage(
    logger: TrialLogger,
    stage: str,
    operation: Callable[[], T],
) -> T:
    """Execute and time one protocol stage, recording success or failure."""

    logger.start_stage(stage)

    try:
        result = operation()
    except Exception as exc:
        logger.finish_stage(
            stage,
            "FAILURE",
            error_type=type(exc).__name__,
        )
        raise

    logger.finish_stage(stage, "SUCCESS")
    return result


def log_message(
    logger: TrialLogger,
    direction: str,
    message_type: str,
) -> None:
    """Record a simulated in-process message handoff without its payload."""

    logger.record(
        f"MESSAGE_{direction}_{message_type}",
        "HANDED_OFF",
        message_type=message_type,
    )


def run_all_trials(project_root: Path | None = None) -> list[dict]:
    """Execute ten sequential physical SRAM PUF authentication trials."""

    if project_root is None:
        project_root = Path(__file__).resolve().parents[2]
    else:
        project_root = Path(project_root).resolve()

    config = DEFAULT_PROTOCOL_CONFIG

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

    capture_directory = (
        project_root
        / "puf_characterization/data/raw/"
        / "test_acquisition_phase_1_board_01"
    )

    log_directory = (
        project_root
        / "logs/phase_1_physical_authentication"
    )

    # Define the ten capture files explicitly to preserve trial ordering.
    capture_paths = [
        capture_directory / f"RTC_SLOW_TEST_CAP_{index:03d}.txt"
        for index in range(1, 11)
    ]

    # Validate the required input artifacts before changing credentials.
    required_paths = [
        reference_path,
        mapping_path,
        *capture_paths,
    ]

    missing_paths = [
        path for path in required_paths if not path.is_file()
    ]

    if missing_paths:
        missing = "\n".join(str(path) for path in missing_paths)
        raise FileNotFoundError(
            f"Required Phase 1 input files are missing:\n{missing}"
        )

    # Load the fixed Board 1 reference and Device-private mapping once.
    reference_data = load_reference_vector(reference_path)

    if reference_data["n_puf"] != config.n_puf:
        raise ValueError(
            "Reference vector size does not match protocol configuration"
        )

    reference_bits = tuple(
        int(bit) for bit in reference_data["reference_bits"]
    )

    device_mapping = load_device_mapping(mapping_path)

    if len(reference_bits) != config.n_puf:
        raise ValueError("Loaded reference vector has an invalid length")

    if len(device_mapping) != config.n_puf:
        raise ValueError("Loaded Device mapping has an invalid length")

    # Initial credentials are provisioned once and retained across trials.
    initial_eid_d = bytes.fromhex(
        "00112233445566778899aabbccddeeff"
    )
    initial_eid_v = bytes.fromhex(
        "ffeeddccbbaa99887766554433221100"
    )

    initial_device_credentials = CredentialVersion(
        eid_d=initial_eid_d,
        eid_v=initial_eid_v,
        counter=0,
    )

    initial_verifier_credentials = VerifierCredentialVersion(
        eid_d=initial_eid_d,
        eid_v=initial_eid_v,
        counter=0,
    )

    results: list[dict] = []

    # Temporary stores prevent experimental credentials from modifying
    # any retained project credentials or previous test artifacts.
    with tempfile.TemporaryDirectory(
        prefix="phase1_physical_auth_"
    ) as temporary_directory:

        temporary_path = Path(temporary_directory)

        device_store = DeviceCredentialStore(
            temporary_path / "device_credentials.json",
            initial_device_credentials,
        )

        verifier_store = VerifierCredentialStore(
            temporary_path / "verifier_credentials.json",
            config,
        )

        verifier_record = VerifierDeviceRecord(
            active=initial_verifier_credentials,
            reference_bits=reference_bits,
            config=config,
        )

        verifier_store.add_device(verifier_record)

        # Create the Device and Verifier sessions once.
        # Their credentials and counters evolve across all ten trials.
        first_acquisition = FileCaptureAcquisition(capture_paths[0])

        first_provider = PhysicalPufProvider(
            acquisition=first_acquisition,
            device_mapping=device_mapping,
        )

        device_session = DeviceSession(
            credential_store=device_store,
            puf_provider=first_provider,
            config=config,
        )

        device_protocol = DeviceProtocol(device_session)

        verifier_session = VerifierSession(
            credential_store=verifier_store,
            h_d=verifier_record.h_d,
            config=config,
        )

        verifier_protocol = VerifierProtocol(verifier_session)

        # Execute trials sequentially. A failure terminates the sequence.
        for trial_id, capture_path in enumerate(capture_paths, start=1):

            logger = TrialLogger(
                log_directory=log_directory,
                trial_id=trial_id,
                capture_file=capture_path.name,
            )

            counter_before = device_store.active.counter

            try:
                logger.record(
                    "CAPTURE_INPUT",
                    "SELECTED",
                    capture_file=capture_path.name,
                    capture_bytes=256,
                    counter_before=counter_before,
                )

                # Replace only the physical PUF provider.
                # Device and Verifier sessions remain unchanged.
                acquisition = FileCaptureAcquisition(capture_path)

                device_session.puf_provider = PhysicalPufProvider(
                    acquisition=acquisition,
                    device_mapping=device_mapping,
                )

                # M1: Device -> Verifier
                m1 = run_stage(
                    logger,
                    "DEVICE_M1_INITIATION",
                    device_protocol.initiate_authentication,
                )
                log_message(logger, "DEVICE_TO_VERIFIER", "M1")

                # M2: Verifier -> Device
                m2 = run_stage(
                    logger,
                    "VERIFIER_M2_CHALLENGE_GENERATION",
                    lambda: verifier_protocol.process_authentication_init(m1),
                )
                log_message(logger, "VERIFIER_TO_DEVICE", "M2")

                run_stage(
                    logger,
                    "DEVICE_M2_CHALLENGE_VALIDATION",
                    lambda: device_protocol.process_auth_challenge(m2),
                )

                # M3: Device -> Verifier.
                # This stage includes physical capture acquisition,
                # logical response extraction and syndrome generation.
                m3 = run_stage(
                    logger,
                    "DEVICE_M3_PHYSICAL_PUF_RESPONSE",
                    device_protocol.generate_puf_response,
                )
                log_message(logger, "DEVICE_TO_VERIFIER", "M3")

                # M4: Verifier -> Device.
                # Successful processing includes BCH reconciliation.
                m4 = run_stage(
                    logger,
                    "VERIFIER_M3_RECONCILIATION_M4_GENERATION",
                    lambda: verifier_protocol.process_puf_response(m3),
                )
                logger.record(
                    "BCH_RECONCILIATION",
                    "SUCCESS",
                    bch_reconciliation=True,
                )
                log_message(logger, "VERIFIER_TO_DEVICE", "M4")

                # Device verifies Verifier confirmation and generates M5.
                m5 = run_stage(
                    logger,
                    "DEVICE_M4_VERIFICATION_M5_GENERATION",
                    lambda: device_protocol.process_verifier_confirmation(m4),
                )
                logger.record(
                    "DEVICE_AUTHENTICATION_OF_VERIFIER",
                    "SUCCESS",
                    device_authenticated_verifier=True,
                )
                log_message(logger, "DEVICE_TO_VERIFIER", "M5")

                # Check independent session-key agreement.
                device_key = device_session.session_key
                verifier_key = verifier_session.session_key

                key_match = (
                    device_key is not None
                    and verifier_key is not None
                    and hmac.compare_digest(device_key, verifier_key)
                )

                logger.record(
                    "SESSION_KEY_AGREEMENT",
                    "SUCCESS" if key_match else "FAILURE",
                    session_key_match=key_match,
                )

                if not key_match:
                    raise RuntimeError("Session-key agreement failed")

                # Verifier verifies Device confirmation and generates M6.
                m6 = run_stage(
                    logger,
                    "VERIFIER_M5_VERIFICATION_M6_GENERATION",
                    lambda: verifier_protocol.process_device_confirmation(m5),
                )
                logger.record(
                    "VERIFIER_AUTHENTICATION_OF_DEVICE",
                    "SUCCESS",
                    verifier_authenticated_device=True,
                )
                log_message(logger, "VERIFIER_TO_DEVICE", "M6")

                # Device validates credential-update authorization and M7.
                m7 = run_stage(
                    logger,
                    "DEVICE_M6_AUTHORIZATION_M7_GENERATION",
                    lambda: device_protocol.process_credential_update_authorization(m6),
                )
                log_message(logger, "DEVICE_TO_VERIFIER", "M7")

                # Verifier validates M7, commits its credentials and creates M8.
                m8 = run_stage(
                    logger,
                    "VERIFIER_M7_CONFIRMATION_M8_GENERATION",
                    lambda: verifier_protocol.process_credential_update_confirmation(m7),
                )
                log_message(logger, "VERIFIER_TO_DEVICE", "M8")

                # Device validates M8 and commits its credentials.
                run_stage(
                    logger,
                    "DEVICE_M8_CONFIRMATION",
                    lambda: device_protocol.process_verifier_update_confirmation(m8),
                )

                # Verify final credential synchronization.
                device_active = device_store.active
                new_h_d = sha256(device_active.eid_d).digest()

                verifier_active = verifier_store.get_record(new_h_d).active

                credentials_synchronized = (
                    device_active.eid_d == verifier_active.eid_d
                    and device_active.eid_v == verifier_active.eid_v
                    and device_active.counter == verifier_active.counter
                )

                pending_credentials_cleared = (
                    not device_store.has_pending
                    and not verifier_store.has_pending(new_h_d)
                )

                logger.record(
                    "CREDENTIAL_SYNCHRONIZATION",
                    "SUCCESS" if credentials_synchronized else "FAILURE",
                    counter_after=device_active.counter,
                    credentials_synchronized=credentials_synchronized,
                    pending_credentials_cleared=pending_credentials_cleared,
                )

                if not credentials_synchronized:
                    raise RuntimeError(
                        "Device and Verifier credentials do not match"
                    )

                if not pending_credentials_cleared:
                    raise RuntimeError(
                        "Pending credentials remain after synchronization"
                    )

                # Verify endpoint states.
                states_ready = (
                    device_session.state is DeviceState.AUTH_READY
                    and verifier_session.state is VerifierState.AUTH_READY
                )

                logger.record(
                    "ENDPOINT_STATES",
                    "SUCCESS" if states_ready else "FAILURE",
                    device_state=device_session.state.name,
                    verifier_state=verifier_session.state.name,
                )

                if not states_ready:
                    raise RuntimeError(
                        "One or both endpoints are not AUTH_READY"
                    )

                # Verify transient session material has been cleared.
                transient_material_cleared = (
                    device_session.session_key is None
                    and verifier_session.session_key is None
                )

                logger.record(
                    "TRANSIENT_MATERIAL",
                    "SUCCESS" if transient_material_cleared else "FAILURE",
                    result=(
                        "cleared"
                        if transient_material_cleared
                        else "not_cleared"
                    ),
                )

                if not transient_material_cleared:
                    raise RuntimeError(
                        "Transient session material was not cleared"
                    )

                counter_after = device_store.active.counter

                if counter_after != counter_before + 1:
                    raise RuntimeError(
                        "Credential counter did not advance exactly once"
                    )

                logger.finish_trial(
                    "SUCCESS",
                    counter_before=counter_before,
                    counter_after=counter_after,
                    session_key_match=True,
                    credentials_synchronized=True,
                    device_state=device_session.state.name,
                    verifier_state=verifier_session.state.name,
                )

                results.append(
                    {
                        "trial_id": trial_id,
                        "capture_file": capture_path.name,
                        "result": "SUCCESS",
                        "counter_before": counter_before,
                        "counter_after": counter_after,
                        "session_key_match": True,
                        "credentials_synchronized": True,
                        "log_file": str(logger.path),
                    }
                )

            except Exception as exc:
                # Record the failure without exposing exception contents
                # that could potentially contain protocol material.
                try:
                    logger.record(
                        "TRIAL_FAILURE",
                        "FAILURE",
                        error_type=type(exc).__name__,
                    )

                    logger.finish_trial(
                        "FAILURE",
                        counter_before=counter_before,
                        counter_after=device_store.active.counter,
                        error_type=type(exc).__name__,
                        device_state=device_session.state.name,
                        verifier_state=verifier_session.state.name,
                    )
                finally:
                    results.append(
                        {
                            "trial_id": trial_id,
                            "capture_file": capture_path.name,
                            "result": "FAILURE",
                            "counter_before": counter_before,
                            "counter_after": device_store.active.counter,
                            "error_type": type(exc).__name__,
                            "log_file": str(logger.path),
                        }
                    )

                # Do not continue after a failed authentication cycle.
                raise RuntimeError(
                    f"Trial {trial_id} failed. "
                    f"See log: {logger.path}. "
                    "Remaining trials were not executed."
                ) from exc

    return results


if __name__ == "__main__":
    trial_results = run_all_trials()

    print("\nPhase 1 physical authentication results")
    print("---------------------------------------")

    for result in trial_results:
        print(
            f"Trial {result['trial_id']:03d}: "
            f"{result['result']} | "
            f"{result['capture_file']} | "
            f"counter {result['counter_before']} -> "
            f"{result['counter_after']}"
        )

    print(f"\nCompleted trials: {len(trial_results)}")