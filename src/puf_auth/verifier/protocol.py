
"""Verifier-side V1.6 authentication protocol handler."""

import hmac
import secrets

from puf_auth.crypto.primitives import (
    ascon_encrypt,
    ascon_decrypt,
    hmac_sha256,
)
from puf_auth.protocol_common.challenge import (
    generate_challenge,
    pack_challenge,
)
from puf_auth.protocol_common.derivation import (
    compute_m6_tag,
    compute_m7_tag,
    compute_m8_tag,
    derive_next_credentials,
    derive_session_key,
)
from puf_auth.protocol_common.messages import MessageType, ProtocolMessage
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
from puf_auth.protocol_common.states import VerifierState
from puf_auth.reconciliation.bch import reconcile_response
from puf_auth.verifier.credentials import VerifierCredentialVersion
from puf_auth.verifier.session import VerifierSession


class VerifierProtocolError(Exception):
    """Raised when Verifier-side protocol processing fails."""


class VerifierProtocol:
    """Process Verifier-side V1.6 authentication messages."""

    def __init__(self, session: VerifierSession) -> None:
        if not isinstance(session, VerifierSession):
            raise TypeError("session must be a VerifierSession instance")

        self._session = session

    @property
    def session(self) -> VerifierSession:
        """Return the associated Verifier session."""

        return self._session

    def process_authentication_init(
        self,
        message: ProtocolMessage,
    ) -> ProtocolMessage:
        """Validate M1 and construct M2."""

        if self._session.state not in (
            VerifierState.WAIT_AUTH_INIT,
            VerifierState.AUTH_READY,
        ):
            raise VerifierProtocolError(
                "Verifier must be in WAIT_AUTH_INIT or AUTH_READY to process M1"
            )

        try:
            if not isinstance(message, ProtocolMessage):
                raise VerifierProtocolError(
                    "M1 input must be a ProtocolMessage"
                )

            if message.message_type is not MessageType.M1_AUTH_INIT:
                raise VerifierProtocolError("Expected M1_AUTH_INIT")

            if not isinstance(message.payload, M1Payload):
                raise VerifierProtocolError(
                    "M1 message contains an invalid payload type"
                )

            payload = message.payload

            if payload.h_d != self._session.h_d:
                raise VerifierProtocolError(
                    "M1 Device identity does not match the session"
                )

            record = self._session.credential_store.get_record(
                self._session.h_d
            )

            n_v = secrets.token_bytes(
                self._session.config.nonce_size
            )

            challenge_indices = generate_challenge(
                self._session.config
            )

            packed_challenge = pack_challenge(
                challenge_indices,
                self._session.config,
            )

            a_v = hmac_sha256(
                record.active.eid_d,
                (
                    b"\x02"
                    + payload.n_d
                    + n_v
                    + packed_challenge
                ),
            )

            m2_payload = M2Payload(
                n_v=n_v,
                c_v_j=packed_challenge,
                a_v=a_v,
                config=self._session.config,
            )

            m2_message = ProtocolMessage(
                MessageType.M2_AUTH_CHALLENGE,
                m2_payload,
            )

            self._session.n_d = payload.n_d
            self._session.n_v = n_v
            self._session.challenge_indices = tuple(challenge_indices)
            self._session.a_v = a_v
            self._session.state = VerifierState.WAIT_PUF_RESPONSE

            return m2_message

        except Exception:
            self._session.clear_transient_material()
            self._session.state = VerifierState.FAILED
            raise

    def process_puf_response(
        self,
        message: ProtocolMessage,
    ) -> ProtocolMessage:
        """Process M3, reconcile the PUF response, and construct M4."""

        if self._session.state is not VerifierState.WAIT_PUF_RESPONSE:
            raise VerifierProtocolError(
                "Verifier must be in WAIT_PUF_RESPONSE to process M3"
            )

        try:
            if not isinstance(message, ProtocolMessage):
                raise VerifierProtocolError(
                    "M3 input must be a ProtocolMessage"
                )

            if message.message_type is not MessageType.M3_PUF_RESPONSE:
                raise VerifierProtocolError(
                    "Expected M3_PUF_RESPONSE"
                )

            if not isinstance(message.payload, M3Payload):
                raise VerifierProtocolError(
                    "M3 message contains an invalid payload type"
                )

            if any(
                value is None
                for value in (
                    self._session.n_d,
                    self._session.n_v,
                    self._session.a_v,
                    self._session.challenge_indices,
                )
            ):
                raise VerifierProtocolError(
                    "Required M1/M2 session material is unavailable"
                )

            payload = message.payload

            record = self._session.credential_store.get_record(
                self._session.h_d
            )

            selected_bits = tuple(
                record.reference_bits[index]
                for index in self._session.challenge_indices
            )

            reference_response = bytes(
                sum(
                    selected_bits[start + offset]
                    << (7 - offset)
                    for offset in range(8)
                )
                for start in range(0, 256, 8)
            )

            reconciled_response = reconcile_response(
                reference_response=reference_response,
                device_syndrome=payload.s_d,
            )

            session_key = derive_session_key(
                session_response=reconciled_response,
                n_d=self._session.n_d,
                n_v=self._session.n_v,
                n_d2=payload.n_d2,
                a_v=self._session.a_v,
            )

            n_a = secrets.token_bytes(
                self._session.config.nonce_size
            )

            verifier_confirmation = bytes(
                left ^ right
                for left, right in zip(
                    self._session.n_v,
                    payload.n_d2,
                )
            )

            ciphertext, authentication_tag = ascon_encrypt(
                key=session_key,
                nonce=n_a,
                plaintext=verifier_confirmation,
                associated_data=b"\x04",
            )

            m4_payload = M4Payload(
                n_a=n_a,
                c_a=ciphertext,
                t_a=authentication_tag,
                config=self._session.config,
            )

            m4_message = ProtocolMessage(
                MessageType.M4_VERIFIER_CONFIRMATION,
                m4_payload,
            )

            self._session.n_d2 = payload.n_d2
            self._session.puf_syndrome = payload.s_d
            self._session.reconciled_response = reconciled_response
            self._session.session_key = session_key
            self._session.state = VerifierState.WAIT_KEY_CONFIRMATION

            return m4_message

        except Exception:
            self._session.clear_transient_material()
            self._session.state = VerifierState.FAILED
            raise

    def process_device_confirmation(
        self,
        message: ProtocolMessage,
    ) -> ProtocolMessage:
        """Validate M5, stage new credentials, and construct M6."""

        if self._session.state is not VerifierState.WAIT_KEY_CONFIRMATION:
            raise VerifierProtocolError(
                "Verifier must be in WAIT_KEY_CONFIRMATION to process M5"
            )

        try:
            if not isinstance(message, ProtocolMessage):
                raise VerifierProtocolError(
                    "M5 input must be a ProtocolMessage"
                )

            if message.message_type is not MessageType.M5_DEVICE_CONFIRMATION:
                raise VerifierProtocolError(
                    "Expected M5_DEVICE_CONFIRMATION"
                )

            if not isinstance(message.payload, M5Payload):
                raise VerifierProtocolError(
                    "M5 message contains an invalid payload type"
                )

            if any(
                value is None
                for value in (
                    self._session.n_d,
                    self._session.n_v,
                    self._session.n_d2,
                    self._session.session_key,
                )
            ):
                raise VerifierProtocolError(
                    "Required session material is unavailable"
                )

            payload = message.payload

            device_confirmation = ascon_decrypt(
                key=self._session.session_key,
                nonce=payload.n_b,
                ciphertext=payload.c_b,
                authentication_tag=payload.t_b,
                associated_data=b"\x05",
            )

            expected_confirmation = bytes(
                left ^ right
                for left, right in zip(
                    self._session.n_d,
                    self._session.n_d2,
                )
            )

            if not hmac.compare_digest(
                device_confirmation,
                expected_confirmation,
            ):
                raise VerifierProtocolError(
                    "M5 session-key confirmation failed"
                )

            if self._session.credential_store.has_pending(
                self._session.h_d
            ):
                raise VerifierProtocolError(
                    "A credential update is already pending"
                )

            record = self._session.credential_store.get_record(
                self._session.h_d
            )

            derived = derive_next_credentials(
                session_key=self._session.session_key,
                eid_d_old=record.active.eid_d,
                eid_v_old=record.active.eid_v,
                counter_old=record.active.counter,
            )

            pending_credentials = VerifierCredentialVersion(
                eid_d=derived.eid_d,
                eid_v=derived.eid_v,
                counter=derived.counter,
            )

            m6_tag = compute_m6_tag(
                session_key=self._session.session_key,
                n_d=self._session.n_d,
                n_v=self._session.n_v,
                n_d2=self._session.n_d2,
            )

            m6_payload = M6Payload(
                t_c=m6_tag,
                config=self._session.config,
            )

            m6_message = ProtocolMessage(
                MessageType.M6_CREDENTIAL_UPDATE_AUTH,
                m6_payload,
            )

            # Persist pending credentials only after M5 validation
            # and successful construction of M6.
            self._session.credential_store.stage_pending(
                self._session.h_d,
                pending_credentials,
            )

            self._session.derived_eid_d = derived.eid_d
            self._session.derived_eid_v = derived.eid_v
            self._session.derived_counter = derived.counter
            self._session.state = VerifierState.WAIT_SYNC_MESSAGE

            return m6_message

        except Exception:
            self._session.clear_transient_material()
            self._session.state = VerifierState.FAILED
            raise

    def process_credential_update_confirmation(
        self,
        message: ProtocolMessage,
    ) -> ProtocolMessage:
        """Validate M7, commit new credentials, and construct M8."""

        if self._session.state is not VerifierState.WAIT_SYNC_MESSAGE:
            raise VerifierProtocolError(
                "Verifier must be in WAIT_SYNC_MESSAGE to process M7"
            )

        try:
            if not isinstance(message, ProtocolMessage):
                raise VerifierProtocolError(
                    "M7 input must be a ProtocolMessage"
                )

            if (
                message.message_type
                is not MessageType.M7_DEVICE_UPDATE_CONFIRMATION
            ):
                raise VerifierProtocolError(
                    "Expected M7_DEVICE_UPDATE_CONFIRMATION"
                )

            if not isinstance(message.payload, M7Payload):
                raise VerifierProtocolError(
                    "M7 message contains an invalid payload type"
                )

            if any(
                value is None
                for value in (
                    self._session.derived_eid_d,
                    self._session.derived_eid_v,
                    self._session.derived_counter,
                )
            ):
                raise VerifierProtocolError(
                    "Pending credential derivation is unavailable"
                )

            pending = self._session.credential_store.get_pending(
                self._session.h_d
            )

            if pending is None:
                raise VerifierProtocolError(
                    "No pending credentials are available"
                )

            # Confirm that session-derived credentials match the
            # credentials persisted as pending.
            if (
                pending.eid_d != self._session.derived_eid_d
                or pending.eid_v != self._session.derived_eid_v
                or pending.counter != self._session.derived_counter
            ):
                raise VerifierProtocolError(
                    "Pending credentials do not match session derivation"
                )

            expected_m7_tag = compute_m7_tag(
                eid_d_new=pending.eid_d,
                eid_v_new=pending.eid_v,
                counter_new=pending.counter,
            )

            if not hmac.compare_digest(
                message.payload.t_d,
                expected_m7_tag,
            ):
                raise VerifierProtocolError(
                    "M7 credential synchronization authentication failed"
                )

            # Construct M8 before committing, as specified by V1.6.
            m8_tag = compute_m8_tag(
                eid_v_new=pending.eid_v,
                eid_d_new=pending.eid_d,
                counter_new=pending.counter,
            )

            m8_payload = M8Payload(
                t_v=m8_tag,
                config=self._session.config,
            )

            m8_message = ProtocolMessage(
                MessageType.M8_VERIFIER_UPDATE_CONFIRMATION,
                m8_payload,
            )

            # V1.6: Verifier commits after validating M7.
            committed_record = self._session.credential_store.commit_pending(
                self._session.h_d
            )

            # Update the lookup identity for the next authentication.
            self._session.h_d = committed_record.h_d

            # Remove old session secrets and derived credential material.
            self._session.clear_transient_material()

            self._session.state = VerifierState.AUTH_READY

            return m8_message

        except Exception:
            self._session.clear_transient_material()
            self._session.state = VerifierState.SYNC_FAILED
            raise
