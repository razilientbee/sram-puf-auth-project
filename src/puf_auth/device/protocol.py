
"""Device-side V1.6 authentication protocol handler."""

import hmac
import secrets

from puf_auth.crypto.primitives import (
    ascon_decrypt,
    ascon_encrypt,
    hmac_sha256,
    sha256,
)
from puf_auth.device.credentials import CredentialVersion
from puf_auth.device.session import DeviceSession
from puf_auth.protocol_common.challenge import unpack_challenge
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
from puf_auth.protocol_common.states import DeviceState
from puf_auth.reconciliation.bch import compute_syndrome


class DeviceProtocolError(Exception):
    """Raised when Device-side protocol processing fails."""


class DeviceProtocol:
    """Process Device-side V1.6 authentication messages."""

    def __init__(self, session: DeviceSession) -> None:
        if not isinstance(session, DeviceSession):
            raise TypeError("session must be a DeviceSession instance")

        self._session = session

    @property
    def session(self) -> DeviceSession:
        """Return the associated Device session."""

        return self._session

    def initiate_authentication(self) -> ProtocolMessage:
        """Construct M1 and enter WAIT_AUTH_CHALLENGE."""

        if self._session.state is not DeviceState.AUTH_READY:
            raise DeviceProtocolError(
                "Device must be in AUTH_READY to initiate authentication"
            )

        active = self._session.credential_store.active
        h_d = sha256(active.eid_d)
        n_d = secrets.token_bytes(self._session.config.nonce_size)

        payload = M1Payload(
            h_d=h_d,
            n_d=n_d,
            config=self._session.config,
        )

        message = ProtocolMessage(
            MessageType.M1_AUTH_INIT,
            payload,
        )

        self._session.n_d = n_d
        self._session.state = DeviceState.WAIT_AUTH_CHALLENGE

        return message

    def process_auth_challenge(
        self,
        message: ProtocolMessage,
    ) -> None:
        """Validate M2 and prepare the Device for PUF response generation."""

        if self._session.state is not DeviceState.WAIT_AUTH_CHALLENGE:
            raise DeviceProtocolError(
                "Device must be in WAIT_AUTH_CHALLENGE to process M2"
            )

        try:
            if not isinstance(message, ProtocolMessage):
                raise DeviceProtocolError(
                    "M2 input must be a ProtocolMessage"
                )

            if message.message_type is not MessageType.M2_AUTH_CHALLENGE:
                raise DeviceProtocolError(
                    "Expected M2_AUTH_CHALLENGE"
                )

            if not isinstance(message.payload, M2Payload):
                raise DeviceProtocolError(
                    "M2 message contains an invalid payload type"
                )

            if self._session.n_d is None:
                raise DeviceProtocolError(
                    "Device nonce is unavailable"
                )

            payload = message.payload

            challenge_indices = unpack_challenge(
                payload.c_v_j,
                self._session.config,
            )

            active = self._session.credential_store.active

            expected_a_v = hmac_sha256(
                active.eid_d,
                (
                    b"\x02"
                    + self._session.n_d
                    + payload.n_v
                    + payload.c_v_j
                ),
            )

            if not hmac.compare_digest(expected_a_v, payload.a_v):
                raise DeviceProtocolError(
                    "M2 authentication tag verification failed"
                )

            self._session.n_v = payload.n_v
            self._session.challenge_indices = tuple(challenge_indices)
            self._session.a_v = payload.a_v
            self._session.state = DeviceState.WAIT_KEY_CONFIRMATION

        except Exception:
            self._session.clear_transient_material()
            self._session.state = DeviceState.FAILED
            raise

    def generate_puf_response(self) -> ProtocolMessage:
        """Generate M3 from the authenticated challenge and PUF response."""

        if self._session.state is not DeviceState.WAIT_KEY_CONFIRMATION:
            raise DeviceProtocolError(
                "Device must be in WAIT_KEY_CONFIRMATION to generate M3"
            )

        if self._session.m3_generated:
            raise DeviceProtocolError(
                "M3 has already been generated for this session"
            )

        try:
            if self._session.challenge_indices is None:
                raise DeviceProtocolError(
                    "Authenticated challenge indices are unavailable"
                )

            response = self._session.puf_provider.get_response(
                self._session.challenge_indices
            )

            n_d2 = secrets.token_bytes(
                self._session.config.nonce_size
            )

            syndrome = compute_syndrome(response)

            payload = M3Payload(
                n_d2=n_d2,
                s_d=syndrome,
                config=self._session.config,
            )

            message = ProtocolMessage(
                MessageType.M3_PUF_RESPONSE,
                payload,
            )

            self._session.puf_response = response
            self._session.n_d2 = n_d2
            self._session.m3_generated = True

            return message

        except Exception:
            self._session.clear_transient_material()
            self._session.state = DeviceState.FAILED
            raise

    def process_verifier_confirmation(
        self,
        message: ProtocolMessage,
    ) -> ProtocolMessage:
        """Validate M4, derive the session key, and construct M5."""

        if self._session.state is not DeviceState.WAIT_KEY_CONFIRMATION:
            raise DeviceProtocolError(
                "Device must be in WAIT_KEY_CONFIRMATION to process M4"
            )

        if not self._session.m3_generated:
            raise DeviceProtocolError(
                "M3 must be generated before processing M4"
            )

        try:
            if not isinstance(message, ProtocolMessage):
                raise DeviceProtocolError(
                    "M4 input must be a ProtocolMessage"
                )

            if message.message_type is not MessageType.M4_VERIFIER_CONFIRMATION:
                raise DeviceProtocolError(
                    "Expected M4_VERIFIER_CONFIRMATION"
                )

            if not isinstance(message.payload, M4Payload):
                raise DeviceProtocolError(
                    "M4 message contains an invalid payload type"
                )

            if any(
                value is None
                for value in (
                    self._session.n_d,
                    self._session.n_v,
                    self._session.n_d2,
                    self._session.a_v,
                    self._session.puf_response,
                )
            ):
                raise DeviceProtocolError(
                    "Required session material is unavailable"
                )

            payload = message.payload

            session_key = derive_session_key(
                session_response=self._session.puf_response,
                n_d=self._session.n_d,
                n_v=self._session.n_v,
                n_d2=self._session.n_d2,
                a_v=self._session.a_v,
            )

            expected_confirmation = bytes(
                left ^ right
                for left, right in zip(
                    self._session.n_v,
                    self._session.n_d2,
                )
            )

            plaintext = ascon_decrypt(
                key=session_key,
                nonce=payload.n_a,
                ciphertext=payload.c_a,
                authentication_tag=payload.t_a,
                associated_data=b"\x04",
            )

            if not hmac.compare_digest(
                plaintext,
                expected_confirmation,
            ):
                raise DeviceProtocolError(
                    "M4 session-key confirmation failed"
                )

            n_b = secrets.token_bytes(
                self._session.config.nonce_size
            )

            device_confirmation = bytes(
                left ^ right
                for left, right in zip(
                    self._session.n_d,
                    self._session.n_d2,
                )
            )

            ciphertext, authentication_tag = ascon_encrypt(
                key=session_key,
                nonce=n_b,
                plaintext=device_confirmation,
                associated_data=b"\x05",
            )

            m5_payload = M5Payload(
                n_b=n_b,
                c_b=ciphertext,
                t_b=authentication_tag,
                config=self._session.config,
            )

            m5_message = ProtocolMessage(
                MessageType.M5_DEVICE_CONFIRMATION,
                m5_payload,
            )

            self._session.session_key = session_key
            self._session.state = DeviceState.ESTABLISHED

            return m5_message

        except Exception:
            self._session.clear_transient_material()
            self._session.state = DeviceState.FAILED
            raise

    def process_credential_update_authorization(
        self,
        message: ProtocolMessage,
    ) -> ProtocolMessage:
        """
        Validate M6, derive and stage new credentials, and construct M7.

        Active credentials remain unchanged until M8 is successfully
        authenticated.
        """

        if self._session.state is not DeviceState.ESTABLISHED:
            raise DeviceProtocolError(
                "Device must be in ESTABLISHED to process M6"
            )

        try:
            if not isinstance(message, ProtocolMessage):
                raise DeviceProtocolError(
                    "M6 input must be a ProtocolMessage"
                )

            if message.message_type is not MessageType.M6_CREDENTIAL_UPDATE_AUTH:
                raise DeviceProtocolError(
                    "Expected M6_CREDENTIAL_UPDATE_AUTH"
                )

            if not isinstance(message.payload, M6Payload):
                raise DeviceProtocolError(
                    "M6 message contains an invalid payload type"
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
                raise DeviceProtocolError(
                    "Required session material is unavailable for M6"
                )

            if self._session.credential_store.has_pending:
                raise DeviceProtocolError(
                    "A credential update is already pending"
                )

            expected_m6_tag = compute_m6_tag(
                session_key=self._session.session_key,
                n_d=self._session.n_d,
                n_v=self._session.n_v,
                n_d2=self._session.n_d2,
            )

            if not hmac.compare_digest(
                expected_m6_tag,
                message.payload.t_c,
            ):
                raise DeviceProtocolError(
                    "M6 credential-update authorization failed"
                )

            active = self._session.credential_store.active

            derived = derive_next_credentials(
                session_key=self._session.session_key,
                eid_d_old=active.eid_d,
                eid_v_old=active.eid_v,
                counter_old=active.counter,
            )

            pending = CredentialVersion(
                eid_d=derived.eid_d,
                eid_v=derived.eid_v,
                counter=derived.counter,
            )

            # Persist pending credentials without replacing active ones.
            self._session.credential_store.stage_pending(pending)

            self._session.derived_eid_d = pending.eid_d
            self._session.derived_eid_v = pending.eid_v
            self._session.derived_counter = pending.counter

            t_d = compute_m7_tag(
                eid_d_new=pending.eid_d,
                eid_v_new=pending.eid_v,
                counter_new=pending.counter,
            )

            m7_payload = M7Payload(
                t_d=t_d,
                config=self._session.config,
            )

            m7_message = ProtocolMessage(
                MessageType.M7_DEVICE_UPDATE_CONFIRMATION,
                m7_payload,
            )

            self._session.state = DeviceState.SYNC_READY

            return m7_message

        except Exception:
            self._session.clear_transient_material()
            self._session.state = DeviceState.SYNC_FAILED
            raise

    def process_verifier_update_confirmation(
        self,
        message: ProtocolMessage,
    ) -> None:
        """
        Validate M8 and commit the pending Device credentials.

        The Device commits the new credential generation only after
        successful M8 authentication.
        """

        if self._session.state is not DeviceState.SYNC_READY:
            raise DeviceProtocolError(
                "Device must be in SYNC_READY to process M8"
            )

        try:
            if not isinstance(message, ProtocolMessage):
                raise DeviceProtocolError(
                    "M8 input must be a ProtocolMessage"
                )

            if (
                message.message_type
                is not MessageType.M8_VERIFIER_UPDATE_CONFIRMATION
            ):
                raise DeviceProtocolError(
                    "Expected M8_VERIFIER_UPDATE_CONFIRMATION"
                )

            if not isinstance(message.payload, M8Payload):
                raise DeviceProtocolError(
                    "M8 message contains an invalid payload type"
                )

            pending = self._session.credential_store.pending

            if pending is None:
                raise DeviceProtocolError(
                    "Pending Device credentials are unavailable"
                )

            if any(
                value is None
                for value in (
                    self._session.derived_eid_d,
                    self._session.derived_eid_v,
                    self._session.derived_counter,
                )
            ):
                raise DeviceProtocolError(
                    "Session-derived credentials are unavailable"
                )

            if (
                pending.eid_d != self._session.derived_eid_d
                or pending.eid_v != self._session.derived_eid_v
                or pending.counter != self._session.derived_counter
            ):
                raise DeviceProtocolError(
                    "Pending credentials do not match session derivation"
                )

            expected_m8_tag = compute_m8_tag(
                eid_v_new=pending.eid_v,
                eid_d_new=pending.eid_d,
                counter_new=pending.counter,
            )

            if not hmac.compare_digest(
                expected_m8_tag,
                message.payload.t_v,
            ):
                raise DeviceProtocolError(
                    "M8 verifier update confirmation failed"
                )

            # Commit only after successful M8 authentication.
            self._session.credential_store.commit_pending()

            self._session.clear_transient_material()
            self._session.state = DeviceState.AUTH_READY

        except Exception:
            self._session.clear_transient_material()
            self._session.state = DeviceState.SYNC_FAILED
            raise
