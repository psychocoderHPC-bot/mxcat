// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Typed direct signaling envelopes and session-level ICE accounting.
//!
//! `Envelope` is a transparent wrapper around the canonical
//! [`mxcat_protocol::LocalMessage`] wire schema: both crates serialize and
//! accept identical JSON for discovery, offer, reservation, busy/reject,
//! grant, SDP offer/answer (inline or fragmented), ICE candidates/done,
//! cancel and close. Unknown fields are rejected by the canonical decoder.

use std::ops::{Deref, DerefMut};

use serde::{Deserialize, Serialize};

use mxcat_protocol::local::LocalMessage;
use mxcat_protocol::{
    AttemptId, IceGeneration, MessageId, PeerRole, ProtocolError, RequestId, ServiceName,
    SessionId, validate_candidate_count,
};

/// Wiring name of the direct signaling ALPN and protocol version.
pub const PROTOCOL_KIND: &str = "mxcat-direct";

/// Local grant authorization method (certificate mutual TLS identity).
pub use mxcat_protocol::local::LocalAuthorizationMethod as LocalAuthMethod;

/// Direct signaling envelope kind, shared with `mxcat-protocol`.
pub use mxcat_protocol::MessageKind as EnvelopeKind;

/// Envelope sender role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeRole {
    /// Connector (client certificate, requester).
    Connector,
    /// Listener (server certificate, service owner).
    Listener,
}

/// Typed direct signaling envelope.
///
/// Transparent wrapper around the canonical protocol local message. Public
/// fields are available through `Deref`/`DerefMut`; serialization uses the
/// exact canonical JSON schema and validation delegates to
/// [`LocalMessage::validate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Envelope(LocalMessage);

impl Deref for Envelope {
    type Target = LocalMessage;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Envelope {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Envelope {
    /// Start a fresh envelope with a new random message id.
    pub fn new(kind: EnvelopeKind, service: ServiceName) -> Result<Self, crate::error::LocalError> {
        Ok(Self(LocalMessage {
            v: mxcat_protocol::PROTOCOL_VERSION,
            kind,
            id: fresh_message_id()?,
            service,
            request_id: None,
            instance: None,
            attempt: None,
            session: None,
            port: None,
            mode: None,
            availability: None,
            reason: None,
            retry_after_ms: None,
            auth_method: None,
            handshake_limit_ms: None,
            heartbeat_ms: None,
            lease_timeout_ms: None,
            sdp: None,
            sdp_fragment: None,
            dtls_fingerprints: None,
            candidates: None,
            ice_generation: None,
        }))
    }

    /// Fresh discovery request for an exact service name.
    pub fn discover(service: ServiceName) -> Result<Self, crate::error::LocalError> {
        Self::new(EnvelopeKind::Discover, service)
    }

    /// Validate envelope version, ids, per-kind presence, bounds and encoded
    /// logical size through the canonical protocol validator.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        self.0.validate()
    }

    /// Check that the sender role may emit this envelope kind.
    pub fn validate_for_role(&self, role: EnvelopeRole) -> Result<(), ProtocolError> {
        let peer_role = match role {
            EnvelopeRole::Connector => PeerRole::Connector,
            EnvelopeRole::Listener => PeerRole::Listener,
        };
        self.0.validate_for_role(peer_role)
    }

    /// Encode validated envelope to bounded UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        self.0.to_json_bytes()
    }

    /// Parse bounded envelope JSON bytes and validate explicitly.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        LocalMessage::from_json_bytes(bytes).map(Self)
    }
}

/// Cumulative per-session, attempt and ICE generation candidate accounting.
#[derive(Debug, Clone)]
pub struct IceTracker {
    session: SessionId,
    attempt: AttemptId,
    generation: Option<IceGeneration>,
    candidates: usize,
    done: bool,
}

impl IceTracker {
    /// Bind a tracker to one session and attempt.
    pub fn new(session: SessionId, attempt: AttemptId) -> Self {
        Self {
            session,
            attempt,
            generation: None,
            candidates: 0,
            done: false,
        }
    }

    /// Account one ICE or ICE_DONE envelope.
    pub fn accept(&mut self, envelope: &Envelope) -> Result<(), ProtocolError> {
        envelope.validate()?;
        if !matches!(envelope.kind, EnvelopeKind::Ice | EnvelopeKind::IceDone) {
            return Err(ProtocolError::WrongMessageKind);
        }
        if envelope.session.as_ref() != Some(&self.session) {
            return Err(ProtocolError::FieldMismatch("session"));
        }
        if envelope.attempt.as_ref() != Some(&self.attempt) {
            return Err(ProtocolError::FieldMismatch("attempt"));
        }
        let generation = envelope
            .ice_generation
            .ok_or(ProtocolError::MissingField("ice_generation"))?;
        match self.generation {
            Some(current) if current != generation => {
                return Err(ProtocolError::IceGenerationMismatch);
            }
            None => self.generation = Some(generation),
            Some(_) => {}
        }
        if self.done {
            return Err(ProtocolError::IceAlreadyDone);
        }
        match envelope.kind {
            EnvelopeKind::Ice => {
                let candidates = envelope
                    .candidates
                    .as_ref()
                    .ok_or(ProtocolError::MissingField("candidates"))?;
                let next = self
                    .candidates
                    .checked_add(candidates.len())
                    .ok_or(ProtocolError::CandidateLimitExceeded)?;
                validate_candidate_count(next)?;
                self.candidates = next;
            }
            EnvelopeKind::IceDone => {
                self.done = true;
            }
            _ => unreachable!("kind checked above"),
        }
        Ok(())
    }

    /// Active generation, if any.
    pub fn generation(&self) -> Option<IceGeneration> {
        self.generation
    }

    /// Cumulative accepted candidate count.
    pub fn candidate_count(&self) -> usize {
        self.candidates
    }

    /// Whether ICE_DONE was accepted.
    pub fn is_done(&self) -> bool {
        self.done
    }
}

/// Generate a fresh 128-bit lowercase-hex message id.
pub fn fresh_message_id() -> Result<MessageId, crate::error::LocalError> {
    let id = random_hex_id()?;
    MessageId::new(&id).map_err(|_| crate::error::LocalError::Randomness)
}

/// Generate a fresh 128-bit lowercase-hex request id.
pub fn fresh_request_id() -> Result<RequestId, crate::error::LocalError> {
    let id = random_hex_id()?;
    RequestId::new(&id).map_err(|_| crate::error::LocalError::Randomness)
}

/// Generate a fresh 128-bit lowercase-hex listener instance id.
pub fn fresh_instance_id() -> Result<mxcat_protocol::InstanceId, crate::error::LocalError> {
    let id = random_hex_id()?;
    mxcat_protocol::InstanceId::new(&id).map_err(|_| crate::error::LocalError::Randomness)
}

/// Generate a fresh 128-bit lowercase-hex attempt id.
pub fn fresh_attempt_id() -> Result<AttemptId, crate::error::LocalError> {
    let id = random_hex_id()?;
    AttemptId::new(&id).map_err(|_| crate::error::LocalError::Randomness)
}

/// Generate a fresh 128-bit lowercase-hex session id.
pub fn fresh_session_id() -> Result<SessionId, crate::error::LocalError> {
    let id = random_hex_id()?;
    SessionId::new(&id).map_err(|_| crate::error::LocalError::Randomness)
}

fn random_hex_id() -> Result<String, crate::error::LocalError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| crate::error::LocalError::Randomness)?;
    Ok(hex::encode(bytes))
}
