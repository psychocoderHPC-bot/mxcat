// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Bounded JSON control-channel messages carried on `mxcat.v1.control`.
//!
//! The control channel is ordered and reliable. Every message is a single
//! frame, bounded to 4 KiB and validated strictly before acting. Reserved
//! TOTP authorization messages fail closed in v1.

use mxcat_core::{Generation, SessionId};
use mxcat_protocol::limits::MAX_CONTROL_PAYLOAD_BYTES;
use serde::{Deserialize, Serialize};

/// Maximum accepted control-channel JSON frame.
pub const MAX_CONTROL_FRAME_BYTES: usize = 4 * 1024;
/// Protocol major version carried in control frames.
pub const CONTROL_VERSION: u16 = 1;

/// Control-channel protocol failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ControlError {
    /// Frame was empty or above the bounded size.
    #[error("malformed or oversized control frame")]
    Malformed,
    /// Frame is not valid JSON or violates the strict schema.
    #[error("invalid control JSON")]
    InvalidJson,
    /// Protocol major version is unsupported.
    #[error("unsupported control version")]
    UnsupportedVersion,
    /// Reserved TOTP authorization message received in v1.
    #[error("reserved authorization control message is unsupported in v1")]
    ReservedAuthMessage,
    /// Unknown message type must fail closed.
    #[error("unknown control message type")]
    UnknownType,
    /// Session identifier does not match the live session.
    #[error("control session mismatch")]
    SessionMismatch,
    /// Listener generation/instance does not match.
    #[error("control instance mismatch")]
    InstanceMismatch,
    /// Authorization method is unsupported in v1.
    #[error("unsupported authorization method")]
    UnsupportedMethod,
}

/// Decoded control-channel message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum ControlMessage {
    /// Connector opens the control channel with the authorization method list.
    #[serde(rename = "HELLO")]
    Hello {
        /// Control protocol version.
        v: u16,
        /// Granted session id.
        session: String,
        /// Listener generation instance.
        instance: String,
        /// Requested authorization method identifier.
        method: String,
        /// Offered maximum open streams.
        max_streams: u32,
        /// Offered initial receive credit in bytes.
        initial_receive_credit: u32,
    },
    /// Listener authorizes the session and enables stream channels.
    #[serde(rename = "READY")]
    Ready {
        /// Control protocol version.
        v: u16,
        /// Granted session id.
        session: String,
        /// Listener generation instance.
        instance: String,
        /// Maximum open streams.
        max_streams: u32,
        /// Initial receive credit in bytes.
        initial_receive_credit: u32,
    },
    /// Heartbeat probe with a fresh nonce.
    #[serde(rename = "PING")]
    Ping {
        /// Control protocol version.
        v: u16,
        /// Granted session id.
        session: String,
        /// Listener generation instance.
        instance: String,
        /// 32 lowercase hex nonce.
        nonce: String,
    },
    /// Heartbeat reply echoing a PING nonce.
    #[serde(rename = "PONG")]
    Pong {
        /// Control protocol version.
        v: u16,
        /// Granted session id.
        session: String,
        /// Listener generation instance.
        instance: String,
        /// 32 lowercase hex nonce.
        nonce: String,
    },
    /// Best-effort explicit close.
    #[serde(rename = "CLOSE")]
    Close {
        /// Control protocol version.
        v: u16,
        /// Granted session id.
        session: String,
        /// Listener generation instance.
        instance: String,
    },
}

impl ControlMessage {
    /// Encode the message into one bounded frame.
    pub fn encode(&self) -> Result<Vec<u8>, ControlError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| ControlError::InvalidJson)?;
        if bytes.is_empty() || bytes.len() > MAX_CONTROL_FRAME_BYTES {
            return Err(ControlError::Malformed);
        }
        Ok(bytes)
    }

    /// Decode and validate one bounded frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, ControlError> {
        if bytes.is_empty() || bytes.len() > MAX_CONTROL_FRAME_BYTES {
            return Err(ControlError::Malformed);
        }
        let value: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| ControlError::InvalidJson)?;
        let object = value.as_object().ok_or(ControlError::InvalidJson)?;
        let kind = object
            .get("type")
            .and_then(serde_json::Value::as_str)
            .ok_or(ControlError::InvalidJson)?;
        if matches!(kind, "AUTH_CHALLENGE" | "AUTH_RESPONSE" | "AUTH_DENIED") {
            return Err(ControlError::ReservedAuthMessage);
        }
        if !matches!(kind, "HELLO" | "READY" | "PING" | "PONG" | "CLOSE") {
            return Err(ControlError::UnknownType);
        }
        let message: Self = serde_json::from_value(value).map_err(|_| ControlError::InvalidJson)?;
        message.validate()?;
        Ok(message)
    }

    /// Revalidate version, identifiers, bounded fields and method syntax.
    pub fn validate(&self) -> Result<(), ControlError> {
        match self {
            Self::Hello {
                v,
                session,
                instance,
                method,
                max_streams,
                initial_receive_credit,
            } => {
                validate_version(*v)?;
                validate_session(session)?;
                validate_instance(instance)?;
                validate_method(method)?;
                if *max_streams == 0 || *max_streams > 32 {
                    return Err(ControlError::Malformed);
                }
                if *initial_receive_credit == 0 || *initial_receive_credit > 64 * 1024 {
                    return Err(ControlError::Malformed);
                }
            }
            Self::Ready {
                v,
                session,
                instance,
                max_streams,
                initial_receive_credit,
            } => {
                validate_version(*v)?;
                validate_session(session)?;
                validate_instance(instance)?;
                if *max_streams == 0 || *max_streams > 32 {
                    return Err(ControlError::Malformed);
                }
                if *initial_receive_credit == 0 || *initial_receive_credit > 64 * 1024 {
                    return Err(ControlError::Malformed);
                }
            }
            Self::Ping {
                v,
                session,
                instance,
                nonce,
            }
            | Self::Pong {
                v,
                session,
                instance,
                nonce,
            } => {
                validate_version(*v)?;
                validate_session(session)?;
                validate_instance(instance)?;
                if nonce.len() != 32
                    || !nonce
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(ControlError::Malformed);
                }
            }
            Self::Close {
                v,
                session,
                instance,
            } => {
                validate_version(*v)?;
                validate_session(session)?;
                validate_instance(instance)?;
            }
        }
        Ok(())
    }

    /// Build a HELLO bound to one session and generation.
    pub fn hello(
        session: &SessionId,
        generation: Generation,
        method: &str,
        max_streams: u32,
        initial_receive_credit: u32,
    ) -> Result<Self, ControlError> {
        let message = Self::Hello {
            v: CONTROL_VERSION,
            session: session.as_str().to_owned(),
            instance: super::proto::generation_instance(generation).to_string(),
            method: method.to_owned(),
            max_streams,
            initial_receive_credit,
        };
        message.validate()?;
        Ok(message)
    }

    /// Build READY bound to one session and generation.
    pub fn ready(
        session: &SessionId,
        generation: Generation,
        max_streams: u32,
        initial_receive_credit: u32,
    ) -> Result<Self, ControlError> {
        let message = Self::Ready {
            v: CONTROL_VERSION,
            session: session.as_str().to_owned(),
            instance: super::proto::generation_instance(generation).to_string(),
            max_streams,
            initial_receive_credit,
        };
        message.validate()?;
        Ok(message)
    }

    /// Build PING/PONG bound to one session and generation.
    pub fn heartbeat(
        pong: bool,
        session: &SessionId,
        generation: Generation,
        nonce: &str,
    ) -> Result<Self, ControlError> {
        let message = if pong {
            Self::Pong {
                v: CONTROL_VERSION,
                session: session.as_str().to_owned(),
                instance: super::proto::generation_instance(generation).to_string(),
                nonce: nonce.to_owned(),
            }
        } else {
            Self::Ping {
                v: CONTROL_VERSION,
                session: session.as_str().to_owned(),
                instance: super::proto::generation_instance(generation).to_string(),
                nonce: nonce.to_owned(),
            }
        };
        message.validate()?;
        Ok(message)
    }

    /// Build a best-effort CLOSE.
    pub fn close(session: &SessionId, generation: Generation) -> Result<Self, ControlError> {
        let message = Self::Close {
            v: CONTROL_VERSION,
            session: session.as_str().to_owned(),
            instance: super::proto::generation_instance(generation).to_string(),
        };
        message.validate()?;
        Ok(message)
    }
}

fn validate_version(v: u16) -> Result<(), ControlError> {
    if v == CONTROL_VERSION {
        Ok(())
    } else {
        Err(ControlError::UnsupportedVersion)
    }
}

fn validate_session(session: &str) -> Result<(), ControlError> {
    mxcat_protocol::SessionId::new(session).map_err(|_| ControlError::Malformed)?;
    Ok(())
}

fn validate_instance(instance: &str) -> Result<(), ControlError> {
    mxcat_protocol::InstanceId::new(instance).map_err(|_| ControlError::Malformed)?;
    Ok(())
}

fn validate_method(method: &str) -> Result<(), ControlError> {
    if method.is_empty() || method.len() > 64 || method.chars().any(char::is_control) {
        return Err(ControlError::Malformed);
    }
    Ok(())
}

/// Check a decoded control message against the expected session and instance.
pub fn validate_binding(
    message: &ControlMessage,
    session: &SessionId,
    generation: Generation,
) -> Result<(), ControlError> {
    let (encoded_session, encoded_instance) = match message {
        ControlMessage::Hello {
            session, instance, ..
        }
        | ControlMessage::Ready {
            session, instance, ..
        }
        | ControlMessage::Ping {
            session, instance, ..
        }
        | ControlMessage::Pong {
            session, instance, ..
        }
        | ControlMessage::Close {
            session, instance, ..
        } => (session, instance),
    };
    if encoded_session != session.as_str() {
        return Err(ControlError::SessionMismatch);
    }
    let expected_instance = super::proto::generation_instance(generation);
    if encoded_instance != expected_instance.as_str() {
        return Err(ControlError::InstanceMismatch);
    }
    Ok(())
}

/// Upper bound check used by session drivers before buffering.
pub const fn control_limit() -> usize {
    if MAX_CONTROL_PAYLOAD_BYTES < MAX_CONTROL_FRAME_BYTES {
        MAX_CONTROL_PAYLOAD_BYTES
    } else {
        MAX_CONTROL_FRAME_BYTES
    }
}
