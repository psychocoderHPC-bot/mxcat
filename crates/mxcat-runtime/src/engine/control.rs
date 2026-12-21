// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Bounded JSON control-channel messages carried on `mxcat.v1.control`.
//!
//! The control channel is ordered and reliable. Every message is a single
//! frame bounded to the 16 KiB control payload ceiling and validated strictly
//! before acting. TOTP authorization frames (`AUTH_CHALLENGE`,
//! `AUTH_RESPONSE`, `AUTH_DENIED`) have a stricter 1 KiB cap and strict
//! unknown-field validation. The deterministic contract lives in
//! `mxcat_protocol::auth`; this runtime decoder mirrors it for the control
//! channel. Local-signaling listener and connector drivers execute TOTP
//! authorization with these frames; callers without TOTP support reject
//! decoded authorization frames fail-closed.

use std::fmt;

use mxcat_core::{Generation, SessionId};
use mxcat_protocol::limits::{
    MAX_AUTH_CONTROL_FRAME_BYTES, MAX_CONTROL_PAYLOAD_BYTES, MAX_TOTP_AUTHORIZATION_TIMEOUT_MS,
};
use serde::{Deserialize, Serialize};

mod control_code_serde {
    use std::fmt;

    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};

    use crate::store::SecretText;

    pub(super) fn serialize<S>(value: &SecretText, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(value.expose())
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<SecretText, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct CodeVisitor;
        impl Visitor<'_> for CodeVisitor {
            type Value = SecretText;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a TOTP control code string")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                SecretText::from_bytes(value.as_bytes().to_vec())
                    .ok_or_else(|| E::custom("invalid TOTP control code"))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                SecretText::from_bytes(value.into_bytes())
                    .ok_or_else(|| E::custom("invalid TOTP control code"))
            }
        }
        deserializer.deserialize_str(CodeVisitor)
    }
}

/// Maximum accepted control-channel JSON frame.
pub const MAX_CONTROL_FRAME_BYTES: usize = MAX_CONTROL_PAYLOAD_BYTES;
/// Maximum accepted authorization control JSON frame (1 KiB).
pub const MAX_AUTH_FRAME_BYTES: usize = MAX_AUTH_CONTROL_FRAME_BYTES;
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
    /// Authorization control message is malformed or rejected by a caller
    /// without TOTP authorization support. Valid contract-layer AUTH frames
    /// decode for local-signaling TOTP drivers and contract tests.
    #[error("authorization control message is invalid or unsupported")]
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Listener TOTP challenge bound to session and challenge ID.
    #[serde(rename = "AUTH_CHALLENGE")]
    AuthChallenge {
        /// Control protocol version.
        v: u16,
        /// Granted session id.
        session: String,
        /// Fresh 128-bit challenge id.
        challenge: String,
        /// Required authorization method (`totp-v1`).
        method: String,
        /// Remaining milliseconds until the absolute authorization deadline.
        remaining_ms: u64,
    },
    /// Connector TOTP response echoing both identifiers and the six-digit code.
    #[serde(rename = "AUTH_RESPONSE")]
    AuthResponse {
        /// Control protocol version.
        v: u16,
        /// Granted session id.
        session: String,
        /// Echoed 128-bit challenge id.
        challenge: String,
        /// Six-digit ASCII code.
        #[serde(with = "control_code_serde")]
        code: crate::store::SecretText,
    },
    /// Generic listener denial without a peer-visible reason.
    #[serde(rename = "AUTH_DENIED")]
    AuthDenied {
        /// Control protocol version.
        v: u16,
        /// Granted session id.
        session: String,
        /// Consumed or expired challenge id.
        challenge: String,
    },
}

impl fmt::Debug for ControlMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello {
                v,
                session,
                instance,
                method,
                max_streams,
                initial_receive_credit,
            } => f
                .debug_struct("Hello")
                .field("v", v)
                .field("session", session)
                .field("instance", instance)
                .field("method", method)
                .field("max_streams", max_streams)
                .field("initial_receive_credit", initial_receive_credit)
                .finish(),
            Self::Ready {
                v,
                session,
                instance,
                max_streams,
                initial_receive_credit,
            } => f
                .debug_struct("Ready")
                .field("v", v)
                .field("session", session)
                .field("instance", instance)
                .field("max_streams", max_streams)
                .field("initial_receive_credit", initial_receive_credit)
                .finish(),
            Self::Ping {
                v,
                session,
                instance,
                nonce,
            } => f
                .debug_struct("Ping")
                .field("v", v)
                .field("session", session)
                .field("instance", instance)
                .field("nonce", nonce)
                .finish(),
            Self::Pong {
                v,
                session,
                instance,
                nonce,
            } => f
                .debug_struct("Pong")
                .field("v", v)
                .field("session", session)
                .field("instance", instance)
                .field("nonce", nonce)
                .finish(),
            Self::Close {
                v,
                session,
                instance,
            } => f
                .debug_struct("Close")
                .field("v", v)
                .field("session", session)
                .field("instance", instance)
                .finish(),
            Self::AuthChallenge {
                v,
                session,
                challenge: _,
                method,
                remaining_ms,
            } => f
                .debug_struct("AuthChallenge")
                .field("v", v)
                .field("session", session)
                .field("challenge", &"<opaque>")
                .field("method", method)
                .field("remaining_ms", remaining_ms)
                .finish(),
            Self::AuthResponse {
                v,
                session,
                challenge: _,
                code: _,
            } => f
                .debug_struct("AuthResponse")
                .field("v", v)
                .field("session", session)
                .field("challenge", &"<opaque>")
                .field("code", &"<redacted>")
                .finish(),
            Self::AuthDenied {
                v,
                session,
                challenge: _,
            } => f
                .debug_struct("AuthDenied")
                .field("v", v)
                .field("session", session)
                .field("challenge", &"<opaque>")
                .finish(),
        }
    }
}

impl ControlMessage {
    fn is_auth_message(&self) -> bool {
        matches!(
            self,
            Self::AuthChallenge { .. } | Self::AuthResponse { .. } | Self::AuthDenied { .. }
        )
    }
}

impl ControlMessage {
    /// Encode the message into one bounded frame.
    pub fn encode(&self) -> Result<Vec<u8>, ControlError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| ControlError::InvalidJson)?;
        let limit = if self.is_auth_message() {
            MAX_AUTH_FRAME_BYTES
        } else {
            MAX_CONTROL_FRAME_BYTES
        };
        if bytes.is_empty() || bytes.len() > limit {
            return Err(ControlError::Malformed);
        }
        Ok(bytes)
    }

    /// Decode and validate one bounded frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, ControlError> {
        if bytes.is_empty() || bytes.len() > MAX_CONTROL_FRAME_BYTES {
            return Err(ControlError::Malformed);
        }
        crate::strict_json::reject_duplicate_keys(bytes).map_err(|()| ControlError::InvalidJson)?;
        let value: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| ControlError::InvalidJson)?;
        let object = value.as_object().ok_or(ControlError::InvalidJson)?;
        let kind = object
            .get("type")
            .and_then(serde_json::Value::as_str)
            .ok_or(ControlError::InvalidJson)?;
        if matches!(kind, "AUTH_CHALLENGE" | "AUTH_RESPONSE" | "AUTH_DENIED") {
            if bytes.len() > MAX_AUTH_FRAME_BYTES {
                return Err(ControlError::Malformed);
            }
            let message: Self =
                serde_json::from_value(value).map_err(|_| ControlError::ReservedAuthMessage)?;
            message
                .validate()
                .map_err(|_| ControlError::ReservedAuthMessage)?;
            return Ok(message);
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
            Self::AuthChallenge {
                v,
                session,
                challenge,
                method,
                remaining_ms,
            } => {
                validate_version(*v)?;
                validate_session(session)?;
                validate_challenge(challenge)?;
                validate_method(method)?;
                let parsed = mxcat_protocol::AuthorizationMethod::parse(method)
                    .map_err(|_| ControlError::UnsupportedMethod)?;
                if parsed != mxcat_protocol::AuthorizationMethod::TotpV1 {
                    return Err(ControlError::UnsupportedMethod);
                }
                if *remaining_ms == 0 || *remaining_ms > MAX_TOTP_AUTHORIZATION_TIMEOUT_MS {
                    return Err(ControlError::Malformed);
                }
            }
            Self::AuthResponse {
                v,
                session,
                challenge,
                code,
            } => {
                validate_version(*v)?;
                validate_session(session)?;
                validate_challenge(challenge)?;
                mxcat_protocol::TotpCode::new(code.expose())
                    .map_err(|_| ControlError::Malformed)?;
            }
            Self::AuthDenied {
                v,
                session,
                challenge,
            } => {
                validate_version(*v)?;
                validate_session(session)?;
                validate_challenge(challenge)?;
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

    /// Build a TOTP `AUTH_CHALLENGE` bound to one session and challenge id.
    pub fn auth_challenge(
        session: &SessionId,
        challenge: &str,
        remaining_ms: u64,
    ) -> Result<Self, ControlError> {
        let message = Self::AuthChallenge {
            v: CONTROL_VERSION,
            session: session.as_str().to_owned(),
            challenge: challenge.to_owned(),
            method: "totp-v1".to_owned(),
            remaining_ms,
        };
        message.validate()?;
        Ok(message)
    }

    /// Build a TOTP `AUTH_RESPONSE` echoing both identifiers and the code.
    pub fn auth_response(
        session: &SessionId,
        challenge: &str,
        code: &str,
    ) -> Result<Self, ControlError> {
        let message = Self::AuthResponse {
            v: CONTROL_VERSION,
            session: session.as_str().to_owned(),
            challenge: challenge.to_owned(),
            code: crate::store::SecretText::new(code),
        };
        message.validate()?;
        Ok(message)
    }

    /// Build a generic `AUTH_DENIED` for one session and challenge id.
    pub fn auth_denied(session: &SessionId, challenge: &str) -> Result<Self, ControlError> {
        let message = Self::AuthDenied {
            v: CONTROL_VERSION,
            session: session.as_str().to_owned(),
            challenge: challenge.to_owned(),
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

fn validate_challenge(challenge: &str) -> Result<(), ControlError> {
    mxcat_protocol::ChallengeId::new(challenge).map_err(|_| ControlError::Malformed)?;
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
        ControlMessage::AuthChallenge {
            session: encoded, ..
        }
        | ControlMessage::AuthResponse {
            session: encoded, ..
        }
        | ControlMessage::AuthDenied {
            session: encoded, ..
        } => {
            if encoded != session.as_str() {
                return Err(ControlError::SessionMismatch);
            }
            return Ok(());
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use mxcat_protocol::SessionId as ProtoSessionId;

    fn session() -> SessionId {
        SessionId::from_bytes([0x11; 16])
    }

    fn challenge() -> &'static str {
        "0123456789abcdef0123456789abcdef"
    }

    #[test]
    fn auth_frames_roundtrip_and_bound_to_session() {
        let prompt =
            ControlMessage::auth_challenge(&session(), challenge(), 60_000).expect("challenge");
        let encoded = prompt.encode().expect("encode");
        assert!(encoded.len() <= MAX_AUTH_FRAME_BYTES);
        let decoded = ControlMessage::decode(&encoded).expect("decode");
        assert_eq!(decoded, prompt);
        validate_binding(&decoded, &session(), Generation::new(1).unwrap()).expect("binding");
        let other = SessionId::from_bytes([0x22; 16]);
        assert_eq!(
            validate_binding(&decoded, &other, Generation::new(1).unwrap()),
            Err(ControlError::SessionMismatch)
        );

        let response =
            ControlMessage::auth_response(&session(), challenge(), "000123").expect("response");
        let encoded = response.encode().expect("encode");
        assert!(String::from_utf8_lossy(&encoded).contains("\"code\":\"000123\""));
        let debug = format!("{response:?}");
        assert!(!debug.contains("000123"));
        assert!(debug.contains("<redacted>"));
        assert_eq!(ControlMessage::decode(&encoded).expect("decode"), response);

        let denied = ControlMessage::auth_denied(&session(), challenge()).expect("denied");
        let encoded = denied.encode().expect("encode");
        assert!(!String::from_utf8_lossy(&encoded).contains("reason"));
        assert_eq!(ControlMessage::decode(&encoded).expect("decode"), denied);
    }

    #[test]
    fn auth_frames_reject_unknown_fields_limits_and_bad_fields() {
        assert_eq!(
            ControlMessage::decode(br#"{"type":"AUTH_CHALLENGE"}"#),
            Err(ControlError::ReservedAuthMessage)
        );
        assert_eq!(
            ControlMessage::decode(br#"{"type":"AUTH_RESPONSE"}"#),
            Err(ControlError::ReservedAuthMessage)
        );
        let valid = ControlMessage::auth_challenge(&session(), challenge(), 1)
            .expect("challenge")
            .encode()
            .expect("encode");
        let text = String::from_utf8(valid.clone()).expect("utf8");
        let with_unknown = text.replacen('{', r#"{"extra":1,"#, 1);
        assert_eq!(
            ControlMessage::decode(with_unknown.as_bytes()),
            Err(ControlError::ReservedAuthMessage)
        );
        let with_reason = text.replacen('{', r#"{"reason":"no","#, 1);
        assert!(ControlMessage::decode(with_reason.as_bytes()).is_err());

        let mut oversized = text.clone();
        oversized.push_str(&" ".repeat(MAX_AUTH_FRAME_BYTES + 1 - text.len()));
        assert_eq!(
            ControlMessage::decode(oversized.as_bytes()),
            Err(ControlError::Malformed)
        );
        assert!(ControlMessage::auth_challenge(&session(), challenge(), 60_001).is_err());
        assert!(ControlMessage::auth_challenge(&session(), challenge(), 0).is_err());
        assert!(ControlMessage::auth_response(&session(), challenge(), "12345").is_err());
        assert!(ControlMessage::auth_response(&session(), challenge(), "12345 ").is_err());
        assert!(ControlMessage::auth_response(&session(), challenge(), "12a456").is_err());
        assert!(ControlMessage::auth_response(&session(), "short", "123456").is_err());
        let bad_session = format!(
            r#"{{"v":1,"type":"AUTH_DENIED","session":"short","challenge":"{}"}}"#,
            challenge()
        );
        assert_eq!(
            ControlMessage::decode(bad_session.as_bytes()),
            Err(ControlError::ReservedAuthMessage)
        );
        let old = format!(
            r#"{{"v":1,"type":"AUTH_CHALLENGE","session":"{}","challenge":"{}","method":"device-v1","remaining_ms":1}}"#,
            session(),
            challenge()
        );
        assert_eq!(
            ControlMessage::decode(old.as_bytes()),
            Err(ControlError::ReservedAuthMessage)
        );
        let unknown = br#"{"v":1,"type":"UNKNOWN"}"#;
        assert_eq!(
            ControlMessage::decode(unknown),
            Err(ControlError::UnknownType)
        );
        // Existing control ceiling is 16 KiB while auth frames stay 1 KiB.
        assert_eq!(MAX_CONTROL_FRAME_BYTES, 16 * 1024);
        assert_eq!(control_limit(), 16 * 1024);
        let hello = ControlMessage::hello(
            &session(),
            Generation::new(1).unwrap(),
            "device-v1",
            32,
            64 * 1024,
        )
        .expect("hello");
        assert_eq!(
            ControlMessage::decode(&hello.encode().expect("encode")).expect("decode"),
            hello
        );
        let proto_session = ProtoSessionId::new(session().as_str()).expect("proto session");
        assert_eq!(proto_session.as_str(), session().as_str());
    }

    #[test]
    fn duplicate_json_keys_are_rejected_in_control_frames() {
        let duplicate_hello = format!(
            r#"{{"v":1,"type":"HELLO","session":"{}","instance":"{}","method":"device-v1","method":"device-v1","max_streams":1,"initial_receive_credit":1}}"#,
            session(),
            super::super::proto::generation_instance(Generation::new(1).unwrap())
        );
        assert_eq!(
            ControlMessage::decode(duplicate_hello.as_bytes()),
            Err(ControlError::InvalidJson)
        );
        let duplicate_auth = format!(
            r#"{{"v":1,"type":"AUTH_RESPONSE","session":"{}","challenge":"{}","code":"000123","code":"000123"}}"#,
            session(),
            challenge()
        );
        assert!(ControlMessage::decode(duplicate_auth.as_bytes()).is_err());
        let duplicate_nested = format!(
            r#"{{"v":1,"type":"HELLO","session":"{}","instance":"{}","method":"device-v1","max_streams":1,"initial_receive_credit":1,"extra":{{"a":1,"a":2}}}}"#,
            session(),
            super::super::proto::generation_instance(Generation::new(1).unwrap())
        );
        assert!(ControlMessage::decode(duplicate_nested.as_bytes()).is_err());
    }
}
