// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Authorization control messages carried on `mxcat.v1.control`.
//!
//! `AUTH_CHALLENGE`, `AUTH_RESPONSE` and `AUTH_DENIED` use strict JSON objects
//! with unknown fields rejected and a 1 KiB cap. They bind a session to a
//! 128-bit challenge identifier. No TOTP seed, Matrix grant secret or arbitrary
//! reason detail is carried by these messages.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::de::{
    Deserialize as DeDeserialize, Deserializer as DeDeserializer, MapAccess, SeqAccess, Visitor,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::limits::{
    MAX_TOTP_AUTHORIZATION_TIMEOUT_MS, TOTP_CODE_DIGITS, validate_auth_control_len,
};
use crate::messages::{AuthorizationMethod, ChallengeId, DurationMs, SessionId};
use crate::{PROTOCOL_VERSION, ProtocolError};

/// Canonical authorization control message type names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthMessageKind {
    /// Listener challenge.
    AuthChallenge,
    /// Connector response.
    AuthResponse,
    /// Generic listener denial.
    AuthDenied,
}

impl AuthMessageKind {
    /// Stable wire type string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthChallenge => "AUTH_CHALLENGE",
            Self::AuthResponse => "AUTH_RESPONSE",
            Self::AuthDenied => "AUTH_DENIED",
        }
    }
}

/// Validated six-digit ASCII TOTP response code.
///
/// Leading zeros are preserved. `Debug` and `Display` never reveal the value.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct TotpCode([u8; TOTP_CODE_DIGITS]);

impl Drop for TotpCode {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl TotpCode {
    /// Parse exactly six ASCII digits.
    pub fn new(value: &str) -> Result<Self, ProtocolError> {
        let bytes = value.as_bytes();
        if bytes.len() != TOTP_CODE_DIGITS || !bytes.iter().all(|byte| byte.is_ascii_digit()) {
            return Err(ProtocolError::InvalidField("code"));
        }
        let mut digits = [0u8; TOTP_CODE_DIGITS];
        digits.copy_from_slice(bytes);
        Ok(Self(digits))
    }

    /// Alias for [`Self::new`].
    pub fn parse(value: &str) -> Result<Self, ProtocolError> {
        Self::new(value)
    }

    /// Revalidate the stored code.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if !self.0.iter().all(|byte| byte.is_ascii_digit()) {
            return Err(ProtocolError::InvalidField("code"));
        }
        Ok(())
    }

    /// Borrow the sensitive code for wire serialization only.
    pub fn expose(&self) -> &str {
        std::str::from_utf8(&self.0).expect("TOTP digits are ASCII")
    }
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpCode(<redacted>)")
    }
}

impl fmt::Display for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl FromStr for TotpCode {
    type Err = ProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl Serialize for TotpCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for TotpCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::new(&value).map_err(serde::de::Error::custom)
    }
}

/// Strict authorization control message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum AuthMessage {
    /// Listener challenge bound to one session and 128-bit challenge ID.
    #[serde(rename = "AUTH_CHALLENGE")]
    AuthChallenge {
        /// Major protocol version.
        v: u16,
        /// Granted session identifier.
        session: SessionId,
        /// Fresh 128-bit challenge identifier.
        challenge: ChallengeId,
        /// Required authorization method; must be `totp-v1`.
        method: AuthorizationMethod,
        /// Remaining milliseconds until the absolute authorization deadline.
        remaining_ms: DurationMs,
    },
    /// Connector response echoing both identifiers with the six-digit code.
    #[serde(rename = "AUTH_RESPONSE")]
    AuthResponse {
        /// Major protocol version.
        v: u16,
        /// Granted session identifier.
        session: SessionId,
        /// Echoed 128-bit challenge identifier.
        challenge: ChallengeId,
        /// Six-digit ASCII response code.
        code: TotpCode,
    },
    /// Generic denial without a peer-visible reason.
    #[serde(rename = "AUTH_DENIED")]
    AuthDenied {
        /// Major protocol version.
        v: u16,
        /// Granted session identifier.
        session: SessionId,
        /// Consumed or expired challenge identifier.
        challenge: ChallengeId,
    },
}

impl AuthMessage {
    /// Construct an `AUTH_CHALLENGE` message.
    pub fn challenge(
        session: SessionId,
        challenge: ChallengeId,
        method: AuthorizationMethod,
        remaining_ms: DurationMs,
    ) -> Result<Self, ProtocolError> {
        let message = Self::AuthChallenge {
            v: PROTOCOL_VERSION,
            session,
            challenge,
            method,
            remaining_ms,
        };
        message.validate()?;
        Ok(message)
    }

    /// Construct an `AUTH_RESPONSE` message.
    pub fn response(
        session: SessionId,
        challenge: ChallengeId,
        code: TotpCode,
    ) -> Result<Self, ProtocolError> {
        let message = Self::AuthResponse {
            v: PROTOCOL_VERSION,
            session,
            challenge,
            code,
        };
        message.validate()?;
        Ok(message)
    }

    /// Construct a generic `AUTH_DENIED` message.
    pub fn denied(session: SessionId, challenge: ChallengeId) -> Result<Self, ProtocolError> {
        let message = Self::AuthDenied {
            v: PROTOCOL_VERSION,
            session,
            challenge,
        };
        message.validate()?;
        Ok(message)
    }

    /// Message kind.
    pub const fn kind(&self) -> AuthMessageKind {
        match self {
            Self::AuthChallenge { .. } => AuthMessageKind::AuthChallenge,
            Self::AuthResponse { .. } => AuthMessageKind::AuthResponse,
            Self::AuthDenied { .. } => AuthMessageKind::AuthDenied,
        }
    }

    /// Bound session identifier.
    pub const fn session_id(&self) -> &SessionId {
        match self {
            Self::AuthChallenge { session, .. }
            | Self::AuthResponse { session, .. }
            | Self::AuthDenied { session, .. } => session,
        }
    }

    /// Bound 128-bit challenge identifier.
    pub const fn challenge_id(&self) -> &ChallengeId {
        match self {
            Self::AuthChallenge { challenge, .. }
            | Self::AuthResponse { challenge, .. }
            | Self::AuthDenied { challenge, .. } => challenge,
        }
    }

    /// Required method for a challenge message.
    pub const fn method(&self) -> Option<&AuthorizationMethod> {
        match self {
            Self::AuthChallenge { method, .. } => Some(method),
            _ => None,
        }
    }

    /// Remaining authorization milliseconds for a challenge message.
    pub const fn remaining_ms(&self) -> Option<DurationMs> {
        match self {
            Self::AuthChallenge { remaining_ms, .. } => Some(*remaining_ms),
            _ => None,
        }
    }

    /// Six-digit response code for a response message.
    pub const fn code(&self) -> Option<&TotpCode> {
        match self {
            Self::AuthResponse { code, .. } => Some(code),
            _ => None,
        }
    }

    /// Revalidate version, identifiers, method, remaining time, code and the
    /// 1 KiB encoded ceiling.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::AuthChallenge {
                v,
                session,
                challenge,
                method,
                remaining_ms,
            } => {
                validate_version(*v)?;
                session.validate()?;
                challenge.validate()?;
                if *method != AuthorizationMethod::TotpV1 {
                    return Err(ProtocolError::UnsupportedAuthorizationMethod(
                        method.to_string(),
                    ));
                }
                let remaining = remaining_ms.as_millis();
                if remaining == 0 || remaining > MAX_TOTP_AUTHORIZATION_TIMEOUT_MS {
                    return Err(ProtocolError::InvalidField("remaining_ms"));
                }
            }
            Self::AuthResponse {
                v,
                session,
                challenge,
                code,
            } => {
                validate_version(*v)?;
                session.validate()?;
                challenge.validate()?;
                code.validate()?;
            }
            Self::AuthDenied {
                v,
                session,
                challenge,
            } => {
                validate_version(*v)?;
                session.validate()?;
                challenge.validate()?;
            }
        }
        let bytes = serde_json::to_vec(self).map_err(|_| ProtocolError::EncodingFailed)?;
        validate_auth_control_len(bytes.len())
    }

    /// Validate and serialize to bounded JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| ProtocolError::EncodingFailed)?;
        validate_auth_control_len(bytes.len())?;
        Ok(bytes)
    }

    /// Validate and serialize to bounded JSON text.
    pub fn to_json_string(&self) -> Result<String, ProtocolError> {
        let bytes = self.to_json_bytes()?;
        String::from_utf8(bytes).map_err(|_| ProtocolError::EncodingFailed)
    }

    /// Alias for [`Self::to_json_bytes`].
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.to_json_bytes()
    }

    /// Parse bounded JSON bytes and run strict validation.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        validate_auth_control_len(bytes.len())?;
        reject_duplicate_json_keys(bytes)?;
        let message: Self = serde_json::from_slice(bytes)
            .map_err(|err| ProtocolError::MalformedJson(err.to_string()))?;
        message.validate()?;
        Ok(message)
    }

    /// Parse bounded JSON text and run strict validation.
    pub fn from_json_str(text: &str) -> Result<Self, ProtocolError> {
        Self::from_json_bytes(text.as_bytes())
    }

    /// Alias for [`Self::from_json_bytes`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        Self::from_json_bytes(bytes)
    }
}

struct NoDuplicate;

impl<'de> DeDeserialize<'de> for NoDuplicate {
    fn deserialize<D: DeDeserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(NoDuplicateVisitor)
    }
}

struct NoDuplicateVisitor;

impl<'de> Visitor<'de> for NoDuplicateVisitor {
    type Value = NoDuplicate;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object keys")
    }
    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }
    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }
    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }
    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }
    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }
    fn visit_string<E>(self, _value: String) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }
    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }
    fn visit_some<D: DeDeserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        NoDuplicate::deserialize(deserializer)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while let Some(NoDuplicate) = seq.next_element::<NoDuplicate>()? {}
        Ok(NoDuplicate)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(serde::de::Error::custom("duplicate JSON key"));
            }
            let _: NoDuplicate = map.next_value()?;
        }
        Ok(NoDuplicate)
    }
}

fn reject_duplicate_json_keys(bytes: &[u8]) -> Result<(), ProtocolError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    NoDuplicate::deserialize(&mut deserializer)
        .and_then(|_| deserializer.end())
        .map_err(|err| ProtocolError::MalformedJson(err.to_string()))
}

fn validate_version(v: u16) -> Result<(), ProtocolError> {
    if v == PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(ProtocolError::UnsupportedVersion(v))
    }
}
