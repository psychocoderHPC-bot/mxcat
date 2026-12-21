// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Authorization control messages carried on `mxcat.v1.control`.
//!
//! `AUTH_CHALLENGE`, `AUTH_RESPONSE` and `AUTH_DENIED` use strict JSON objects
//! with unknown fields rejected and a 1 KiB cap. They bind a session to a
//! 128-bit challenge identifier. No TOTP seed, Matrix grant secret or arbitrary
//! reason detail is carried by these messages.

use std::fmt;
use std::str::FromStr;

use serde::de::{DeserializeSeed, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::limits::{
    MAX_TOTP_AUTHORIZATION_TIMEOUT_MS, TOTP_CODE_DIGITS, validate_auth_control_len,
};
use crate::messages::{AuthorizationMethod, ChallengeId, DurationMs, SessionId};
use crate::strict_json::reject_duplicate_json_keys;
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
/// Stored digits are zeroized on drop. JSON deserialization reads the raw
/// string token and rejects escaped code strings so `serde_json` never decodes
/// the code into its unzeroized private scratch buffer.
#[derive(Clone, PartialEq, Eq, Hash, Zeroize, ZeroizeOnDrop)]
pub struct TotpCode([u8; TOTP_CODE_DIGITS]);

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

const SERDE_JSON_RAW_VALUE_TOKEN: &str = "$serde_json::private::RawValue";

struct TotpCodeVisitor;

impl Visitor<'_> for TotpCodeVisitor {
    type Value = TotpCode;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a six-digit ASCII TOTP code")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        TotpCode::new(value).map_err(E::custom)
    }

    /// Owned-string deserializers only. `serde_json`'s slice/str decoder
    /// reaches [`TotpCodeRawVisitor`] and never decodes the token into a
    /// `String` or its unzeroized private scratch buffer.
    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
        let value = Zeroizing::new(value);
        self.visit_str(value.as_str())
    }
}

fn parse_raw_totp_code(raw: &str) -> Result<TotpCode, &'static str> {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return Err("expected a JSON string TOTP code");
    }
    let inner = &raw[1..raw.len() - 1];
    if inner.as_bytes().contains(&b'\\') {
        return Err("escaped TOTP code strings are rejected");
    }
    TotpCode::new(inner).map_err(|_| "expected a six-digit ASCII TOTP code")
}

struct RawTotpCodeSeed;

impl<'de> DeserializeSeed<'de> for RawTotpCodeSeed {
    type Value = TotpCode;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct RawTotpCodeVisitor;

        impl Visitor<'_> for RawTotpCodeVisitor {
            type Value = TotpCode;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON string containing a six-digit ASCII TOTP code")
            }

            fn visit_str<E: serde::de::Error>(self, raw: &str) -> Result<Self::Value, E> {
                parse_raw_totp_code(raw).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(RawTotpCodeVisitor)
    }
}

struct TotpCodeRawVisitor;

impl<'de> Visitor<'de> for TotpCodeRawVisitor {
    type Value = TotpCode;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON string with a six-digit ASCII TOTP code")
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(TotpCodeVisitor)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let Some(key) = map.next_key::<String>()? else {
            return Err(serde::de::Error::invalid_type(
                serde::de::Unexpected::Map,
                &self,
            ));
        };
        if key != SERDE_JSON_RAW_VALUE_TOKEN {
            return Err(serde::de::Error::custom("expected raw JSON value token"));
        }
        map.next_value_seed(RawTotpCodeSeed)
    }
}

impl<'de> Deserialize<'de> for TotpCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Request serde_json's raw token capture so escaped string payloads are
        // skipped by `ignore_str` rather than decoded into its private scratch
        // Vec<u8>. Non-serde_json deserializers fall back through
        // `visit_newtype_struct`.
        deserializer.deserialize_newtype_struct(SERDE_JSON_RAW_VALUE_TOKEN, TotpCodeRawVisitor)
    }
}

/// Strict authorization control message.
///
/// `Deserialize` is implemented manually rather than with
/// `#[serde(tag = "type")]`: serde's internally tagged derive buffers every
/// value in `serde::__private::de::Content`, which would decode escaped string
/// values into an owned `String` before [`TotpCode`] could reject them. The
/// manual map visitor feeds each field directly to its typed deserializer, so
/// the code field takes the raw-token path in [`TotpCode::deserialize`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type")]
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

const AUTH_FIELDS: &[&str] = &[
    "type",
    "v",
    "session",
    "challenge",
    "method",
    "remaining_ms",
    "code",
];
const CHALLENGE_FIELDS: &[&str] = &[
    "v",
    "type",
    "session",
    "challenge",
    "method",
    "remaining_ms",
];
const RESPONSE_FIELDS: &[&str] = &["v", "type", "session", "challenge", "code"];
const DENIED_FIELDS: &[&str] = &["v", "type", "session", "challenge"];

#[derive(Clone, Copy)]
enum AuthField {
    Type,
    V,
    Session,
    Challenge,
    Method,
    RemainingMs,
    Code,
}

impl<'de> Deserialize<'de> for AuthField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AuthFieldVisitor;

        impl Visitor<'_> for AuthFieldVisitor {
            type Value = AuthField;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an authorization message field name")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "type" => Ok(AuthField::Type),
                    "v" => Ok(AuthField::V),
                    "session" => Ok(AuthField::Session),
                    "challenge" => Ok(AuthField::Challenge),
                    "method" => Ok(AuthField::Method),
                    "remaining_ms" => Ok(AuthField::RemainingMs),
                    "code" => Ok(AuthField::Code),
                    other => Err(E::unknown_field(other, AUTH_FIELDS)),
                }
            }
        }

        deserializer.deserialize_identifier(AuthFieldVisitor)
    }
}

#[derive(Clone, Copy)]
enum AuthTag {
    Challenge,
    Response,
    Denied,
}

impl<'de> Deserialize<'de> for AuthTag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AuthTagVisitor;

        impl Visitor<'_> for AuthTagVisitor {
            type Value = AuthTag;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("AUTH_CHALLENGE, AUTH_RESPONSE or AUTH_DENIED")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "AUTH_CHALLENGE" => Ok(AuthTag::Challenge),
                    "AUTH_RESPONSE" => Ok(AuthTag::Response),
                    "AUTH_DENIED" => Ok(AuthTag::Denied),
                    other => Err(E::unknown_variant(other, AUTH_TAGS)),
                }
            }
        }

        deserializer.deserialize_str(AuthTagVisitor)
    }
}

const AUTH_TAGS: &[&str] = &["AUTH_CHALLENGE", "AUTH_RESPONSE", "AUTH_DENIED"];

fn set_auth_field<T, E: serde::de::Error>(
    slot: &mut Option<T>,
    value: T,
    name: &'static str,
) -> Result<(), E> {
    if slot.is_some() {
        return Err(E::duplicate_field(name));
    }
    *slot = Some(value);
    Ok(())
}

struct AuthMessageVisitor;

impl<'de> Visitor<'de> for AuthMessageVisitor {
    type Value = AuthMessage;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an AUTH_CHALLENGE, AUTH_RESPONSE or AUTH_DENIED JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut tag = None;
        let mut v = None;
        let mut session = None;
        let mut challenge = None;
        let mut method = None;
        let mut remaining_ms = None;
        let mut code = None;

        while let Some(field) = map.next_key::<AuthField>()? {
            match field {
                AuthField::Type => set_auth_field(&mut tag, map.next_value::<AuthTag>()?, "type")?,
                AuthField::V => set_auth_field(&mut v, map.next_value::<u16>()?, "v")?,
                AuthField::Session => {
                    set_auth_field(&mut session, map.next_value::<SessionId>()?, "session")?;
                }
                AuthField::Challenge => {
                    set_auth_field(
                        &mut challenge,
                        map.next_value::<ChallengeId>()?,
                        "challenge",
                    )?;
                }
                AuthField::Method => {
                    set_auth_field(
                        &mut method,
                        map.next_value::<AuthorizationMethod>()?,
                        "method",
                    )?;
                }
                AuthField::RemainingMs => {
                    set_auth_field(
                        &mut remaining_ms,
                        map.next_value::<DurationMs>()?,
                        "remaining_ms",
                    )?;
                }
                AuthField::Code => {
                    set_auth_field(&mut code, map.next_value::<TotpCode>()?, "code")?;
                }
            }
        }

        let Some(tag) = tag else {
            return Err(serde::de::Error::missing_field("type"));
        };
        match tag {
            AuthTag::Challenge => {
                if code.is_some() {
                    return Err(serde::de::Error::unknown_field("code", CHALLENGE_FIELDS));
                }
                Ok(AuthMessage::AuthChallenge {
                    v: v.ok_or_else(|| serde::de::Error::missing_field("v"))?,
                    session: session.ok_or_else(|| serde::de::Error::missing_field("session"))?,
                    challenge: challenge
                        .ok_or_else(|| serde::de::Error::missing_field("challenge"))?,
                    method: method.ok_or_else(|| serde::de::Error::missing_field("method"))?,
                    remaining_ms: remaining_ms
                        .ok_or_else(|| serde::de::Error::missing_field("remaining_ms"))?,
                })
            }
            AuthTag::Response => {
                if method.is_some() {
                    return Err(serde::de::Error::unknown_field("method", RESPONSE_FIELDS));
                }
                if remaining_ms.is_some() {
                    return Err(serde::de::Error::unknown_field(
                        "remaining_ms",
                        RESPONSE_FIELDS,
                    ));
                }
                Ok(AuthMessage::AuthResponse {
                    v: v.ok_or_else(|| serde::de::Error::missing_field("v"))?,
                    session: session.ok_or_else(|| serde::de::Error::missing_field("session"))?,
                    challenge: challenge
                        .ok_or_else(|| serde::de::Error::missing_field("challenge"))?,
                    code: code.ok_or_else(|| serde::de::Error::missing_field("code"))?,
                })
            }
            AuthTag::Denied => {
                if code.is_some() {
                    return Err(serde::de::Error::unknown_field("code", DENIED_FIELDS));
                }
                if method.is_some() {
                    return Err(serde::de::Error::unknown_field("method", DENIED_FIELDS));
                }
                if remaining_ms.is_some() {
                    return Err(serde::de::Error::unknown_field(
                        "remaining_ms",
                        DENIED_FIELDS,
                    ));
                }
                Ok(AuthMessage::AuthDenied {
                    v: v.ok_or_else(|| serde::de::Error::missing_field("v"))?,
                    session: session.ok_or_else(|| serde::de::Error::missing_field("session"))?,
                    challenge: challenge
                        .ok_or_else(|| serde::de::Error::missing_field("challenge"))?,
                })
            }
        }
    }
}

impl<'de> Deserialize<'de> for AuthMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(AuthMessageVisitor)
    }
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
        let bytes =
            Zeroizing::new(serde_json::to_vec(self).map_err(|_| ProtocolError::EncodingFailed)?);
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

fn validate_version(v: u16) -> Result<(), ProtocolError> {
    if v == PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(ProtocolError::UnsupportedVersion(v))
    }
}
