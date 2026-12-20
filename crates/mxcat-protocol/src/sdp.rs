// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! SDP validation, fragmentation, digesting and bounded reassembly.
//!
//! Small SDP travels inline in one control message. Larger SDP is split into
//! at most nine numbered fragments of at most 12 KiB raw each sharing one
//! transfer ID, part count and SHA-256 digest of the complete SDP. Fragment
//! splitting accounts for JSON string escaping so every fragment stays within
//! the 16 KiB control payload ceiling.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::ProtocolError;
use crate::limits::{
    MAX_CONTROL_PAYLOAD_BYTES, MAX_INLINE_SDP_BYTES, MAX_SDP_BYTES, MAX_SDP_FRAGMENT_BYTES,
    MAX_SDP_FRAGMENTS, validate_control_payload_len, validate_sdp_fragment_count,
    validate_sdp_fragment_len, validate_sdp_len,
};
use crate::messages::{SessionId, TimestampMs, TransferId};

/// Reserved JSON byte budget for the enclosing RTC message fields.
///
/// The worst-case fixed fields (maximal recipient and service, identifiers,
/// timestamps and four SHA-384 DTLS fingerprints) need under 1.3 KiB both for
/// inline SDP and for an embedded fragment. 1.5 KiB leaves margin while still
/// keeping a plain 12 KiB SDP inline and allowing nine worst-case escaped
/// fragments to cover the 64 KiB SDP ceiling.
const INLINE_RTC_JSON_OVERHEAD_BYTES: usize = 1536;

/// Length in bytes of a JSON string literal for already-validated SDP text.
fn json_string_len(text: &str) -> usize {
    2 + text
        .bytes()
        .map(|byte| match byte {
            b'"' | b'\\' | b'\t' | b'\r' | b'\n' => 2,
            _ => 1,
        })
        .sum::<usize>()
}

/// Validated SDP text, bounded by the 64 KiB total SDP limit.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SdpText(String);

impl SdpText {
    /// Validate and wrap SDP text.
    pub fn new(text: impl Into<String>) -> Result<Self, ProtocolError> {
        let text = text.into();
        validate_sdp_text(&text, MAX_SDP_BYTES, false)?;
        Ok(Self(text))
    }

    /// Borrow the SDP text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Byte length of the SDP.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the SDP is empty (never true for a validated value).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether this SDP cannot be sent inline in one control message.
    ///
    /// Accounts for both the raw 12 KiB inline limit and JSON string escaping
    /// in the enclosing RTC control message.
    pub fn needs_fragmentation(&self) -> bool {
        self.0.len() > MAX_INLINE_SDP_BYTES
            || json_string_len(&self.0).saturating_add(INLINE_RTC_JSON_OVERHEAD_BYTES)
                > MAX_CONTROL_PAYLOAD_BYTES
    }
}

impl fmt::Display for SdpText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for SdpText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SdpText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        SdpText::new(text).map_err(serde::de::Error::custom)
    }
}

fn validate_sdp_text(text: &str, limit: usize, fragment: bool) -> Result<(), ProtocolError> {
    if text.is_empty() {
        return Err(if fragment {
            ProtocolError::InvalidSdpFragment("empty")
        } else {
            ProtocolError::InvalidSdp("empty")
        });
    }
    if text.len() > limit {
        return Err(if fragment {
            ProtocolError::Oversized {
                what: "SDP fragment",
                size: text.len(),
                limit,
            }
        } else {
            ProtocolError::Oversized {
                what: "SDP",
                size: text.len(),
                limit,
            }
        });
    }
    for ch in text.chars() {
        let ok =
            ch == '\t' || ch == '\r' || ch == '\n' || (ch.is_ascii() && !ch.is_ascii_control());
        if !ok {
            return Err(if fragment {
                ProtocolError::InvalidSdpFragment("characters")
            } else {
                ProtocolError::InvalidSdp("characters")
            });
        }
    }
    Ok(())
}

/// SHA-256 digest rendered as 64 lowercase hexadecimal characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256Digest(String);

impl Sha256Digest {
    /// Compute the digest of arbitrary bytes.
    pub fn of(bytes: impl AsRef<[u8]>) -> Self {
        let digest = Sha256::digest(bytes.as_ref());
        Self(hex::encode(digest))
    }

    /// Parse and validate a 64-character lowercase hexadecimal digest.
    pub fn parse(value: &str) -> Result<Self, ProtocolError> {
        if value.len() != 64 {
            return Err(ProtocolError::InvalidDigest);
        }
        if !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ProtocolError::InvalidDigest);
        }
        Ok(Self(value.to_owned()))
    }

    /// Borrow the lowercase hexadecimal digest.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Sha256Digest {
    type Err = ProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Sha256Digest::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// One numbered SDP fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdpFragment {
    transfer_id: TransferId,
    part_count: u8,
    part_index: u8,
    data: String,
    sha256: Sha256Digest,
}

impl SdpFragment {
    /// Construct and validate a fragment.
    pub fn new(
        transfer_id: TransferId,
        part_count: u8,
        part_index: u8,
        data: impl Into<String>,
        sha256: Sha256Digest,
    ) -> Result<Self, ProtocolError> {
        let fragment = Self {
            transfer_id,
            part_count,
            part_index,
            data: data.into(),
            sha256,
        };
        fragment.validate()?;
        Ok(fragment)
    }

    /// Validate count, index, metadata and raw data size.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_sdp_fragment_count(usize::from(self.part_count))?;
        if usize::from(self.part_index) >= usize::from(self.part_count) {
            return Err(ProtocolError::InvalidSdpFragment("part_index"));
        }
        validate_sdp_fragment_len(self.data.len())?;
        validate_sdp_text(&self.data, MAX_SDP_FRAGMENT_BYTES, true)?;
        Ok(())
    }

    /// Common transfer identifier.
    pub fn transfer_id(&self) -> &TransferId {
        &self.transfer_id
    }

    /// Total number of fragments in this transfer.
    pub fn part_count(&self) -> u8 {
        self.part_count
    }

    /// Zero-based index of this fragment.
    pub fn part_index(&self) -> u8 {
        self.part_index
    }

    /// Raw fragment text.
    pub fn data(&self) -> &str {
        &self.data
    }

    /// SHA-256 digest of the complete reassembled SDP.
    pub fn sha256(&self) -> &Sha256Digest {
        &self.sha256
    }

    /// Encode this fragment to bounded control JSON.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| ProtocolError::EncodingFailed)?;
        validate_control_payload_len(bytes.len())?;
        Ok(bytes)
    }

    /// Decode and validate a fragment from bounded control JSON.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        validate_control_payload_len(bytes.len())?;
        crate::strict_json::reject_duplicate_json_keys(bytes)?;
        let fragment: Self = serde_json::from_slice(bytes)
            .map_err(|err| ProtocolError::MalformedJson(err.to_string()))?;
        fragment.validate()?;
        Ok(fragment)
    }
}

/// Split validated SDP into one or more bounded fragments.
///
/// The SDP is split into chunks of at most [`MAX_SDP_FRAGMENT_BYTES`] that
/// also fit [`MAX_CONTROL_PAYLOAD_BYTES`] after JSON string escaping; the
/// total must already fit [`MAX_SDP_BYTES`] and at most
/// [`MAX_SDP_FRAGMENTS`] parts are produced. Limits are checked before any
/// output allocation.
pub fn fragment_sdp(
    transfer_id: TransferId,
    sdp: &SdpText,
) -> Result<Vec<SdpFragment>, ProtocolError> {
    let bytes = sdp.as_str().as_bytes();
    validate_sdp_len(bytes.len())?;
    let digest = Sha256Digest::of(bytes);
    let overhead = serde_json::to_vec(&SdpFragment {
        transfer_id: transfer_id.clone(),
        part_count: MAX_SDP_FRAGMENTS as u8,
        part_index: 0,
        data: String::new(),
        sha256: digest.clone(),
    })
    .map_err(|_| ProtocolError::EncodingFailed)?
    .len();
    let data_budget = MAX_CONTROL_PAYLOAD_BYTES
        .checked_sub(overhead)
        .and_then(|budget| budget.checked_sub(INLINE_RTC_JSON_OVERHEAD_BYTES))
        .ok_or(ProtocolError::Oversized {
            what: "control payload",
            size: overhead.saturating_add(INLINE_RTC_JSON_OVERHEAD_BYTES),
            limit: MAX_CONTROL_PAYLOAD_BYTES,
        })?;
    let mut chunks = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let mut end = offset;
        let mut escaped_len = 0usize;
        while end < bytes.len() && end - offset < MAX_SDP_FRAGMENT_BYTES {
            // SDP validation restricts characters to printable ASCII plus
            // tab/CR/LF, so every byte is a UTF-8 boundary and each escaped
            // character expands to at most two JSON bytes.
            let cost = match bytes[end] {
                b'"' | b'\\' | b'\t' | b'\r' | b'\n' => 2,
                _ => 1,
            };
            if escaped_len + cost > data_budget {
                break;
            }
            escaped_len += cost;
            end += 1;
        }
        if end == offset {
            return Err(ProtocolError::InvalidSdpFragment("empty"));
        }
        let data = std::str::from_utf8(&bytes[offset..end])
            .map_err(|_| ProtocolError::InvalidSdpFragment("utf8"))?;
        chunks.push(data);
        offset = end;
    }
    let count = chunks.len();
    validate_sdp_fragment_count(count)?;
    let part_count =
        u8::try_from(count).map_err(|_| ProtocolError::InvalidSdpFragment("too_many_parts"))?;
    let mut fragments = Vec::with_capacity(count);
    for (index, data) in chunks.into_iter().enumerate() {
        let part_index =
            u8::try_from(index).map_err(|_| ProtocolError::InvalidSdpFragment("part_index"))?;
        fragments.push(SdpFragment::new(
            transfer_id.clone(),
            part_count,
            part_index,
            data.to_owned(),
            digest.clone(),
        )?);
    }
    Ok(fragments)
}

/// Encode fragments as bounded JSON control payloads.
pub fn encode_sdp_fragments(fragments: &[SdpFragment]) -> Result<Vec<Vec<u8>>, ProtocolError> {
    validate_sdp_fragment_count(fragments.len())?;
    let mut encoded = Vec::with_capacity(fragments.len());
    for fragment in fragments {
        encoded.push(fragment.to_json_bytes()?);
    }
    Ok(encoded)
}

/// Decode bounded JSON control payloads into validated fragments.
pub fn decode_sdp_fragments(payloads: &[&[u8]]) -> Result<Vec<SdpFragment>, ProtocolError> {
    validate_sdp_fragment_count(payloads.len())?;
    let mut fragments = Vec::with_capacity(payloads.len());
    for payload in payloads {
        fragments.push(SdpFragment::from_json_bytes(payload)?);
    }
    Ok(fragments)
}

/// Statelessly reassemble a complete fragment set.
///
/// Identical duplicate fragments are accepted once; conflicting duplicates,
/// mismatched metadata, missing parts, limit violations and digest failures
/// are rejected. The output is assembled only after all sizes and indices have
/// been validated.
pub fn reassemble_sdp(fragments: &[SdpFragment]) -> Result<SdpText, ProtocolError> {
    let first = fragments
        .first()
        .ok_or(ProtocolError::InvalidSdpFragment("zero_part_count"))?;
    first.validate()?;
    let part_count = usize::from(first.part_count);
    validate_sdp_fragment_count(part_count)?;
    validate_sdp_len(first.data.len())?;

    let mut slots: Vec<Option<&SdpFragment>> = vec![None; part_count];
    let mut total = 0usize;
    for fragment in fragments {
        fragment.validate()?;
        if fragment.transfer_id != first.transfer_id {
            return Err(ProtocolError::SdpConflictingTransfer);
        }
        if fragment.part_count != first.part_count || fragment.sha256 != first.sha256 {
            return Err(ProtocolError::SdpConflictingDuplicate);
        }
        let index = usize::from(fragment.part_index);
        let slot = slots
            .get_mut(index)
            .ok_or(ProtocolError::InvalidSdpFragment("part_index"))?;
        if let Some(existing) = *slot {
            if existing != fragment {
                return Err(ProtocolError::SdpConflictingDuplicate);
            }
            continue;
        }
        let next_total =
            total
                .checked_add(fragment.data.len())
                .ok_or(ProtocolError::Oversized {
                    what: "SDP",
                    size: usize::MAX,
                    limit: MAX_SDP_BYTES,
                })?;
        validate_sdp_len(next_total)?;
        total = next_total;
        *slot = Some(fragment);
    }

    if slots.iter().any(Option::is_none) {
        return Err(ProtocolError::SdpMissingPart);
    }

    let mut assembled = String::with_capacity(total);
    for slot in slots {
        let fragment = slot.ok_or(ProtocolError::SdpMissingPart)?;
        assembled.push_str(fragment.data());
    }
    let expected = &first.sha256;
    let actual = Sha256Digest::of(assembled.as_bytes());
    if &actual != expected {
        return Err(ProtocolError::SdpDigestMismatch);
    }
    SdpText::new(assembled)
}

#[derive(Debug)]
struct AssemblyState {
    transfer_id: TransferId,
    part_count: u8,
    digest: Sha256Digest,
    parts: Vec<Option<SdpFragment>>,
    received: usize,
}

/// Per-session SDP reassembly state with a bounded deadline and one-shot
/// completion.
#[derive(Debug)]
pub struct SdpReassembler {
    session: SessionId,
    deadline_ms: TimestampMs,
    state: Option<AssemblyState>,
    assembled: bool,
}

impl SdpReassembler {
    /// Create reassembly state for one session and absolute deadline.
    pub fn new(session: SessionId, deadline_ms: TimestampMs) -> Self {
        Self {
            session,
            deadline_ms,
            state: None,
            assembled: false,
        }
    }

    /// Session bound to this reassembler.
    pub fn session(&self) -> &SessionId {
        &self.session
    }

    /// Absolute reassembly deadline in wall-clock milliseconds.
    pub fn deadline_ms(&self) -> TimestampMs {
        self.deadline_ms
    }

    /// Whether the SDP has already been produced.
    pub fn is_complete(&self) -> bool {
        self.assembled
    }

    /// Feed one fragment using the injected wall-clock time.
    ///
    /// Returns `Ok(Some(sdp))` exactly once when the final valid fragment
    /// completes the transfer. Identical duplicates before completion are
    /// ignored; conflicting duplicates are rejected. Any fragment after
    /// completion is rejected because a session assembles SDP once.
    pub fn accept_fragment(
        &mut self,
        now_ms: TimestampMs,
        fragment: &SdpFragment,
    ) -> Result<Option<SdpText>, ProtocolError> {
        if self.assembled {
            return Err(ProtocolError::SdpAlreadyAssembled);
        }
        if now_ms > self.deadline_ms {
            self.state = None;
            return Err(ProtocolError::SdpDeadlineExceeded);
        }
        fragment.validate()?;

        let state = match self.state.as_mut() {
            Some(state) => {
                if fragment.transfer_id != state.transfer_id {
                    return Err(ProtocolError::SdpConflictingTransfer);
                }
                if fragment.part_count != state.part_count || fragment.sha256 != state.digest {
                    return Err(ProtocolError::SdpConflictingDuplicate);
                }
                state
            }
            None => {
                let part_count = usize::from(fragment.part_count);
                validate_sdp_fragment_count(part_count)?;
                validate_sdp_len(fragment.data.len())?;
                self.state = Some(AssemblyState {
                    transfer_id: fragment.transfer_id.clone(),
                    part_count: fragment.part_count,
                    digest: fragment.sha256.clone(),
                    parts: vec![None; part_count],
                    received: 0,
                });
                self.state
                    .as_mut()
                    .ok_or(ProtocolError::InvalidSdpFragment("state"))?
            }
        };

        let index = usize::from(fragment.part_index);
        let slot = state
            .parts
            .get_mut(index)
            .ok_or(ProtocolError::InvalidSdpFragment("part_index"))?;
        if let Some(existing) = slot {
            if existing != fragment {
                return Err(ProtocolError::SdpConflictingDuplicate);
            }
            return Ok(None);
        }
        let next_total =
            state
                .received
                .checked_add(fragment.data.len())
                .ok_or(ProtocolError::Oversized {
                    what: "SDP",
                    size: usize::MAX,
                    limit: MAX_SDP_BYTES,
                })?;
        validate_sdp_len(next_total)?;
        state.received = next_total;
        *slot = Some(fragment.clone());

        if state.parts.iter().any(Option::is_none) {
            return Ok(None);
        }

        let state = self
            .state
            .take()
            .ok_or(ProtocolError::InvalidSdpFragment("state"))?;
        let mut assembled = String::with_capacity(state.received);
        for part in state.parts {
            let part = part.ok_or(ProtocolError::SdpMissingPart)?;
            assembled.push_str(part.data());
        }
        let actual = Sha256Digest::of(assembled.as_bytes());
        if actual != state.digest {
            return Err(ProtocolError::SdpDigestMismatch);
        }
        let sdp = SdpText::new(assembled)?;
        self.assembled = true;
        Ok(Some(sdp))
    }

    /// Finish reassembly at `now_ms`, reporting a missing part if the transfer
    /// is still incomplete.
    pub fn finish(&mut self, now_ms: TimestampMs) -> Result<SdpText, ProtocolError> {
        if self.assembled {
            return Err(ProtocolError::SdpAlreadyAssembled);
        }
        if now_ms > self.deadline_ms {
            self.state = None;
            return Err(ProtocolError::SdpDeadlineExceeded);
        }
        Err(ProtocolError::SdpMissingPart)
    }
}

/// Supported DTLS certificate fingerprint hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FingerprintAlgorithm {
    /// SHA-256 fingerprint (32 bytes).
    #[serde(rename = "sha-256")]
    Sha256,
    /// SHA-384 fingerprint (48 bytes).
    #[serde(rename = "sha-384")]
    Sha384,
}

impl FingerprintAlgorithm {
    /// Expected fingerprint byte count.
    pub fn byte_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    /// Canonical SDP algorithm name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha-256",
            Self::Sha384 => "sha-384",
        }
    }
}

impl fmt::Display for FingerprintAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Colon-separated hexadecimal DTLS fingerprint hash.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FingerprintHash(String);

impl FingerprintHash {
    /// Validate and normalize a colon-separated hex fingerprint to uppercase.
    pub fn new(value: &str) -> Result<Self, ProtocolError> {
        if value.is_empty() {
            return Err(ProtocolError::InvalidFingerprint);
        }
        if value.len() > 64 * 3 - 1 {
            return Err(ProtocolError::InvalidFingerprint);
        }
        let mut normalized = String::with_capacity(value.len());
        let mut count = 0usize;
        for (index, pair) in value.split(':').enumerate() {
            count += 1;
            if count > 64 || pair.len() != 2 || !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ProtocolError::InvalidFingerprint);
            }
            if index > 0 {
                normalized.push(':');
            }
            normalized.push_str(&pair.to_ascii_uppercase());
        }
        Ok(Self(normalized))
    }

    /// Borrow the canonical uppercase colon-separated hash.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Number of fingerprint bytes.
    pub fn byte_len(&self) -> usize {
        self.0.split(':').count()
    }
}

impl fmt::Display for FingerprintHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for FingerprintHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for FingerprintHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        FingerprintHash::new(&s).map_err(serde::de::Error::custom)
    }
}

/// DTLS certificate fingerprint exchanged with SDP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DtlsFingerprint {
    algorithm: FingerprintAlgorithm,
    value: FingerprintHash,
}

impl DtlsFingerprint {
    /// Construct and validate a fingerprint for its algorithm.
    pub fn new(algorithm: FingerprintAlgorithm, value: &str) -> Result<Self, ProtocolError> {
        let value = FingerprintHash::new(value)?;
        let fingerprint = Self { algorithm, value };
        fingerprint.validate()?;
        Ok(fingerprint)
    }

    /// Validate that the hash length matches the algorithm.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.value.byte_len() != self.algorithm.byte_len() {
            return Err(ProtocolError::InvalidFingerprint);
        }
        Ok(())
    }

    /// Hash algorithm.
    pub fn algorithm(&self) -> FingerprintAlgorithm {
        self.algorithm
    }

    /// Canonical uppercase fingerprint hash.
    pub fn value(&self) -> &FingerprintHash {
        &self.value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_of_empty_bytes_is_stable() {
        assert_eq!(
            Sha256Digest::of(b"").as_str(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
