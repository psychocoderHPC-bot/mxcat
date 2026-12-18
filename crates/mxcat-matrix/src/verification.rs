// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Transport-neutral Matrix SAS verification snapshots.
//!
//! The SDK adapter maps `matrix-sdk` verification state into these bounded
//! types so the runtime and tests never need to depend on SDK internals.

use serde::{Deserialize, Serialize};

/// One Matrix SAS emoji symbol and its human description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SasEmoji {
    /// Emoji glyph.
    pub symbol: String,
    /// Localized English description from the Matrix SAS table.
    pub description: String,
}

/// Short authentication string shown for local comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SasSymbols {
    /// Seven emojis when the peer accepts the emoji method.
    pub emojis: Vec<SasEmoji>,
    /// Three decimal numbers.
    pub decimals: [u16; 3],
}

impl SasSymbols {
    /// Validate the fixed Matrix SAS cardinalities (7 emojis when present and
    /// exactly 3 decimals).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        (self.emojis.is_empty() || self.emojis.len() == 7) && self.decimals.len() == 3
    }
}

/// Phase of one interactive SAS verification flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationPhase {
    /// Request was sent and is waiting for the other device.
    Requested,
    /// Request was accepted; SAS keys are being negotiated or confirmed.
    Accepted,
    /// SAS symbols are available and await explicit human confirmation.
    Prompt,
    /// This side confirmed the SAS symbols and waits for the peer.
    Confirmed,
    /// Both sides confirmed successfully.
    Done,
    /// The flow was cancelled or denied.
    Cancelled,
}

/// Coarse cancellation classification without exposing SDK internals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelKind {
    /// A user declined or cancelled the verification.
    User,
    /// The verification timed out.
    Timeout,
    /// The SAS did not match.
    Mismatch,
    /// The requested verification method was unsupported.
    Unsupported,
    /// The request was denied or rejected.
    Denied,
    /// Any other cancellation reason.
    Other,
}

/// Snapshot of one SAS flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationSnapshot {
    /// Matrix verification flow / transaction identifier.
    pub flow_id: String,
    /// Current phase.
    pub phase: VerificationPhase,
    /// SAS symbols when `phase` is `Prompt`.
    pub symbols: Option<SasSymbols>,
    /// Cancellation classification when `phase` is `Cancelled`.
    pub cancel_kind: Option<CancelKind>,
    /// Safe human-readable cancellation reason.
    pub reason: Option<String>,
}

impl VerificationSnapshot {
    /// Whether the snapshot is terminal.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(
            self.phase,
            VerificationPhase::Done | VerificationPhase::Cancelled
        )
    }
}
