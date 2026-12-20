// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Binary WebRTC DataChannel frame codec and pure credit accounting.
//!
//! One DataChannel message carries exactly one frame. Framing is validated
//! before payload allocation: unknown opcodes, wrong lengths, empty messages,
//! zero credit, zero window updates and payloads above the negotiated ceiling
//! are rejected.
//!
//! Credit accounting tracks the application-level receive window only.
//! Transport queue bytes and library buffering are accounted separately by the
//! adapters and are never inferred from these counters.

use crate::ProtocolError;
use crate::limits::{
    INITIAL_RECEIVE_CREDIT_BYTES, MAX_DATA_FRAME_PAYLOAD_BYTES, validate_data_payload_len,
};

/// Negotiated library/adapter per-frame DATA payload ceiling.
///
/// Never above the absolute [`MAX_DATA_FRAME_PAYLOAD_BYTES`] limit and never
/// zero. Adapters apply their own stack receive limits on top of this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NegotiatedLimits {
    max_data_payload: usize,
}

impl NegotiatedLimits {
    /// Validate and set the negotiated DATA payload limit.
    pub fn new(max_data_payload: usize) -> Result<Self, ProtocolError> {
        if max_data_payload == 0 || max_data_payload > MAX_DATA_FRAME_PAYLOAD_BYTES {
            return Err(ProtocolError::InvalidNegotiatedLimit(max_data_payload));
        }
        Ok(Self { max_data_payload })
    }

    /// Absolute protocol maximum with no adapter reduction.
    pub const fn absolute() -> Self {
        Self {
            max_data_payload: MAX_DATA_FRAME_PAYLOAD_BYTES,
        }
    }

    /// Revalidate the stored limit.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.max_data_payload == 0 || self.max_data_payload > MAX_DATA_FRAME_PAYLOAD_BYTES {
            return Err(ProtocolError::InvalidNegotiatedLimit(self.max_data_payload));
        }
        Ok(())
    }

    /// Maximum DATA payload bytes per frame.
    pub const fn max_data_payload(&self) -> usize {
        self.max_data_payload
    }

    /// Maximum encoded DATA frame size including the one-byte opcode.
    pub const fn max_data_frame_bytes(&self) -> usize {
        self.max_data_payload.saturating_add(1)
    }
}

impl Default for NegotiatedLimits {
    fn default() -> Self {
        Self::absolute()
    }
}

/// Binary frame opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameOpcode {
    /// Start a stream with positive receive credit.
    Open = 1,
    /// Accept a stream with positive receive credit.
    OpenOk = 2,
    /// Refuse a stream with a stable close code.
    OpenErr = 3,
    /// Arbitrary payload bytes (at least one byte).
    Data = 4,
    /// End of data in one direction.
    Fin = 5,
    /// Abort/reset a stream with a stable close code.
    Reset = 6,
    /// Acknowledge the peer FIN.
    FinAck = 7,
    /// Replenish receive credit by a positive u32 increment.
    WindowUpdate = 8,
}

impl FrameOpcode {
    /// Numeric opcode byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for FrameOpcode {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Open),
            2 => Ok(Self::OpenOk),
            3 => Ok(Self::OpenErr),
            4 => Ok(Self::Data),
            5 => Ok(Self::Fin),
            6 => Ok(Self::Reset),
            7 => Ok(Self::FinAck),
            8 => Ok(Self::WindowUpdate),
            other => Err(ProtocolError::UnknownOpcode(other)),
        }
    }
}

/// Stable stream error codes carried by OPEN_ERR and RESET.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum CloseCode {
    /// Connection refused or policy refused.
    Refused = 1,
    /// Target connect or handshake timed out.
    Timeout = 2,
    /// Stream, session or queue limit exceeded.
    Limit = 3,
    /// Protocol violation.
    Protocol = 4,
    /// Local socket or I/O failure.
    LocalIo = 5,
}

impl CloseCode {
    /// Numeric code.
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Stable diagnostic name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Timeout => "timeout",
            Self::Limit => "limit",
            Self::Protocol => "protocol",
            Self::LocalIo => "local I/O",
        }
    }
}

impl TryFrom<u16> for CloseCode {
    type Error = ProtocolError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Refused),
            2 => Ok(Self::Timeout),
            3 => Ok(Self::Limit),
            4 => Ok(Self::Protocol),
            5 => Ok(Self::LocalIo),
            other => Err(ProtocolError::UnknownCloseCode(other)),
        }
    }
}

/// One decoded or encodable stream frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// OPEN with positive receive credit in bytes.
    Open {
        /// Advertised receive credit (must be non-zero).
        receive_credit: u32,
    },
    /// OPEN_OK with positive receive credit in bytes.
    OpenOk {
        /// Advertised receive credit (must be non-zero).
        receive_credit: u32,
    },
    /// OPEN_ERR with a stable close code.
    OpenErr(CloseCode),
    /// DATA with one or more payload bytes.
    Data(Vec<u8>),
    /// FIN with no body.
    Fin,
    /// RESET with a stable close code.
    Reset(CloseCode),
    /// FIN_ACK with no body.
    FinAck,
    /// WINDOW_UPDATE with a positive increment.
    WindowUpdate {
        /// Credit increment in bytes (must be non-zero).
        increment: u32,
    },
}

impl Frame {
    /// Opcode of this frame.
    pub const fn opcode(&self) -> FrameOpcode {
        match self {
            Self::Open { .. } => FrameOpcode::Open,
            Self::OpenOk { .. } => FrameOpcode::OpenOk,
            Self::OpenErr(_) => FrameOpcode::OpenErr,
            Self::Data(_) => FrameOpcode::Data,
            Self::Fin => FrameOpcode::Fin,
            Self::Reset(_) => FrameOpcode::Reset,
            Self::FinAck => FrameOpcode::FinAck,
            Self::WindowUpdate { .. } => FrameOpcode::WindowUpdate,
        }
    }

    /// Validate frame invariants and negotiated limits without allocating.
    pub fn validate(&self, limits: &NegotiatedLimits) -> Result<(), ProtocolError> {
        limits.validate()?;
        match self {
            Self::Open { receive_credit } | Self::OpenOk { receive_credit } => {
                if *receive_credit == 0 {
                    return Err(ProtocolError::ZeroCredit);
                }
            }
            Self::OpenErr(code) | Self::Reset(code) => {
                let _ = code.as_u16();
            }
            Self::Data(payload) => {
                if payload.is_empty() {
                    return Err(ProtocolError::EmptyData);
                }
                validate_data_payload_len(payload.len(), limits.max_data_payload)?;
            }
            Self::Fin | Self::FinAck => {}
            Self::WindowUpdate { increment } => {
                if *increment == 0 {
                    return Err(ProtocolError::ZeroWindowUpdate);
                }
            }
        }
        Ok(())
    }

    /// Encode one frame into one DataChannel binary message.
    pub fn encode(&self, limits: &NegotiatedLimits) -> Result<Vec<u8>, ProtocolError> {
        self.validate(limits)?;
        match self {
            Self::Open { receive_credit } => {
                Ok(encode_u32_frame(FrameOpcode::Open, *receive_credit))
            }
            Self::OpenOk { receive_credit } => {
                Ok(encode_u32_frame(FrameOpcode::OpenOk, *receive_credit))
            }
            Self::OpenErr(code) => Ok(encode_u16_frame(FrameOpcode::OpenErr, code.as_u16())),
            Self::Data(payload) => {
                let mut bytes = Vec::with_capacity(1 + payload.len());
                bytes.push(FrameOpcode::Data.as_u8());
                bytes.extend_from_slice(payload);
                Ok(bytes)
            }
            Self::Fin => Ok(vec![FrameOpcode::Fin.as_u8()]),
            Self::Reset(code) => Ok(encode_u16_frame(FrameOpcode::Reset, code.as_u16())),
            Self::FinAck => Ok(vec![FrameOpcode::FinAck.as_u8()]),
            Self::WindowUpdate { increment } => {
                Ok(encode_u32_frame(FrameOpcode::WindowUpdate, *increment))
            }
        }
    }

    /// Decode one DataChannel binary message into exactly one frame.
    ///
    /// Lengths and limits are validated before the DATA payload is copied.
    pub fn decode(bytes: &[u8], limits: &NegotiatedLimits) -> Result<Self, ProtocolError> {
        limits.validate()?;
        let opcode_byte = *bytes.first().ok_or(ProtocolError::EmptyFrame)?;
        let opcode = FrameOpcode::try_from(opcode_byte)?;
        match opcode {
            FrameOpcode::Open | FrameOpcode::OpenOk => {
                if bytes.len() != 5 {
                    return Err(ProtocolError::InvalidFrameLength);
                }
                let credit = read_u32(&bytes[1..5]);
                if credit == 0 {
                    return Err(ProtocolError::ZeroCredit);
                }
                if opcode == FrameOpcode::Open {
                    Ok(Self::Open {
                        receive_credit: credit,
                    })
                } else {
                    Ok(Self::OpenOk {
                        receive_credit: credit,
                    })
                }
            }
            FrameOpcode::OpenErr => {
                if bytes.len() != 3 {
                    return Err(ProtocolError::InvalidFrameLength);
                }
                let code = CloseCode::try_from(read_u16(&bytes[1..3]))?;
                Ok(Self::OpenErr(code))
            }
            FrameOpcode::Reset => {
                if bytes.len() != 3 {
                    return Err(ProtocolError::InvalidFrameLength);
                }
                let code = CloseCode::try_from(read_u16(&bytes[1..3]))?;
                Ok(Self::Reset(code))
            }
            FrameOpcode::Data => {
                if bytes.len() == 1 {
                    return Err(ProtocolError::EmptyData);
                }
                let payload = &bytes[1..];
                validate_data_payload_len(payload.len(), limits.max_data_payload)?;
                Ok(Self::Data(payload.to_vec()))
            }
            FrameOpcode::Fin => {
                if bytes.len() != 1 {
                    return Err(ProtocolError::InvalidFrameLength);
                }
                Ok(Self::Fin)
            }
            FrameOpcode::FinAck => {
                if bytes.len() != 1 {
                    return Err(ProtocolError::InvalidFrameLength);
                }
                Ok(Self::FinAck)
            }
            FrameOpcode::WindowUpdate => {
                if bytes.len() != 5 {
                    return Err(ProtocolError::InvalidFrameLength);
                }
                let increment = read_u32(&bytes[1..5]);
                if increment == 0 {
                    return Err(ProtocolError::ZeroWindowUpdate);
                }
                Ok(Self::WindowUpdate { increment })
            }
        }
    }
}

fn encode_u16_frame(opcode: FrameOpcode, value: u16) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(3);
    bytes.push(opcode.as_u8());
    bytes.extend_from_slice(&value.to_be_bytes());
    bytes
}

fn encode_u32_frame(opcode: FrameOpcode, value: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(5);
    bytes.push(opcode.as_u8());
    bytes.extend_from_slice(&value.to_be_bytes());
    bytes
}

fn read_u16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Checked window-update accounting helper.
///
/// Returns the new remaining credit or rejects zero increments and `u32`
/// overflow. Transport buffering is not part of this value.
pub fn validate_window_update(current: u32, increment: u32) -> Result<u32, ProtocolError> {
    if increment == 0 {
        return Err(ProtocolError::ZeroWindowUpdate);
    }
    current
        .checked_add(increment)
        .ok_or(ProtocolError::CreditOverflow)
}

/// Checked DATA consumption helper.
///
/// Rejects empty DATA, payloads above the remaining receive credit and sizes
/// that do not fit `u32`. Returns the new remaining credit. Transport queue
/// accounting is separate.
pub fn validate_data_credit(remaining: u32, payload_len: usize) -> Result<u32, ProtocolError> {
    if payload_len == 0 {
        return Err(ProtocolError::EmptyData);
    }
    let len = u32::try_from(payload_len).map_err(|_| ProtocolError::InsufficientCredit)?;
    if len > remaining {
        return Err(ProtocolError::InsufficientCredit);
    }
    Ok(remaining - len)
}

/// Bounded receive-credit window for pure adapter validation.
///
/// This tracks application receive credit advertised on the wire. It does not
/// track WebRTC/SCTP buffering or application write queues, which adapters
/// account separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CreditWindow {
    remaining: u32,
}

impl CreditWindow {
    /// Create a window from a positive initial credit.
    pub fn new(initial: u32) -> Result<Self, ProtocolError> {
        if initial == 0 {
            return Err(ProtocolError::ZeroCredit);
        }
        Ok(Self { remaining: initial })
    }

    /// Default 64 KiB initial receive credit.
    pub fn standard() -> Self {
        Self {
            remaining: INITIAL_RECEIVE_CREDIT_BYTES,
        }
    }

    /// Remaining receive credit in bytes.
    pub const fn remaining(&self) -> u32 {
        self.remaining
    }

    /// Consume credit for one DATA frame payload.
    pub fn consume_data(&mut self, payload_len: usize) -> Result<(), ProtocolError> {
        let remaining = validate_data_credit(self.remaining, payload_len)?;
        self.remaining = remaining;
        Ok(())
    }

    /// Apply one WINDOW_UPDATE increment with overflow checking.
    pub fn apply_window_update(&mut self, increment: u32) -> Result<(), ProtocolError> {
        let remaining = validate_window_update(self.remaining, increment)?;
        self.remaining = remaining;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_negotiated_limit_is_16k() {
        assert_eq!(
            NegotiatedLimits::default().max_data_payload(),
            MAX_DATA_FRAME_PAYLOAD_BYTES
        );
        assert_eq!(CreditWindow::standard().remaining(), 64 * 1024);
    }
}
