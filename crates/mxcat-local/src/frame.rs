// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Length-prefixed direct signaling frame wire format.
//!
//! Every frame is a four-byte big-endian length followed by that many bytes of
//! UTF-8 JSON. The frame ceiling is 32 KiB and is checked before allocation.
//! The logical protocol message ceiling is 16 KiB and is checked before JSON
//! parsing.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::envelope::Envelope;
use crate::error::{FrameError, LocalError};

/// Length prefix size in bytes.
pub const LENGTH_PREFIX_BYTES: usize = 4;
/// Absolute signaling frame ceiling (32 KiB).
pub const MAX_SIGNAL_FRAME_BYTES: usize = 32 * 1024;
/// Logical control envelope ceiling (16 KiB).
pub const MAX_LOGICAL_MESSAGE_BYTES: usize = mxcat_protocol::MAX_CONTROL_PAYLOAD_BYTES;

/// Validate a four-byte length prefix and return the payload length.
pub(crate) fn validate_length_prefix(
    prefix: [u8; LENGTH_PREFIX_BYTES],
) -> Result<usize, FrameError> {
    let len = u32::from_be_bytes(prefix) as usize;
    if len == 0 {
        return Err(FrameError::ZeroLength);
    }
    if len > MAX_SIGNAL_FRAME_BYTES {
        return Err(FrameError::TooLarge {
            len,
            max: MAX_SIGNAL_FRAME_BYTES,
        });
    }
    Ok(len)
}

/// Read one bounded frame payload from an async stream.
///
/// The declared length is validated before allocating the body buffer.
pub async fn read_frame<R>(reader: &mut R) -> Result<Vec<u8>, FrameError>
where
    R: AsyncRead + Unpin,
{
    let mut prefix = [0u8; LENGTH_PREFIX_BYTES];
    match reader.read_exact(&mut prefix).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(FrameError::UnexpectedEof);
        }
        Err(err) => return Err(FrameError::Io(err.kind())),
    }
    let len = validate_length_prefix(prefix)?;
    let mut payload = vec![0u8; len];
    match reader.read_exact(&mut payload).await {
        Ok(_) => Ok(payload),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(FrameError::UnexpectedEof)
        }
        Err(err) => Err(FrameError::Io(err.kind())),
    }
}

/// Write one bounded frame payload to an async stream.
pub async fn write_frame<W>(writer: &mut W, payload: &[u8]) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
{
    if payload.is_empty() {
        return Err(FrameError::ZeroLength);
    }
    if payload.len() > MAX_SIGNAL_FRAME_BYTES {
        return Err(FrameError::TooLarge {
            len: payload.len(),
            max: MAX_SIGNAL_FRAME_BYTES,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge {
        len: payload.len(),
        max: MAX_SIGNAL_FRAME_BYTES,
    })?;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|err| FrameError::Io(err.kind()))?;
    writer
        .write_all(payload)
        .await
        .map_err(|err| FrameError::Io(err.kind()))?;
    writer
        .flush()
        .await
        .map_err(|err| FrameError::Io(err.kind()))?;
    Ok(())
}

/// Decode one bounded envelope payload.
///
/// Logical size and UTF-8 are checked before JSON parsing, then explicit
/// envelope validation runs. Trailing bytes are rejected by `serde_json`.
pub fn decode_envelope(payload: &[u8]) -> Result<Envelope, LocalError> {
    if payload.len() > MAX_LOGICAL_MESSAGE_BYTES {
        return Err(LocalError::Protocol(
            mxcat_protocol::ProtocolError::Oversized {
                what: "signaling envelope",
                size: payload.len(),
                limit: MAX_LOGICAL_MESSAGE_BYTES,
            },
        ));
    }
    let text =
        std::str::from_utf8(payload).map_err(|_| LocalError::Frame(FrameError::InvalidUtf8))?;
    mxcat_protocol::reject_duplicate_json_keys(payload).map_err(LocalError::Protocol)?;
    let envelope: Envelope = serde_json::from_str(text).map_err(|_| {
        LocalError::Protocol(mxcat_protocol::ProtocolError::MalformedJson(
            "invalid signaling envelope".to_string(),
        ))
    })?;
    envelope.validate()?;
    Ok(envelope)
}

/// Encode one validated envelope into bounded UTF-8 JSON bytes.
pub fn encode_envelope(envelope: &Envelope) -> Result<Vec<u8>, LocalError> {
    envelope.validate()?;
    let bytes = serde_json::to_vec(envelope)
        .map_err(|_| LocalError::Protocol(mxcat_protocol::ProtocolError::EncodingFailed))?;
    if bytes.len() > MAX_LOGICAL_MESSAGE_BYTES {
        return Err(LocalError::Protocol(
            mxcat_protocol::ProtocolError::Oversized {
                what: "signaling envelope",
                size: bytes.len(),
                limit: MAX_LOGICAL_MESSAGE_BYTES,
            },
        ));
    }
    Ok(bytes)
}
