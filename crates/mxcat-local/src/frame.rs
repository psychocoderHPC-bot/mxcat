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

fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, FrameError> {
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
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_BYTES + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Write one bounded frame payload to an async stream.
pub async fn write_frame<W>(writer: &mut W, payload: &[u8]) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
{
    let frame = encode_frame(payload)?;
    writer
        .write_all(&frame)
        .await
        .map_err(|err| FrameError::Io(err.kind()))?;
    writer
        .flush()
        .await
        .map_err(|err| FrameError::Io(err.kind()))?;
    Ok(())
}

/// Cancellation-safe framed writer retaining any partially written frame.
///
/// Bytes accepted by the underlying writer are tracked across cancelled
/// futures. A later write finishes the interrupted frame before starting the
/// next one, so dropping a write future never desynchronizes the stream.
pub(crate) struct FrameWriter {
    buf: Vec<u8>,
    offset: usize,
    /// A complete frame was accepted by the underlying writer and still needs
    /// a final flush.
    needs_flush: bool,
    #[cfg(test)]
    test_stall_flush: Option<std::sync::Arc<tokio::sync::Notify>>,
    #[cfg(test)]
    test_stall_partial_write: Option<std::sync::Arc<tokio::sync::Notify>>,
}

impl FrameWriter {
    pub(crate) fn new() -> Self {
        Self {
            buf: Vec::new(),
            offset: 0,
            needs_flush: false,
            #[cfg(test)]
            test_stall_flush: None,
            #[cfg(test)]
            test_stall_partial_write: None,
        }
    }

    pub(crate) async fn write_payload<W>(
        &mut self,
        writer: &mut W,
        payload: &[u8],
    ) -> Result<(), FrameError>
    where
        W: AsyncWrite + Unpin,
    {
        self.write_payload_committed(writer, payload, || {}).await
    }

    /// Write one frame and invoke `on_commit` once the writer accepts any
    /// frame bytes, before writing the rest of the frame or awaiting the final
    /// flush.
    ///
    /// Cancellation after the first accepted byte cannot undo the queued
    /// frame: a later call resumes it before writing another frame. State
    /// derived from the queued frame must therefore be updated in `on_commit`
    /// rather than after this future resolves. A complete frame is dropped
    /// from the pending buffer before the final flush; a later call only has to
    /// flush the stream and never re-emits the same frame.
    pub(crate) async fn write_payload_committed<W, F>(
        &mut self,
        writer: &mut W,
        payload: &[u8],
        on_commit: F,
    ) -> Result<(), FrameError>
    where
        W: AsyncWrite + Unpin,
        F: FnOnce(),
    {
        let frame = encode_frame(payload)?;
        self.flush_pending(writer).await?;
        #[cfg(test)]
        let partial_gate = self.test_stall_partial_write.take();
        #[cfg(test)]
        let first_len = if partial_gate.is_some() {
            1
        } else {
            frame.len()
        };
        #[cfg(not(test))]
        let first_len = frame.len();
        let mut on_commit = Some(on_commit);
        let written = writer
            .write(&frame[..first_len])
            .await
            .map_err(|err| FrameError::Io(err.kind()))?;
        if written == 0 {
            return Err(FrameError::Io(std::io::ErrorKind::WriteZero));
        }
        self.buf = frame;
        self.offset = written;
        // Any accepted byte queues the frame; the next call resumes it, so
        // state transitions must commit before this future can be cancelled.
        if let Some(commit) = on_commit.take() {
            commit();
        }
        #[cfg(test)]
        if let Some(gate) = partial_gate {
            gate.notify_one();
            std::future::pending::<()>().await;
        }
        while self.offset < self.buf.len() {
            let written = writer
                .write(&self.buf[self.offset..])
                .await
                .map_err(|err| FrameError::Io(err.kind()))?;
            if written == 0 {
                return Err(FrameError::Io(std::io::ErrorKind::WriteZero));
            }
            self.offset += written;
        }
        if !self.buf.is_empty() {
            self.buf.clear();
            self.offset = 0;
            self.needs_flush = true;
        }
        self.flush_pending(writer).await
    }

    /// Resume an interrupted frame write or finish a pending final flush.
    ///
    /// Cancellation during the final flush keeps `needs_flush` set; the next
    /// call finishes the flush without rewriting the already accepted frame.
    pub(crate) async fn flush_pending<W>(&mut self, writer: &mut W) -> Result<(), FrameError>
    where
        W: AsyncWrite + Unpin,
    {
        while self.offset < self.buf.len() {
            let written = writer
                .write(&self.buf[self.offset..])
                .await
                .map_err(|err| FrameError::Io(err.kind()))?;
            if written == 0 {
                return Err(FrameError::Io(std::io::ErrorKind::WriteZero));
            }
            self.offset += written;
        }
        if !self.buf.is_empty() {
            // Finishing a partially written frame from an earlier cancelled
            // call only schedules the final flush; its state was committed
            // when the first byte was accepted.
            self.buf.clear();
            self.offset = 0;
            self.needs_flush = true;
        }
        if self.needs_flush {
            #[cfg(test)]
            if let Some(gate) = self.test_stall_flush.take() {
                gate.notify_one();
                std::future::pending::<()>().await;
            }
            writer
                .flush()
                .await
                .map_err(|err| FrameError::Io(err.kind()))?;
            self.needs_flush = false;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn stall_next_flush(&mut self, gate: std::sync::Arc<tokio::sync::Notify>) {
        self.test_stall_flush = Some(gate);
    }

    #[cfg(test)]
    pub(crate) fn stall_next_partial_write(&mut self, gate: std::sync::Arc<tokio::sync::Notify>) {
        self.test_stall_partial_write = Some(gate);
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    struct ScriptedWriter {
        first: Option<Result<usize, io::ErrorKind>>,
        bytes: Vec<u8>,
    }

    impl AsyncWrite for ScriptedWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if let Some(first) = self.first.take() {
                return match first {
                    Ok(limit) => {
                        let n = limit.min(buf.len());
                        self.bytes.extend_from_slice(&buf[..n]);
                        Poll::Ready(Ok(n))
                    }
                    Err(kind) => Poll::Ready(Err(io::Error::from(kind))),
                };
            }
            self.bytes.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn frame_writer_resumes_cancelled_partial_frame_in_order() {
        let (mut writer, mut reader) = duplex(4);
        let mut state = FrameWriter::new();
        let first = b"first-envelope";
        let second = b"second-envelope";
        let expected = [encode_frame(first).unwrap(), encode_frame(second).unwrap()].concat();

        let cancelled = tokio::time::timeout(
            Duration::from_millis(10),
            state.write_payload(&mut writer, first),
        )
        .await;
        assert!(
            cancelled.is_err(),
            "duplex of capacity 4 must block mid-frame"
        );
        assert!(state.offset > 0 && state.offset < state.buf.len());

        let mut received = vec![0u8; expected.len()];
        let send = state.write_payload(&mut writer, second);
        let read = reader.read_exact(&mut received);
        let (sent, read) = tokio::join!(send, read);
        sent.unwrap();
        read.unwrap();
        assert_eq!(received, expected);
        assert!(state.buf.is_empty());
        assert_eq!(state.offset, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn frame_writer_drops_frame_cancelled_before_first_write() {
        let (mut writer, mut reader) = duplex(4);
        writer.write_all(b"full").await.unwrap();
        let mut state = FrameWriter::new();
        let cancelled = tokio::time::timeout(
            Duration::from_millis(10),
            state.write_payload(&mut writer, b"cancelled"),
        )
        .await;
        assert!(cancelled.is_err());
        assert!(state.buf.is_empty());
        assert_eq!(state.offset, 0);

        let expected = [
            b"full".as_slice(),
            encode_frame(b"next").unwrap().as_slice(),
        ]
        .concat();
        let mut received = vec![0u8; expected.len()];
        let send = state.write_payload(&mut writer, b"next");
        let read = reader.read_exact(&mut received);
        let (sent, read) = tokio::join!(send, read);
        sent.unwrap();
        read.unwrap();
        assert_eq!(received, expected);
        assert!(state.buf.is_empty());
        assert_eq!(state.offset, 0);
    }

    #[tokio::test]
    async fn frame_writer_drops_frame_after_first_write_error_or_zero() {
        for first in [Err(io::ErrorKind::BrokenPipe), Ok(0usize)] {
            let mut writer = ScriptedWriter {
                first: Some(first),
                bytes: Vec::new(),
            };
            let mut state = FrameWriter::new();
            assert!(state.write_payload(&mut writer, b"failed").await.is_err());
            assert!(state.buf.is_empty());
            assert_eq!(state.offset, 0);
            assert!(writer.bytes.is_empty());

            state.write_payload(&mut writer, b"next").await.unwrap();
            assert_eq!(writer.bytes, encode_frame(b"next").unwrap());
        }
    }

    struct FlushPendingWriter {
        bytes: Vec<u8>,
        flush_ready: bool,
        waker: Option<std::task::Waker>,
    }

    impl AsyncWrite for FlushPendingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.bytes.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.flush_ready {
                Poll::Ready(Ok(()))
            } else {
                self.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn frame_writer_commits_before_final_flush_cancellation() {
        let first = b"first-envelope";
        let second = b"second-envelope";
        let mut writer = FlushPendingWriter {
            bytes: Vec::new(),
            flush_ready: false,
            waker: None,
        };
        let mut state = FrameWriter::new();
        let committed = std::cell::Cell::new(false);
        let cancelled = tokio::time::timeout(
            Duration::from_millis(10),
            state.write_payload_committed(&mut writer, first, || committed.set(true)),
        )
        .await;
        assert!(
            cancelled.is_err(),
            "pending final flush must stall the write"
        );
        assert!(committed.get(), "frame must commit before final flush");
        assert_eq!(writer.bytes, encode_frame(first).unwrap());
        assert!(state.buf.is_empty(), "complete frame must not be retained");
        assert_eq!(state.offset, 0);
        assert!(state.needs_flush);

        writer.flush_ready = true;
        if let Some(waker) = writer.waker.take() {
            waker.wake();
        }
        state.write_payload(&mut writer, second).await.unwrap();
        assert_eq!(
            writer.bytes,
            [encode_frame(first).unwrap(), encode_frame(second).unwrap()].concat()
        );
        assert!(!state.needs_flush);
    }
}
