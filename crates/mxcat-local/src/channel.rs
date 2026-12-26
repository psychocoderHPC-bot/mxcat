// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Authenticated direct signaling stream with bounded JSON envelopes.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsStream;

use crate::envelope::Envelope;
use crate::error::{LocalError, LocalResult};
use crate::frame::{
    FrameWriter, LENGTH_PREFIX_BYTES, decode_envelope, encode_envelope, validate_length_prefix,
};
use crate::identity::VerifiedPeer;
use crate::tls::export_channel_binding;

/// One mutually authenticated TLS signaling stream.
pub struct SignalChannel {
    stream: TlsStream<TcpStream>,
    peer: VerifiedPeer,
    channel_binding: [u8; 32],
    /// Decoded stream bytes retained across cancelled `recv` futures.
    read_buf: Vec<u8>,
    #[cfg(test)]
    fail_next_send: bool,
    #[cfg(test)]
    test_send_gate: Option<std::sync::Arc<tokio::sync::Notify>>,
    /// Outgoing frame bytes retained across cancelled `send` futures.
    write_state: FrameWriter,
}

impl std::fmt::Debug for SignalChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignalChannel")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl SignalChannel {
    /// Wrap an authenticated TLS stream and derive its TLS exporter channel binding.
    pub fn new(stream: TlsStream<TcpStream>, peer: VerifiedPeer) -> LocalResult<Self> {
        let channel_binding = export_channel_binding(&stream)?;
        Ok(Self {
            stream,
            peer,
            channel_binding,
            read_buf: Vec::new(),
            #[cfg(test)]
            fail_next_send: false,
            #[cfg(test)]
            test_send_gate: None,
            write_state: FrameWriter::new(),
        })
    }

    /// Deterministically fail the next `send` before touching the TLS stream.
    #[cfg(test)]
    pub(crate) fn fail_next_send(&mut self) {
        self.fail_next_send = true;
    }

    /// Deterministically stall the next `send` before touching the TLS stream.
    #[cfg(test)]
    pub(crate) fn stall_next_send(&mut self, gate: std::sync::Arc<tokio::sync::Notify>) {
        self.test_send_gate = Some(gate);
    }

    /// Verified peer certificate principal.
    pub fn peer(&self) -> &VerifiedPeer {
        &self.peer
    }

    /// Per-connection TLS exporter channel binding bytes.
    pub fn channel_binding(&self) -> &[u8; 32] {
        &self.channel_binding
    }

    /// Send one validated envelope as a bounded JSON frame.
    ///
    /// Partial frame bytes are retained across cancelled sends, so dropping
    /// this future on a `select!` branch does not desynchronize the stream:
    /// the next send finishes the interrupted frame before writing the next.
    pub async fn send(&mut self, envelope: &Envelope) -> LocalResult<()> {
        #[cfg(test)]
        if self.fail_next_send {
            self.fail_next_send = false;
            return Err(LocalError::ConnectionClosed);
        }
        #[cfg(test)]
        if let Some(gate) = self.test_send_gate.take() {
            gate.notify_one();
            std::future::pending::<()>().await;
        }
        let payload = encode_envelope(envelope)?;
        self.write_state
            .write_payload(&mut self.stream, &payload)
            .await?;
        Ok(())
    }

    /// Receive and validate one envelope frame.
    ///
    /// Partial frame bytes are retained in a persistent buffer, so dropping
    /// this future on a `select!` branch that loses a race does not desynchronize
    /// the stream: the next call resumes decoding the same frame.
    pub async fn recv(&mut self) -> LocalResult<Envelope> {
        loop {
            if self.read_buf.len() >= LENGTH_PREFIX_BYTES {
                let mut prefix = [0u8; LENGTH_PREFIX_BYTES];
                prefix.copy_from_slice(&self.read_buf[..LENGTH_PREFIX_BYTES]);
                let len = validate_length_prefix(prefix)?;
                let total = LENGTH_PREFIX_BYTES + len;
                if self.read_buf.len() >= total {
                    let payload = self.read_buf[LENGTH_PREFIX_BYTES..total].to_vec();
                    self.read_buf.drain(..total);
                    return decode_envelope(&payload);
                }
            }
            let mut chunk = [0u8; 4096];
            let read = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(LocalError::from)?;
            if read == 0 {
                return Err(LocalError::ConnectionClosed);
            }
            self.read_buf.extend_from_slice(&chunk[..read]);
        }
    }

    /// Send TLS close_notify and finish the write side.
    pub async fn shutdown(&mut self) -> LocalResult<()> {
        self.stream
            .shutdown()
            .await
            .map_err(|_| LocalError::ConnectionClosed)?;
        Ok(())
    }
}
