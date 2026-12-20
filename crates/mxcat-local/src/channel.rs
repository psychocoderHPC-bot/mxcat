// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Authenticated direct signaling stream with bounded JSON envelopes.

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsStream;

use crate::envelope::Envelope;
use crate::error::{LocalError, LocalResult};
use crate::frame::{decode_envelope, encode_envelope, read_frame, write_frame};
use crate::identity::VerifiedPeer;
use crate::tls::export_channel_binding;

/// One mutually authenticated TLS signaling stream.
pub struct SignalChannel {
    stream: TlsStream<TcpStream>,
    peer: VerifiedPeer,
    channel_binding: [u8; 32],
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
        })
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
    pub async fn send(&mut self, envelope: &Envelope) -> LocalResult<()> {
        let payload = encode_envelope(envelope)?;
        write_frame(&mut self.stream, &payload).await?;
        Ok(())
    }

    /// Receive and validate one envelope frame.
    pub async fn recv(&mut self) -> LocalResult<Envelope> {
        let payload = read_frame(&mut self.stream).await?;
        decode_envelope(&payload)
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
