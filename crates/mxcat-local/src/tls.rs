// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Mutual TLS configuration and bounded handshakes for local signaling.

use std::sync::Arc;
use std::time::Duration;

use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::ServerName;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

use crate::error::{IdentityError, LocalError, LocalResult};
use crate::identity::{CertUsage, Fingerprint, Identity, VerifiedPeer, verify_peer_certificate};

/// Required and only accepted ALPN protocol for direct signaling.
pub const SIGNAL_ALPN: &[u8] = b"mxcat-signal/1";
/// TLS handshake deadline (also used by tests with paused time).
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

type TlsStreamTcp = TlsStream<TcpStream>;

/// RFC 5705 / RFC 8446 TLS exporter label for local signaling channel binding.
const CHANNEL_BINDING_LABEL: &[u8] = b"mxcat-local-channel-binding-v1";
/// Exporter context domain-separating mxcat direct signaling.
const CHANNEL_BINDING_CONTEXT: &[u8] = b"mxcat-direct-signaling-v1";
/// Length of an exported SHA-256 channel binding.
pub const CHANNEL_BINDING_BYTES: usize = 32;

/// Derive the per-connection TLS exporter channel binding.
///
/// Both peers derive the same 32 bytes from the agreed TLS secrets and fresh
/// handshake randoms; replayed metadata or a proof from another connection
/// cannot reproduce the value.
pub fn export_channel_binding(stream: &TlsStreamTcp) -> LocalResult<[u8; CHANNEL_BINDING_BYTES]> {
    let mut binding = [0u8; CHANNEL_BINDING_BYTES];
    let result = match stream {
        TlsStream::Client(client) => client.get_ref().1.export_keying_material(
            binding.as_mut_slice(),
            CHANNEL_BINDING_LABEL,
            Some(CHANNEL_BINDING_CONTEXT),
        ),
        TlsStream::Server(server) => server.get_ref().1.export_keying_material(
            binding.as_mut_slice(),
            CHANNEL_BINDING_LABEL,
            Some(CHANNEL_BINDING_CONTEXT),
        ),
    };
    result.map_err(|_| LocalError::Tls("TLS channel binding export failed".to_string()))?;
    Ok(binding)
}

#[allow(deprecated)] // ring matches the workspace WebRTC provider; keeps local builds light
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn root_store(identity: &Identity) -> LocalResult<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let (valid, invalid) =
        roots.add_parsable_certificates(identity.ca_certificates().iter().cloned());
    if valid == 0 || invalid != 0 {
        return Err(LocalError::Identity(IdentityError::InvalidPem("ca.pem")));
    }
    Ok(roots)
}

/// Build a TLS acceptor that requires a client certificate from the configured
/// fixture CA and validates the leaf clientAuth EKU and allowed peer SAN list.
pub fn build_server_tls(identity: &Identity) -> LocalResult<TlsAcceptor> {
    identity.validate_for_usage(CertUsage::Server)?;
    let provider = provider();
    let roots = Arc::new(root_store(identity)?);
    let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .map_err(|_| LocalError::Tls("client verifier configuration".to_string()))?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| LocalError::Tls("protocol versions".to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(identity.certificate_chain(), identity.private_key())
        .map_err(|_| LocalError::Tls("server certificate configuration".to_string()))?;
    config.alpn_protocols = vec![SIGNAL_ALPN.to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Build a TLS connector that presents the client certificate, trusts only the
/// configured CA and verifies the expected listener DNS name.
pub fn build_client_tls(
    identity: &Identity,
) -> LocalResult<(TlsConnector, ServerName<'static>, String)> {
    identity.validate_for_usage(CertUsage::Client)?;
    let expected = identity.expected_server_name()?.to_owned();
    let server_name = ServerName::try_from(expected.clone())
        .map_err(|_| LocalError::Identity(IdentityError::InvalidPeerNames))?
        .to_owned();
    if !matches!(server_name, ServerName::DnsName(_)) {
        return Err(LocalError::Identity(IdentityError::InvalidPeerNames));
    }
    let provider = provider();
    let roots = root_store(identity)?;
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|_| LocalError::Tls("server verifier configuration".to_string()))?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| LocalError::Tls("protocol versions".to_string()))?
        .with_webpki_verifier(verifier)
        .with_client_auth_cert(identity.certificate_chain(), identity.private_key())
        .map_err(|_| LocalError::Tls("client certificate configuration".to_string()))?;
    config.alpn_protocols = vec![SIGNAL_ALPN.to_vec()];
    Ok((TlsConnector::from(Arc::new(config)), server_name, expected))
}

fn check_alpn(stream: &TlsStreamTcp) -> LocalResult<()> {
    match stream.get_ref().1.alpn_protocol() {
        Some(alpn) if alpn == SIGNAL_ALPN => Ok(()),
        _ => Err(LocalError::PeerRejected("ALPN mismatch")),
    }
}

fn verify_peer_stream(
    stream: &TlsStreamTcp,
    usage: CertUsage,
    allowed_names: &[String],
) -> LocalResult<VerifiedPeer> {
    check_alpn(stream)?;
    let chain = stream
        .get_ref()
        .1
        .peer_certificates()
        .ok_or(LocalError::PeerRejected("missing peer certificate"))?;
    let leaf = chain
        .first()
        .ok_or(LocalError::PeerRejected("empty peer certificate chain"))?;
    verify_peer_certificate(leaf, usage, allowed_names)
}

/// Accept one TLS connection within the 5 second handshake deadline and verify
/// the connector certificate against the listener's allowed peer-name list.
pub async fn accept_tls(
    acceptor: &TlsAcceptor,
    tcp: TcpStream,
    allowed_connector_names: &[String],
) -> LocalResult<(TlsStreamTcp, VerifiedPeer)> {
    let raw = timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| LocalError::Timeout("TLS handshake"))?
        .map_err(|_| LocalError::Tls("handshake failed".to_string()))?;
    let stream = TlsStream::Server(raw);
    let peer = verify_peer_stream(&stream, CertUsage::Client, allowed_connector_names)?;
    let _binding = export_channel_binding(&stream)?;
    Ok((stream, peer))
}

/// Perform one outbound TLS connection within the 5 second handshake deadline.
///
/// Verifies the listener certificate EKU and SAN, then returns the verified
/// peer including its certificate fingerprint. Fingerprint pinning against a
/// previously probed peer is enforced by
/// [`DirectClient::connect_pinned`](crate::DirectClient::connect_pinned).
pub async fn connect_tls(
    connector: &TlsConnector,
    server_name: &ServerName<'static>,
    expected_server_name: &str,
    tcp: TcpStream,
) -> LocalResult<(TlsStreamTcp, VerifiedPeer)> {
    let raw = timeout(
        TLS_HANDSHAKE_TIMEOUT,
        connector.connect(server_name.clone(), tcp),
    )
    .await
    .map_err(|_| LocalError::Timeout("TLS handshake"))?
    .map_err(|_| LocalError::Tls("handshake failed".to_string()))?;
    let stream = TlsStream::Client(raw);
    let allowed = [expected_server_name.to_owned()];
    let peer = verify_peer_stream(&stream, CertUsage::Server, &allowed)?;
    let _binding = export_channel_binding(&stream)?;
    Ok((stream, peer))
}

/// Bind a grant to a verified certificate fingerprint.
pub fn bind_fingerprint(peer: &VerifiedPeer) -> Fingerprint {
    peer.fingerprint
}
