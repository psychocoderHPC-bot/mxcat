// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Narrow WebRTC transport boundary, production adapter and protocol-frame
//! bridge into the TCP session layer.
//!
//! The TCP session layer consumes `mxcat_tcp::StreamTransport`, whose channels
//! carry validated `mxcat_protocol::codec::Frame` values. This module bridges
//! those frames to ordered reliable RTC data channels using the v1 frame
//! encoding and keeps byte counters for status reporting.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use mxcat_protocol::codec::{Frame, NegotiatedLimits};
use mxcat_rtc::TurnCredentialProvider;
use mxcat_tcp::{
    BoxFuture, DEFAULT_FRAME_QUEUE_CAPACITY, StreamChannel, StreamTransport, TransportError,
    parse_stream_label, stream_label,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::EngineError;
use super::backend::TurnCredentialsLease;

/// Time-bounded TURN credential provider shared with the RTC adapter.
///
/// The injected clock is checked on every provider lookup so expired or
/// invalidated credentials are rejected before future ICE allocations. The
/// session scheduler updates the lease before expiry and invalidates on a
/// failed refresh.
pub struct ManagedTurnProvider {
    clock: Arc<dyn mxcat_matrix::Clock>,
    state: Mutex<ManagedTurnState>,
}

struct ManagedTurnState {
    lease: TurnCredentialsLease,
    rejection: Option<String>,
}

impl ManagedTurnProvider {
    /// Creates a provider from an accepted, unexpired lease.
    #[must_use]
    pub fn new(clock: Arc<dyn mxcat_matrix::Clock>, lease: TurnCredentialsLease) -> Self {
        Self {
            clock,
            state: Mutex::new(ManagedTurnState {
                lease,
                rejection: None,
            }),
        }
    }

    /// Installs refreshed credentials.
    pub fn update(&self, lease: TurnCredentialsLease) {
        let mut state = self.state.lock().expect("turn provider mutex");
        state.lease = lease;
        state.rejection = None;
    }

    /// Rejects the current credentials after a failed or expired refresh.
    pub fn invalidate(&self, reason: impl Into<String>) {
        self.state.lock().expect("turn provider mutex").rejection = Some(reason.into());
    }

    /// Current lease snapshot for diagnostics/tests.
    #[must_use]
    pub fn current_lease(&self) -> TurnCredentialsLease {
        self.state
            .lock()
            .expect("turn provider mutex")
            .lease
            .clone()
    }

    /// Whether credentials are currently rejected or expired at clock time.
    #[must_use]
    pub fn is_usable(&self) -> bool {
        self.credentials().is_ok()
    }
}

impl mxcat_rtc::TurnCredentialProvider for ManagedTurnProvider {
    fn credentials(&self) -> Result<mxcat_rtc::TurnCredentials, mxcat_rtc::TurnProviderError> {
        let now_ms = self.clock.now_ms();
        let state = self.state.lock().expect("turn provider mutex");
        if let Some(reason) = &state.rejection {
            return Err(mxcat_rtc::TurnProviderError::new(reason.clone()));
        }
        if state.lease.is_expired(now_ms) {
            return Err(mxcat_rtc::TurnProviderError::new(
                "Matrix TURN credentials expired",
            ));
        }
        Ok(state.lease.credentials.clone())
    }
}

/// Boxed RTC future.
pub type RtcFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, EngineError>> + Send + 'a>>;

/// Endpoint role for one WebRTC session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtcRole {
    /// Client side; SDP offerer and stream channel creator.
    Connector,
    /// Service side; SDP answerer and stream channel acceptor.
    Listener,
}

/// Inputs for creating one RTC peer.
#[derive(Clone)]
pub struct RtcSessionRequest {
    /// Endpoint role.
    pub role: RtcRole,
    /// Core granted session identifier (test/loopback pairing and diagnostics).
    pub session_id: String,
    /// Core listener generation bound to this session.
    pub generation: mxcat_core::Generation,
    /// Validated local network policy.
    pub network_policy: mxcat_rtc::NetworkPolicy,
    /// Session channel/stream limits.
    pub limits: mxcat_rtc::SessionLimits,
    /// Optional Matrix TURN credentials fetched before allocation.
    pub turn_credentials: Option<mxcat_rtc::TurnCredentials>,
    /// Optional refresh-aware Matrix TURN provider shared with the RTC adapter.
    pub turn_provider: Option<Arc<dyn mxcat_rtc::TurnCredentialProvider>>,
}

/// Ordered reliable data channel boundary.
pub trait RtcChannel: Send + Sync {
    /// Channel label (`mxcat.v1.control` or `mxcat.v1.tcp.<id>`).
    fn label(&self) -> &str;

    /// Send one bounded binary message.
    fn send<'a>(&'a self, data: Vec<u8>) -> RtcFuture<'a, ()>;

    /// Receive one binary message, or `None` on orderly close.
    fn recv<'a>(&'a self) -> RtcFuture<'a, Option<Vec<u8>>>;

    /// Close the channel.
    fn close<'a>(&'a self) -> RtcFuture<'a, ()>;
}

/// One RTC peer connection abstraction.
pub trait RtcPeer: Send + Sync {
    /// Connector: create the data-only offer.
    fn create_offer<'a>(&'a self) -> RtcFuture<'a, mxcat_rtc::LocalDescriptionSignal>;

    /// Install a remote description bound to the signaled DTLS fingerprint.
    fn accept_remote_description<'a>(
        &'a self,
        remote: &'a mxcat_rtc::RemoteDescription,
        expected_fingerprint: &'a mxcat_rtc::DtlsFingerprint,
    ) -> RtcFuture<'a, Option<mxcat_rtc::LocalDescriptionSignal>>;

    /// Install one remote ICE candidate.
    fn add_remote_candidate<'a>(
        &'a self,
        candidate: &'a mxcat_rtc::RemoteCandidate,
    ) -> RtcFuture<'a, mxcat_rtc::CandidateOutcome>;

    /// Wait for the next local signaling event.
    fn next_signaling_event<'a>(&'a self) -> RtcFuture<'a, mxcat_rtc::SignalingEvent>;

    /// Obtain the opened control data channel.
    fn control_channel<'a>(&'a self) -> RtcFuture<'a, Arc<dyn RtcChannel>>;

    /// Wait until ICE/DTLS connected and the remote fingerprint verified.
    fn wait_connected<'a>(&'a self) -> RtcFuture<'a, ()>;

    /// Whether the remote DTLS fingerprint is verified.
    fn fingerprint_verified(&self) -> bool;

    /// Admit stream channels after control confirmation.
    fn admit_streams<'a>(&'a self) -> RtcFuture<'a, ()>;

    /// Connector: open a stream channel by stream id.
    fn create_stream_channel<'a>(&'a self, id: u64) -> RtcFuture<'a, Arc<dyn RtcChannel>>;

    /// Listener: accept the next admitted stream channel.
    fn next_stream_channel<'a>(&'a self) -> RtcFuture<'a, Option<Arc<dyn RtcChannel>>>;

    /// Selected path classification (`direct`, `relay` or `unknown`).
    fn path_kind<'a>(&'a self) -> RtcFuture<'a, String>;

    /// Refresh TURN credentials before future ICE allocations.
    ///
    /// The default keeps loopback/fake peers that do not use TURN unchanged.
    fn refresh_turn_credentials<'a>(&'a self) -> RtcFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Close the peer connection and release reservations.
    fn close<'a>(&'a self) -> RtcFuture<'a, ()>;
}

/// RTC peer factory boundary.
pub trait RtcBackend: Send + Sync {
    /// Create one connector or listener peer.
    fn create_session<'a>(&'a self, request: RtcSessionRequest) -> RtcFuture<'a, Arc<dyn RtcPeer>>;
}

/// Shared backend handle.
pub type SharedRtcBackend = Arc<dyn RtcBackend>;

/// Protocol-level byte counters updated by the stream bridge.
#[derive(Debug, Default)]
pub struct StreamByteStats {
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

impl StreamByteStats {
    /// Payload bytes received from the remote peer.
    pub fn bytes_in(&self) -> u64 {
        self.bytes_in.load(Ordering::Relaxed)
    }

    /// Payload bytes sent to the remote peer.
    pub fn bytes_out(&self) -> u64 {
        self.bytes_out.load(Ordering::Relaxed)
    }
}

/// RTC-backed stream transport provider implementing the TCP session boundary.
pub struct RtcStreamTransport {
    peer: Arc<dyn RtcPeer>,
    stats: Arc<StreamByteStats>,
    limits: NegotiatedLimits,
    closed: CancellationToken,
    tasks: TaskTracker,
}

impl RtcStreamTransport {
    /// Create a stream transport over one connected RTC peer.
    pub fn new(peer: Arc<dyn RtcPeer>, stats: Arc<StreamByteStats>) -> Self {
        Self {
            peer,
            stats,
            limits: NegotiatedLimits::absolute(),
            closed: CancellationToken::new(),
            tasks: TaskTracker::new(),
        }
    }

    /// Byte counters shared with the session driver.
    pub fn stats(&self) -> Arc<StreamByteStats> {
        Arc::clone(&self.stats)
    }

    fn bridge_channel(
        &self,
        channel: Arc<dyn RtcChannel>,
        id: u64,
    ) -> Result<StreamChannel, TransportError> {
        if parse_stream_label(channel.label()) != Some(id) {
            return Err(TransportError::InvalidLabel {
                label: channel.label().to_owned(),
            });
        }
        let label = stream_label(id);
        let (out_tx, mut out_rx) = mpsc::channel::<Frame>(DEFAULT_FRAME_QUEUE_CAPACITY);
        let (in_tx, in_rx) = mpsc::channel::<Frame>(DEFAULT_FRAME_QUEUE_CAPACITY);
        let closed = self.closed.child_token();
        let limits = self.limits;
        let stats_out = Arc::clone(&self.stats);
        let stats_in = Arc::clone(&self.stats);

        {
            let channel = Arc::clone(&channel);
            let closed = closed.clone();
            self.tasks.spawn(async move {
                loop {
                    let frame = tokio::select! {
                        biased;
                        () = closed.cancelled() => break,
                        frame = out_rx.recv() => match frame {
                            Some(frame) => frame,
                            None => break,
                        },
                    };
                    if let Frame::Data(payload) = &frame {
                        stats_out
                            .bytes_out
                            .fetch_add(payload.len() as u64, Ordering::Relaxed);
                    }
                    let bytes = match frame.encode(&limits) {
                        Ok(bytes) => bytes,
                        Err(_) => break,
                    };
                    let sent = tokio::select! {
                        biased;
                        () = closed.cancelled() => false,
                        result = channel.send(bytes) => result.is_ok(),
                    };
                    if !sent {
                        break;
                    }
                }
                closed.cancel();
                let _ = channel.close().await;
            });
        }

        {
            let channel = Arc::clone(&channel);
            let closed = closed.clone();
            self.tasks.spawn(async move {
                loop {
                    let received = tokio::select! {
                        biased;
                        () = closed.cancelled() => break,
                        result = channel.recv() => result,
                    };
                    let bytes = match received {
                        Ok(Some(bytes)) => bytes,
                        Ok(None) | Err(_) => break,
                    };
                    let frame = match Frame::decode(&bytes, &limits) {
                        Ok(frame) => frame,
                        Err(_) => break,
                    };
                    if let Frame::Data(payload) = &frame {
                        stats_in
                            .bytes_in
                            .fetch_add(payload.len() as u64, Ordering::Relaxed);
                    }
                    let delivered = tokio::select! {
                        biased;
                        () = closed.cancelled() => false,
                        result = in_tx.send(frame) => result.is_ok(),
                    };
                    if !delivered {
                        break;
                    }
                }
                closed.cancel();
                let _ = channel.close().await;
            });
        }

        Ok(StreamChannel::new(id, label, out_tx, in_rx, closed))
    }
}

impl StreamTransport for RtcStreamTransport {
    fn open_stream<'a>(&'a self, id: u64) -> BoxFuture<'a, Result<StreamChannel, TransportError>> {
        Box::pin(async move {
            if self.closed.is_cancelled() {
                return Err(TransportError::Closed);
            }
            let channel = self
                .peer
                .create_stream_channel(id)
                .await
                .map_err(map_transport_error)?;
            self.bridge_channel(channel, id)
        })
    }

    fn accept_stream<'a>(&'a self) -> BoxFuture<'a, Result<Option<StreamChannel>, TransportError>> {
        Box::pin(async move {
            if self.closed.is_cancelled() {
                return Ok(None);
            }
            let Some(channel) = self
                .peer
                .next_stream_channel()
                .await
                .map_err(map_transport_error)?
            else {
                return Ok(None);
            };
            let id = parse_stream_label(channel.label()).ok_or_else(|| {
                TransportError::InvalidLabel {
                    label: channel.label().to_owned(),
                }
            })?;
            self.bridge_channel(channel, id).map(Some)
        })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.closed.cancel();
            let _ = self.peer.close().await;
            self.tasks.close();
            self.tasks.wait().await;
        })
    }
}

fn map_transport_error(error: EngineError) -> TransportError {
    match error {
        EngineError::BackendUnavailable(_) | EngineError::Daemon(_) => TransportError::Closed,
        other => TransportError::Io(other.to_string()),
    }
}

/// Backend placeholder when the WebRTC backend feature is not enabled.
pub struct UnavailableRtcBackend;

impl RtcBackend for UnavailableRtcBackend {
    fn create_session<'a>(
        &'a self,
        _request: RtcSessionRequest,
    ) -> RtcFuture<'a, Arc<dyn RtcPeer>> {
        Box::pin(async {
            Err(EngineError::BackendUnavailable(
                "WebRTC backend feature is not enabled".into(),
            ))
        })
    }
}

/// Production WebRTC backend using the pinned `webrtc` stack via `mxcat-rtc`.
pub struct WebrtcBackend;

impl Default for WebrtcBackend {
    fn default() -> Self {
        Self
    }
}

impl WebrtcBackend {
    /// Create the production RTC backend.
    pub fn new() -> Self {
        Self
    }
}

impl RtcBackend for WebrtcBackend {
    fn create_session<'a>(&'a self, request: RtcSessionRequest) -> RtcFuture<'a, Arc<dyn RtcPeer>> {
        #[cfg(feature = "webrtc-backend")]
        {
            Box::pin(async move { webrtc_impl::create(request).await })
        }
        #[cfg(not(feature = "webrtc-backend"))]
        {
            let _ = request;
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "WebRTC backend feature is not enabled".into(),
                ))
            })
        }
    }
}

#[cfg(feature = "webrtc-backend")]
mod webrtc_impl {
    use std::sync::Arc;

    use mxcat_rtc::{
        AdapterConfig, CandidateOutcome, Channel, DtlsFingerprint, FingerprintState,
        LocalDescriptionSignal, PathKind, RemoteCandidate, RemoteDescription, RtcError, RtcSession,
        SignalingEvent, TurnCredentialProvider, TurnCredentials, TurnProviderError,
    };

    use super::{EngineError, RtcChannel, RtcFuture, RtcPeer, RtcRole, RtcSessionRequest};

    struct StaticTurnProvider {
        credentials: TurnCredentials,
    }

    impl TurnCredentialProvider for StaticTurnProvider {
        fn credentials(&self) -> Result<TurnCredentials, TurnProviderError> {
            Ok(self.credentials.clone())
        }
    }

    pub async fn create(request: RtcSessionRequest) -> Result<Arc<dyn RtcPeer>, EngineError> {
        let rtc_generation = mxcat_rtc::Generation::new(request.generation.get());
        let mut config =
            AdapterConfig::new(rtc_generation, request.network_policy).with_limits(request.limits);
        if let Some(provider) = request.turn_provider {
            config = config.with_turn_provider(provider);
        } else if let Some(credentials) = request.turn_credentials {
            config = config.with_turn_provider(Arc::new(StaticTurnProvider { credentials }));
        }
        let session = match request.role {
            RtcRole::Connector => RtcSession::new_connector(config).await,
            RtcRole::Listener => RtcSession::new_listener(config).await,
        }
        .map_err(map_rtc_error)?;
        Ok(Arc::new(WebrtcPeer { session }))
    }

    fn map_rtc_error(error: RtcError) -> EngineError {
        match error {
            RtcError::NoIcePath(message) => EngineError::NoIcePath(message),
            RtcError::RelayRequired(message) => EngineError::NoIcePath(message),
            RtcError::RelayPropertyLost => {
                EngineError::NoIcePath("relay-only selected path is not relayed".into())
            }
            RtcError::BackendUnavailable => {
                EngineError::BackendUnavailable("WebRTC backend is unavailable".into())
            }
            other => EngineError::Negotiation(other.to_string()),
        }
    }

    struct WebrtcChannel {
        channel: Channel,
    }

    impl RtcChannel for WebrtcChannel {
        fn label(&self) -> &str {
            self.channel.label()
        }

        fn send<'a>(&'a self, data: Vec<u8>) -> RtcFuture<'a, ()> {
            Box::pin(async move {
                self.channel
                    .send(&data)
                    .await
                    .map_err(|err| EngineError::Negotiation(err.to_string()))
            })
        }

        fn recv<'a>(&'a self) -> RtcFuture<'a, Option<Vec<u8>>> {
            Box::pin(async move {
                self.channel
                    .recv()
                    .await
                    .map(|frame| frame.map(|bytes| bytes.to_vec()))
                    .map_err(|err| EngineError::Negotiation(err.to_string()))
            })
        }

        fn close<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async move {
                self.channel
                    .close()
                    .await
                    .map_err(|err| EngineError::Negotiation(err.to_string()))
            })
        }
    }

    struct WebrtcPeer {
        session: RtcSession,
    }

    impl RtcPeer for WebrtcPeer {
        fn create_offer<'a>(&'a self) -> RtcFuture<'a, LocalDescriptionSignal> {
            Box::pin(async move { self.session.create_offer().await.map_err(map_rtc_error) })
        }

        fn accept_remote_description<'a>(
            &'a self,
            remote: &'a RemoteDescription,
            expected_fingerprint: &'a DtlsFingerprint,
        ) -> RtcFuture<'a, Option<LocalDescriptionSignal>> {
            Box::pin(async move {
                self.session
                    .accept_remote_description(remote, expected_fingerprint)
                    .await
                    .map_err(map_rtc_error)
            })
        }

        fn add_remote_candidate<'a>(
            &'a self,
            candidate: &'a RemoteCandidate,
        ) -> RtcFuture<'a, CandidateOutcome> {
            Box::pin(async move {
                self.session
                    .add_remote_candidate(candidate)
                    .await
                    .map_err(map_rtc_error)
            })
        }

        fn next_signaling_event<'a>(&'a self) -> RtcFuture<'a, SignalingEvent> {
            Box::pin(async move {
                self.session
                    .next_signaling_event()
                    .await
                    .map_err(map_rtc_error)
            })
        }

        fn control_channel<'a>(&'a self) -> RtcFuture<'a, Arc<dyn RtcChannel>> {
            Box::pin(async move {
                let channel = self
                    .session
                    .control_channel()
                    .await
                    .map_err(map_rtc_error)?;
                channel
                    .wait_open()
                    .await
                    .map_err(|err| EngineError::Negotiation(err.to_string()))?;
                Ok(Arc::new(WebrtcChannel { channel }) as Arc<dyn RtcChannel>)
            })
        }

        fn wait_connected<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async move { self.session.wait_connected().await.map_err(map_rtc_error) })
        }

        fn fingerprint_verified(&self) -> bool {
            matches!(self.session.fingerprint_state(), FingerprintState::Verified)
        }

        fn admit_streams<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async move { self.session.admit_streams().await.map_err(map_rtc_error) })
        }

        fn create_stream_channel<'a>(&'a self, id: u64) -> RtcFuture<'a, Arc<dyn RtcChannel>> {
            Box::pin(async move {
                let channel = self
                    .session
                    .create_stream_channel(id)
                    .await
                    .map_err(map_rtc_error)?;
                channel
                    .wait_open()
                    .await
                    .map_err(|err| EngineError::Negotiation(err.to_string()))?;
                Ok(Arc::new(WebrtcChannel { channel }) as Arc<dyn RtcChannel>)
            })
        }

        fn next_stream_channel<'a>(&'a self) -> RtcFuture<'a, Option<Arc<dyn RtcChannel>>> {
            Box::pin(async move {
                match self.session.next_stream_channel().await {
                    Ok(channel) => {
                        channel
                            .wait_open()
                            .await
                            .map_err(|err| EngineError::Negotiation(err.to_string()))?;
                        Ok(Some(
                            Arc::new(WebrtcChannel { channel }) as Arc<dyn RtcChannel>
                        ))
                    }
                    Err(RtcError::Closed) => Ok(None),
                    Err(err) => Err(map_rtc_error(err)),
                }
            })
        }

        fn path_kind<'a>(&'a self) -> RtcFuture<'a, String> {
            Box::pin(async move {
                let stats = self.session.path_stats().await.map_err(map_rtc_error)?;
                let value = match stats.path {
                    PathKind::Direct => "direct",
                    PathKind::Relayed => "relay",
                    PathKind::Unknown => "unknown",
                };
                Ok(value.to_owned())
            })
        }

        fn refresh_turn_credentials<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async move {
                self.session
                    .refresh_turn_credentials()
                    .await
                    .map_err(map_rtc_error)
            })
        }

        fn close<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async move { self.session.close().await.map_err(map_rtc_error) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::time::Duration;

    struct TestClock {
        now_ms: AtomicU64,
    }

    impl TestClock {
        fn new(now_ms: u64) -> Arc<Self> {
            Arc::new(Self {
                now_ms: AtomicU64::new(now_ms),
            })
        }

        fn set(&self, now_ms: u64) {
            self.now_ms.store(now_ms, Ordering::SeqCst);
        }
    }

    impl mxcat_matrix::Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.now_ms.load(Ordering::SeqCst)
        }
    }

    fn lease(now_ms: u64, ttl_ms: u64, username: &str) -> TurnCredentialsLease {
        let credentials = mxcat_rtc::TurnCredentials::new(
            ["turn:127.0.0.1:3478?transport=udp"],
            username,
            "secret",
            Duration::from_millis(ttl_ms),
        );
        TurnCredentialsLease::new(credentials, now_ms)
    }

    #[test]
    fn managed_turn_provider_refreshes_before_expiry_and_rejects_expired_or_invalidated() {
        let clock = TestClock::new(1_000);
        let first = lease(1_000, 120_000, "turn-user-1");
        assert_eq!(first.refresh_at_ms, 91_000);
        assert_eq!(first.expires_at_ms, 121_000);
        let provider = ManagedTurnProvider::new(clock.clone(), first);
        assert!(provider.credentials().is_ok());
        assert!(provider.is_usable());

        clock.set(90_999);
        assert!(provider.credentials().is_ok());

        provider.update(lease(120_999, 10_000, "turn-user-2"));
        clock.set(130_998);
        assert!(provider.credentials().is_ok());
        clock.set(130_999);
        let error = provider.credentials().unwrap_err();
        assert!(error.message.contains("expired"), "{error}");
        assert!(!provider.is_usable());

        provider.update(lease(130_999, 60_000, "turn-user-3"));
        assert!(provider.credentials().is_ok());
        provider.invalidate("Matrix TURN refresh failed: down");
        let error = provider.credentials().unwrap_err();
        assert!(error.message.contains("refresh failed"), "{error}");
        assert!(!provider.is_usable());
    }
}
