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
use std::time::Duration;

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

/// Maximum DATA payload bytes carried by one RTC stream frame.
///
/// The RTC adapter accepts raw data-channel messages up to
/// [`mxcat_rtc::DEFAULT_MAX_FRAME_BYTES`] bytes. Each encoded stream frame
/// carries a one-byte opcode before the DATA payload, so the payload ceiling is
/// 16383 bytes and an encoded DATA frame is at most 16384 bytes.
pub const RTC_MAX_DATA_PAYLOAD_BYTES: usize = mxcat_rtc::DEFAULT_MAX_FRAME_BYTES - 1;

/// Bound bridge terminal-frame flushing so a stalled provider send cannot
/// block stream close when the transport-level cancellation is not involved.
const BRIDGE_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
/// Bound bridge backend close as a final guard around provider cleanup.
const BRIDGE_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

fn rtc_negotiated_limits() -> NegotiatedLimits {
    NegotiatedLimits::new(RTC_MAX_DATA_PAYLOAD_BYTES)
        .expect("RTC DATA payload limit lies within the protocol range")
}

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

/// Safe selected candidate-pair evidence for owner-only local diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedPathEvidence {
    /// Candidate type label for the selected local candidate.
    pub local_type: Option<String>,
    /// Candidate type label for the selected remote candidate.
    pub remote_type: Option<String>,
    /// Local interface name selected by policy.
    pub local_interface: Option<String>,
    /// Local candidate address (owner-only).
    pub local_address: Option<String>,
    /// Remote candidate address (owner-only).
    pub remote_address: Option<String>,
    /// Local candidate protocol.
    pub local_protocol: Option<String>,
    /// Remote candidate protocol.
    pub remote_protocol: Option<String>,
}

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
    /// Explicit confirmation of the pre-gathering STUN/TURN disclosure.
    pub network_consent: bool,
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

    /// Wait until every frame accepted by [`send`](Self::send) before this
    /// call has been handed to the underlying transport writer.
    fn flush<'a>(&'a self) -> RtcFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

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

    /// Selected candidate-pair evidence for owner-only local status.
    fn selected_path_evidence<'a>(&'a self) -> RtcFuture<'a, Option<SelectedPathEvidence>> {
        Box::pin(async { Ok(None) })
    }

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
    tasks_lock: Mutex<()>,
}

impl RtcStreamTransport {
    /// Create a stream transport over one connected RTC peer.
    pub fn new(peer: Arc<dyn RtcPeer>, stats: Arc<StreamByteStats>) -> Self {
        Self {
            peer,
            stats,
            limits: rtc_negotiated_limits(),
            closed: CancellationToken::new(),
            tasks: TaskTracker::new(),
            tasks_lock: Mutex::new(()),
        }
    }

    /// Byte counters shared with the session driver.
    pub fn stats(&self) -> Arc<StreamByteStats> {
        Arc::clone(&self.stats)
    }

    fn bridge_channel(
        &self,
        channel: &Arc<dyn RtcChannel>,
        id: u64,
    ) -> Result<StreamChannel, TransportError> {
        let _tasks_guard = self
            .tasks_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.closed.is_cancelled() {
            return Err(TransportError::Closed);
        }
        if parse_stream_label(channel.label()) != Some(id) {
            return Err(TransportError::InvalidLabel {
                label: channel.label().to_owned(),
            });
        }
        let label = stream_label(id);
        let (out_tx, mut out_rx) = mpsc::channel::<Frame>(DEFAULT_FRAME_QUEUE_CAPACITY);
        let (in_tx, in_rx) = mpsc::channel::<Frame>(DEFAULT_FRAME_QUEUE_CAPACITY);
        let closed = self.closed.child_token();
        let drain_complete = CancellationToken::new();
        let limits = self.limits;
        let stats_out = Arc::clone(&self.stats);
        let stats_in = Arc::clone(&self.stats);

        {
            let channel = Arc::clone(channel);
            let closed = closed.clone();
            let drain_complete = drain_complete.clone();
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
                    let payload_len = match &frame {
                        Frame::Data(payload) => Some(payload.len() as u64),
                        _ => None,
                    };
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
                    if let Some(payload_len) = payload_len {
                        stats_out
                            .bytes_out
                            .fetch_add(payload_len, Ordering::Relaxed);
                    }
                }
                // Drain accepted frames to the backend before closing and
                // cancelling the bridge token, so a terminal OPEN_ERR/RESET
                // frame is not dropped by a close racing the queued writer.
                // Transport cancellation must still break a stalled provider
                // flush; Channel::close then bounds its own drain deadline.
                tokio::select! {
                    biased;
                    () = closed.cancelled() => {}
                    _ = tokio::time::timeout(BRIDGE_FLUSH_TIMEOUT, channel.flush()) => {}
                }
                let _ = tokio::time::timeout(BRIDGE_CLOSE_TIMEOUT, channel.close()).await;
                closed.cancel();
                drain_complete.cancel();
            });
        }

        {
            let channel = Arc::clone(channel);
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
                    let payload_len = match &frame {
                        Frame::Data(payload) => Some(payload.len() as u64),
                        _ => None,
                    };
                    let delivered = tokio::select! {
                        biased;
                        () = closed.cancelled() => false,
                        result = in_tx.send(frame) => result.is_ok(),
                    };
                    if !delivered {
                        break;
                    }
                    if let Some(payload_len) = payload_len {
                        stats_in.bytes_in.fetch_add(payload_len, Ordering::Relaxed);
                    }
                }
                closed.cancel();
                let _ = tokio::time::timeout(BRIDGE_CLOSE_TIMEOUT, channel.close()).await;
            });
        }

        drop(_tasks_guard);
        Ok(
            StreamChannel::new(id, label, out_tx, in_rx, closed)
                .with_drain_complete(drain_complete),
        )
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
            self.bridge_channel(&channel, id)
        })
    }

    fn accept_stream<'a>(&'a self) -> BoxFuture<'a, Result<Option<StreamChannel>, TransportError>> {
        Box::pin(async move {
            loop {
                if self.closed.is_cancelled() {
                    return Ok(None);
                }
                let channel = match self.peer.next_stream_channel().await {
                    Ok(Some(channel)) => channel,
                    Ok(None) => return Ok(None),
                    // The RTC adapter reports per-channel open failures (for
                    // example a channel closed before `wait_open` completed)
                    // as negotiation errors. Skip the failed channel and keep
                    // accepting instead of tearing down the session transport.
                    Err(EngineError::Negotiation(_)) => continue,
                    Err(error) => {
                        let mapped = map_transport_error(error);
                        return if mapped == TransportError::Closed {
                            Ok(None)
                        } else {
                            Err(mapped)
                        };
                    }
                };
                let Some(id) = parse_stream_label(channel.label()) else {
                    tracing::warn!("closing stream channel with malformed or unsupported label");
                    let _ = channel.close().await;
                    continue;
                };
                match self.bridge_channel(&channel, id) {
                    Ok(channel) => return Ok(Some(channel)),
                    Err(TransportError::Closed) => return Ok(None),
                    Err(TransportError::InvalidLabel { .. }) => {
                        let _ = channel.close().await;
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
        })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.closed.cancel();
            let _ = self.peer.close().await;
            {
                let _tasks_guard = self
                    .tasks_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                self.tasks.close();
            }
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
        let mut config = AdapterConfig::new(rtc_generation, request.network_policy)
            .with_limits(request.limits)
            .with_network_consent(request.network_consent);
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
            RtcError::TurnRefreshUnsupported(message) => EngineError::NoIcePath(message),
            RtcError::RelayPropertyLost => {
                EngineError::NoIcePath("relay-only selected path is not relayed".into())
            }
            RtcError::NetworkDisclosureRequired => EngineError::NetworkDisclosureRequired(
                "STUN/TURN network disclosure confirmation is required before gathering".into(),
            ),
            RtcError::LocalPolicy(violation) => {
                EngineError::LocalPolicyViolation(violation.to_string())
            }
            RtcError::LocalPolicyUnsupported(detail) => EngineError::LocalPolicyUnsupported(detail),
            RtcError::Policy(error) => {
                use mxcat_rtc::PolicyError;
                match error {
                    PolicyError::LocalRequiresHostOnly
                    | PolicyError::LocalLoopbackRequiresTestMode(_)
                    | PolicyError::LocalLoopbackCandidateNotAllowed
                    | PolicyError::LocalLoopbackTestRequiresLoopback(_)
                    | PolicyError::LocalInterfaceAddressDenied(_)
                    | PolicyError::LocalInterfaceNameInvalid
                    | PolicyError::InvalidSubnet(_, _)
                    | PolicyError::LocalSubnetsEmpty
                    | PolicyError::RemoteSubnetsEmpty
                    | PolicyError::LocalSubnetFamilyMismatch(_, _)
                    | PolicyError::LocalInterfaceNotInSubnets(_)
                    | PolicyError::LocalFamilyUnsupported { .. } => {
                        EngineError::LocalPolicyUnsupported(error.to_string())
                    }
                    PolicyError::RelayOnlyRequiresMatrixTurn
                    | PolicyError::RelayOnlyRejectsExplicitStun
                    | PolicyError::UnsupportedTurnScheme(_)
                    | PolicyError::TurnCredentialsNotAllowed(_)
                    | PolicyError::InvalidTurnUri(_, _)
                    | PolicyError::UnsupportedTurnTransport { .. }
                    | PolicyError::TurnTlsDowngrade(_)
                    | PolicyError::TurnTlsUnsupported(_)
                    | PolicyError::TurnCredentialsMissing(_)
                    | PolicyError::TurnCredentialsInvalid(_)
                    | PolicyError::TurnInvalidTtl
                    | PolicyError::TurnFamilyUnsupported { .. }
                    | PolicyError::TurnProviderUnavailable(_) => {
                        EngineError::NoIcePath(error.to_string())
                    }
                    other => EngineError::Negotiation(other.to_string()),
                }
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

        fn flush<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async move {
                self.channel
                    .flush()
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
                loop {
                    match self.session.next_stream_channel().await {
                        Ok(channel) => match channel.wait_open().await {
                            Ok(()) => {
                                return Ok(Some(
                                    Arc::new(WebrtcChannel { channel }) as Arc<dyn RtcChannel>
                                ));
                            }
                            Err(err) => {
                                tracing::warn!(
                                    "closing stream channel that failed before opening: {err}"
                                );
                                let _ = channel.close().await;
                            }
                        },
                        Err(RtcError::Closed) => return Ok(None),
                        Err(err) => return Err(map_rtc_error(err)),
                    }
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

        fn selected_path_evidence<'a>(
            &'a self,
        ) -> RtcFuture<'a, Option<super::super::rtc::SelectedPathEvidence>> {
            Box::pin(async move {
                let stats = self.session.path_stats().await.map_err(map_rtc_error)?;
                let kind = |value: Option<mxcat_rtc::CandidateKind>| {
                    value.map(|value| match value {
                        mxcat_rtc::CandidateKind::Host => "host".to_owned(),
                        mxcat_rtc::CandidateKind::ServerReflexive => "srflx".to_owned(),
                        mxcat_rtc::CandidateKind::PeerReflexive => "prflx".to_owned(),
                        mxcat_rtc::CandidateKind::Relay => "relay".to_owned(),
                        mxcat_rtc::CandidateKind::Unknown => "unknown".to_owned(),
                    })
                };
                Ok(Some(super::super::rtc::SelectedPathEvidence {
                    local_type: kind(stats.local_candidate_type),
                    remote_type: kind(stats.remote_candidate_type),
                    local_interface: stats.local_interface,
                    local_address: stats.local_address,
                    remote_address: stats.remote_address,
                    local_protocol: stats.local_protocol,
                    remote_protocol: stats.remote_protocol,
                }))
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

    #[cfg(test)]
    mod error_mapping_tests {
        use super::*;

        #[test]
        fn relay_only_allocation_errors_map_to_no_ice_path() {
            for error in [
                RtcError::NoIcePath("no candidate pair".into()),
                RtcError::RelayRequired("relay-only requires TURN".into()),
                RtcError::TurnRefreshUnsupported(
                    "refreshed server list is empty but the pinned WebRTC stack cannot clear active ICE servers"
                        .into(),
                ),
                RtcError::RelayPropertyLost,
            ] {
                assert!(
                    matches!(map_rtc_error(error), EngineError::NoIcePath(_)),
                    "relay-only failure must map to NoIcePath"
                );
            }
            for error in [
                mxcat_rtc::PolicyError::RelayOnlyRequiresMatrixTurn,
                mxcat_rtc::PolicyError::RelayOnlyRejectsExplicitStun,
                mxcat_rtc::PolicyError::TurnTlsUnsupported(
                    "turns:relay.example.org:5349?transport=tcp".into(),
                ),
                mxcat_rtc::PolicyError::TurnProviderUnavailable("unavailable".into()),
                mxcat_rtc::PolicyError::TurnCredentialsInvalid("invalid".into()),
                mxcat_rtc::PolicyError::TurnCredentialsNotAllowed(
                    "turn:<redacted>@relay.example.org:3478".into(),
                ),
            ] {
                assert!(
                    matches!(
                        map_rtc_error(RtcError::Policy(error.clone())),
                        EngineError::NoIcePath(_)
                    ),
                    "initial relay-only policy/TURN failure must map to NoIcePath: {error}"
                );
            }
            assert!(matches!(
                map_rtc_error(RtcError::Closed),
                EngineError::Negotiation(_)
            ));
            assert!(matches!(
                map_rtc_error(RtcError::Policy(mxcat_rtc::PolicyError::TurnInvalidTtl)),
                EngineError::NoIcePath(_)
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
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

    #[test]
    fn rtc_payload_limit_leaves_room_for_the_frame_opcode() {
        assert_eq!(mxcat_rtc::DEFAULT_MAX_FRAME_BYTES, 16 * 1024);
        assert_eq!(RTC_MAX_DATA_PAYLOAD_BYTES, 16 * 1024 - 1);
        let limits = rtc_negotiated_limits();
        assert_eq!(limits.max_data_payload(), RTC_MAX_DATA_PAYLOAD_BYTES);
        assert_eq!(
            limits.max_data_frame_bytes(),
            mxcat_rtc::DEFAULT_MAX_FRAME_BYTES
        );
        let config = mxcat_rtc::ChannelConfig::default();
        config.validate().expect("default channel config valid");
        assert_eq!(config.max_frame_bytes, mxcat_rtc::DEFAULT_MAX_FRAME_BYTES);
    }

    #[test]
    fn maximal_rtc_data_frame_fits_raw_adapter_limit() {
        let limits = rtc_negotiated_limits();
        let config = mxcat_rtc::ChannelConfig::default();
        let boundary = Frame::Data(vec![0x5A_u8; RTC_MAX_DATA_PAYLOAD_BYTES]);
        let encoded = boundary.encode(&limits).expect("boundary frame encodes");
        assert_eq!(encoded.len(), mxcat_rtc::DEFAULT_MAX_FRAME_BYTES);
        assert!(encoded.len() <= config.max_frame_bytes);
        assert_eq!(
            Frame::decode(&encoded, &limits).expect("boundary frame decodes"),
            boundary
        );

        // A full 16 KiB payload with the absolute protocol limit encodes to
        // 16385 bytes, one byte above the raw adapter frame limit. The RTC
        // negotiated limit rejects it before it can reach the channel.
        let over_payload = vec![0x5A_u8; mxcat_rtc::DEFAULT_MAX_FRAME_BYTES];
        assert!(Frame::Data(over_payload.clone()).encode(&limits).is_err());
        let raw_over = Frame::Data(over_payload)
            .encode(&NegotiatedLimits::absolute())
            .expect("absolute protocol limit allows a 16 KiB payload");
        assert_eq!(raw_over.len(), mxcat_rtc::DEFAULT_MAX_FRAME_BYTES + 1);
        assert!(raw_over.len() > config.max_frame_bytes);
    }

    struct StrictChannelState {
        max_frame_bytes: usize,
        max_sent_len: AtomicUsize,
        oversize_sends: AtomicUsize,
        closed: CancellationToken,
    }

    struct StrictRtcChannel {
        label: String,
        send_tx: mpsc::Sender<Vec<u8>>,
        recv_rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
        state: Arc<StrictChannelState>,
    }

    impl RtcChannel for StrictRtcChannel {
        fn label(&self) -> &str {
            &self.label
        }

        fn send<'a>(&'a self, data: Vec<u8>) -> RtcFuture<'a, ()> {
            Box::pin(async move {
                if self.state.closed.is_cancelled() {
                    return Err(EngineError::Backend("strict channel closed".into()));
                }
                if data.len() > self.state.max_frame_bytes {
                    self.state.oversize_sends.fetch_add(1, Ordering::SeqCst);
                    return Err(EngineError::Negotiation(format!(
                        "frame of {} bytes exceeds raw adapter limit {}",
                        data.len(),
                        self.state.max_frame_bytes
                    )));
                }
                self.state
                    .max_sent_len
                    .fetch_max(data.len(), Ordering::SeqCst);
                tokio::select! {
                    biased;
                    () = self.state.closed.cancelled() => {
                        Err(EngineError::Backend("strict channel closed".into()))
                    }
                    result = self.send_tx.send(data) => result
                        .map_err(|_| EngineError::Backend("strict channel peer closed".into())),
                }
            })
        }

        fn recv<'a>(&'a self) -> RtcFuture<'a, Option<Vec<u8>>> {
            Box::pin(async move {
                let mut guard = self.recv_rx.lock().await;
                if let Ok(message) = guard.try_recv() {
                    return Ok(Some(message));
                }
                if self.state.closed.is_cancelled() {
                    return Ok(None);
                }
                tokio::select! {
                    biased;
                    () = self.state.closed.cancelled() => Ok(guard.try_recv().ok()),
                    message = guard.recv() => match message {
                        Some(message) => Ok(Some(message)),
                        None => Ok(None),
                    },
                }
            })
        }

        fn close<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async move {
                self.state.closed.cancel();
                Ok(())
            })
        }
    }

    struct StrictRtcPeer {
        role: RtcRole,
        send_tx: mpsc::Sender<Vec<u8>>,
        recv_rx: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
        state: Arc<StrictChannelState>,
    }

    impl StrictRtcPeer {
        fn take_channel(&self, id: u64) -> Option<Arc<dyn RtcChannel>> {
            let receiver = self.recv_rx.lock().expect("strict peer mutex").take()?;
            Some(Arc::new(StrictRtcChannel {
                label: stream_label(id),
                send_tx: self.send_tx.clone(),
                recv_rx: tokio::sync::Mutex::new(receiver),
                state: Arc::clone(&self.state),
            }) as Arc<dyn RtcChannel>)
        }
    }

    impl RtcPeer for StrictRtcPeer {
        fn create_offer<'a>(&'a self) -> RtcFuture<'a, mxcat_rtc::LocalDescriptionSignal> {
            Box::pin(async { Err(EngineError::Backend("unused in test".into())) })
        }

        fn accept_remote_description<'a>(
            &'a self,
            _remote: &'a mxcat_rtc::RemoteDescription,
            _expected_fingerprint: &'a mxcat_rtc::DtlsFingerprint,
        ) -> RtcFuture<'a, Option<mxcat_rtc::LocalDescriptionSignal>> {
            Box::pin(async { Err(EngineError::Backend("unused in test".into())) })
        }

        fn add_remote_candidate<'a>(
            &'a self,
            _candidate: &'a mxcat_rtc::RemoteCandidate,
        ) -> RtcFuture<'a, mxcat_rtc::CandidateOutcome> {
            Box::pin(async { Err(EngineError::Backend("unused in test".into())) })
        }

        fn next_signaling_event<'a>(&'a self) -> RtcFuture<'a, mxcat_rtc::SignalingEvent> {
            Box::pin(async { Err(EngineError::Backend("unused in test".into())) })
        }

        fn control_channel<'a>(&'a self) -> RtcFuture<'a, Arc<dyn RtcChannel>> {
            Box::pin(async { Err(EngineError::Backend("unused in test".into())) })
        }

        fn wait_connected<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn fingerprint_verified(&self) -> bool {
            false
        }

        fn admit_streams<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn create_stream_channel<'a>(&'a self, id: u64) -> RtcFuture<'a, Arc<dyn RtcChannel>> {
            Box::pin(async move {
                if self.role != RtcRole::Connector {
                    return Err(EngineError::Backend(
                        "only connector opens stream channels".into(),
                    ));
                }
                self.take_channel(id)
                    .ok_or_else(|| EngineError::Backend("stream receiver already taken".into()))
            })
        }

        fn next_stream_channel<'a>(&'a self) -> RtcFuture<'a, Option<Arc<dyn RtcChannel>>> {
            Box::pin(async move {
                if self.role != RtcRole::Listener {
                    return Err(EngineError::Backend(
                        "only listener accepts stream channels".into(),
                    ));
                }
                Ok(self.take_channel(1))
            })
        }

        fn path_kind<'a>(&'a self) -> RtcFuture<'a, String> {
            Box::pin(async { Ok("direct".to_owned()) })
        }

        fn close<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    fn strict_rtc_pair(
        max_frame_bytes: usize,
    ) -> (Arc<dyn RtcPeer>, Arc<dyn RtcPeer>, Arc<StrictChannelState>) {
        let (connector_to_listener_tx, connector_to_listener_rx) = mpsc::channel(32);
        let (listener_to_connector_tx, listener_to_connector_rx) = mpsc::channel(32);
        let state = Arc::new(StrictChannelState {
            max_frame_bytes,
            max_sent_len: AtomicUsize::new(0),
            oversize_sends: AtomicUsize::new(0),
            closed: CancellationToken::new(),
        });
        let connector = Arc::new(StrictRtcPeer {
            role: RtcRole::Connector,
            send_tx: connector_to_listener_tx,
            recv_rx: Mutex::new(Some(listener_to_connector_rx)),
            state: Arc::clone(&state),
        }) as Arc<dyn RtcPeer>;
        let listener = Arc::new(StrictRtcPeer {
            role: RtcRole::Listener,
            send_tx: listener_to_connector_tx,
            recv_rx: Mutex::new(Some(connector_to_listener_rx)),
            state: Arc::clone(&state),
        }) as Arc<dyn RtcPeer>;
        (connector, listener, state)
    }

    #[tokio::test]
    async fn rtc_bridge_roundtrips_maximal_data_frame_within_raw_limit() {
        let config = mxcat_rtc::ChannelConfig::default();
        config.validate().expect("default channel config valid");
        let (connector_peer, listener_peer, state) = strict_rtc_pair(config.max_frame_bytes);

        let connector_stats = Arc::new(StreamByteStats::default());
        let listener_stats = Arc::new(StreamByteStats::default());
        let connector = RtcStreamTransport::new(connector_peer, Arc::clone(&connector_stats));
        let listener = RtcStreamTransport::new(listener_peer, Arc::clone(&listener_stats));

        let writer = connector.open_stream(1).await.expect("open stream");
        let mut reader = listener
            .accept_stream()
            .await
            .expect("accept stream")
            .expect("listener stream");

        let payload: Vec<u8> = (0..RTC_MAX_DATA_PAYLOAD_BYTES)
            .map(|index| (index % 251) as u8)
            .collect();
        let boundary = Frame::Data(payload);
        writer
            .send(boundary.clone())
            .await
            .expect("send boundary frame");
        let received = tokio::time::timeout(Duration::from_secs(2), reader.recv())
            .await
            .expect("receive timeout")
            .expect("receive error")
            .expect("received frame");
        assert_eq!(received, boundary);
        assert_eq!(
            state.max_sent_len.load(Ordering::SeqCst),
            mxcat_rtc::DEFAULT_MAX_FRAME_BYTES
        );
        assert_eq!(state.oversize_sends.load(Ordering::SeqCst), 0);
        let payload_len = u64::try_from(RTC_MAX_DATA_PAYLOAD_BYTES).expect("payload fits u64");
        assert_eq!(connector_stats.bytes_out(), payload_len);
        assert_eq!(listener_stats.bytes_in(), payload_len);

        // A full 16 KiB payload cannot fit the one-byte opcode inside the raw
        // 16 KiB adapter limit; the bridge rejects it before an oversized raw
        // frame reaches the channel and closes the stream.
        let oversized = Frame::Data(vec![0x5A_u8; mxcat_rtc::DEFAULT_MAX_FRAME_BYTES]);
        let _ = writer.send(oversized).await;
        let next = tokio::time::timeout(Duration::from_secs(2), reader.recv())
            .await
            .expect("stream close timeout");
        assert!(matches!(next, Ok(None) | Err(_)), "{next:?}");
        assert_eq!(state.oversize_sends.load(Ordering::SeqCst), 0);
        assert_eq!(
            state.max_sent_len.load(Ordering::SeqCst),
            mxcat_rtc::DEFAULT_MAX_FRAME_BYTES
        );
        assert_eq!(
            connector_stats.bytes_out(),
            payload_len,
            "oversized rejected frame must not count as sent bytes"
        );
        assert_eq!(
            listener_stats.bytes_in(),
            payload_len,
            "peer must not count undelivered rejected frame"
        );
    }

    #[tokio::test]
    async fn rtc_loopback_stream_refused_delivers_open_err_before_eof() {
        let config = mxcat_rtc::ChannelConfig::default();
        config.validate().expect("default channel config valid");
        let (connector_peer, listener_peer, _state) = strict_rtc_pair(config.max_frame_bytes);
        let connector =
            RtcStreamTransport::new(connector_peer, Arc::new(StreamByteStats::default()));
        let listener = RtcStreamTransport::new(listener_peer, Arc::new(StreamByteStats::default()));

        let mut connector_channel =
            tokio::time::timeout(Duration::from_secs(2), connector.open_stream(1))
                .await
                .expect("open timeout")
                .expect("open stream");
        let mut listener_channel =
            tokio::time::timeout(Duration::from_secs(2), listener.accept_stream())
                .await
                .expect("accept timeout")
                .expect("accept error")
                .expect("accepted stream");

        let open = Frame::Open {
            receive_credit: 1024,
        };
        connector_channel
            .send(open.clone())
            .await
            .expect("send OPEN");
        let received = tokio::time::timeout(Duration::from_secs(2), listener_channel.recv())
            .await
            .expect("listener OPEN timeout")
            .expect("listener OPEN error")
            .expect("listener OPEN missing");
        assert_eq!(received, open);

        listener_channel
            .send(Frame::OpenErr(mxcat_protocol::codec::CloseCode::Refused))
            .await
            .expect("send OPEN_ERR");
        listener_channel.close().await;

        let refusal = tokio::time::timeout(Duration::from_secs(2), connector_channel.recv())
            .await
            .expect("connector refusal timeout")
            .expect("connector refusal error")
            .expect("connector refusal missing");
        assert_eq!(
            refusal,
            Frame::OpenErr(mxcat_protocol::codec::CloseCode::Refused)
        );
        let eof = tokio::time::timeout(Duration::from_secs(2), connector_channel.recv())
            .await
            .expect("connector EOF timeout");
        assert!(
            matches!(eof, Ok(None) | Err(TransportError::Closed)),
            "{eof:?}"
        );
        connector.close().await;
        listener.close().await;
    }

    enum GatedItem {
        Frame(Vec<u8>),
        Flush(tokio::sync::oneshot::Sender<()>),
    }

    struct GatedRtcChannel {
        label: String,
        tx: mpsc::UnboundedSender<GatedItem>,
        closed: CancellationToken,
    }

    impl GatedRtcChannel {
        fn spawn(
            label: String,
            started: Arc<tokio::sync::Semaphore>,
            release: Arc<tokio::sync::Semaphore>,
            sent: Arc<Mutex<Vec<Vec<u8>>>>,
        ) -> Arc<dyn RtcChannel> {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let closed = CancellationToken::new();
            let writer_closed = closed.clone();
            tokio::spawn(async move {
                loop {
                    let item = tokio::select! {
                        biased;
                        () = writer_closed.cancelled() => break,
                        item = rx.recv() => match item {
                            Some(item) => item,
                            None => break,
                        },
                    };
                    match item {
                        GatedItem::Frame(data) => {
                            started.add_permits(1);
                            tokio::select! {
                                biased;
                                () = writer_closed.cancelled() => break,
                                permit = release.acquire() => match permit {
                                    Ok(permit) => permit.forget(),
                                    Err(_) => break,
                                },
                            }
                            sent.lock().expect("gated sent mutex").push(data);
                        }
                        GatedItem::Flush(ack) => {
                            let _ = ack.send(());
                        }
                    }
                }
            });
            Arc::new(Self { label, tx, closed })
        }
    }

    impl RtcChannel for GatedRtcChannel {
        fn label(&self) -> &str {
            &self.label
        }

        fn send<'a>(&'a self, data: Vec<u8>) -> RtcFuture<'a, ()> {
            Box::pin(async move {
                if self.closed.is_cancelled() {
                    return Err(EngineError::Backend("gated channel closed".into()));
                }
                self.tx
                    .send(GatedItem::Frame(data))
                    .map_err(|_| EngineError::Backend("gated writer exited".into()))?;
                Ok(())
            })
        }

        fn flush<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async move {
                if self.closed.is_cancelled() {
                    return Err(EngineError::Backend("gated channel closed".into()));
                }
                let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
                self.tx
                    .send(GatedItem::Flush(ack_tx))
                    .map_err(|_| EngineError::Backend("gated writer exited".into()))?;
                ack_rx
                    .await
                    .map_err(|_| EngineError::Backend("gated writer exited".into()))
            })
        }

        fn recv<'a>(&'a self) -> RtcFuture<'a, Option<Vec<u8>>> {
            let closed = self.closed.clone();
            Box::pin(async move {
                closed.cancelled().await;
                Ok(None)
            })
        }

        fn close<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async move {
                self.closed.cancel();
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn rtc_bridge_waits_for_gated_provider_flush_before_draining_terminal_frame() {
        let started = Arc::new(tokio::sync::Semaphore::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let channel = GatedRtcChannel::spawn(
            stream_label(3),
            Arc::clone(&started),
            Arc::clone(&release),
            Arc::clone(&sent),
        );
        let peer = Arc::new(ScriptedListenerPeer::new([ScriptedResponse::Channel(
            channel,
        )]));
        let transport = RtcStreamTransport::new(peer, Arc::new(StreamByteStats::default()));
        let stream = tokio::time::timeout(Duration::from_secs(2), transport.accept_stream())
            .await
            .expect("accept timeout")
            .expect("accept error")
            .expect("accepted stream");
        let terminal = Frame::Reset(mxcat_protocol::codec::CloseCode::Refused);
        stream
            .send(terminal.clone())
            .await
            .expect("queue terminal frame");
        let mut close_task = tokio::spawn(async move { stream.close().await });
        let _entered = tokio::time::timeout(Duration::from_secs(2), started.acquire())
            .await
            .expect("provider send did not enter gated writer")
            .expect("gated semaphore closed");
        tokio::select! {
            result = &mut close_task => {
                panic!("stream close completed before provider flush drained terminal frame: {result:?}")
            }
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        assert!(sent.lock().expect("sent mutex").is_empty());

        release.add_permits(1);
        tokio::time::timeout(Duration::from_secs(2), close_task)
            .await
            .expect("close timeout")
            .expect("close task panicked");
        let frames = sent.lock().expect("sent mutex").clone();
        assert_eq!(frames.len(), 1);
        let decoded =
            Frame::decode(&frames[0], &rtc_negotiated_limits()).expect("decode terminal frame");
        assert_eq!(decoded, terminal);
        transport.close().await;
    }

    #[tokio::test]
    async fn rtc_transport_close_cancels_stalled_provider_flush() {
        let started = Arc::new(tokio::sync::Semaphore::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let channel = GatedRtcChannel::spawn(
            stream_label(4),
            Arc::clone(&started),
            Arc::clone(&release),
            Arc::clone(&sent),
        );
        let peer = Arc::new(ScriptedListenerPeer::new([ScriptedResponse::Channel(
            channel,
        )]));
        let transport = RtcStreamTransport::new(peer, Arc::new(StreamByteStats::default()));
        let stream = tokio::time::timeout(Duration::from_secs(2), transport.accept_stream())
            .await
            .expect("accept timeout")
            .expect("accept error")
            .expect("accepted stream");
        stream
            .send(Frame::Reset(mxcat_protocol::codec::CloseCode::Refused))
            .await
            .expect("queue terminal frame");
        let mut close_task = tokio::spawn(async move { stream.close().await });
        let _entered = tokio::time::timeout(Duration::from_secs(2), started.acquire())
            .await
            .expect("provider send did not enter gated writer")
            .expect("gated semaphore closed");
        tokio::select! {
            result = &mut close_task => {
                panic!("stream close completed before stalled provider flush resolved: {result:?}")
            }
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }

        tokio::time::timeout(Duration::from_secs(3), transport.close())
            .await
            .expect("transport close hung on stalled provider flush");
        tokio::time::timeout(Duration::from_secs(2), close_task)
            .await
            .expect("stream close timeout")
            .expect("stream close task panicked");
        assert!(sent.lock().expect("sent mutex").is_empty());
    }

    #[tokio::test]
    async fn rtc_stream_close_bounds_stalled_provider_flush_without_transport_close() {
        let started = Arc::new(tokio::sync::Semaphore::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let channel = GatedRtcChannel::spawn(
            stream_label(5),
            Arc::clone(&started),
            Arc::clone(&release),
            Arc::clone(&sent),
        );
        let peer = Arc::new(ScriptedListenerPeer::new([ScriptedResponse::Channel(
            channel,
        )]));
        let transport = RtcStreamTransport::new(peer, Arc::new(StreamByteStats::default()));
        let stream = tokio::time::timeout(Duration::from_secs(2), transport.accept_stream())
            .await
            .expect("accept timeout")
            .expect("accept error")
            .expect("accepted stream");
        stream
            .send(Frame::Reset(mxcat_protocol::codec::CloseCode::Refused))
            .await
            .expect("queue terminal frame");
        let mut close_task = tokio::spawn(async move { stream.close().await });
        let _entered = tokio::time::timeout(Duration::from_secs(2), started.acquire())
            .await
            .expect("provider send did not enter gated writer")
            .expect("gated semaphore closed");
        tokio::select! {
            result = &mut close_task => {
                panic!("stream close completed before stalled provider flush resolved: {result:?}")
            }
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }

        tokio::time::timeout(Duration::from_secs(6), &mut close_task)
            .await
            .expect("stream close hung on stalled provider flush without transport close")
            .expect("stream close task panicked");
        assert!(sent.lock().expect("sent mutex").is_empty());
        transport.close().await;
    }

    struct ScriptedChannel {
        label: String,
        closed: Arc<AtomicBool>,
    }

    impl ScriptedChannel {
        fn pair(label: String) -> (Arc<dyn RtcChannel>, Arc<AtomicBool>) {
            let closed = Arc::new(AtomicBool::new(false));
            (
                Arc::new(Self {
                    label,
                    closed: Arc::clone(&closed),
                }) as Arc<dyn RtcChannel>,
                closed,
            )
        }
    }

    impl RtcChannel for ScriptedChannel {
        fn label(&self) -> &str {
            &self.label
        }

        fn send<'a>(&'a self, _data: Vec<u8>) -> RtcFuture<'a, ()> {
            Box::pin(async { std::future::pending::<Result<(), EngineError>>().await })
        }

        fn recv<'a>(&'a self) -> RtcFuture<'a, Option<Vec<u8>>> {
            Box::pin(async { std::future::pending::<Result<Option<Vec<u8>>, EngineError>>().await })
        }

        fn close<'a>(&'a self) -> RtcFuture<'a, ()> {
            let closed = Arc::clone(&self.closed);
            Box::pin(async move {
                closed.store(true, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    enum ScriptedResponse {
        Channel(Arc<dyn RtcChannel>),
        Error(EngineError),
    }

    struct ScriptedListenerPeer {
        responses: Mutex<VecDeque<ScriptedResponse>>,
    }

    impl ScriptedListenerPeer {
        fn new(responses: impl IntoIterator<Item = ScriptedResponse>) -> Self {
            Self {
                responses: Mutex::new(responses.into_iter().collect()),
            }
        }
    }

    impl RtcPeer for ScriptedListenerPeer {
        fn create_offer<'a>(&'a self) -> RtcFuture<'a, mxcat_rtc::LocalDescriptionSignal> {
            Box::pin(async { Err(EngineError::Backend("unused in test".into())) })
        }

        fn accept_remote_description<'a>(
            &'a self,
            _remote: &'a mxcat_rtc::RemoteDescription,
            _expected_fingerprint: &'a mxcat_rtc::DtlsFingerprint,
        ) -> RtcFuture<'a, Option<mxcat_rtc::LocalDescriptionSignal>> {
            Box::pin(async { Err(EngineError::Backend("unused in test".into())) })
        }

        fn add_remote_candidate<'a>(
            &'a self,
            _candidate: &'a mxcat_rtc::RemoteCandidate,
        ) -> RtcFuture<'a, mxcat_rtc::CandidateOutcome> {
            Box::pin(async { Err(EngineError::Backend("unused in test".into())) })
        }

        fn next_signaling_event<'a>(&'a self) -> RtcFuture<'a, mxcat_rtc::SignalingEvent> {
            Box::pin(async { Err(EngineError::Backend("unused in test".into())) })
        }

        fn control_channel<'a>(&'a self) -> RtcFuture<'a, Arc<dyn RtcChannel>> {
            Box::pin(async { Err(EngineError::Backend("unused in test".into())) })
        }

        fn wait_connected<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn fingerprint_verified(&self) -> bool {
            false
        }

        fn admit_streams<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn create_stream_channel<'a>(&'a self, _id: u64) -> RtcFuture<'a, Arc<dyn RtcChannel>> {
            Box::pin(async { Err(EngineError::Backend("unused in test".into())) })
        }

        fn next_stream_channel<'a>(&'a self) -> RtcFuture<'a, Option<Arc<dyn RtcChannel>>> {
            Box::pin(async move {
                let next = self
                    .responses
                    .lock()
                    .expect("scripted peer mutex")
                    .pop_front();
                match next {
                    Some(ScriptedResponse::Channel(channel)) => Ok(Some(channel)),
                    Some(ScriptedResponse::Error(error)) => Err(error),
                    None => Ok(None),
                }
            })
        }

        fn path_kind<'a>(&'a self) -> RtcFuture<'a, String> {
            Box::pin(async { Ok("direct".to_owned()) })
        }

        fn close<'a>(&'a self) -> RtcFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn rtc_accept_skips_invalid_and_oversized_labels_until_valid_stream() {
        let (malformed, malformed_closed) = ScriptedChannel::pair("mxcat.v1.tcp.01".to_owned());
        let (oversized, oversized_closed) = ScriptedChannel::pair(stream_label(4097));
        let (valid, _valid_closed) = ScriptedChannel::pair(stream_label(1));
        let peer = Arc::new(ScriptedListenerPeer::new([
            ScriptedResponse::Channel(malformed),
            ScriptedResponse::Channel(oversized),
            ScriptedResponse::Channel(valid),
        ]));
        let transport = RtcStreamTransport::new(peer, Arc::new(StreamByteStats::default()));

        let accepted = tokio::time::timeout(Duration::from_secs(2), transport.accept_stream())
            .await
            .expect("accept timeout")
            .expect("accept error")
            .expect("valid stream");
        assert_eq!(accepted.id(), 1);
        assert_eq!(accepted.label(), "mxcat.v1.tcp.1");
        assert!(malformed_closed.load(Ordering::SeqCst));
        assert!(oversized_closed.load(Ordering::SeqCst));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), transport.accept_stream())
                .await
                .expect("end timeout")
                .expect("end error")
                .is_none()
        );
        transport.close().await;
    }

    #[tokio::test]
    async fn rtc_accept_skips_early_closed_channel_until_valid_stream() {
        let (valid, _valid_closed) = ScriptedChannel::pair(stream_label(2));
        let peer = Arc::new(ScriptedListenerPeer::new([
            ScriptedResponse::Error(EngineError::Negotiation(
                "stream channel closed before open".into(),
            )),
            ScriptedResponse::Channel(valid),
        ]));
        let transport = RtcStreamTransport::new(peer, Arc::new(StreamByteStats::default()));

        let accepted = tokio::time::timeout(Duration::from_secs(2), transport.accept_stream())
            .await
            .expect("accept timeout")
            .expect("accept error")
            .expect("valid stream");
        assert_eq!(accepted.id(), 2);
        assert_eq!(accepted.label(), "mxcat.v1.tcp.2");
        transport.close().await;
    }
}
