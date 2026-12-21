// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Connector-side local TCP listener integrated with stream channels.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use mxcat_core::{AuthorizedSession, Generation, StreamPermit};
use mxcat_protocol::codec::{CloseCode, Frame, NegotiatedLimits};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{
    HandshakeError, SessionConfig, SessionError, SessionExpiry, SessionStopReason,
    SessionStreamState, StopController, StreamSlot, authorized_now, expiry_expired, recv_handshake,
    send_control_best_effort, send_handshake, validate_live_session,
};
use crate::budget::DaemonQueueBudget;
use crate::endpoint::TcpError;
use crate::forward::{ForwardError, forward_tcp_stream_with_send_window_and_expiry_and_budget};
use crate::policy::{
    BoundAddressStatus, BoundTcpListener, EffectiveBind, InterfaceLookup, OsInterfaceLookup,
    SourceDecision,
};
use crate::stream_state::INITIAL_RECEIVE_WINDOW;
use crate::transport::{StreamTransport, TransportError, stream_label};

/// Connector listener options.
pub struct ConnectorOptions {
    /// Session-level limits, deadlines and monitoring interval.
    pub session: SessionConfig,
    /// Local address lookup used to detect bind-address removal.
    pub interface_lookup: Arc<dyn InterfaceLookup>,
    /// Suspend-aware authorization expiry guard for accept and forward paths.
    pub expiry: Option<Arc<dyn SessionExpiry>>,
    /// Shared daemon-wide queue budget; if omitted a private budget is used.
    pub daemon_budget: Option<Arc<DaemonQueueBudget>>,
}

impl ConnectorOptions {
    /// Options with the default OS address lookup.
    pub fn new(session: SessionConfig) -> Self {
        Self {
            session,
            interface_lookup: Arc::new(OsInterfaceLookup),
            expiry: None,
            daemon_budget: None,
        }
    }

    /// Replace the local interface/address lookup.
    pub fn with_interface_lookup(mut self, lookup: Arc<dyn InterfaceLookup>) -> Self {
        self.interface_lookup = lookup;
        self
    }

    /// Attach a suspend-aware authorization deadline guard.
    pub fn with_expiry_guard(mut self, expiry: Arc<dyn SessionExpiry>) -> Self {
        self.expiry = Some(expiry);
        self
    }

    /// Share one daemon-wide application queue budget across sessions.
    pub fn with_daemon_budget(mut self, daemon_budget: Arc<DaemonQueueBudget>) -> Self {
        self.daemon_budget = Some(daemon_budget);
        self
    }
}

impl Default for ConnectorOptions {
    fn default() -> Self {
        Self::new(SessionConfig::default())
    }
}

/// Local listening socket and validated source-policy bind.
pub struct ConnectorListener {
    listener: TcpListener,
    bind: EffectiveBind,
}

impl ConnectorListener {
    /// Adopt an already-bound Tokio TCP listener with its effective bind policy.
    pub fn from_tokio(listener: TcpListener, bind: EffectiveBind) -> Self {
        Self { listener, bind }
    }

    /// Adopt a policy-prepared [`BoundTcpListener`] into Tokio.
    pub fn from_bound(bound: BoundTcpListener) -> Result<Self, TcpError> {
        let bind = bound.effective_bind().clone();
        let std_listener = bound.into_std();
        std_listener.set_nonblocking(true).map_err(|error| {
            TcpError::LocalSocketFailure(format!("failed to set listener nonblocking: {error}"))
        })?;
        let listener = TcpListener::from_std(std_listener).map_err(|error| {
            TcpError::LocalSocketFailure(format!("failed to adopt listener into Tokio: {error}"))
        })?;
        Ok(Self { listener, bind })
    }

    /// Actual local listening address.
    pub fn local_addr(&self) -> Result<SocketAddr, TcpError> {
        self.listener.local_addr().map_err(|error| {
            TcpError::LocalSocketFailure(format!("listener local address unavailable: {error}"))
        })
    }

    /// Effective bind and source policy.
    pub const fn bind(&self) -> &EffectiveBind {
        &self.bind
    }
}

struct ConnectorRuntime {
    transport: Arc<dyn StreamTransport>,
    session: AuthorizedSession,
    permit: StreamPermit,
    generation: Generation,
    bind: EffectiveBind,
    config: SessionConfig,
    expiry: Option<Arc<dyn SessionExpiry>>,
    limits: NegotiatedLimits,
    state: Arc<SessionStreamState>,
    cancel: CancellationToken,
    tracker: TaskTracker,
    stop: StopController,
    interface_lookup: Arc<dyn InterfaceLookup>,
    counters: Arc<super::SessionCounters>,
}

/// Running connector local listener after authorization and READY.
///
/// Construct this only after the control channel reached READY and the local
/// session policy minted a live [`AuthorizedSession`]. No stream channel is
/// opened before a local TCP peer passes the source filter and admission
/// limits.
pub struct ConnectorSession {
    runtime: Arc<ConnectorRuntime>,
    local_addr: SocketAddr,
    accept_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    monitor_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl ConnectorSession {
    /// Start accepting local TCP sockets after authorization and READY.
    pub fn new(
        transport: Arc<dyn StreamTransport>,
        listener: ConnectorListener,
        session: AuthorizedSession,
        generation: Generation,
        options: ConnectorOptions,
    ) -> Result<Self, SessionError> {
        options.session.validate()?;
        if expiry_expired(options.expiry.as_deref()) {
            return Err(SessionError::Unauthorized);
        }
        let permit = validate_live_session(&session, generation)?;
        let local_addr = listener.listener.local_addr()?;
        let limits = NegotiatedLimits::new(options.session.stream.max_data_payload)
            .map_err(|error| SessionError::InvalidConfig(error.to_string()))?;
        let state = match &options.daemon_budget {
            Some(daemon_budget) => SessionStreamState::new_with_daemon(
                &options.session.stream,
                Arc::clone(daemon_budget),
            )?,
            None => SessionStreamState::new(&options.session.stream)?,
        };
        let cancel = CancellationToken::new();
        let stop = StopController::new(cancel.clone());
        let runtime = Arc::new(ConnectorRuntime {
            transport,
            session,
            permit,
            generation,
            bind: listener.bind,
            config: options.session,
            expiry: options.expiry,
            limits,
            state,
            cancel,
            tracker: TaskTracker::new(),
            stop,
            interface_lookup: options.interface_lookup,
            counters: Arc::new(super::SessionCounters::default()),
        });
        let accept = {
            let rt = Arc::clone(&runtime);
            tokio::spawn(async move { connector_accept_loop(rt, listener.listener).await })
        };
        let monitor = {
            let rt = Arc::clone(&runtime);
            tokio::spawn(async move { connector_monitor_loop(rt).await })
        };
        Ok(Self {
            runtime,
            local_addr,
            accept_task: Mutex::new(Some(accept)),
            monitor_task: Mutex::new(Some(monitor)),
        })
    }

    /// Actual local listening address.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Accepted local TCP source connections after source-policy checks.
    pub fn accepted_sources(&self) -> u64 {
        self.runtime.counters.accepted()
    }

    /// Denied local TCP source connections rejected by source policy.
    pub fn denied_sources(&self) -> u64 {
        self.runtime.counters.denied()
    }

    /// Current open stream count.
    pub fn active_streams(&self) -> usize {
        self.runtime.state.active_streams()
    }

    /// Session-level queue bytes currently reserved by open streams.
    pub fn session_reserved_bytes(&self) -> usize {
        self.runtime.state.session_reserved_bytes()
    }

    /// Daemon-level queue bytes currently reserved by open streams.
    pub fn daemon_reserved_bytes(&self) -> usize {
        self.runtime.state.daemon_reserved_bytes()
    }

    /// Number of still-running tracked stream/rejection tasks.
    pub fn tracked_tasks(&self) -> usize {
        self.runtime.tracker.len()
    }

    /// Whether the session has started stopping.
    pub fn is_stopped(&self) -> bool {
        self.runtime.stop.reason().is_some()
    }

    /// Stop reason once determined.
    pub fn stop_reason(&self) -> Option<SessionStopReason> {
        self.runtime.stop.reason()
    }

    /// Request shutdown of the listener and all streams.
    pub fn cancel(&self) {
        self.runtime.stop.request(SessionStopReason::Shutdown);
    }

    /// Wait until a stop reason is recorded.
    pub async fn wait_stopped(&self) -> SessionStopReason {
        self.runtime.stop.wait().await
    }

    /// Wait until no stream remains active.
    pub async fn wait_idle(&self) {
        self.runtime.state.wait_idle().await;
    }

    /// Stop the listener, cancel streams and wait for all tasks and cleanup.
    pub async fn shutdown(&self) {
        self.runtime.stop.request(SessionStopReason::Shutdown);
        let accept = self
            .accept_task
            .lock()
            .expect("connector accept task mutex poisoned")
            .take();
        let monitor = self
            .monitor_task
            .lock()
            .expect("connector monitor task mutex poisoned")
            .take();
        if let Some(handle) = accept {
            let _ = handle.await;
        }
        if let Some(handle) = monitor {
            let _ = handle.await;
        }
        self.runtime.tracker.close();
        self.runtime.tracker.wait().await;
    }
}

impl Drop for ConnectorSession {
    fn drop(&mut self) {
        self.runtime.stop.request(SessionStopReason::Shutdown);
    }
}

async fn connector_monitor_loop(rt: Arc<ConnectorRuntime>) {
    let mut interval = tokio::time::interval(rt.config.monitor_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            () = rt.cancel.cancelled() => return,
            _ = interval.tick() => {}
        }
        if !authorized_now(&rt.session, &rt.permit, rt.generation, rt.expiry.as_deref()) {
            rt.stop.request(SessionStopReason::SessionLost);
            return;
        }
        match rt.bind.check_address(rt.interface_lookup.as_ref()) {
            Ok(BoundAddressStatus::Present) => {}
            Ok(BoundAddressStatus::Removed) => {
                rt.stop.request(SessionStopReason::AddressRemoved);
                return;
            }
            Err(_) => {
                rt.stop.request(SessionStopReason::AddressCheckFailed);
                return;
            }
        }
    }
}

async fn connector_accept_loop(rt: Arc<ConnectorRuntime>, listener: TcpListener) {
    loop {
        if rt.cancel.is_cancelled() {
            break;
        }
        let accepted = tokio::select! {
            biased;
            () = rt.cancel.cancelled() => break,
            result = listener.accept() => result,
        };
        match accepted {
            Ok((socket, peer)) => {
                if !authorized_now(&rt.session, &rt.permit, rt.generation, rt.expiry.as_deref()) {
                    rt.stop.request(SessionStopReason::SessionLost);
                    drop(socket);
                    break;
                }
                if matches!(
                    rt.bind.apply_source_filter(peer.ip()),
                    SourceDecision::Denied
                ) {
                    rt.counters.inc_denied();
                    drop(socket);
                    continue;
                }
                rt.counters.inc_accepted();
                let _ = socket.set_nodelay(true);
                let initial_credit = rt.config.stream.initial_receive_window as usize;
                match rt.state.admit_connector(initial_credit) {
                    Ok((id, slot)) => {
                        let task_rt = Arc::clone(&rt);
                        rt.tracker.spawn(async move {
                            connector_stream_task(task_rt, socket, id, slot).await;
                        });
                    }
                    Err(_) => {
                        drop(socket);
                    }
                }
            }
            Err(_) => {
                if !rt.cancel.is_cancelled() {
                    rt.stop.request(SessionStopReason::ListenerError);
                }
                break;
            }
        }
    }
    rt.stop.mark_if_none(SessionStopReason::Shutdown);
    let _ = rt.transport.close().await;
    rt.tracker.close();
}

async fn connector_stream_task(
    rt: Arc<ConnectorRuntime>,
    socket: TcpStream,
    id: u64,
    slot: StreamSlot,
) {
    let _ = run_connector_stream(&rt, socket, id).await;
    drop(slot);
}

async fn run_connector_stream(
    rt: &ConnectorRuntime,
    socket: TcpStream,
    id: u64,
) -> Result<(), SessionError> {
    if !authorized_now(&rt.session, &rt.permit, rt.generation, rt.expiry.as_deref()) {
        rt.stop.request(SessionStopReason::SessionLost);
        return Err(SessionError::Unauthorized);
    }
    let expected_label = stream_label(id);
    let deadline = Instant::now() + rt.config.open_deadline;

    let remaining = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or_default();
    if remaining.is_zero() {
        return Err(SessionError::HandshakeTimeout { id });
    }
    let open_result = tokio::select! {
        biased;
        () = rt.cancel.cancelled() => return Err(SessionError::Cancelled),
        result = tokio::time::timeout(remaining, rt.transport.open_stream(id)) => match result {
            Ok(Ok(channel)) => Ok(channel),
            Ok(Err(TransportError::Closed)) => {
                rt.stop.request(SessionStopReason::TransportClosed);
                Err(SessionError::Transport(TransportError::Closed))
            }
            Ok(Err(error)) => Err(SessionError::Transport(error)),
            Err(_) => Err(SessionError::HandshakeTimeout { id }),
        },
    };
    let mut channel = open_result?;
    if channel.id() != id || channel.label() != expected_label {
        let _ = channel.close().await;
        return Err(SessionError::InvalidChannel);
    }

    let open_frame = Frame::Open {
        receive_credit: rt.config.stream.initial_receive_window,
    };
    open_frame.validate(&rt.limits)?;
    match send_handshake(
        &channel,
        open_frame,
        deadline,
        &rt.cancel,
        rt.expiry.as_deref(),
    )
    .await
    {
        Ok(()) => {}
        Err(HandshakeError::Timeout) => {
            let _ = channel.close().await;
            return Err(SessionError::HandshakeTimeout { id });
        }
        Err(HandshakeError::Cancelled) => {
            let _ = channel.close().await;
            return Err(SessionError::Cancelled);
        }
        Err(HandshakeError::Expired) => {
            let _ = channel.close().await;
            rt.stop.request(SessionStopReason::SessionLost);
            return Err(SessionError::Unauthorized);
        }
        Err(HandshakeError::Transport(error)) => {
            let _ = channel.close().await;
            return Err(SessionError::Transport(error));
        }
    }

    let reply = match recv_handshake(&mut channel, deadline, &rt.cancel, rt.expiry.as_deref()).await
    {
        Ok(reply) => reply,
        Err(HandshakeError::Timeout) => {
            let _ = channel.close().await;
            return Err(SessionError::HandshakeTimeout { id });
        }
        Err(HandshakeError::Cancelled) => {
            let _ = channel.close().await;
            return Err(SessionError::Cancelled);
        }
        Err(HandshakeError::Expired) => {
            let _ = channel.close().await;
            rt.stop.request(SessionStopReason::SessionLost);
            return Err(SessionError::Unauthorized);
        }
        Err(HandshakeError::Transport(error)) => {
            let _ = channel.close().await;
            return Err(SessionError::Transport(error));
        }
    };
    let Some(reply) = reply else {
        let _ = channel.close().await;
        return Err(SessionError::Transport(TransportError::Closed));
    };
    if reply.validate(&rt.limits).is_err() {
        send_control_best_effort(
            &channel,
            Frame::Reset(CloseCode::Protocol),
            rt.config.open_deadline,
        )
        .await;
        let _ = channel.close().await;
        return Err(SessionError::InvalidChannel);
    }

    match reply {
        Frame::OpenOk { receive_credit } => {
            if receive_credit > INITIAL_RECEIVE_WINDOW {
                send_control_best_effort(
                    &channel,
                    Frame::Reset(CloseCode::Limit),
                    rt.config.open_deadline,
                )
                .await;
                let _ = channel.close().await;
                return Err(SessionError::Limit);
            }
            if !authorized_now(&rt.session, &rt.permit, rt.generation, rt.expiry.as_deref()) {
                drop(socket);
                let _ = channel.close().await;
                rt.stop.request(SessionStopReason::SessionLost);
                return Err(SessionError::Unauthorized);
            }
            let (tcp_read, tcp_write) = socket.into_split();
            let (outbound, inbound, channel_closed) = channel.into_io_with_closed();
            let forward_cancel = rt.cancel.child_token();
            let forward = forward_tcp_stream_with_send_window_and_expiry_and_budget(
                tcp_read,
                tcp_write,
                inbound,
                outbound,
                rt.config.stream,
                receive_credit,
                forward_cancel.clone(),
                rt.expiry.clone(),
                rt.state.session_budget(),
            );
            tokio::pin!(forward);
            let forward_result = tokio::select! {
                biased;
                result = &mut forward => Some(result),
                () = channel_closed.cancelled() => {
                    forward_cancel.cancel();
                    None
                }
            };
            let forward_result = match forward_result {
                Some(result) => result,
                None => forward.await,
            };
            match forward_result {
                Ok(()) => {}
                Err(ForwardError::SessionExpired) => {
                    rt.stop.request(SessionStopReason::SessionLost);
                    return Err(SessionError::Unauthorized);
                }
                Err(error) => return Err(error.into()),
            }
            Ok(())
        }
        Frame::OpenErr(code) => {
            drop(socket);
            let _ = channel.close().await;
            Err(SessionError::StreamRefused { id, code })
        }
        _ => {
            send_control_best_effort(
                &channel,
                Frame::Reset(CloseCode::Protocol),
                rt.config.open_deadline,
            )
            .await;
            drop(socket);
            let _ = channel.close().await;
            Err(SessionError::InvalidChannel)
        }
    }
}
