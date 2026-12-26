// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Listener-side incoming stream handler with authorization-gated target dialing.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mxcat_core::{AuthorizedSession, Generation, StreamPermit};
use mxcat_protocol::codec::{CloseCode, Frame, NegotiatedLimits};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{
    AdmitError, HandshakeError, SessionConfig, SessionError, SessionExpiry, SessionStopReason,
    SessionStreamState, StopController, StreamSlot, authorized_now, checked_deadline,
    expiry_expired, recv_handshake, send_handshake, send_open_err, validate_live_session,
};
use crate::budget::DaemonQueueBudget;
use crate::dial::{DialContext, DialError, OpenErrCode, dial_pinned_target};
use crate::forward::{ForwardError, forward_tcp_stream_with_send_window_and_expiry_and_budget};
use crate::policy::{EffectiveBind, PinnedConnectPlan, PinnedTarget, SourceDecision};
use crate::stream_state::INITIAL_RECEIVE_WINDOW;
use crate::transport::{StreamChannel, StreamTransport, TransportError, parse_stream_label};

struct ListenerRuntime {
    transport: Arc<dyn StreamTransport>,
    session: AuthorizedSession,
    permit: StreamPermit,
    generation: Generation,
    bind: EffectiveBind,
    plan: PinnedConnectPlan,
    peer_ip: IpAddr,
    config: SessionConfig,
    expiry: Option<Arc<dyn SessionExpiry>>,
    limits: NegotiatedLimits,
    state: Arc<SessionStreamState>,
    cancel: CancellationToken,
    tracker: TaskTracker,
    stop: StopController,
    counters: Arc<super::SessionCounters>,
}

/// Running listener stream handler for one authorized session generation.
///
/// Construct this only with an [`AuthorizedSession`] minted by listener-local
/// policy; no target connection is made before an incoming `OPEN` passes live
/// authorization, generation, source policy and stream-limit checks.
pub struct ListenerSession {
    runtime: Arc<ListenerRuntime>,
    lifecycle: TaskTracker,
}

impl ListenerSession {
    /// Start accepting incoming stream channels for one live authorized session.
    pub fn new(
        transport: Arc<dyn StreamTransport>,
        session: AuthorizedSession,
        generation: Generation,
        bind: EffectiveBind,
        pin: PinnedTarget,
        peer_ip: IpAddr,
        config: SessionConfig,
    ) -> Result<Self, SessionError> {
        Self::new_with_expiry(
            transport, session, generation, bind, pin, peer_ip, config, None,
        )
    }

    /// Start accepting incoming stream channels with a suspend-aware
    /// authorization deadline guard checked on admission and forwarding.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_expiry(
        transport: Arc<dyn StreamTransport>,
        session: AuthorizedSession,
        generation: Generation,
        bind: EffectiveBind,
        pin: PinnedTarget,
        peer_ip: IpAddr,
        config: SessionConfig,
        expiry: Option<Arc<dyn SessionExpiry>>,
    ) -> Result<Self, SessionError> {
        Self::new_with_expiry_and_daemon_budget(
            transport, session, generation, bind, pin, peer_ip, config, expiry, None,
        )
    }

    /// Start accepting incoming stream channels with a shared daemon-wide
    /// queue budget and optional suspend-aware authorization deadline guard.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_expiry_and_daemon_budget(
        transport: Arc<dyn StreamTransport>,
        session: AuthorizedSession,
        generation: Generation,
        bind: EffectiveBind,
        pin: PinnedTarget,
        peer_ip: IpAddr,
        config: SessionConfig,
        expiry: Option<Arc<dyn SessionExpiry>>,
        daemon_budget: Option<Arc<DaemonQueueBudget>>,
    ) -> Result<Self, SessionError> {
        config.validate()?;
        if expiry_expired(expiry.as_deref()) {
            return Err(SessionError::Unauthorized);
        }
        let permit = validate_live_session(&session, generation)?;
        if pin.generation() != generation {
            return Err(SessionError::Unauthorized);
        }
        pin.validate()?;
        let limits = NegotiatedLimits::new(config.stream.max_data_payload)
            .map_err(|error| SessionError::InvalidConfig(error.to_string()))?;
        let plan = pin.connect_plan();
        let state = match daemon_budget {
            Some(daemon_budget) => {
                SessionStreamState::new_with_daemon(&config.stream, daemon_budget)?
            }
            None => SessionStreamState::new(&config.stream)?,
        };
        let cancel = CancellationToken::new();
        let stop = StopController::new(cancel.clone());
        let runtime = Arc::new(ListenerRuntime {
            transport,
            session,
            permit,
            generation,
            bind,
            plan,
            peer_ip,
            config,
            expiry,
            limits,
            state,
            cancel,
            tracker: TaskTracker::new(),
            stop,
            counters: Arc::new(super::SessionCounters::default()),
        });
        let lifecycle = TaskTracker::new();
        {
            let rt = Arc::clone(&runtime);
            lifecycle.spawn(async move { listener_accept_loop(rt).await });
        }
        {
            let rt = Arc::clone(&runtime);
            lifecycle.spawn(async move { listener_monitor_loop(rt).await });
        }
        Ok(Self { runtime, lifecycle })
    }

    /// Current open stream count.
    pub fn active_streams(&self) -> usize {
        self.runtime.state.active_streams()
    }

    /// Valid OPEN requests observed on accepted stream channels.
    pub fn open_requests(&self) -> u64 {
        self.runtime.counters.open_requests()
    }

    /// Target dial attempts started after authorization and source policy.
    pub fn target_dials(&self) -> u64 {
        self.runtime.counters.target_dials()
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

    /// Stop accepting channels, cancel streams and wait for cleanup.
    ///
    /// Safe to call concurrently and from a cancelled future: the accept and
    /// monitor tasks stay tracked in `lifecycle`, so every caller waits for
    /// them and for all stream tasks to finish.
    pub async fn shutdown(&self) {
        self.runtime.stop.request(SessionStopReason::Shutdown);
        self.lifecycle.close();
        self.lifecycle.wait().await;
        self.runtime.tracker.close();
        self.runtime.tracker.wait().await;
    }
}

impl Drop for ListenerSession {
    fn drop(&mut self) {
        self.runtime.stop.request(SessionStopReason::Shutdown);
    }
}

async fn listener_monitor_loop(rt: Arc<ListenerRuntime>) {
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
    }
}

async fn listener_accept_loop(rt: Arc<ListenerRuntime>) {
    loop {
        if rt.cancel.is_cancelled() {
            break;
        }
        let accepted = tokio::select! {
            biased;
            () = rt.cancel.cancelled() => break,
            result = rt.transport.accept_stream() => result,
        };
        match accepted {
            Ok(Some(channel)) => listener_admit_channel(&rt, channel),
            Ok(None) => {
                rt.stop.request(SessionStopReason::TransportClosed);
                break;
            }
            Err(TransportError::Closed) => {
                rt.stop.request(SessionStopReason::TransportClosed);
                break;
            }
            Err(TransportError::InvalidLabel { .. }) => {
                // Per-channel rejection must not stop the session or affect
                // other active streams.
                continue;
            }
            Err(_) => {
                if !rt.cancel.is_cancelled() {
                    rt.stop.request(SessionStopReason::TransportClosed);
                }
                break;
            }
        }
    }
    rt.stop.mark_if_none(SessionStopReason::Shutdown);
    let _ = rt.transport.close().await;
    rt.tracker.close();
}

fn listener_admit_channel(rt: &Arc<ListenerRuntime>, channel: StreamChannel) {
    let id = channel.id();
    if id == 0 || parse_stream_label(channel.label()) != Some(id) {
        listener_reject(rt, channel, CloseCode::Protocol);
        return;
    }
    if !authorized_now(&rt.session, &rt.permit, rt.generation, rt.expiry.as_deref()) {
        listener_reject_with_stop(
            rt,
            channel,
            CloseCode::Refused,
            Some(SessionStopReason::SessionLost),
        );
        return;
    }
    if matches!(
        rt.bind.apply_source_filter(rt.peer_ip),
        SourceDecision::Denied
    ) {
        listener_reject(rt, channel, CloseCode::Refused);
        return;
    }
    let initial_credit = rt.config.stream.initial_receive_window as usize;
    match rt.state.admit_listener(id, initial_credit) {
        Ok(slot) => {
            let task_rt = Arc::clone(rt);
            rt.tracker.spawn(async move {
                listener_stream_task(task_rt, channel, id, slot).await;
            });
        }
        Err(AdmitError::DuplicateStream) => {
            listener_reject(rt, channel, CloseCode::Protocol);
        }
        Err(AdmitError::IdSpaceExhausted | AdmitError::StreamLimit | AdmitError::QueueLimit) => {
            listener_reject(rt, channel, CloseCode::Limit);
        }
    }
}

fn listener_reject(rt: &Arc<ListenerRuntime>, channel: StreamChannel, code: CloseCode) {
    listener_reject_with_stop(rt, channel, code, None);
}

fn listener_reject_with_stop(
    rt: &Arc<ListenerRuntime>,
    channel: StreamChannel,
    code: CloseCode,
    stop: Option<SessionStopReason>,
) {
    let rt2 = Arc::clone(rt);
    rt.tracker.spawn(async move {
        send_open_err(&channel, code, rt2.config.open_deadline).await;
        let _ = channel.close().await;
        if let Some(reason) = stop {
            rt2.stop.request(reason);
        }
    });
}

async fn listener_stream_task(
    rt: Arc<ListenerRuntime>,
    channel: StreamChannel,
    id: u64,
    slot: StreamSlot,
) {
    let _ = run_listener_stream(&rt, channel, id).await;
    drop(slot);
}

async fn run_listener_stream(
    rt: &ListenerRuntime,
    mut channel: StreamChannel,
    id: u64,
) -> Result<(), SessionError> {
    let deadline = checked_deadline(rt.config.open_deadline)?;
    let first = match recv_handshake(&mut channel, deadline, &rt.cancel, rt.expiry.as_deref()).await
    {
        Ok(Some(frame)) => frame,
        Ok(None) => {
            let _ = channel.close().await;
            return Err(SessionError::Transport(TransportError::Closed));
        }
        Err(HandshakeError::Timeout) => {
            send_open_err_before(&channel, CloseCode::Timeout, deadline).await;
            let _ = channel.close().await;
            return Err(SessionError::HandshakeTimeout { id });
        }
        Err(HandshakeError::Cancelled) => {
            let _ = channel.close().await;
            return Err(SessionError::Cancelled);
        }
        Err(HandshakeError::Expired) => {
            send_open_err_before(&channel, CloseCode::Refused, deadline).await;
            let _ = channel.close().await;
            rt.stop.request(SessionStopReason::SessionLost);
            return Err(SessionError::Unauthorized);
        }
        Err(HandshakeError::Transport(error)) => {
            let _ = channel.close().await;
            return Err(SessionError::Transport(error));
        }
    };
    if first.validate(&rt.limits).is_err() {
        send_open_err_before(&channel, CloseCode::Protocol, deadline).await;
        let _ = channel.close().await;
        return Err(SessionError::InvalidChannel);
    }

    let receive_credit = match first {
        Frame::Open { receive_credit } => receive_credit,
        _ => {
            send_open_err_before(&channel, CloseCode::Protocol, deadline).await;
            let _ = channel.close().await;
            return Err(SessionError::InvalidChannel);
        }
    };
    if receive_credit == 0 {
        send_open_err_before(&channel, CloseCode::Protocol, deadline).await;
        let _ = channel.close().await;
        return Err(SessionError::InvalidChannel);
    }
    if receive_credit > INITIAL_RECEIVE_WINDOW {
        send_open_err_before(&channel, CloseCode::Limit, deadline).await;
        let _ = channel.close().await;
        return Err(SessionError::Limit);
    }
    rt.counters.inc_open_requests();

    if !authorized_now(&rt.session, &rt.permit, rt.generation, rt.expiry.as_deref()) {
        let live = rt.session.is_live()
            && rt.session.generation() == rt.generation
            && !expiry_expired(rt.expiry.as_deref());
        let code = if live {
            CloseCode::Protocol
        } else {
            CloseCode::Refused
        };
        send_open_err_before(&channel, code, deadline).await;
        let _ = channel.close().await;
        if !live {
            rt.stop.request(SessionStopReason::SessionLost);
        }
        return Err(SessionError::Unauthorized);
    }
    if matches!(
        rt.bind.apply_source_filter(rt.peer_ip),
        SourceDecision::Denied
    ) {
        send_open_err_before(&channel, CloseCode::Refused, deadline).await;
        let _ = channel.close().await;
        return Err(SessionError::SourceDenied);
    }

    let mut context = DialContext::new(
        &rt.session,
        &rt.permit,
        &rt.bind,
        &rt.plan,
        rt.peer_ip,
        rt.generation,
    )
    .with_cancel(&rt.cancel);
    if let Some(expiry) = rt.expiry.as_deref() {
        context = context.with_expiry(expiry);
    }
    let Some(dial_remaining) = remaining_handshake(deadline) else {
        send_open_err_before(&channel, CloseCode::Timeout, deadline).await;
        let _ = channel.close().await;
        return Err(SessionError::HandshakeTimeout { id });
    };
    rt.counters.inc_target_dials();
    let dial_result = match tokio::time::timeout(dial_remaining, dial_pinned_target(&context)).await
    {
        Ok(result) => result,
        Err(_) => Err(DialError::timeout(
            "stream handshake deadline expired before target dial completed",
        )),
    };
    match dial_result {
        Ok(stream) => {
            if !authorized_now(&rt.session, &rt.permit, rt.generation, rt.expiry.as_deref()) {
                drop(stream);
                send_open_err_before(&channel, CloseCode::Refused, deadline).await;
                let _ = channel.close().await;
                rt.stop.request(SessionStopReason::SessionLost);
                return Err(SessionError::Unauthorized);
            }
            let _ = stream.set_nodelay(true);
            let ok_frame = Frame::OpenOk {
                receive_credit: rt.config.stream.initial_receive_window,
            };
            ok_frame.validate(&rt.limits)?;
            match send_handshake(
                &channel,
                ok_frame,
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
            if !authorized_now(&rt.session, &rt.permit, rt.generation, rt.expiry.as_deref()) {
                let _ = channel.close().await;
                rt.stop.request(SessionStopReason::SessionLost);
                return Err(SessionError::Unauthorized);
            }
            let (tcp_read, tcp_write) = stream.into_split();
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
        Err(error) => {
            if rt.cancel.is_cancelled() {
                let _ = channel.close().await;
                return Err(SessionError::Cancelled);
            }
            if !authorized_now(&rt.session, &rt.permit, rt.generation, rt.expiry.as_deref()) {
                send_open_err_before(&channel, CloseCode::Refused, deadline).await;
                let _ = channel.close().await;
                rt.stop.request(SessionStopReason::SessionLost);
                return Err(SessionError::Unauthorized);
            }
            let code = close_code_for_dial(&error);
            send_open_err_before(&channel, code, deadline).await;
            let _ = channel.close().await;
            Err(SessionError::Dial(error))
        }
    }
}

fn remaining_handshake(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
}

async fn send_open_err_before(channel: &StreamChannel, code: CloseCode, deadline: Instant) {
    match remaining_handshake(deadline) {
        Some(remaining) => send_open_err(channel, code, remaining).await,
        None => {
            // The handshake deadline already elapsed: attempt one nonblocking
            // error frame without holding the stream slot past the deadline.
            let _ = channel.try_send(Frame::OpenErr(code));
        }
    }
}

fn close_code_for_dial(error: &DialError) -> CloseCode {
    match error.code() {
        OpenErrCode::Refused => CloseCode::Refused,
        OpenErrCode::Timeout => CloseCode::Timeout,
        OpenErrCode::Limit => CloseCode::Limit,
        OpenErrCode::Protocol => CloseCode::Protocol,
        OpenErrCode::LocalIo => CloseCode::LocalIo,
    }
}
