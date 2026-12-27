// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Direct authenticated signaling listener, connector, retry policy and
//! established session channel.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use mxcat_protocol::{
    AttemptId, Availability, DurationMs, InstanceId, MAX_HANDSHAKE_LIMIT_MS, MAX_HEARTBEAT_MS,
    MAX_LEASE_TIMEOUT_MS, MAX_RETRY_AFTER_MS, MessageId, Port, RefusalReason, RequestId,
    ServiceMode, ServiceName, SessionId,
};

use crate::channel::SignalChannel;
use crate::endpoint::{validate_bind_endpoint, validate_peer_endpoint};
use crate::envelope::{
    Envelope, EnvelopeKind, EnvelopeRole, IceTracker, LocalAuthMethod, fresh_attempt_id,
    fresh_instance_id, fresh_session_id,
};
use crate::error::{FrameError, IdentityError, LocalError, LocalResult};
use crate::identity::{Fingerprint, Identity, VerifiedPeer};
use crate::tls::{
    TLS_HANDSHAKE_TIMEOUT, accept_tls, build_client_tls, build_server_tls, connect_tls,
};

/// Default maximum concurrent pending TLS handshakes.
pub const DEFAULT_MAX_PENDING_HANDSHAKES: usize = mxcat_protocol::MAX_PENDING_SIGNAL_HANDSHAKES;
/// Default maximum established signaling sessions.
pub const DEFAULT_MAX_SESSIONS: usize = 16;
/// Default multi-client capacity.
pub const DEFAULT_MULTI_MAX_CLIENTS: usize = 4;
/// Default grant handshake limit.
pub const DEFAULT_HANDSHAKE_LIMIT_MS: u64 = 30_000;
/// Default heartbeat interval.
pub const DEFAULT_HEARTBEAT_MS: u64 = 20_000;
/// Default lease timeout.
pub const DEFAULT_LEASE_TIMEOUT_MS: u64 = 120_000;
/// Default busy retry delay advertised to connectors.
pub const DEFAULT_BUSY_RETRY_MS: u64 = 5_000;
/// Initial direct retry backoff.
pub const DIRECT_RETRY_INITIAL: Duration = Duration::from_millis(100);
/// Maximum direct retry backoff.
pub const DIRECT_RETRY_MAX: Duration = Duration::from_secs(1);
/// Maximum envelope ids remembered per connection/session.
pub const MAX_REMEMBERED_IDS: usize = 512;
/// Protocol-safe upper bound for `max_pending_handshakes`.
///
/// Kept well below Tokio's `Semaphore::MAX_PERMITS` so a configuration cannot
/// panic when the handshake semaphore is constructed.
pub const MAX_LISTENER_PENDING_HANDSHAKES: usize = 1024;
/// Protocol-safe upper bound for `max_sessions`.
///
/// Kept well below Tokio's `Semaphore::MAX_PERMITS` (which also bounds
/// `mpsc::channel` capacity) so session channels and semaphores cannot panic.
pub const MAX_LISTENER_SESSIONS: usize = 1024;

/// Listener service registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceConfig {
    /// Exact service name.
    pub name: ServiceName,
    /// Configured service port advertised in offers (not a target address).
    pub port: Port,
    /// Exclusive or multi-client sharing mode.
    pub mode: ServiceMode,
    /// Capacity for multi-client mode.
    pub max_clients: usize,
}

impl ServiceConfig {
    /// Create a service registration with default multi capacity.
    pub fn new(name: ServiceName, port: Port, mode: ServiceMode) -> Self {
        Self {
            name,
            port,
            mode,
            max_clients: match mode {
                ServiceMode::Exclusive => 1,
                ServiceMode::Multi => DEFAULT_MULTI_MAX_CLIENTS,
            },
        }
    }

    /// Effective session capacity.
    pub fn capacity(&self) -> usize {
        match self.mode {
            ServiceMode::Exclusive => 1,
            ServiceMode::Multi => self.max_clients.max(1),
        }
    }
}

/// Timing values granted to one direct signaling session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantTiming {
    /// Grant handshake deadline in milliseconds.
    pub handshake_limit_ms: u64,
    /// Control heartbeat interval in milliseconds.
    pub heartbeat_ms: u64,
    /// Session lease timeout in milliseconds.
    pub lease_timeout_ms: u64,
}

/// Listener configuration.
#[derive(Clone, Debug)]
pub struct ListenerConfig {
    /// Identity directory path.
    pub identity_dir: PathBuf,
    /// Numeric loopback, private or IPv4 link-local bind endpoint.
    pub bind: SocketAddr,
    /// Single registered service.
    pub service: ServiceConfig,
    /// Maximum concurrent pending TLS handshakes.
    pub max_pending_handshakes: usize,
    /// Maximum concurrent established sessions.
    pub max_sessions: usize,
    /// Grant handshake reservation deadline in milliseconds.
    pub handshake_limit_ms: u64,
    /// Grant heartbeat interval in milliseconds.
    pub heartbeat_ms: u64,
    /// Grant lease timeout in milliseconds.
    pub lease_timeout_ms: u64,
    /// Busy retry delay in milliseconds.
    pub busy_retry_ms: u64,
}

impl ListenerConfig {
    /// Create a listener configuration with protocol defaults.
    pub fn new(identity_dir: impl Into<PathBuf>, bind: SocketAddr, service: ServiceConfig) -> Self {
        Self {
            identity_dir: identity_dir.into(),
            bind,
            service,
            max_pending_handshakes: DEFAULT_MAX_PENDING_HANDSHAKES,
            max_sessions: DEFAULT_MAX_SESSIONS,
            handshake_limit_ms: DEFAULT_HANDSHAKE_LIMIT_MS,
            heartbeat_ms: DEFAULT_HEARTBEAT_MS,
            lease_timeout_ms: DEFAULT_LEASE_TIMEOUT_MS,
            busy_retry_ms: DEFAULT_BUSY_RETRY_MS,
        }
    }

    fn validate(&self) -> LocalResult<()> {
        validate_bind_endpoint(self.bind)?;
        if self.max_pending_handshakes == 0 {
            return Err(LocalError::EndpointRejected(
                "max_pending_handshakes must be positive",
            ));
        }
        if self.max_pending_handshakes > MAX_LISTENER_PENDING_HANDSHAKES
            || self.max_pending_handshakes > Semaphore::MAX_PERMITS
        {
            return Err(LocalError::EndpointRejected(
                "max_pending_handshakes exceeds supported maximum",
            ));
        }
        if self.max_sessions == 0 {
            return Err(LocalError::EndpointRejected(
                "max_sessions must be positive",
            ));
        }
        if self.max_sessions > MAX_LISTENER_SESSIONS || self.max_sessions > Semaphore::MAX_PERMITS {
            return Err(LocalError::EndpointRejected(
                "max_sessions exceeds supported maximum",
            ));
        }
        if self.handshake_limit_ms == 0 || self.handshake_limit_ms > MAX_HANDSHAKE_LIMIT_MS {
            return Err(LocalError::EndpointRejected("invalid handshake limit"));
        }
        if self.heartbeat_ms == 0 || self.heartbeat_ms > MAX_HEARTBEAT_MS {
            return Err(LocalError::EndpointRejected("invalid heartbeat interval"));
        }
        if self.lease_timeout_ms == 0
            || self.lease_timeout_ms > MAX_LEASE_TIMEOUT_MS
            || !mxcat_protocol::lease_timeout_covers_heartbeats(
                self.heartbeat_ms,
                self.lease_timeout_ms,
            )
        {
            return Err(LocalError::EndpointRejected("invalid lease timeout"));
        }
        if self.busy_retry_ms == 0 || self.busy_retry_ms > MAX_RETRY_AFTER_MS {
            return Err(LocalError::EndpointRejected("invalid busy retry delay"));
        }
        if self.service.max_clients == 0 {
            return Err(LocalError::EndpointRejected("invalid service capacity"));
        }
        Ok(())
    }
}

struct SessionEntry {
    fingerprint: Fingerprint,
    attempt: AttemptId,
    cancel: watch::Sender<bool>,
}

struct SessionRegistry {
    sessions: StdMutex<HashMap<SessionId, SessionEntry>>,
    capacity: usize,
}

impl SessionRegistry {
    fn new(capacity: usize) -> Self {
        Self {
            sessions: StdMutex::new(HashMap::new()),
            capacity: capacity.max(1),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<SessionId, SessionEntry>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn count(&self) -> usize {
        self.lock().len()
    }

    fn contains_attempt(&self, attempt: &AttemptId) -> bool {
        self.lock().values().any(|entry| entry.attempt == *attempt)
    }

    fn try_reserve(
        &self,
        fingerprint: Fingerprint,
        attempt: AttemptId,
    ) -> LocalResult<(SessionId, watch::Receiver<bool>)> {
        let mut sessions = self.lock();
        if sessions.values().any(|entry| entry.attempt == attempt) {
            return Err(LocalError::UnexpectedEnvelope("duplicate attempt id"));
        }
        if sessions.len() >= self.capacity {
            return Err(LocalError::Busy { retry_after_ms: 0 });
        }
        let mut session_id = fresh_session_id()?;
        while sessions.contains_key(&session_id) {
            session_id = fresh_session_id()?;
        }
        let (cancel_tx, cancel_rx) = watch::channel(false);
        sessions.insert(
            session_id.clone(),
            SessionEntry {
                fingerprint,
                attempt,
                cancel: cancel_tx,
            },
        );
        Ok((session_id, cancel_rx))
    }

    fn remove_if(&self, session_id: &SessionId, attempt: &AttemptId) {
        let mut sessions = self.lock();
        if sessions
            .get(session_id)
            .is_some_and(|entry| entry.attempt == *attempt)
        {
            sessions.remove(session_id);
        }
    }

    fn cancel_fingerprint(&self, fingerprint: Fingerprint) {
        let mut sessions = self.lock();
        sessions.retain(|_, entry| {
            if entry.fingerprint == fingerprint {
                let _ = entry.cancel.send(true);
                false
            } else {
                true
            }
        });
    }
}

struct SessionCleanup {
    registry: Arc<SessionRegistry>,
    session_id: SessionId,
    attempt: AttemptId,
}

impl Drop for SessionCleanup {
    fn drop(&mut self) {
        self.registry.remove_if(&self.session_id, &self.attempt);
    }
}

struct ReservationCleanup {
    registry: Arc<SessionRegistry>,
    session_id: SessionId,
    attempt: AttemptId,
    armed: bool,
}

impl ReservationCleanup {
    fn new(registry: Arc<SessionRegistry>, session_id: SessionId, attempt: AttemptId) -> Self {
        Self {
            registry,
            session_id,
            attempt,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ReservationCleanup {
    fn drop(&mut self) {
        if self.armed {
            self.registry.remove_if(&self.session_id, &self.attempt);
        }
    }
}

struct ConnectionTasks {
    shutdown_started: bool,
    tasks: Vec<JoinHandle<()>>,
}

#[cfg(test)]
#[derive(Clone)]
struct AcceptPause {
    reached: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

#[cfg(test)]
struct AcceptLoopExitGuard(Arc<SharedState>);

#[cfg(test)]
impl Drop for AcceptLoopExitGuard {
    fn drop(&mut self) {
        self.0.mark_accept_loop_exited();
    }
}

struct SharedState {
    instance: InstanceId,
    service: ServiceConfig,
    acceptor: tokio_rustls::TlsAcceptor,
    connector_names: Vec<String>,
    semaphore: Arc<Semaphore>,
    connections: Arc<Semaphore>,
    registry: Arc<SessionRegistry>,
    reservation_lock: StdMutex<()>,
    revoked: StdMutex<HashSet<Fingerprint>>,
    revocation_tx: broadcast::Sender<Fingerprint>,
    connection_tasks: StdMutex<ConnectionTasks>,
    pending_rejections: AtomicU64,
    pending_handshakes: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
    session_tx: mpsc::Sender<Session>,
    timers: TimerConfig,
    #[cfg(test)]
    accept_pause: StdMutex<Option<AcceptPause>>,
    #[cfg(test)]
    accept_loop_exited: std::sync::atomic::AtomicBool,
}

#[derive(Clone, Copy)]
struct TimerConfig {
    handshake_limit_ms: u64,
    heartbeat_ms: u64,
    lease_timeout_ms: u64,
    busy_retry_ms: u64,
}

impl SharedState {
    fn is_revoked(&self, fingerprint: Fingerprint) -> bool {
        self.revoked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&fingerprint)
    }

    fn revoke_fingerprint(&self, fingerprint: Fingerprint) {
        let _guard = self
            .reservation_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.revoked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(fingerprint);
        let _ = self.revocation_tx.send(fingerprint);
        self.registry.cancel_fingerprint(fingerprint);
    }

    fn lock_connection_tasks(&self) -> std::sync::MutexGuard<'_, ConnectionTasks> {
        self.connection_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn is_shutting_down(&self) -> bool {
        self.lock_connection_tasks().shutdown_started
    }

    fn begin_shutdown(&self) {
        // Serialize the shutdown transition with session reservation and
        // connection task registration so nothing can be added after teardown.
        let _reservation = self
            .reservation_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut tasks = self.lock_connection_tasks();
        tasks.shutdown_started = true;
        let _ = self.shutdown_tx.send(true);
    }

    fn take_connection_tasks(&self) -> Vec<JoinHandle<()>> {
        let mut tasks = self.lock_connection_tasks();
        std::mem::take(&mut tasks.tasks)
    }

    #[cfg(test)]
    fn set_accept_pause(&self, pause: Option<AcceptPause>) {
        *self.accept_pause.lock().unwrap_or_else(|e| e.into_inner()) = pause;
    }

    #[cfg(test)]
    async fn pause_after_accept(&self) {
        let pause = self
            .accept_pause
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.release.notified().await;
        }
    }

    #[cfg(test)]
    fn mark_accept_loop_exited(&self) {
        self.accept_loop_exited.store(true, Ordering::Release);
    }

    #[cfg(test)]
    fn accept_loop_exited(&self) -> bool {
        self.accept_loop_exited.load(Ordering::Acquire)
    }

    fn abort_connection_tasks(&self) {
        for task in self.take_connection_tasks() {
            task.abort();
        }
    }

    async fn shutdown_connection_tasks(&self) {
        let tasks = self.take_connection_tasks();
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }

    fn available(&self) -> bool {
        self.registry.count() < self.registry.capacity
    }
}

/// Listener status snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerStatus {
    /// Actual bound local address.
    pub local_addr: SocketAddr,
    /// Fresh listener generation identifier.
    pub instance_id: InstanceId,
    /// Registered service name.
    pub service: ServiceName,
    /// Active established sessions.
    pub active_sessions: usize,
    /// Rejected connections due to the pending handshake or pre-session connection cap.
    pub pending_handshake_rejections: u64,
    /// Connections currently performing a TLS handshake.
    pub pending_handshakes: u64,
    /// Number of revoked fingerprints.
    pub revoked_fingerprints: usize,
}

/// Bound direct signaling listener.
pub struct DirectListener {
    local_addr: SocketAddr,
    shared: Arc<SharedState>,
    session_rx: mpsc::Receiver<Session>,
    accept_task: Option<JoinHandle<()>>,
    shutdown_rx: watch::Receiver<bool>,
}

impl std::fmt::Debug for DirectListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectListener")
            .field("local_addr", &self.local_addr)
            .field("instance", &self.shared.instance)
            .field("service", &self.shared.service.name)
            .finish_non_exhaustive()
    }
}

impl DirectListener {
    /// Load the identity, bind the signaling socket and start accepting.
    pub async fn bind(config: ListenerConfig) -> LocalResult<Self> {
        config.validate()?;
        let identity = Identity::load(&config.identity_dir)?;
        let acceptor = build_server_tls(&identity)?;
        let connector_names = identity.peer_names().to_vec();
        if connector_names.is_empty() {
            return Err(LocalError::Identity(IdentityError::NoPeerNames));
        }
        let listener = TcpListener::bind(config.bind)
            .await
            .map_err(|err| LocalError::Connect(err.kind()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| LocalError::Connect(err.kind()))?;
        let instance = fresh_instance_id()?;
        let capacity = config.service.capacity().min(config.max_sessions).max(1);
        let registry = Arc::new(SessionRegistry::new(capacity));
        let semaphore = Arc::new(Semaphore::new(config.max_pending_handshakes));
        let connections = Arc::new(Semaphore::new(config.max_sessions.max(1)));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (session_tx, session_rx) = mpsc::channel(config.max_sessions.max(1));
        let timers = TimerConfig {
            handshake_limit_ms: config.handshake_limit_ms,
            heartbeat_ms: config.heartbeat_ms,
            lease_timeout_ms: config.lease_timeout_ms,
            busy_retry_ms: config.busy_retry_ms,
        };
        let (revocation_tx, _) = broadcast::channel(64);
        let shared = Arc::new(SharedState {
            instance: instance.clone(),
            service: config.service.clone(),
            acceptor,
            connector_names,
            semaphore,
            connections,
            registry,
            reservation_lock: StdMutex::new(()),
            revoked: StdMutex::new(HashSet::new()),
            revocation_tx,
            connection_tasks: StdMutex::new(ConnectionTasks {
                shutdown_started: false,
                tasks: Vec::new(),
            }),
            pending_rejections: AtomicU64::new(0),
            pending_handshakes: AtomicU64::new(0),
            shutdown_tx,
            session_tx,
            timers,
            #[cfg(test)]
            accept_pause: StdMutex::new(None),
            #[cfg(test)]
            accept_loop_exited: std::sync::atomic::AtomicBool::new(false),
        });
        let loop_shared = shared.clone();
        let loop_shutdown = shutdown_rx.clone();
        let accept_task = tokio::spawn(async move {
            accept_loop(listener, loop_shared, loop_shutdown).await;
        });
        Ok(Self {
            local_addr,
            shared,
            session_rx,
            accept_task: Some(accept_task),
            shutdown_rx,
        })
    }

    /// Actual bound local address (useful when binding port zero).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Fresh listener generation identifier.
    pub fn instance_id(&self) -> &InstanceId {
        &self.shared.instance
    }

    /// Registered service name.
    pub fn service(&self) -> &ServiceName {
        &self.shared.service.name
    }

    /// Current status snapshot.
    pub fn status(&self) -> ListenerStatus {
        ListenerStatus {
            local_addr: self.local_addr,
            instance_id: self.shared.instance.clone(),
            service: self.shared.service.name.clone(),
            active_sessions: self.shared.registry.count(),
            pending_handshake_rejections: self.shared.pending_rejections.load(Ordering::Relaxed),
            pending_handshakes: self.shared.pending_handshakes.load(Ordering::Relaxed),
            revoked_fingerprints: self
                .shared
                .revoked
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len(),
        }
    }

    /// Revoke a verified certificate fingerprint, rejecting future handshakes
    /// and cancelling active sessions bound to it.
    pub fn revoke(&self, fingerprint: Fingerprint) {
        self.shared.revoke_fingerprint(fingerprint);
    }

    /// Wait for the next admitted session.
    pub async fn accept_session(&mut self) -> LocalResult<Session> {
        loop {
            if *self.shutdown_rx.borrow() {
                return Err(LocalError::Shutdown);
            }
            let session = tokio::select! {
                biased;
                _ = wait_true(&mut self.shutdown_rx) => return Err(LocalError::Shutdown),
                maybe = self.session_rx.recv() => match maybe {
                    Some(session) => session,
                    None => return Err(LocalError::Shutdown),
                },
            };
            if session.pending_cancel() {
                drop(session);
                continue;
            }
            return Ok(session);
        }
    }

    /// Stop accepting, cancel active sessions and release the bind address.
    pub async fn shutdown(mut self) {
        self.shared.begin_shutdown();
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
        self.shared.shutdown_connection_tasks().await;
    }
}

impl Drop for DirectListener {
    fn drop(&mut self) {
        self.shared.begin_shutdown();
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
        self.shared.abort_connection_tasks();
    }
}

const ACCEPT_ERROR_BACKOFF_INITIAL: Duration = Duration::from_millis(10);
const ACCEPT_ERROR_BACKOFF_MAX: Duration = Duration::from_millis(250);

struct AcceptErrorBackoff {
    next: Duration,
}

impl AcceptErrorBackoff {
    fn new() -> Self {
        Self {
            next: ACCEPT_ERROR_BACKOFF_INITIAL,
        }
    }

    fn reset(&mut self) {
        self.next = ACCEPT_ERROR_BACKOFF_INITIAL;
    }

    fn next_delay(&mut self) -> Duration {
        let delay = self.next;
        self.next = (delay * 2).min(ACCEPT_ERROR_BACKOFF_MAX);
        delay
    }
}

/// Wait out a persistent accept failure unless shutdown arrives first.
/// Returns `true` when the listener should stop.
async fn wait_accept_error_backoff(
    shutdown_rx: &mut watch::Receiver<bool>,
    backoff: &mut AcceptErrorBackoff,
) -> bool {
    let delay = backoff.next_delay();
    tokio::select! {
        biased;
        _ = wait_true(shutdown_rx) => true,
        _ = tokio::time::sleep(delay) => false,
    }
}

async fn accept_loop(
    listener: TcpListener,
    shared: Arc<SharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    #[cfg(test)]
    let _accept_loop_exit_guard = AcceptLoopExitGuard(shared.clone());
    let mut error_backoff = AcceptErrorBackoff::new();
    loop {
        let accepted = tokio::select! {
            biased;
            _ = wait_true(&mut shutdown_rx) => break,
            accepted = listener.accept() => accepted,
        };
        let (tcp, _peer_addr) = match accepted {
            Ok(accepted) => {
                error_backoff.reset();
                accepted
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if wait_accept_error_backoff(&mut shutdown_rx, &mut error_backoff).await {
                    break;
                }
                continue;
            }
        };
        #[cfg(test)]
        shared.pause_after_accept().await;
        let Ok(connection_permit) = shared.connections.clone().try_acquire_owned() else {
            shared.pending_rejections.fetch_add(1, Ordering::Relaxed);
            drop(tcp);
            continue;
        };
        let Ok(permit) = shared.semaphore.clone().try_acquire_owned() else {
            shared.pending_rejections.fetch_add(1, Ordering::Relaxed);
            drop(connection_permit);
            drop(tcp);
            continue;
        };
        let mut tasks = shared.lock_connection_tasks();
        if tasks.shutdown_started {
            // Shutdown raced with accept: drop the socket and permits without
            // creating an untracked handshake task.
            break;
        }
        let handle = spawn_connection(&shared, tcp, connection_permit, permit);
        tasks.tasks.retain(|task| !task.is_finished());
        tasks.tasks.push(handle);
    }
}

fn spawn_connection(
    shared: &Arc<SharedState>,
    tcp: TcpStream,
    connection_permit: OwnedSemaphorePermit,
    permit: OwnedSemaphorePermit,
) -> JoinHandle<()> {
    // Reserve the pending-handshake slot in an RAII guard before spawning so a
    // task aborted before its first poll still releases the counter when its
    // future is dropped.
    let handshake_guard = HandshakeGuard::new(shared.clone(), permit);
    let task_shared = shared.clone();
    tokio::spawn(async move {
        handle_connection(tcp, connection_permit, handshake_guard, task_shared).await;
    })
}

struct HandshakeGuard {
    shared: Arc<SharedState>,
    permit: Option<OwnedSemaphorePermit>,
}

impl HandshakeGuard {
    fn new(shared: Arc<SharedState>, permit: OwnedSemaphorePermit) -> Self {
        shared.pending_handshakes.fetch_add(1, Ordering::Relaxed);
        Self {
            shared,
            permit: Some(permit),
        }
    }
}

impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        self.permit.take();
        self.shared
            .pending_handshakes
            .fetch_sub(1, Ordering::Relaxed);
    }
}

const CHANNEL_CLOSE_TIMEOUT: Duration = Duration::from_millis(250);

enum ReserveOutcome {
    Reserved(SessionId, watch::Receiver<bool>),
    Revoked,
    Shutdown,
    Duplicate,
    Busy,
    Failed,
}

async fn close_channel(channel: &mut SignalChannel) {
    let _ = tokio::time::timeout(CHANNEL_CLOSE_TIMEOUT, channel.shutdown()).await;
}

async fn close_pre_grant(channel: &mut SignalChannel) {
    close_channel(channel).await;
}

async fn wait_revoked(
    shared: &SharedState,
    revocation_rx: &mut broadcast::Receiver<Fingerprint>,
    fingerprint: Fingerprint,
) {
    loop {
        if shared.is_revoked(fingerprint) {
            return;
        }
        match revocation_rx.recv().await {
            Ok(revoked) if revoked == fingerprint => return,
            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => {
                std::future::pending::<()>().await;
            }
        }
    }
}

struct PreGrantContext<'a> {
    shared: &'a SharedState,
    shutdown_rx: &'a mut watch::Receiver<bool>,
    revocation_rx: &'a mut broadcast::Receiver<Fingerprint>,
    fingerprint: Fingerprint,
    deadline: Instant,
}

impl PreGrantContext<'_> {
    async fn recv(&mut self, channel: &mut SignalChannel) -> LocalResult<Envelope> {
        let Self {
            shared,
            shutdown_rx,
            revocation_rx,
            fingerprint,
            deadline,
        } = self;
        tokio::select! {
            biased;
            _ = wait_true(shutdown_rx) => Err(LocalError::Shutdown),
            _ = wait_revoked(shared, revocation_rx, *fingerprint) => Err(LocalError::Revoked),
            result = tokio::time::timeout_at(*deadline, channel.recv()) => match result {
                Ok(result) => result,
                Err(_) => Err(LocalError::Timeout("grant handshake")),
            },
        }
    }

    async fn send(&mut self, channel: &mut SignalChannel, envelope: &Envelope) -> LocalResult<()> {
        let Self {
            shared,
            shutdown_rx,
            revocation_rx,
            fingerprint,
            deadline,
        } = self;
        tokio::select! {
            biased;
            _ = wait_true(shutdown_rx) => Err(LocalError::Shutdown),
            _ = wait_revoked(shared, revocation_rx, *fingerprint) => Err(LocalError::Revoked),
            result = tokio::time::timeout_at(*deadline, channel.send(envelope)) => match result {
                Ok(result) => result,
                Err(_) => Err(LocalError::Timeout("grant handshake")),
            },
        }
    }

    async fn send_refusal(
        &mut self,
        channel: &mut SignalChannel,
        request: &Envelope,
        reason: RefusalReason,
        retry_after_ms: Option<u64>,
    ) -> LocalResult<()> {
        let kind = if reason == RefusalReason::Busy {
            EnvelopeKind::Busy
        } else {
            EnvelopeKind::Reject
        };
        let mut envelope = Envelope::new(kind, request.service.clone())?;
        envelope.request_id = Some(RequestId::from(request.id.clone()));
        envelope.instance = Some(self.shared.instance.clone());
        envelope.reason = Some(reason);
        if let Some(retry) = retry_after_ms {
            envelope.retry_after_ms = Some(DurationMs::from_millis(retry));
        }
        self.send(channel, &envelope).await
    }
}

async fn handle_connection(
    tcp: TcpStream,
    connection_permit: OwnedSemaphorePermit,
    handshake_guard: HandshakeGuard,
    shared: Arc<SharedState>,
) {
    let _connection_permit = connection_permit;
    let mut shutdown_rx = shared.shutdown_tx.subscribe();
    if *shutdown_rx.borrow() {
        return;
    }
    let acceptor = shared.acceptor.clone();
    let names = shared.connector_names.clone();
    let accepted = tokio::select! {
        biased;
        _ = wait_true(&mut shutdown_rx) => Err(LocalError::Shutdown),
        result = accept_tls(&acceptor, tcp, &names) => result,
    };
    drop(handshake_guard);
    let Ok((stream, peer)) = accepted else {
        return;
    };
    let mut revocation_rx = shared.revocation_tx.subscribe();
    if shared.is_revoked(peer.fingerprint) {
        return;
    }
    let Ok(mut channel) = SignalChannel::new(stream, peer.clone()) else {
        return;
    };
    if *shutdown_rx.borrow() {
        close_pre_grant(&mut channel).await;
        return;
    }
    let grant_deadline = Instant::now() + Duration::from_millis(shared.timers.handshake_limit_ms);
    let mut pre_grant = PreGrantContext {
        shared: shared.as_ref(),
        shutdown_rx: &mut shutdown_rx,
        revocation_rx: &mut revocation_rx,
        fingerprint: peer.fingerprint,
        deadline: grant_deadline,
    };
    let mut seen_ids: HashSet<MessageId> = HashSet::new();
    loop {
        let envelope = match pre_grant.recv(&mut channel).await {
            Ok(envelope) => envelope,
            Err(_) => {
                close_pre_grant(&mut channel).await;
                return;
            }
        };
        if shared.is_revoked(peer.fingerprint) {
            close_pre_grant(&mut channel).await;
            return;
        }
        if envelope.validate_for_role(EnvelopeRole::Connector).is_err() {
            close_pre_grant(&mut channel).await;
            return;
        }
        if !seen_ids.insert(envelope.id.clone()) || seen_ids.len() > MAX_REMEMBERED_IDS {
            close_pre_grant(&mut channel).await;
            return;
        }
        if envelope.service != shared.service.name {
            let _ = pre_grant
                .send_refusal(&mut channel, &envelope, RefusalReason::NoSuchService, None)
                .await;
            close_pre_grant(&mut channel).await;
            return;
        }
        match envelope.kind {
            EnvelopeKind::Discover => {
                let availability = if shared.available() {
                    Availability::Available
                } else {
                    Availability::Busy
                };
                let mut offer =
                    match Envelope::new(EnvelopeKind::Offer, shared.service.name.clone()) {
                        Ok(offer) => offer,
                        Err(_) => {
                            close_pre_grant(&mut channel).await;
                            return;
                        }
                    };
                offer.request_id = Some(RequestId::from(envelope.id.clone()));
                offer.instance = Some(shared.instance.clone());
                offer.port = Some(shared.service.port);
                offer.mode = Some(shared.service.mode);
                offer.availability = Some(availability);
                if pre_grant.send(&mut channel, &offer).await.is_err() {
                    close_pre_grant(&mut channel).await;
                    return;
                }
            }
            EnvelopeKind::Reserve => {
                if envelope.instance.as_ref() != Some(&shared.instance) {
                    let _ = pre_grant
                        .send_refusal(&mut channel, &envelope, RefusalReason::StaleInstance, None)
                        .await;
                    close_pre_grant(&mut channel).await;
                    return;
                }
                let Some(attempt) = envelope.attempt.clone() else {
                    close_pre_grant(&mut channel).await;
                    return;
                };
                let reservation = {
                    let _guard = shared
                        .reservation_lock
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if shared.is_shutting_down() {
                        ReserveOutcome::Shutdown
                    } else if shared.is_revoked(peer.fingerprint) {
                        ReserveOutcome::Revoked
                    } else if shared.registry.contains_attempt(&attempt) {
                        ReserveOutcome::Duplicate
                    } else {
                        match shared
                            .registry
                            .try_reserve(peer.fingerprint, attempt.clone())
                        {
                            Ok((session_id, cancel_rx)) => {
                                ReserveOutcome::Reserved(session_id, cancel_rx)
                            }
                            Err(LocalError::Busy { .. }) => ReserveOutcome::Busy,
                            Err(_) => ReserveOutcome::Failed,
                        }
                    }
                };
                let (session_id, cancel_rx) = match reservation {
                    ReserveOutcome::Reserved(session_id, cancel_rx) => (session_id, cancel_rx),
                    ReserveOutcome::Revoked | ReserveOutcome::Shutdown => {
                        close_pre_grant(&mut channel).await;
                        return;
                    }
                    ReserveOutcome::Duplicate => {
                        let _ = pre_grant
                            .send_refusal(&mut channel, &envelope, RefusalReason::Protocol, None)
                            .await;
                        close_pre_grant(&mut channel).await;
                        return;
                    }
                    ReserveOutcome::Busy => {
                        if pre_grant
                            .send_refusal(
                                &mut channel,
                                &envelope,
                                RefusalReason::Busy,
                                Some(shared.timers.busy_retry_ms),
                            )
                            .await
                            .is_err()
                        {
                            close_pre_grant(&mut channel).await;
                            return;
                        }
                        continue;
                    }
                    ReserveOutcome::Failed => {
                        close_pre_grant(&mut channel).await;
                        return;
                    }
                };
                let mut reservation_cleanup = ReservationCleanup::new(
                    shared.registry.clone(),
                    session_id.clone(),
                    attempt.clone(),
                );
                if *cancel_rx.borrow()
                    || shared.is_revoked(peer.fingerprint)
                    || shared.is_shutting_down()
                {
                    shared.registry.remove_if(&session_id, &attempt);
                    close_pre_grant(&mut channel).await;
                    return;
                }
                let mut grant =
                    match Envelope::new(EnvelopeKind::Grant, shared.service.name.clone()) {
                        Ok(grant) => grant,
                        Err(_) => {
                            shared.registry.remove_if(&session_id, &attempt);
                            close_pre_grant(&mut channel).await;
                            return;
                        }
                    };
                grant.request_id = Some(RequestId::from(envelope.id.clone()));
                grant.instance = Some(shared.instance.clone());
                grant.attempt = Some(attempt.clone());
                grant.session = Some(session_id.clone());
                grant.auth_method = Some(LocalAuthMethod::CertificateV1);
                grant.handshake_limit_ms =
                    Some(DurationMs::from_millis(shared.timers.handshake_limit_ms));
                grant.heartbeat_ms = Some(DurationMs::from_millis(shared.timers.heartbeat_ms));
                grant.lease_timeout_ms =
                    Some(DurationMs::from_millis(shared.timers.lease_timeout_ms));
                if pre_grant.send(&mut channel, &grant).await.is_err() {
                    shared.registry.remove_if(&session_id, &attempt);
                    close_pre_grant(&mut channel).await;
                    return;
                }
                let mut channel_opt = Some(channel);
                let delivered = {
                    let _guard = shared
                        .reservation_lock
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if *cancel_rx.borrow()
                        || shared.is_revoked(peer.fingerprint)
                        || shared.is_shutting_down()
                    {
                        false
                    } else if let Some(channel) = channel_opt.take() {
                        let session = Session::new_listener(
                            channel,
                            peer.clone(),
                            shared.clone(),
                            session_id.clone(),
                            attempt.clone(),
                            cancel_rx,
                        );
                        if shared.session_tx.try_send(session).is_err() {
                            shared.registry.remove_if(&session_id, &attempt);
                        }
                        true
                    } else {
                        false
                    }
                };
                if !delivered {
                    shared.registry.remove_if(&session_id, &attempt);
                    if let Some(mut channel) = channel_opt {
                        close_pre_grant(&mut channel).await;
                    }
                } else {
                    reservation_cleanup.disarm();
                }
                return;
            }
            _ => {
                close_pre_grant(&mut channel).await;
                return;
            }
        }
    }
}

async fn wait_true(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

struct SessionIds {
    instance: InstanceId,
    session: SessionId,
    attempt: AttemptId,
}

/// Bound client-side or listener-side established signaling session.
pub struct Session {
    channel: SignalChannel,
    peer: VerifiedPeer,
    service: ServiceName,
    port: Option<Port>,
    mode: Option<ServiceMode>,
    instance: InstanceId,
    session: SessionId,
    attempt: AttemptId,
    local_role: EnvelopeRole,
    ice_in: IceTracker,
    ice_out: IceTracker,
    seen_in: HashSet<MessageId>,
    closed: bool,
    /// Outbound envelope queued to the stream whose send future was cancelled
    /// after the first accepted byte but before completing.
    retry_committed_id: Option<MessageId>,
    cancel_rx: Option<watch::Receiver<bool>>,
    shutdown_rx: Option<watch::Receiver<bool>>,
    cleanup: Option<SessionCleanup>,
    timing: GrantTiming,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("peer", &self.peer)
            .field("service", &self.service)
            .field("instance", &self.instance)
            .field("session", &self.session)
            .field("attempt", &self.attempt)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl Session {
    fn new_listener(
        channel: SignalChannel,
        peer: VerifiedPeer,
        shared: Arc<SharedState>,
        session_id: SessionId,
        attempt: AttemptId,
        cancel_rx: watch::Receiver<bool>,
    ) -> Self {
        let timing = GrantTiming {
            handshake_limit_ms: shared.timers.handshake_limit_ms,
            heartbeat_ms: shared.timers.heartbeat_ms,
            lease_timeout_ms: shared.timers.lease_timeout_ms,
        };
        let shutdown_rx = shared.shutdown_tx.subscribe();
        let cleanup = SessionCleanup {
            registry: shared.registry.clone(),
            session_id: session_id.clone(),
            attempt: attempt.clone(),
        };
        Self {
            channel,
            peer,
            service: shared.service.name.clone(),
            port: Some(shared.service.port),
            mode: Some(shared.service.mode),
            instance: shared.instance.clone(),
            session: session_id.clone(),
            attempt: attempt.clone(),
            local_role: EnvelopeRole::Listener,
            ice_in: IceTracker::new(session_id.clone(), attempt.clone()),
            ice_out: IceTracker::new(session_id, attempt),
            seen_in: HashSet::new(),
            closed: false,
            retry_committed_id: None,
            cancel_rx: Some(cancel_rx),
            shutdown_rx: Some(shutdown_rx),
            cleanup: Some(cleanup),
            timing,
        }
    }

    fn new_connector(
        channel: SignalChannel,
        peer: VerifiedPeer,
        service: ServiceName,
        port: Port,
        mode: ServiceMode,
        ids: SessionIds,
        timing: GrantTiming,
    ) -> Self {
        Self {
            channel,
            peer,
            service,
            port: Some(port),
            mode: Some(mode),
            ice_in: IceTracker::new(ids.session.clone(), ids.attempt.clone()),
            ice_out: IceTracker::new(ids.session.clone(), ids.attempt.clone()),
            instance: ids.instance,
            session: ids.session,
            attempt: ids.attempt,
            local_role: EnvelopeRole::Connector,
            seen_in: HashSet::new(),
            closed: false,
            retry_committed_id: None,
            cancel_rx: None,
            shutdown_rx: None,
            cleanup: None,
            timing,
        }
    }

    /// Verified peer certificate principal.
    pub fn peer(&self) -> &VerifiedPeer {
        &self.peer
    }

    /// Verified peer public-key fingerprint.
    pub fn peer_fingerprint(&self) -> Fingerprint {
        self.peer.fingerprint
    }

    /// Per-connection TLS exporter channel binding bytes.
    pub fn channel_binding(&self) -> &[u8; 32] {
        self.channel.channel_binding()
    }

    /// Exact service name.
    pub fn service(&self) -> &ServiceName {
        &self.service
    }

    /// Offered service port, if known.
    pub fn port(&self) -> Option<Port> {
        self.port
    }

    /// Service sharing mode, if known.
    pub fn mode(&self) -> Option<ServiceMode> {
        self.mode
    }

    /// Listener generation identifier.
    pub fn instance_id(&self) -> &InstanceId {
        &self.instance
    }

    /// Granted session identifier.
    pub fn session_id(&self) -> &SessionId {
        &self.session
    }

    /// Attempt identifier.
    pub fn attempt_id(&self) -> &AttemptId {
        &self.attempt
    }

    /// Timing values granted by the listener for this session.
    pub fn timing(&self) -> GrantTiming {
        self.timing
    }

    /// Whether the session is closed locally.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    fn pending_cancel(&self) -> bool {
        self.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow())
    }

    fn pending_shutdown(&self) -> bool {
        self.shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow())
    }

    fn cleanup(&mut self) {
        if let Some(cleanup) = self.cleanup.take() {
            drop(cleanup);
        }
    }

    fn fail_and_close(&mut self) {
        self.cleanup();
        self.closed = true;
    }

    fn validate_bound_incoming(&self, envelope: &Envelope) -> LocalResult<()> {
        let required_role = match self.local_role {
            EnvelopeRole::Connector => EnvelopeRole::Listener,
            EnvelopeRole::Listener => EnvelopeRole::Connector,
        };
        validate_bound_envelope(
            envelope,
            required_role,
            &self.service,
            &self.session,
            &self.attempt,
        )
    }

    fn validate_bound_outgoing(&self, envelope: &Envelope) -> LocalResult<()> {
        validate_bound_envelope(
            envelope,
            self.local_role,
            &self.service,
            &self.session,
            &self.attempt,
        )
    }

    /// Send one session-bound envelope. Signaling stays open after grant.
    pub async fn send(&mut self, envelope: &Envelope) -> LocalResult<()> {
        if self.retry_committed_id.as_ref() == Some(&envelope.id) {
            if self.pending_cancel() {
                self.retry_committed_id = None;
                self.fail_and_close();
                close_channel(&mut self.channel).await;
                return Err(LocalError::Revoked);
            }
            if self.pending_shutdown() {
                self.retry_committed_id = None;
                self.fail_and_close();
                close_channel(&mut self.channel).await;
                return Err(LocalError::Shutdown);
            }
            if self.closed && !matches!(envelope.kind, EnvelopeKind::Close | EnvelopeKind::Cancel) {
                self.retry_committed_id = None;
                self.fail_and_close();
                close_channel(&mut self.channel).await;
                return Err(LocalError::ConnectionClosed);
            }
            return self.finish_committed_retry().await;
        }
        if self.closed {
            return Err(LocalError::ConnectionClosed);
        }
        if self.pending_cancel() {
            self.fail_and_close();
            close_channel(&mut self.channel).await;
            return Err(LocalError::Revoked);
        }
        if self.pending_shutdown() {
            self.fail_and_close();
            close_channel(&mut self.channel).await;
            return Err(LocalError::Shutdown);
        }
        self.validate_bound_outgoing(envelope)?;
        let next_ice_out = if matches!(envelope.kind, EnvelopeKind::Ice | EnvelopeKind::IceDone) {
            let mut next = self.ice_out.clone();
            if let Err(err) = next.accept(envelope) {
                return Err(LocalError::Protocol(err));
            }
            Some(next)
        } else {
            None
        };
        let envelope_id = envelope.id.clone();
        let closes_session = matches!(envelope.kind, EnvelopeKind::Close | EnvelopeKind::Cancel);
        enum SendWake {
            Cancel,
            Shutdown,
            Result(LocalResult<()>),
        }
        let wake = {
            let channel = &mut self.channel;
            let cancel_rx = &mut self.cancel_rx;
            let shutdown_rx = &mut self.shutdown_rx;
            let ice_out = &mut self.ice_out;
            let closed = &mut self.closed;
            let cleanup = &mut self.cleanup;
            let retry_committed_id = &mut self.retry_committed_id;
            let send_fut = channel.send_committed(envelope, move || {
                if let Some(next) = next_ice_out {
                    *ice_out = next;
                }
                if closes_session {
                    *closed = true;
                    if let Some(cleanup) = cleanup.take() {
                        drop(cleanup);
                    }
                }
                *retry_committed_id = Some(envelope_id);
            });
            tokio::pin!(send_fut);
            match (cancel_rx, shutdown_rx) {
                (Some(cancel), Some(shutdown)) => {
                    tokio::select! {
                        biased;
                        _ = wait_true(cancel) => SendWake::Cancel,
                        _ = wait_true(shutdown) => SendWake::Shutdown,
                        result = &mut send_fut => SendWake::Result(result),
                    }
                }
                (Some(cancel), None) => {
                    tokio::select! {
                        biased;
                        _ = wait_true(cancel) => SendWake::Cancel,
                        result = &mut send_fut => SendWake::Result(result),
                    }
                }
                (None, Some(shutdown)) => {
                    tokio::select! {
                        biased;
                        _ = wait_true(shutdown) => SendWake::Shutdown,
                        result = &mut send_fut => SendWake::Result(result),
                    }
                }
                (None, None) => SendWake::Result(send_fut.await),
            }
        };
        match wake {
            SendWake::Cancel => {
                self.retry_committed_id = None;
                self.fail_and_close();
                close_channel(&mut self.channel).await;
                Err(LocalError::Revoked)
            }
            SendWake::Shutdown => {
                self.retry_committed_id = None;
                self.fail_and_close();
                close_channel(&mut self.channel).await;
                Err(LocalError::Shutdown)
            }
            SendWake::Result(result) => {
                self.retry_committed_id = None;
                if result.is_err() {
                    self.fail_and_close();
                    close_channel(&mut self.channel).await;
                }
                result
            }
        }
    }

    async fn finish_committed_retry(&mut self) -> LocalResult<()> {
        let result = self.channel.flush_pending().await;
        match result {
            Ok(()) => {
                self.retry_committed_id = None;
                Ok(())
            }
            Err(err) => {
                self.retry_committed_id = None;
                self.fail_and_close();
                close_channel(&mut self.channel).await;
                Err(err)
            }
        }
    }

    /// Receive one session-bound envelope.
    ///
    /// Listener sessions also observe revocation and listener shutdown while
    /// waiting. Receiving `close` or `cancel` releases listener capacity.
    pub async fn recv(&mut self) -> LocalResult<Envelope> {
        if self.closed {
            return Err(LocalError::ConnectionClosed);
        }
        enum Wake {
            Cancel,
            Shutdown,
            Envelope(Box<LocalResult<Envelope>>),
        }
        let wake = {
            let channel = &mut self.channel;
            match (&mut self.cancel_rx, &mut self.shutdown_rx) {
                (Some(cancel), Some(shutdown)) => {
                    tokio::select! {
                        biased;
                        _ = wait_true(cancel) => Wake::Cancel,
                        _ = wait_true(shutdown) => Wake::Shutdown,
                        result = channel.recv() => Wake::Envelope(Box::new(result)),
                    }
                }
                (Some(cancel), None) => {
                    tokio::select! {
                        biased;
                        _ = wait_true(cancel) => Wake::Cancel,
                        result = channel.recv() => Wake::Envelope(Box::new(result)),
                    }
                }
                (None, Some(shutdown)) => {
                    tokio::select! {
                        biased;
                        _ = wait_true(shutdown) => Wake::Shutdown,
                        result = channel.recv() => Wake::Envelope(Box::new(result)),
                    }
                }
                (None, None) => Wake::Envelope(Box::new(channel.recv().await)),
            }
        };
        let envelope = match wake {
            Wake::Cancel => {
                self.fail_and_close();
                close_channel(&mut self.channel).await;
                return Err(LocalError::Revoked);
            }
            Wake::Shutdown => {
                self.fail_and_close();
                close_channel(&mut self.channel).await;
                return Err(LocalError::Shutdown);
            }
            Wake::Envelope(result) => match *result {
                Ok(envelope) => envelope,
                Err(err) => {
                    self.fail_and_close();
                    close_channel(&mut self.channel).await;
                    return Err(err);
                }
            },
        };
        if let Err(err) = self.validate_bound_incoming(&envelope) {
            self.fail_and_close();
            close_channel(&mut self.channel).await;
            return Err(err);
        }
        if !self.seen_in.insert(envelope.id.clone()) || self.seen_in.len() > MAX_REMEMBERED_IDS {
            self.fail_and_close();
            close_channel(&mut self.channel).await;
            return Err(LocalError::UnexpectedEnvelope(
                "duplicate or excessive message id",
            ));
        }
        if matches!(envelope.kind, EnvelopeKind::Ice | EnvelopeKind::IceDone)
            && let Err(err) = self.ice_in.accept(&envelope)
        {
            self.fail_and_close();
            close_channel(&mut self.channel).await;
            return Err(LocalError::Protocol(err));
        }
        if matches!(envelope.kind, EnvelopeKind::Close | EnvelopeKind::Cancel) {
            self.closed = true;
            self.cleanup();
        }
        Ok(envelope)
    }

    /// Send a best-effort close envelope, finish TLS and release resources.
    ///
    /// The close envelope send is bounded; the TLS write budget is not allowed
    /// to retain the session, registry capacity or cleanup entry indefinitely.
    pub async fn close(mut self) -> LocalResult<()> {
        if !self.closed {
            let send_result = match Envelope::new(EnvelopeKind::Close, self.service.clone()) {
                Ok(mut envelope) => {
                    envelope.session = Some(self.session.clone());
                    match tokio::time::timeout(CHANNEL_CLOSE_TIMEOUT, self.channel.send(&envelope))
                        .await
                    {
                        Ok(result) => result,
                        Err(_) => Err(LocalError::Timeout("close")),
                    }
                }
                Err(error) => Err(error),
            };
            close_channel(&mut self.channel).await;
            self.fail_and_close();
            return send_result;
        }
        close_channel(&mut self.channel).await;
        self.fail_and_close();
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn validate_bound_envelope(
    envelope: &Envelope,
    role: EnvelopeRole,
    service: &ServiceName,
    session: &SessionId,
    attempt: &AttemptId,
) -> LocalResult<()> {
    envelope.validate_for_role(role)?;
    if envelope.service != *service {
        return Err(LocalError::UnexpectedEnvelope("service binding"));
    }
    match envelope.kind {
        EnvelopeKind::RtcOffer
        | EnvelopeKind::RtcAnswer
        | EnvelopeKind::Ice
        | EnvelopeKind::IceDone => {
            if envelope.session.as_ref() != Some(session)
                || envelope.attempt.as_ref() != Some(attempt)
            {
                return Err(LocalError::UnexpectedEnvelope("session binding"));
            }
        }
        EnvelopeKind::Close => {
            if envelope.session.as_ref() != Some(session) {
                return Err(LocalError::UnexpectedEnvelope("session binding"));
            }
        }
        EnvelopeKind::Cancel => {
            if envelope.attempt.as_ref() != Some(attempt) {
                return Err(LocalError::UnexpectedEnvelope("attempt binding"));
            }
        }
        _ => return Err(LocalError::UnexpectedEnvelope("session envelope kind")),
    }
    Ok(())
}

/// Response to a direct discovery request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryOffer {
    /// Exact matched service.
    pub service: ServiceName,
    /// Configured service port advertised by the listener.
    pub port: Port,
    /// Sharing mode.
    pub mode: ServiceMode,
    /// Current availability.
    pub availability: Availability,
    /// Listener generation identifier.
    pub instance: InstanceId,
}

/// Direct retry backoff bounded to 100 ms ..= 1 s.
#[derive(Clone, Debug)]
pub struct DirectBackoff {
    next: Duration,
}

impl DirectBackoff {
    /// Start at 100 ms.
    pub fn new() -> Self {
        Self {
            next: DIRECT_RETRY_INITIAL,
        }
    }

    /// Return the current delay and advance by doubling up to 1 s.
    pub fn next_delay(&mut self) -> Duration {
        let delay = self.next;
        self.next = (delay * 2).min(DIRECT_RETRY_MAX);
        delay
    }
}

impl Default for DirectBackoff {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether an error is a transient connect/reachability failure eligible for
/// bounded direct retry.
pub fn is_transient_transport_error(error: &LocalError) -> bool {
    match error {
        LocalError::Connect(kind) => matches!(
            kind,
            std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::HostUnreachable
                | std::io::ErrorKind::NetworkUnreachable
        ),
        LocalError::Timeout(_) | LocalError::ConnectionClosed => true,
        LocalError::Frame(FrameError::Io(kind)) => matches!(
            kind,
            std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::BrokenPipe
        ),
        _ => false,
    }
}

async fn wait_backoff(backoff: &mut DirectBackoff, deadline: Instant) -> LocalResult<()> {
    let now = Instant::now();
    if now >= deadline {
        return Err(LocalError::Timeout("startup"));
    }
    let delay = backoff.next_delay();
    let target = now + delay;
    if target >= deadline {
        tokio::time::sleep_until(deadline).await;
        return Err(LocalError::Timeout("startup"));
    }
    tokio::time::sleep_until(target).await;
    Ok(())
}

/// Direct mTLS signaling client.
#[derive(Clone)]
pub struct DirectClient {
    connector: tokio_rustls::TlsConnector,
    server_name: ServerName<'static>,
    expected_name: String,
    own_fingerprint: Fingerprint,
}

impl std::fmt::Debug for DirectClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectClient")
            .field("expected_name", &self.expected_name)
            .field("own_fingerprint", &self.own_fingerprint)
            .finish_non_exhaustive()
    }
}

impl DirectClient {
    /// Load and validate a client identity directory immediately.
    pub fn from_identity_dir(dir: impl AsRef<std::path::Path>) -> LocalResult<Self> {
        let identity = Identity::load(dir)?;
        Self::from_identity(&identity)
    }

    /// Build a client from an already validated identity.
    pub fn from_identity(identity: &Identity) -> LocalResult<Self> {
        let (connector, server_name, expected_name) = build_client_tls(identity)?;
        let own_fingerprint = identity.fingerprint();
        Ok(Self {
            connector,
            server_name,
            expected_name,
            own_fingerprint,
        })
    }

    /// Own certificate fingerprint.
    pub fn own_fingerprint(&self) -> Fingerprint {
        self.own_fingerprint
    }

    async fn connect_tcp(peer: SocketAddr, timeout_budget: Duration) -> LocalResult<TcpStream> {
        tokio::time::timeout(timeout_budget, TcpStream::connect(peer))
            .await
            .map_err(|_| LocalError::Timeout("TCP connect"))?
            .map_err(|err| LocalError::Connect(err.kind()))
    }

    async fn connect_authenticated(
        &self,
        tcp: TcpStream,
    ) -> LocalResult<(SignalChannel, VerifiedPeer)> {
        let (stream, verified) =
            connect_tls(&self.connector, &self.server_name, &self.expected_name, tcp).await?;
        let channel = SignalChannel::new(stream, verified.clone())?;
        Ok((channel, verified))
    }

    async fn connect_channel_once(
        &self,
        peer: SocketAddr,
        timeout_budget: Duration,
    ) -> LocalResult<(SignalChannel, VerifiedPeer)> {
        let tcp = Self::connect_tcp(peer, timeout_budget).await?;
        self.connect_authenticated(tcp).await
    }

    async fn discover_on_channel(
        channel: &mut SignalChannel,
        service: &ServiceName,
    ) -> LocalResult<Envelope> {
        let discover = Envelope::discover(service.clone())?;
        channel.send(&discover).await?;
        let response = channel.recv().await?;
        match response.kind {
            EnvelopeKind::Offer => {
                if response.service != *service {
                    return Err(LocalError::UnexpectedEnvelope("offer service"));
                }
                if response.request_id.as_ref() != Some(&RequestId::from(discover.id.clone())) {
                    return Err(LocalError::UnexpectedEnvelope("offer request id"));
                }
                if response.instance.is_none()
                    || response.port.is_none()
                    || response.mode.is_none()
                    || response.availability.is_none()
                {
                    return Err(LocalError::UnexpectedEnvelope("offer fields"));
                }
                Ok(response)
            }
            EnvelopeKind::Busy | EnvelopeKind::Reject => {
                validate_refusal_binding(&response, service, &discover.id, None)?;
                if response.kind == EnvelopeKind::Busy {
                    Err(map_busy(&response))
                } else {
                    Err(map_refusal(&response))
                }
            }
            _ => Err(LocalError::UnexpectedEnvelope("discover response")),
        }
    }

    fn attempt_timeout_elapsed(deadline: Instant) -> LocalError {
        if Instant::now() >= deadline {
            LocalError::Timeout("startup")
        } else {
            LocalError::Timeout("signaling handshake")
        }
    }

    async fn discover_attempt_with_peer(
        &self,
        peer: SocketAddr,
        service: &ServiceName,
        deadline: Instant,
    ) -> LocalResult<(DiscoveryOffer, VerifiedPeer)> {
        let tcp_budget = deadline.saturating_duration_since(Instant::now());
        let tcp = Self::connect_tcp(peer, tcp_budget).await?;
        let handshake_deadline = deadline.min(Instant::now() + TLS_HANDSHAKE_TIMEOUT);
        let handshake = async {
            let (mut channel, peer_info) = self.connect_authenticated(tcp).await?;
            let offer = Self::discover_on_channel(&mut channel, service).await?;
            let _ = channel.shutdown().await;
            Ok((offer_fields(&offer)?, peer_info))
        };
        match tokio::time::timeout_at(handshake_deadline, handshake).await {
            Ok(result) => result,
            Err(_) => Err(Self::attempt_timeout_elapsed(deadline)),
        }
    }

    /// Discover an exact service over one authenticated stream attempt and
    /// return the verified listener principal.
    pub async fn discover_with_peer(
        &self,
        peer: SocketAddr,
        service: &ServiceName,
        deadline: Instant,
    ) -> LocalResult<(DiscoveryOffer, VerifiedPeer)> {
        validate_peer_endpoint(peer)?;
        let mut backoff = DirectBackoff::new();
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(LocalError::Timeout("startup"));
            }
            let attempt = self
                .discover_attempt_with_peer(peer, service, deadline)
                .await;
            match attempt {
                Ok(offer) => return Ok(offer),
                Err(error) if is_transient_transport_error(&error) => {
                    wait_backoff(&mut backoff, deadline).await?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Discover an exact service over one authenticated stream attempt.
    pub async fn discover(
        &self,
        peer: SocketAddr,
        service: &ServiceName,
        deadline: Instant,
    ) -> LocalResult<DiscoveryOffer> {
        self.discover_with_peer(peer, service, deadline)
            .await
            .map(|(offer, _peer)| offer)
    }

    async fn connect_attempt(
        &self,
        peer: SocketAddr,
        service: &ServiceName,
        deadline: Instant,
        expected_peer: Option<&VerifiedPeer>,
    ) -> LocalResult<Session> {
        let tcp_budget = deadline.saturating_duration_since(Instant::now());
        let tcp = Self::connect_tcp(peer, tcp_budget).await?;
        let handshake_deadline = deadline.min(Instant::now() + TLS_HANDSHAKE_TIMEOUT);
        let handshake = async {
            let (mut channel, peer_info) = self.connect_authenticated(tcp).await?;
            if let Some(expected) = expected_peer
                && (peer_info.fingerprint != expected.fingerprint
                    || peer_info.name != expected.name)
            {
                return Err(LocalError::PeerRejected(
                    "listener identity changed after discovery",
                ));
            }
            let offer = Self::discover_on_channel(&mut channel, service).await?;
            let offer_instance = offer
                .instance
                .clone()
                .ok_or(LocalError::UnexpectedEnvelope("offer instance"))?;
            let offer_port = offer
                .port
                .ok_or(LocalError::UnexpectedEnvelope("offer port"))?;
            let offer_mode = offer
                .mode
                .ok_or(LocalError::UnexpectedEnvelope("offer mode"))?;
            let mut reserve = Envelope::new(EnvelopeKind::Reserve, service.clone())?;
            reserve.request_id = Some(RequestId::from(offer.id.clone()));
            reserve.instance = Some(offer_instance.clone());
            let attempt = fresh_attempt_id()?;
            reserve.attempt = Some(attempt.clone());
            channel.send(&reserve).await?;
            let response = channel.recv().await?;
            match response.kind {
                EnvelopeKind::Grant => {
                    if response.service != *service
                        || response.request_id.as_ref()
                            != Some(&RequestId::from(reserve.id.clone()))
                        || response.instance.as_ref() != Some(&offer_instance)
                        || response.attempt.as_ref() != Some(&attempt)
                    {
                        return Err(LocalError::UnexpectedEnvelope("grant binding"));
                    }
                    let session_id = response
                        .session
                        .clone()
                        .ok_or(LocalError::UnexpectedEnvelope("grant session"))?;
                    let timing = GrantTiming {
                        handshake_limit_ms: response
                            .handshake_limit_ms
                            .map(|value| value.as_millis())
                            .unwrap_or(DEFAULT_HANDSHAKE_LIMIT_MS),
                        heartbeat_ms: response
                            .heartbeat_ms
                            .map(|value| value.as_millis())
                            .unwrap_or(DEFAULT_HEARTBEAT_MS),
                        lease_timeout_ms: response
                            .lease_timeout_ms
                            .map(|value| value.as_millis())
                            .unwrap_or(DEFAULT_LEASE_TIMEOUT_MS),
                    };
                    Ok(Session::new_connector(
                        channel,
                        peer_info,
                        service.clone(),
                        offer_port,
                        offer_mode,
                        SessionIds {
                            instance: offer_instance,
                            session: session_id,
                            attempt,
                        },
                        timing,
                    ))
                }
                EnvelopeKind::Busy | EnvelopeKind::Reject => {
                    validate_refusal_binding(
                        &response,
                        service,
                        &reserve.id,
                        Some(&offer_instance),
                    )?;
                    if response.kind == EnvelopeKind::Busy {
                        Err(map_busy(&response))
                    } else {
                        Err(map_refusal(&response))
                    }
                }
                _ => Err(LocalError::UnexpectedEnvelope("reserve response")),
            }
        };
        match tokio::time::timeout_at(handshake_deadline, handshake).await {
            Ok(result) => result,
            Err(_) => Err(Self::attempt_timeout_elapsed(deadline)),
        }
    }

    async fn connect_inner(
        &self,
        peer: SocketAddr,
        service: &ServiceName,
        deadline: Instant,
        expected_peer: Option<&VerifiedPeer>,
    ) -> LocalResult<Session> {
        validate_peer_endpoint(peer)?;
        let mut backoff = DirectBackoff::new();
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(LocalError::Timeout("startup"));
            }
            let attempt = self
                .connect_attempt(peer, service, deadline, expected_peer)
                .await;
            match attempt {
                Ok(session) => return Ok(session),
                Err(error) if is_transient_transport_error(&error) => {
                    wait_backoff(&mut backoff, deadline).await?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Authenticate, discover the exact service, reserve and return the granted
    /// signaling session. Transient connect failures retry with bounded backoff.
    pub async fn connect(
        &self,
        peer: SocketAddr,
        service: &ServiceName,
        deadline: Instant,
    ) -> LocalResult<Session> {
        self.connect_inner(peer, service, deadline, None).await
    }

    /// Like [`Self::connect`], but require the authenticated listener certificate
    /// to match the peer returned by a preceding discovery/probe before any
    /// service name is sent or capacity is reserved.
    pub async fn connect_pinned(
        &self,
        peer: SocketAddr,
        service: &ServiceName,
        deadline: Instant,
        expected_peer: &VerifiedPeer,
    ) -> LocalResult<Session> {
        self.connect_inner(peer, service, deadline, Some(expected_peer))
            .await
    }
}

/// Probe one already discovered endpoint: perform fresh TLS authentication,
/// verify the listener certificate and exact service offer, then close the
/// discovery connection. Used by the mDNS adapter after authentication.
#[cfg_attr(not(feature = "mdns"), allow(dead_code))]
pub(crate) async fn probe_offer(
    client: &DirectClient,
    peer: SocketAddr,
    service: &ServiceName,
    timeout_budget: Duration,
) -> LocalResult<(DiscoveryOffer, VerifiedPeer)> {
    validate_peer_endpoint(peer)?;
    let future = async {
        let (mut channel, peer_info) = client.connect_channel_once(peer, timeout_budget).await?;
        let offer = DirectClient::discover_on_channel(&mut channel, service).await?;
        let parsed = offer_fields(&offer)?;
        let _ = channel.shutdown().await;
        Ok((parsed, peer_info))
    };
    tokio::time::timeout(timeout_budget, future)
        .await
        .map_err(|_| LocalError::Timeout("mDNS probe"))?
}

fn offer_fields(envelope: &Envelope) -> LocalResult<DiscoveryOffer> {
    Ok(DiscoveryOffer {
        service: envelope.service.clone(),
        port: envelope
            .port
            .ok_or(LocalError::UnexpectedEnvelope("offer port"))?,
        mode: envelope
            .mode
            .ok_or(LocalError::UnexpectedEnvelope("offer mode"))?,
        availability: envelope
            .availability
            .ok_or(LocalError::UnexpectedEnvelope("offer availability"))?,
        instance: envelope
            .instance
            .clone()
            .ok_or(LocalError::UnexpectedEnvelope("offer instance"))?,
    })
}

fn validate_refusal_binding(
    response: &Envelope,
    service: &ServiceName,
    request_message_id: &MessageId,
    expected_instance: Option<&InstanceId>,
) -> LocalResult<()> {
    if response.service != *service {
        return Err(LocalError::UnexpectedEnvelope("refusal service"));
    }
    if response.request_id.as_ref() != Some(&RequestId::from(request_message_id.clone())) {
        return Err(LocalError::UnexpectedEnvelope("refusal request id"));
    }
    let stale_instance_refusal = response.kind == EnvelopeKind::Reject
        && response.reason == Some(RefusalReason::StaleInstance)
        && response.instance.is_some();
    if !stale_instance_refusal
        && (response.instance.is_none()
            || expected_instance
                .is_some_and(|instance| response.instance.as_ref() != Some(instance)))
    {
        return Err(LocalError::UnexpectedEnvelope("refusal instance"));
    }
    Ok(())
}

fn map_busy(envelope: &Envelope) -> LocalError {
    let retry = envelope
        .retry_after_ms
        .map(|value| value.as_millis())
        .unwrap_or(1)
        .max(1);
    LocalError::Busy {
        retry_after_ms: retry,
    }
}

fn map_refusal(envelope: &Envelope) -> LocalError {
    let reason = envelope.reason.unwrap_or(RefusalReason::Denied);
    let retry = envelope.retry_after_ms.map(|value| value.as_millis());
    match reason {
        RefusalReason::NoSuchService => LocalError::NoSuchService,
        RefusalReason::StaleInstance => LocalError::StaleInstance,
        RefusalReason::Busy => LocalError::Busy {
            retry_after_ms: retry.unwrap_or(1).max(1),
        },
        other => LocalError::Refused {
            reason: other,
            retry_after_ms: retry,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    use tokio::io::AsyncReadExt;
    use tokio_rustls::TlsStream;

    use crate::tls::{build_client_tls, build_server_tls};

    fn write_restricted(path: &std::path::Path, bytes: &[u8]) {
        use std::io::Write as _;

        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn test_ca() -> (String, rcgen::Issuer<'static, rcgen::KeyPair>) {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
            date_time_ymd,
        };

        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "mxcat direct unit test CA");
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2090, 1, 1);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let pem = cert.pem();
        let issuer = Issuer::new(params, key);
        (pem, issuer)
    }

    fn write_test_identity(
        dir: &std::path::Path,
        ca_pem: &str,
        issuer: &rcgen::Issuer<'static, rcgen::KeyPair>,
        san: &str,
        eku: rcgen::ExtendedKeyUsagePurpose,
        peer_name: &str,
    ) -> Identity {
        use rcgen::{CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose, date_time_ymd};

        let mut params = CertificateParams::new(vec![san.to_owned()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, san);
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![eku];
        params.use_authority_key_identifier_extension = true;
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2090, 1, 1);
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, issuer).unwrap();
        std::fs::create_dir(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        write_restricted(&dir.join(crate::identity::CA_FILE), ca_pem.as_bytes());
        write_restricted(&dir.join(crate::identity::CERT_FILE), cert.pem().as_bytes());
        write_restricted(
            &dir.join(crate::identity::KEY_FILE),
            key.serialize_pem().as_bytes(),
        );
        write_restricted(
            &dir.join(crate::identity::PEER_NAME_FILE),
            format!("{peer_name}\n").as_bytes(),
        );
        Identity::load(dir).unwrap()
    }

    async fn test_session_pair(
        tag: &str,
        fingerprint_byte: u8,
    ) -> (Session, TlsStream<TcpStream>, ServiceName) {
        let mut entropy = [0u8; 8];
        getrandom::fill(&mut entropy).unwrap();
        let root = std::env::temp_dir().join(format!(
            "mxcat-direct-{tag}-{}-{}",
            std::process::id(),
            hex::encode(entropy)
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (ca_pem, issuer) = test_ca();
        let listener_san = "listener.mxcat.test";
        let connector_san = "connector.mxcat.test";
        let listener_identity = write_test_identity(
            &root.join("listener"),
            &ca_pem,
            &issuer,
            listener_san,
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            connector_san,
        );
        let connector_identity = write_test_identity(
            &root.join("connector"),
            &ca_pem,
            &issuer,
            connector_san,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            listener_san,
        );
        let _ = std::fs::remove_dir_all(&root);

        let acceptor = build_server_tls(&listener_identity).unwrap();
        let (connector, server_name, _expected) = build_client_tls(&connector_identity).unwrap();
        let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = raw_listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = raw_listener.accept().await.unwrap();
            TlsStream::Server(acceptor.accept(tcp).await.unwrap())
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let client_stream = TlsStream::Client(connector.connect(server_name, tcp).await.unwrap());
        let peer_stream = server.await.unwrap();

        let service_name = ServiceName::new("foo").unwrap();
        let peer = VerifiedPeer {
            name: listener_san.to_owned(),
            fingerprint: Fingerprint::from_bytes([fingerprint_byte; 32]),
        };
        let channel = SignalChannel::new(client_stream, peer.clone()).unwrap();
        let session = Session::new_connector(
            channel,
            peer,
            service_name.clone(),
            Port::new(18080).unwrap(),
            ServiceMode::Exclusive,
            SessionIds {
                instance: fresh_instance_id().unwrap(),
                session: fresh_session_id().unwrap(),
                attempt: fresh_attempt_id().unwrap(),
            },
            GrantTiming {
                handshake_limit_ms: DEFAULT_HANDSHAKE_LIMIT_MS,
                heartbeat_ms: DEFAULT_HEARTBEAT_MS,
                lease_timeout_ms: DEFAULT_LEASE_TIMEOUT_MS,
            },
        );
        (session, peer_stream, service_name)
    }

    async fn read_peer_envelope(stream: &mut TlsStream<TcpStream>) -> Envelope {
        let payload =
            tokio::time::timeout(Duration::from_secs(2), crate::frame::read_frame(stream))
                .await
                .expect("peer frame timeout")
                .expect("peer frame read");
        crate::frame::decode_envelope(&payload).expect("decode peer frame")
    }

    fn session_ice_candidate(session: &Session, service: &ServiceName) -> Envelope {
        let mut envelope = Envelope::new(EnvelopeKind::Ice, service.clone()).unwrap();
        envelope.session = Some(session.session_id().clone());
        envelope.attempt = Some(session.attempt_id().clone());
        envelope.ice_generation = Some(mxcat_protocol::IceGeneration::new(1));
        envelope.candidates = Some(vec![
            mxcat_protocol::IceCandidate::new(
                "candidate:1 1 udp 2122260223 127.0.0.1 12345 typ host",
            )
            .unwrap(),
        ]);
        envelope
    }

    fn session_rtc_offer(session: &Session, service: &ServiceName) -> Envelope {
        let value = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
        let mut envelope = Envelope::new(EnvelopeKind::RtcOffer, service.clone()).unwrap();
        envelope.session = Some(session.session_id().clone());
        envelope.attempt = Some(session.attempt_id().clone());
        envelope.dtls_fingerprints = Some(vec![
            mxcat_protocol::DtlsFingerprint::new(
                mxcat_protocol::FingerprintAlgorithm::Sha256,
                &value,
            )
            .unwrap(),
        ]);
        envelope.sdp = Some(mxcat_protocol::SdpText::new("v=0\r\ns=mxcat\r\n").unwrap());
        envelope
    }

    fn session_ice_done(session: &Session, service: &ServiceName) -> Envelope {
        let mut envelope = Envelope::new(EnvelopeKind::IceDone, service.clone()).unwrap();
        envelope.session = Some(session.session_id().clone());
        envelope.attempt = Some(session.attempt_id().clone());
        envelope.ice_generation = Some(mxcat_protocol::IceGeneration::new(1));
        envelope
    }

    fn session_close(session: &Session, service: &ServiceName) -> Envelope {
        let mut envelope = Envelope::new(EnvelopeKind::Close, service.clone()).unwrap();
        envelope.session = Some(session.session_id().clone());
        envelope
    }

    fn session_cancel(session: &Session, service: &ServiceName) -> Envelope {
        let mut envelope = Envelope::new(EnvelopeKind::Cancel, service.clone()).unwrap();
        envelope.attempt = Some(session.attempt_id().clone());
        envelope
    }

    fn attach_cleanup(session: &mut Session, byte: u8) -> std::sync::Arc<SessionRegistry> {
        let registry = std::sync::Arc::new(SessionRegistry::new(1));
        let (session_id, _cancel_rx) = registry
            .try_reserve(
                Fingerprint::from_bytes([byte; 32]),
                session.attempt_id().clone(),
            )
            .unwrap();
        assert_eq!(registry.count(), 1);
        session.cleanup = Some(SessionCleanup {
            registry: registry.clone(),
            session_id,
            attempt: session.attempt_id().clone(),
        });
        registry
    }

    async fn cancel_send_after_first_byte(session: &mut Session, envelope: &Envelope) {
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        session.channel.stall_next_partial_write(gate.clone());
        let mut send_fut = Box::pin(session.send(envelope));
        tokio::select! {
            biased;
            _ = gate.notified() => {}
            result = send_fut.as_mut() => {
                panic!("send completed before partial write stall: {result:?}")
            }
        }
        drop(send_fut);
    }

    async fn cancel_send_during_final_flush(session: &mut Session, envelope: &Envelope) {
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        session.channel.stall_next_flush(gate.clone());
        let mut send_fut = Box::pin(session.send(envelope));
        tokio::select! {
            biased;
            _ = gate.notified() => {}
            result = send_fut.as_mut() => {
                panic!("send completed before final flush stall: {result:?}")
            }
        }
        drop(send_fut);
    }

    #[tokio::test(start_paused = true)]
    async fn attempt_timeout_mapping_distinguishes_deadline_from_handshake_cap() {
        let now = Instant::now();
        assert_eq!(
            DirectClient::attempt_timeout_elapsed(now),
            LocalError::Timeout("startup")
        );
        assert_eq!(
            DirectClient::attempt_timeout_elapsed(now + TLS_HANDSHAKE_TIMEOUT),
            LocalError::Timeout("signaling handshake")
        );
    }

    #[tokio::test]
    async fn terminal_send_error_closes_tls_channel_with_live_peer() {
        let mut entropy = [0u8; 8];
        getrandom::fill(&mut entropy).unwrap();
        let root = std::env::temp_dir().join(format!(
            "mxcat-direct-unit-{}-{}",
            std::process::id(),
            hex::encode(entropy)
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (ca_pem, issuer) = test_ca();
        let listener_san = "listener.mxcat.test";
        let connector_san = "connector.mxcat.test";
        let listener_identity = write_test_identity(
            &root.join("listener"),
            &ca_pem,
            &issuer,
            listener_san,
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            connector_san,
        );
        let connector_identity = write_test_identity(
            &root.join("connector"),
            &ca_pem,
            &issuer,
            connector_san,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            listener_san,
        );
        let _ = std::fs::remove_dir_all(&root);

        let acceptor = build_server_tls(&listener_identity).unwrap();
        let (connector, server_name, _expected) = build_client_tls(&connector_identity).unwrap();
        let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = raw_listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = raw_listener.accept().await.unwrap();
            TlsStream::Server(acceptor.accept(tcp).await.unwrap())
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let client_stream = TlsStream::Client(connector.connect(server_name, tcp).await.unwrap());
        let mut peer_stream = server.await.unwrap();

        let service_name = ServiceName::new("foo").unwrap();
        let peer = VerifiedPeer {
            name: listener_san.to_owned(),
            fingerprint: Fingerprint::from_bytes([0x11; 32]),
        };
        let mut channel = SignalChannel::new(client_stream, peer.clone()).unwrap();
        channel.fail_next_send();
        let mut session = Session::new_connector(
            channel,
            peer,
            service_name.clone(),
            Port::new(18080).unwrap(),
            ServiceMode::Exclusive,
            SessionIds {
                instance: fresh_instance_id().unwrap(),
                session: fresh_session_id().unwrap(),
                attempt: fresh_attempt_id().unwrap(),
            },
            GrantTiming {
                handshake_limit_ms: DEFAULT_HANDSHAKE_LIMIT_MS,
                heartbeat_ms: DEFAULT_HEARTBEAT_MS,
                lease_timeout_ms: DEFAULT_LEASE_TIMEOUT_MS,
            },
        );
        let mut cancel = Envelope::new(EnvelopeKind::Cancel, service_name).unwrap();
        cancel.attempt = Some(session.attempt_id().clone());

        let err = session.send(&cancel).await.unwrap_err();
        assert_eq!(err, LocalError::ConnectionClosed);
        assert!(session.is_closed());

        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), peer_stream.read(&mut buf))
            .await
            .expect("peer must observe TLS channel shutdown promptly");
        assert_eq!(
            read.expect("peer read"),
            0,
            "peer must observe close_notify/EOF while Session is still alive"
        );
        drop(session);
    }

    #[tokio::test]
    async fn cancelled_ice_done_send_does_not_advance_tracker_before_first_write() {
        let mut entropy = [0u8; 8];
        getrandom::fill(&mut entropy).unwrap();
        let root = std::env::temp_dir().join(format!(
            "mxcat-direct-cancel-ice-{}-{}",
            std::process::id(),
            hex::encode(entropy)
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (ca_pem, issuer) = test_ca();
        let listener_san = "listener.mxcat.test";
        let connector_san = "connector.mxcat.test";
        let listener_identity = write_test_identity(
            &root.join("listener"),
            &ca_pem,
            &issuer,
            listener_san,
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            connector_san,
        );
        let connector_identity = write_test_identity(
            &root.join("connector"),
            &ca_pem,
            &issuer,
            connector_san,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            listener_san,
        );
        let _ = std::fs::remove_dir_all(&root);

        let acceptor = build_server_tls(&listener_identity).unwrap();
        let (connector, server_name, _expected) = build_client_tls(&connector_identity).unwrap();
        let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = raw_listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = raw_listener.accept().await.unwrap();
            TlsStream::Server(acceptor.accept(tcp).await.unwrap())
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let client_stream = TlsStream::Client(connector.connect(server_name, tcp).await.unwrap());
        let mut peer_stream = server.await.unwrap();

        let service_name = ServiceName::new("foo").unwrap();
        let peer = VerifiedPeer {
            name: listener_san.to_owned(),
            fingerprint: Fingerprint::from_bytes([0x22; 32]),
        };
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        let mut channel = SignalChannel::new(client_stream, peer.clone()).unwrap();
        channel.stall_next_send(gate.clone());
        let mut session = Session::new_connector(
            channel,
            peer,
            service_name.clone(),
            Port::new(18080).unwrap(),
            ServiceMode::Exclusive,
            SessionIds {
                instance: fresh_instance_id().unwrap(),
                session: fresh_session_id().unwrap(),
                attempt: fresh_attempt_id().unwrap(),
            },
            GrantTiming {
                handshake_limit_ms: DEFAULT_HANDSHAKE_LIMIT_MS,
                heartbeat_ms: DEFAULT_HEARTBEAT_MS,
                lease_timeout_ms: DEFAULT_LEASE_TIMEOUT_MS,
            },
        );
        let mut done = Envelope::new(EnvelopeKind::IceDone, service_name).unwrap();
        done.session = Some(session.session_id().clone());
        done.attempt = Some(session.attempt_id().clone());
        done.ice_generation = Some(mxcat_protocol::IceGeneration::new(1));

        let mut send_fut = Box::pin(session.send(&done));
        tokio::select! {
            biased;
            _ = gate.notified() => {}
            result = send_fut.as_mut() => panic!("send completed before first write: {result:?}"),
        }
        drop(send_fut);

        session
            .send(&done)
            .await
            .expect("retried IceDone send must succeed");
        let payload = tokio::time::timeout(
            Duration::from_secs(2),
            crate::frame::read_frame(&mut peer_stream),
        )
        .await
        .expect("peer frame timeout")
        .expect("peer frame read");
        let received = crate::frame::decode_envelope(&payload).expect("decode peer frame");
        assert_eq!(received.kind, EnvelopeKind::IceDone);
        assert_eq!(received.session.as_ref(), Some(session.session_id()));
        assert!(matches!(
            session.send(&done).await,
            Err(LocalError::Protocol(
                mxcat_protocol::ProtocolError::IceAlreadyDone
            ))
        ));
        drop(session);
    }

    #[tokio::test]
    async fn abort_before_first_poll_releases_pending_handshake_reservation() {
        let mut entropy = [0u8; 8];
        getrandom::fill(&mut entropy).unwrap();
        let root = std::env::temp_dir().join(format!(
            "mxcat-direct-abort-pending-{}-{}",
            std::process::id(),
            hex::encode(entropy)
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (ca_pem, issuer) = test_ca();
        let listener_san = "listener.mxcat.test";
        let connector_san = "connector.mxcat.test";
        write_test_identity(
            &root.join("listener"),
            &ca_pem,
            &issuer,
            listener_san,
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            connector_san,
        );
        let cfg = ListenerConfig::new(
            root.join("listener"),
            "127.0.0.1:0".parse().unwrap(),
            ServiceConfig::new(
                ServiceName::new("foo").unwrap(),
                Port::new(19000).unwrap(),
                ServiceMode::Exclusive,
            ),
        );
        let listener = DirectListener::bind(cfg).await.unwrap();

        let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raw_addr = raw_listener.local_addr().unwrap();
        let connector = tokio::spawn(async move { TcpStream::connect(raw_addr).await.unwrap() });
        let (tcp, _) = raw_listener.accept().await.unwrap();
        let _connector = connector.await.unwrap();
        let connection_permit = listener
            .shared
            .connections
            .clone()
            .try_acquire_owned()
            .unwrap();
        let permit = listener
            .shared
            .semaphore
            .clone()
            .try_acquire_owned()
            .unwrap();
        let handle = spawn_connection(&listener.shared, tcp, connection_permit, permit);
        assert_eq!(listener.status().pending_handshakes, 1);
        // Current-thread runtime has not polled the spawned task yet.
        handle.abort();
        let join = handle.await;
        assert!(join.is_err() && join.unwrap_err().is_cancelled());
        assert_eq!(listener.status().pending_handshakes, 0);

        listener.shutdown().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn cancelled_final_flush_commits_ice_state_and_retry_is_idempotent() {
        let (mut session, mut peer_stream, service_name) =
            test_session_pair("cancel-flush-ice", 0x33).await;
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        session.channel.stall_next_flush(gate.clone());
        let first = session_ice_candidate(&session, &service_name);
        let first_id = first.id.clone();

        let mut send_fut = Box::pin(session.send(&first));
        tokio::select! {
            biased;
            _ = gate.notified() => {}
            result = send_fut.as_mut() => panic!("send completed before final flush stall: {result:?}"),
        }
        drop(send_fut);

        session
            .send(&first)
            .await
            .expect("retry of committed envelope must be idempotent");
        assert_eq!(
            session.ice_out.candidate_count(),
            1,
            "retry must not account ICE candidates twice"
        );
        let received = read_peer_envelope(&mut peer_stream).await;
        assert_eq!(received.kind, EnvelopeKind::Ice);
        assert_eq!(received.id, first_id);

        let second = session_ice_candidate(&session, &service_name);
        let second_id = second.id.clone();
        session.send(&second).await.expect("session remains usable");
        assert_eq!(session.ice_out.candidate_count(), 2);
        let received = read_peer_envelope(&mut peer_stream).await;
        assert_eq!(
            received.id, second_id,
            "peer must see exactly one copy of the first frame"
        );
    }

    #[tokio::test]
    async fn cancelled_final_flush_commits_close_state_and_retry_is_idempotent() {
        let (mut session, mut peer_stream, service_name) =
            test_session_pair("cancel-flush-close", 0x44).await;
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        session.channel.stall_next_flush(gate.clone());
        let mut close = Envelope::new(EnvelopeKind::Close, service_name.clone()).unwrap();
        close.session = Some(session.session_id().clone());
        let close_id = close.id.clone();

        let mut send_fut = Box::pin(session.send(&close));
        tokio::select! {
            biased;
            _ = gate.notified() => {}
            result = send_fut.as_mut() => panic!("send completed before final flush stall: {result:?}"),
        }
        drop(send_fut);

        session
            .send(&close)
            .await
            .expect("retry of committed close must be idempotent");
        assert!(
            session.is_closed(),
            "close state must be committed after retry"
        );
        let received = read_peer_envelope(&mut peer_stream).await;
        assert_eq!(received.kind, EnvelopeKind::Close);
        assert_eq!(received.id, close_id);

        let offer = session_rtc_offer(&session, &service_name);
        assert_eq!(
            session.send(&offer).await.unwrap_err(),
            LocalError::ConnectionClosed
        );
    }

    #[tokio::test]
    async fn cancelled_after_first_byte_commits_ice_done_state_and_retry_is_idempotent() {
        let (mut session, mut peer_stream, service_name) =
            test_session_pair("partial-ice-done", 0x51).await;
        let done = session_ice_done(&session, &service_name);
        let done_id = done.id.clone();

        cancel_send_after_first_byte(&mut session, &done).await;
        assert!(
            session.ice_out.is_done(),
            "partial IceDone write must commit ICE state"
        );
        assert_eq!(
            session.ice_out.generation(),
            Some(mxcat_protocol::IceGeneration::new(1))
        );

        session
            .send(&done)
            .await
            .expect("retry must finish queued IceDone once");
        let received = read_peer_envelope(&mut peer_stream).await;
        assert_eq!(received.kind, EnvelopeKind::IceDone);
        assert_eq!(received.id, done_id);

        let offer = session_rtc_offer(&session, &service_name);
        let offer_id = offer.id.clone();
        session
            .send(&offer)
            .await
            .expect("session remains usable after IceDone");
        let received = read_peer_envelope(&mut peer_stream).await;
        assert_eq!(received.kind, EnvelopeKind::RtcOffer);
        assert_eq!(
            received.id, offer_id,
            "peer must not receive duplicate IceDone before the next frame"
        );
        assert_eq!(
            session.send(&done).await.unwrap_err(),
            LocalError::Protocol(mxcat_protocol::ProtocolError::IceAlreadyDone)
        );
    }

    #[tokio::test]
    async fn cancelled_after_first_byte_commits_close_state_and_retry_is_idempotent() {
        let (mut session, mut peer_stream, service_name) =
            test_session_pair("partial-close", 0x52).await;
        let registry = attach_cleanup(&mut session, 0x52);
        let close = session_close(&session, &service_name);
        let close_id = close.id.clone();

        cancel_send_after_first_byte(&mut session, &close).await;
        assert!(
            session.is_closed(),
            "partial Close write must commit closed state"
        );
        assert_eq!(
            registry.count(),
            0,
            "close must release cleanup once queued"
        );

        session
            .send(&close)
            .await
            .expect("retry must finish queued Close once");
        let received = read_peer_envelope(&mut peer_stream).await;
        assert_eq!(received.kind, EnvelopeKind::Close);
        assert_eq!(received.id, close_id);

        let offer = session_rtc_offer(&session, &service_name);
        assert_eq!(
            session.send(&offer).await.unwrap_err(),
            LocalError::ConnectionClosed
        );
    }

    #[tokio::test]
    async fn cancelled_after_first_byte_commits_cancel_state_and_retry_is_idempotent() {
        let (mut session, mut peer_stream, service_name) =
            test_session_pair("partial-cancel", 0x53).await;
        let cancel = session_cancel(&session, &service_name);
        let cancel_id = cancel.id.clone();

        cancel_send_after_first_byte(&mut session, &cancel).await;
        assert!(
            session.is_closed(),
            "partial Cancel write must commit closed state"
        );

        session
            .send(&cancel)
            .await
            .expect("retry must finish queued Cancel once");
        let received = read_peer_envelope(&mut peer_stream).await;
        assert_eq!(received.kind, EnvelopeKind::Cancel);
        assert_eq!(received.id, cancel_id);

        let offer = session_rtc_offer(&session, &service_name);
        assert_eq!(
            session.send(&offer).await.unwrap_err(),
            LocalError::ConnectionClosed
        );
    }

    #[tokio::test]
    async fn cancelled_final_flush_commits_ice_done_state_and_retry_is_idempotent() {
        let (mut session, mut peer_stream, service_name) =
            test_session_pair("flush-ice-done", 0x54).await;
        let done = session_ice_done(&session, &service_name);
        let done_id = done.id.clone();

        cancel_send_during_final_flush(&mut session, &done).await;
        assert!(
            session.ice_out.is_done(),
            "complete queued IceDone must commit ICE state before flush"
        );

        session
            .send(&done)
            .await
            .expect("retry must finish pending IceDone flush once");
        let received = read_peer_envelope(&mut peer_stream).await;
        assert_eq!(received.kind, EnvelopeKind::IceDone);
        assert_eq!(received.id, done_id);

        let offer = session_rtc_offer(&session, &service_name);
        let offer_id = offer.id.clone();
        session.send(&offer).await.expect("session remains usable");
        let received = read_peer_envelope(&mut peer_stream).await;
        assert_eq!(received.id, offer_id);
    }

    #[tokio::test]
    async fn cancelled_final_flush_commits_close_state_and_retry_is_idempotent_again() {
        let (mut session, mut peer_stream, service_name) =
            test_session_pair("flush-close-second", 0x55).await;
        let registry = attach_cleanup(&mut session, 0x55);
        let close = session_close(&session, &service_name);
        let close_id = close.id.clone();

        cancel_send_during_final_flush(&mut session, &close).await;
        assert!(
            session.is_closed(),
            "complete queued Close must commit closed state before flush"
        );
        assert_eq!(
            registry.count(),
            0,
            "close must release cleanup before flush"
        );

        session
            .send(&close)
            .await
            .expect("retry must finish pending Close flush once");
        let received = read_peer_envelope(&mut peer_stream).await;
        assert_eq!(received.kind, EnvelopeKind::Close);
        assert_eq!(received.id, close_id);

        let offer = session_rtc_offer(&session, &service_name);
        assert_eq!(
            session.send(&offer).await.unwrap_err(),
            LocalError::ConnectionClosed
        );
    }

    #[tokio::test]
    async fn cancelled_final_flush_commits_cancel_state_and_retry_is_idempotent() {
        let (mut session, mut peer_stream, service_name) =
            test_session_pair("flush-cancel", 0x56).await;
        let registry = attach_cleanup(&mut session, 0x56);
        let cancel = session_cancel(&session, &service_name);
        let cancel_id = cancel.id.clone();

        cancel_send_during_final_flush(&mut session, &cancel).await;
        assert!(
            session.is_closed(),
            "complete queued Cancel must commit closed state before flush"
        );
        assert_eq!(
            registry.count(),
            0,
            "cancel must release cleanup before flush"
        );

        session
            .send(&cancel)
            .await
            .expect("retry must finish pending Cancel flush once");
        let received = read_peer_envelope(&mut peer_stream).await;
        assert_eq!(received.kind, EnvelopeKind::Cancel);
        assert_eq!(received.id, cancel_id);

        let offer = session_rtc_offer(&session, &service_name);
        assert_eq!(
            session.send(&offer).await.unwrap_err(),
            LocalError::ConnectionClosed
        );
    }

    #[tokio::test]
    async fn retry_of_committed_send_is_rejected_after_peer_close() {
        let (mut session, _peer_stream, service_name) =
            test_session_pair("retry-closed", 0x55).await;
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        session.channel.stall_next_flush(gate.clone());
        let first = session_ice_candidate(&session, &service_name);
        let mut send_fut = Box::pin(session.send(&first));
        tokio::select! {
            biased;
            _ = gate.notified() => {}
            result = send_fut.as_mut() => panic!("send completed before final flush stall: {result:?}"),
        }
        drop(send_fut);
        session.closed = true;
        let result = tokio::time::timeout(Duration::from_secs(2), session.send(&first))
            .await
            .expect("retry must complete after peer close");
        assert!(matches!(result, Err(LocalError::ConnectionClosed)));
    }

    #[tokio::test]
    async fn retry_of_committed_send_is_rejected_after_cancel_signal() {
        let (mut session, _peer_stream, service_name) =
            test_session_pair("retry-cancel", 0x66).await;
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        session.channel.stall_next_flush(gate.clone());
        let first = session_ice_candidate(&session, &service_name);
        let mut send_fut = Box::pin(session.send(&first));
        tokio::select! {
            biased;
            _ = gate.notified() => {}
            result = send_fut.as_mut() => panic!("send completed before final flush stall: {result:?}"),
        }
        drop(send_fut);
        let (_cancel_tx, cancel_rx) = watch::channel(true);
        session.cancel_rx = Some(cancel_rx);
        let result = tokio::time::timeout(Duration::from_secs(2), session.send(&first))
            .await
            .expect("retry must complete after cancel signal");
        assert!(matches!(result, Err(LocalError::Revoked)));
    }

    #[tokio::test]
    async fn retry_of_committed_send_is_rejected_after_shutdown_signal() {
        let (mut session, _peer_stream, service_name) =
            test_session_pair("retry-shutdown", 0x77).await;
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        session.channel.stall_next_flush(gate.clone());
        let first = session_ice_candidate(&session, &service_name);
        let mut send_fut = Box::pin(session.send(&first));
        tokio::select! {
            biased;
            _ = gate.notified() => {}
            result = send_fut.as_mut() => panic!("send completed before final flush stall: {result:?}"),
        }
        drop(send_fut);
        let (_shutdown_tx, shutdown_rx) = watch::channel(true);
        session.shutdown_rx = Some(shutdown_rx);
        let result = tokio::time::timeout(Duration::from_secs(2), session.send(&first))
            .await
            .expect("retry must complete after shutdown signal");
        assert!(matches!(result, Err(LocalError::Shutdown)));
    }

    #[tokio::test(start_paused = true)]
    async fn accept_error_backoff_grows_caps_and_resets() {
        let mut backoff = AcceptErrorBackoff::new();
        assert_eq!(backoff.next_delay(), ACCEPT_ERROR_BACKOFF_INITIAL);
        assert_eq!(backoff.next_delay(), ACCEPT_ERROR_BACKOFF_INITIAL * 2);
        let mut last = Duration::ZERO;
        for _ in 0..16 {
            last = backoff.next_delay();
        }
        assert_eq!(last, ACCEPT_ERROR_BACKOFF_MAX);
        backoff.reset();
        assert_eq!(backoff.next_delay(), ACCEPT_ERROR_BACKOFF_INITIAL);
    }

    #[tokio::test(start_paused = true)]
    async fn accept_error_backoff_waits_and_honors_shutdown() {
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut backoff = AcceptErrorBackoff::new();
        let started = Instant::now();
        let stop = wait_accept_error_backoff(&mut shutdown_rx, &mut backoff).await;
        assert!(!stop);
        assert_eq!(started.elapsed(), ACCEPT_ERROR_BACKOFF_INITIAL);

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let stopper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let _ = shutdown_tx.send(true);
        });
        let expected_delay = backoff.next;
        assert_eq!(expected_delay, ACCEPT_ERROR_BACKOFF_INITIAL * 2);
        let started = Instant::now();
        let stop = wait_accept_error_backoff(&mut shutdown_rx, &mut backoff).await;
        stopper.await.unwrap();
        assert!(stop);
        assert!(started.elapsed() < expected_delay);
        assert!(started.elapsed() >= Duration::from_millis(5));
    }

    async fn paused_listener_after_accept() -> (DirectListener, AcceptPause, TcpStream) {
        let mut entropy = [0u8; 8];
        getrandom::fill(&mut entropy).unwrap();
        let root = std::env::temp_dir().join(format!(
            "mxcat-direct-drop-race-{}-{}",
            std::process::id(),
            hex::encode(entropy)
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (ca_pem, issuer) = test_ca();
        let listener_san = "listener.mxcat.test";
        let connector_san = "connector.mxcat.test";
        let _listener_identity = write_test_identity(
            &root.join("listener"),
            &ca_pem,
            &issuer,
            listener_san,
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            connector_san,
        );
        let service = ServiceConfig::new(
            ServiceName::new("foo").unwrap(),
            Port::new(18080).unwrap(),
            ServiceMode::Exclusive,
        );
        let config = ListenerConfig::new(
            root.join("listener"),
            "127.0.0.1:0".parse().unwrap(),
            service,
        );
        let listener = DirectListener::bind(config).await.unwrap();
        let _ = std::fs::remove_dir_all(&root);
        let addr = listener.local_addr();
        let shared = listener.shared.clone();

        let pause = AcceptPause {
            reached: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new(tokio::sync::Notify::new()),
        };
        shared.set_accept_pause(Some(pause.clone()));

        let client = TcpStream::connect(addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), pause.reached.notified())
            .await
            .expect("accept loop must reach pause after accept");
        (listener, pause, client)
    }

    fn assert_accept_cleanup(shared: &Arc<SharedState>) {
        assert_eq!(shared.pending_handshakes.load(Ordering::Relaxed), 0);
        assert_eq!(shared.registry.count(), 0);
        assert_eq!(
            shared.connections.available_permits(),
            DEFAULT_MAX_SESSIONS,
            "connection permit must be returned by the aborted accept path"
        );
        assert_eq!(
            shared.semaphore.available_permits(),
            DEFAULT_MAX_PENDING_HANDSHAKES,
            "handshake permit must be returned by the aborted accept path"
        );
        {
            let tasks = shared.lock_connection_tasks();
            assert!(
                tasks.tasks.is_empty(),
                "no handle_connection task may remain after listener stop"
            );
        }
    }

    async fn wait_accept_loop_exited(shared: &Arc<SharedState>) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !shared.accept_loop_exited() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("accept loop must exit promptly after shutdown");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn drop_after_accept_before_spawn_leaves_no_untracked_handshake_task() {
        let (listener, pause, client) = paused_listener_after_accept().await;
        let shared = listener.shared.clone();
        drop(listener);
        pause.release.notify_one();
        wait_accept_loop_exited(&shared).await;
        assert_accept_cleanup(&shared);

        let mut client = client;
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("client must observe listener teardown promptly");
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "accepted connection must be closed without a handshake"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn shutdown_after_accept_before_spawn_rejects_task() {
        let (listener, pause, client) = paused_listener_after_accept().await;
        let shared = listener.shared.clone();
        let shutdown = tokio::spawn(async move {
            listener.shutdown().await;
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while !shared.is_shutting_down() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("shutdown must start while accept loop is paused");
        pause.release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), shutdown)
            .await
            .expect("listener shutdown timed out")
            .expect("listener shutdown task panicked");
        wait_accept_loop_exited(&shared).await;
        assert_accept_cleanup(&shared);

        let mut client = client;
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("client must observe listener teardown promptly");
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "accepted connection must be closed without a handshake"
        );
    }
}
