// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Test-only in-memory loopback Matrix signaling and RTC transport backends.
//!
//! This module lives only in integration tests and is never compiled into the
//! runtime library or a release binary. It implements the same authenticated
//! sender metadata, message validation and DTLS-fingerprint binding semantics
//! as the production boundaries.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use mxcat_matrix::identity::{DeviceKey, UserId};
use mxcat_protocol::{EnrollmentMessage, Message};
use mxcat_rtc::{
    CandidateInit, CandidateKind, CandidateOutcome, DtlsFingerprint, Generation as RtcGeneration,
    LocalCandidateEvent, LocalDescriptionSignal, NetworkPolicy, RemoteCandidate, RemoteDescription,
    SIGNAL_VERSION, SdpType, SignalingEvent, TurnCredentialProvider,
};
use mxcat_runtime::engine::backend::BackendFuture;
use mxcat_runtime::engine::rtc::RtcFuture;
use mxcat_runtime::store::{
    APPROVALS_SCHEMA_VERSION, ApprovalState, ApprovedDevice, AuditLog, StoredCredentials,
};
use mxcat_runtime::{
    DeviceVerificationMark, DeviceVerificationState, DirectoryDevice, EngineError,
    InboundEnrollment, InboundEvent, InboundProtocol, LoginStart, LoginStartRequest, MatrixBackend,
    OwnIdentity, PathEnv, ProfilePaths, ProfileStateStore, RefreshOutcome, RestoredState,
    RtcBackend, RtcChannel, RtcPeer, RtcRole, RtcSessionRequest, SasEmojiPrompt, SasPrompt,
    SecretKeyProvider, StateStore, StoreError, TurnCredentialsLease, VerificationCancelKind,
    VerificationSnapshot, VerificationStatus,
};
use mxcat_runtime::{SecretText, ServicePolicyRecord};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub mod http_ws;

#[derive(Clone, Default)]
pub struct FastKeyProvider;

impl SecretKeyProvider for FastKeyProvider {
    fn derive_keys(&self, salt: &[u8; 16], out: &mut [u8; 64]) -> Result<(), StoreError> {
        use sha2::{Digest, Sha256};
        let mut first = Sha256::new();
        first.update(b"mxcat-engine-test-key");
        first.update(salt);
        let a = first.finalize();
        let mut second = Sha256::new();
        second.update(a);
        second.update(b"second-block");
        let b = second.finalize();
        out[..32].copy_from_slice(&a);
        out[32..].copy_from_slice(&b);
        Ok(())
    }
}

pub struct EngineEnv {
    pub base: PathBuf,
    pub env: PathEnv,
}

impl EngineEnv {
    pub fn new(label: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("mxcat-engine-{label}-{}-{id}", std::process::id()));
        fs::create_dir_all(&base).expect("create base");
        set_mode(&base, 0o700);
        for name in ["home", "config", "state", "runtime"] {
            let path = base.join(name);
            fs::create_dir_all(&path).expect("create env dir");
            set_mode(&path, 0o700);
        }
        let env = PathEnv {
            home: Some(base.join("home")),
            xdg_config_home: Some(base.join("config")),
            xdg_state_home: Some(base.join("state")),
            xdg_runtime_dir: Some(base.join("runtime")),
        };
        Self { base, env }
    }

    pub fn paths(&self, profile: &str) -> ProfilePaths {
        self.env.resolve(profile).expect("resolve paths")
    }

    pub fn store(&self, paths: &ProfilePaths) -> Arc<dyn StateStore> {
        Arc::new(ProfileStateStore::open(paths, Arc::new(FastKeyProvider)).expect("open store"))
    }
}

impl Drop for EngineEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

#[derive(Default)]
struct ControlledStoreBlock {
    armed: bool,
    skip_calls: usize,
    entered: bool,
    released: bool,
}

pub struct ControlledStore {
    inner: Arc<dyn StateStore>,
    fail_credentials_save: AtomicBool,
    fail_enrollment_replay_save: AtomicBool,
    fail_approval_save: AtomicBool,
    fail_audit_save: AtomicBool,
    fail_audit_load: AtomicBool,
    fail_device_trust_save: AtomicBool,
    fail_service_policy_save: AtomicBool,
    fail_account_binding_save: AtomicBool,
    fail_delete_credentials: AtomicBool,
    fail_mark_credentials_revoked: AtomicBool,
    block: Arc<(Mutex<ControlledStoreBlock>, Condvar)>,
    audit_block: Arc<(Mutex<ControlledStoreBlock>, Condvar)>,
    policy_load_block: Arc<(Mutex<ControlledStoreBlock>, Condvar)>,
    policy_save_block: Arc<(Mutex<ControlledStoreBlock>, Condvar)>,
    delete_block: Arc<(Mutex<ControlledStoreBlock>, Condvar)>,
    is_locked_block: Arc<(Mutex<ControlledStoreBlock>, Condvar)>,
    is_locked_after_read_block: Arc<(Mutex<ControlledStoreBlock>, Condvar)>,
    store_lock_block: Arc<(Mutex<ControlledStoreBlock>, Condvar)>,
    load_credentials_block: Arc<(Mutex<ControlledStoreBlock>, Condvar)>,
    save_credentials_block: Arc<(Mutex<ControlledStoreBlock>, Condvar)>,
}

impl ControlledStore {
    pub fn new(inner: Arc<dyn StateStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            fail_credentials_save: AtomicBool::new(false),
            fail_enrollment_replay_save: AtomicBool::new(false),
            fail_approval_save: AtomicBool::new(false),
            fail_audit_save: AtomicBool::new(false),
            fail_audit_load: AtomicBool::new(false),
            fail_device_trust_save: AtomicBool::new(false),
            fail_service_policy_save: AtomicBool::new(false),
            fail_account_binding_save: AtomicBool::new(false),
            fail_delete_credentials: AtomicBool::new(false),
            fail_mark_credentials_revoked: AtomicBool::new(false),
            block: Arc::new((Mutex::new(ControlledStoreBlock::default()), Condvar::new())),
            audit_block: Arc::new((Mutex::new(ControlledStoreBlock::default()), Condvar::new())),
            policy_load_block: Arc::new((
                Mutex::new(ControlledStoreBlock::default()),
                Condvar::new(),
            )),
            policy_save_block: Arc::new((
                Mutex::new(ControlledStoreBlock::default()),
                Condvar::new(),
            )),
            delete_block: Arc::new((Mutex::new(ControlledStoreBlock::default()), Condvar::new())),
            is_locked_block: Arc::new((
                Mutex::new(ControlledStoreBlock::default()),
                Condvar::new(),
            )),
            is_locked_after_read_block: Arc::new((
                Mutex::new(ControlledStoreBlock::default()),
                Condvar::new(),
            )),
            store_lock_block: Arc::new((
                Mutex::new(ControlledStoreBlock::default()),
                Condvar::new(),
            )),
            load_credentials_block: Arc::new((
                Mutex::new(ControlledStoreBlock::default()),
                Condvar::new(),
            )),
            save_credentials_block: Arc::new((
                Mutex::new(ControlledStoreBlock::default()),
                Condvar::new(),
            )),
        })
    }

    pub fn set_fail_credentials_save(&self, fail: bool) {
        self.fail_credentials_save.store(fail, Ordering::SeqCst);
    }

    pub fn set_fail_delete_credentials(&self, fail: bool) {
        self.fail_delete_credentials.store(fail, Ordering::SeqCst);
    }

    pub fn set_fail_mark_credentials_revoked(&self, fail: bool) {
        self.fail_mark_credentials_revoked
            .store(fail, Ordering::SeqCst);
    }

    pub fn set_fail_enrollment_replay_save(&self, fail: bool) {
        self.fail_enrollment_replay_save
            .store(fail, Ordering::SeqCst);
    }

    pub fn set_fail_approval_save(&self, fail: bool) {
        self.fail_approval_save.store(fail, Ordering::SeqCst);
    }

    pub fn set_fail_audit_save(&self, fail: bool) {
        self.fail_audit_save.store(fail, Ordering::SeqCst);
    }

    pub fn set_fail_audit_load(&self, fail: bool) {
        self.fail_audit_load.store(fail, Ordering::SeqCst);
    }

    pub fn arm_block_next_audit_save(&self) {
        let mut state = self.audit_block.0.lock().unwrap();
        state.armed = true;
        state.skip_calls = 0;
        state.entered = false;
        state.released = false;
    }

    pub fn wait_for_blocked_audit_save(&self, timeout: Duration) -> bool {
        let (lock, condvar) = &*self.audit_block;
        let mut state = lock.lock().unwrap();
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if state.entered {
                return true;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, result) = condvar.wait_timeout(state, remaining).unwrap();
            state = next;
            if result.timed_out() && !state.entered {
                return false;
            }
        }
    }

    pub fn release_blocked_audit_save(&self) {
        let mut state = self.audit_block.0.lock().unwrap();
        state.released = true;
        self.audit_block.1.notify_all();
    }

    pub fn set_fail_device_trust_save(&self, fail: bool) {
        self.fail_device_trust_save.store(fail, Ordering::SeqCst);
    }

    pub fn set_fail_service_policy_save(&self, fail: bool) {
        self.fail_service_policy_save.store(fail, Ordering::SeqCst);
    }

    pub fn set_fail_account_binding_save(&self, fail: bool) {
        self.fail_account_binding_save.store(fail, Ordering::SeqCst);
    }

    pub fn arm_block_next_approval_save(&self) {
        let mut state = self.block.0.lock().unwrap();
        state.armed = true;
        state.skip_calls = 0;
        state.entered = false;
        state.released = false;
    }

    pub fn wait_for_blocked_approval_save(&self, timeout: Duration) -> bool {
        let (lock, condvar) = &*self.block;
        let mut state = lock.lock().unwrap();
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if state.entered {
                return true;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, result) = condvar.wait_timeout(state, remaining).unwrap();
            state = next;
            if result.timed_out() && !state.entered {
                return false;
            }
        }
    }

    pub fn release_blocked_approval_save(&self) {
        let mut state = self.block.0.lock().unwrap();
        state.released = true;
        self.block.1.notify_all();
    }

    pub fn arm_block_next_service_policy_load(&self) {
        self.arm_block_service_policy_load_after(0);
    }

    pub fn arm_block_service_policy_load_after(&self, skip_calls: usize) {
        let mut state = self.policy_load_block.0.lock().unwrap();
        state.armed = true;
        state.skip_calls = skip_calls;
        state.entered = false;
        state.released = false;
    }

    pub fn wait_for_blocked_service_policy_load(&self, timeout: Duration) -> bool {
        let (lock, condvar) = &*self.policy_load_block;
        let mut state = lock.lock().unwrap();
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if state.entered {
                return true;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, result) = condvar.wait_timeout(state, remaining).unwrap();
            state = next;
            if result.timed_out() && !state.entered {
                return false;
            }
        }
    }

    pub fn release_blocked_service_policy_load(&self) {
        let mut state = self.policy_load_block.0.lock().unwrap();
        state.released = true;
        self.policy_load_block.1.notify_all();
    }

    fn block_service_policy_load_if_armed(&self) {
        let (lock, condvar) = &*self.policy_load_block;
        let mut state = lock.lock().unwrap();
        if !state.armed {
            return;
        }
        if state.skip_calls > 0 {
            state.skip_calls -= 1;
            return;
        }
        state.armed = false;
        state.entered = true;
        condvar.notify_all();
        while !state.released {
            state = condvar.wait(state).unwrap();
        }
    }

    pub fn arm_block_next_service_policy_save(&self) {
        let mut state = self.policy_save_block.0.lock().unwrap();
        state.armed = true;
        state.skip_calls = 0;
        state.entered = false;
        state.released = false;
    }

    pub fn wait_for_blocked_service_policy_save(&self, timeout: Duration) -> bool {
        let (lock, condvar) = &*self.policy_save_block;
        let mut state = lock.lock().unwrap();
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if state.entered {
                return true;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, result) = condvar.wait_timeout(state, remaining).unwrap();
            state = next;
            if result.timed_out() && !state.entered {
                return false;
            }
        }
    }

    pub fn release_blocked_service_policy_save(&self) {
        let mut state = self.policy_save_block.0.lock().unwrap();
        state.released = true;
        self.policy_save_block.1.notify_all();
    }

    fn block_service_policy_save_if_armed(&self) {
        let (lock, condvar) = &*self.policy_save_block;
        let mut state = lock.lock().unwrap();
        if !state.armed {
            return;
        }
        state.armed = false;
        state.entered = true;
        condvar.notify_all();
        while !state.released {
            state = condvar.wait(state).unwrap();
        }
    }

    pub fn arm_block_next_delete_credentials(&self) {
        let mut state = self.delete_block.0.lock().unwrap();
        state.armed = true;
        state.skip_calls = 0;
        state.entered = false;
        state.released = false;
    }

    /// Block the `skip_calls + 1`th subsequent `is_locked` call until released.
    pub fn arm_block_is_locked_after(&self, skip_calls: usize) {
        let mut state = self.is_locked_block.0.lock().unwrap();
        state.armed = true;
        state.skip_calls = skip_calls;
        state.entered = false;
        state.released = false;
    }

    pub fn wait_for_blocked_is_locked(&self, timeout: Duration) -> bool {
        let (lock, condvar) = &*self.is_locked_block;
        let mut state = lock.lock().unwrap();
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if state.entered {
                return true;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, result) = condvar.wait_timeout(state, remaining).unwrap();
            state = next;
            if result.timed_out() && !state.entered {
                return false;
            }
        }
    }

    pub fn release_blocked_is_locked(&self) {
        let mut state = self.is_locked_block.0.lock().unwrap();
        state.released = true;
        self.is_locked_block.1.notify_all();
    }

    pub fn wait_for_blocked_delete_credentials(&self, timeout: Duration) -> bool {
        let (lock, condvar) = &*self.delete_block;
        let mut state = lock.lock().unwrap();
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if state.entered {
                return true;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, result) = condvar.wait_timeout(state, remaining).unwrap();
            state = next;
            if result.timed_out() && !state.entered {
                return false;
            }
        }
    }

    pub fn release_blocked_delete_credentials(&self) {
        let mut state = self.delete_block.0.lock().unwrap();
        state.released = true;
        self.delete_block.1.notify_all();
    }

    fn block_delete_credentials_if_armed(&self) {
        let (lock, condvar) = &*self.delete_block;
        let mut state = lock.lock().unwrap();
        if !state.armed {
            return;
        }
        state.armed = false;
        state.entered = true;
        condvar.notify_all();
        while !state.released {
            state = condvar.wait(state).unwrap();
        }
    }

    pub fn arm_block_next_is_locked_after_read(&self) {
        let mut state = self.is_locked_after_read_block.0.lock().unwrap();
        state.armed = true;
        state.skip_calls = 0;
        state.entered = false;
        state.released = false;
    }

    pub fn wait_for_blocked_is_locked_after_read(&self, timeout: Duration) -> bool {
        let (lock, condvar) = &*self.is_locked_after_read_block;
        let mut state = lock.lock().unwrap();
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if state.entered {
                return true;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, result) = condvar.wait_timeout(state, remaining).unwrap();
            state = next;
            if result.timed_out() && !state.entered {
                return false;
            }
        }
    }

    pub fn release_blocked_is_locked_after_read(&self) {
        let mut state = self.is_locked_after_read_block.0.lock().unwrap();
        state.released = true;
        self.is_locked_after_read_block.1.notify_all();
    }

    fn block_is_locked_after_read_if_armed(&self) {
        let (lock, condvar) = &*self.is_locked_after_read_block;
        let mut state = lock.lock().unwrap();
        if !state.armed {
            return;
        }
        if state.skip_calls > 0 {
            state.skip_calls -= 1;
            return;
        }
        state.armed = false;
        state.entered = true;
        condvar.notify_all();
        while !state.released {
            state = condvar.wait(state).unwrap();
        }
    }

    pub fn arm_block_next_store_lock(&self) {
        let mut state = self.store_lock_block.0.lock().unwrap();
        state.armed = true;
        state.skip_calls = 0;
        state.entered = false;
        state.released = false;
    }

    pub fn wait_for_blocked_store_lock(&self, timeout: Duration) -> bool {
        let (lock, condvar) = &*self.store_lock_block;
        let mut state = lock.lock().unwrap();
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if state.entered {
                return true;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, result) = condvar.wait_timeout(state, remaining).unwrap();
            state = next;
            if result.timed_out() && !state.entered {
                return false;
            }
        }
    }

    pub fn release_blocked_store_lock(&self) {
        let mut state = self.store_lock_block.0.lock().unwrap();
        state.released = true;
        self.store_lock_block.1.notify_all();
    }

    fn block_store_lock_if_armed(&self) {
        let (lock, condvar) = &*self.store_lock_block;
        let mut state = lock.lock().unwrap();
        if !state.armed {
            return;
        }
        state.armed = false;
        state.entered = true;
        condvar.notify_all();
        while !state.released {
            state = condvar.wait(state).unwrap();
        }
    }

    pub fn arm_block_next_load_credentials(&self) {
        let mut state = self.load_credentials_block.0.lock().unwrap();
        state.armed = true;
        state.skip_calls = 0;
        state.entered = false;
        state.released = false;
    }

    pub fn wait_for_blocked_load_credentials(&self, timeout: Duration) -> bool {
        let (lock, condvar) = &*self.load_credentials_block;
        let mut state = lock.lock().unwrap();
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if state.entered {
                return true;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, result) = condvar.wait_timeout(state, remaining).unwrap();
            state = next;
            if result.timed_out() && !state.entered {
                return false;
            }
        }
    }

    pub fn release_blocked_load_credentials(&self) {
        let mut state = self.load_credentials_block.0.lock().unwrap();
        state.released = true;
        self.load_credentials_block.1.notify_all();
    }

    fn block_load_credentials_if_armed(&self) {
        let (lock, condvar) = &*self.load_credentials_block;
        let mut state = lock.lock().unwrap();
        if !state.armed {
            return;
        }
        state.armed = false;
        state.entered = true;
        condvar.notify_all();
        while !state.released {
            state = condvar.wait(state).unwrap();
        }
    }

    pub fn arm_block_next_save_credentials(&self) {
        let mut state = self.save_credentials_block.0.lock().unwrap();
        state.armed = true;
        state.skip_calls = 0;
        state.entered = false;
        state.released = false;
    }

    pub fn wait_for_blocked_save_credentials(&self, timeout: Duration) -> bool {
        let (lock, condvar) = &*self.save_credentials_block;
        let mut state = lock.lock().unwrap();
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if state.entered {
                return true;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, result) = condvar.wait_timeout(state, remaining).unwrap();
            state = next;
            if result.timed_out() && !state.entered {
                return false;
            }
        }
    }

    pub fn release_blocked_save_credentials(&self) {
        let mut state = self.save_credentials_block.0.lock().unwrap();
        state.released = true;
        self.save_credentials_block.1.notify_all();
    }

    fn block_save_credentials_if_armed(&self) {
        let (lock, condvar) = &*self.save_credentials_block;
        let mut state = lock.lock().unwrap();
        if !state.armed {
            return;
        }
        state.armed = false;
        state.entered = true;
        condvar.notify_all();
        while !state.released {
            state = condvar.wait(state).unwrap();
        }
    }

    fn block_is_locked_if_armed(&self) {
        let (lock, condvar) = &*self.is_locked_block;
        let mut state = lock.lock().unwrap();
        if !state.armed {
            return;
        }
        if state.skip_calls > 0 {
            state.skip_calls -= 1;
            return;
        }
        state.armed = false;
        state.entered = true;
        condvar.notify_all();
        while !state.released {
            state = condvar.wait(state).unwrap();
        }
    }

    fn block_approval_save_if_armed(&self) {
        let (lock, condvar) = &*self.block;
        let mut state = lock.lock().unwrap();
        if !state.armed {
            return;
        }
        state.armed = false;
        state.entered = true;
        condvar.notify_all();
        while !state.released {
            state = condvar.wait(state).unwrap();
        }
    }

    fn block_audit_save_if_armed(&self) {
        let (lock, condvar) = &*self.audit_block;
        let mut state = lock.lock().unwrap();
        if !state.armed {
            return;
        }
        state.armed = false;
        state.entered = true;
        condvar.notify_all();
        while !state.released {
            state = condvar.wait(state).unwrap();
        }
    }
}

impl StateStore for ControlledStore {
    fn load_credentials(&self) -> Result<Option<StoredCredentials>, StoreError> {
        self.block_load_credentials_if_armed();
        self.inner.load_credentials()
    }

    fn save_credentials(&self, credentials: &StoredCredentials) -> Result<(), StoreError> {
        self.block_save_credentials_if_armed();
        if self.fail_credentials_save.load(Ordering::SeqCst) {
            return Err(StoreError::Io("injected credentials save failure".into()));
        }
        self.inner.save_credentials(credentials)
    }

    fn delete_credentials(&self) -> Result<(), StoreError> {
        self.block_delete_credentials_if_armed();
        if self.fail_delete_credentials.load(Ordering::SeqCst) {
            return Err(StoreError::Io("injected credential delete failure".into()));
        }
        self.inner.delete_credentials()
    }

    fn delete_credentials_while_locked(&self) -> Result<(), StoreError> {
        self.block_delete_credentials_if_armed();
        if self.fail_delete_credentials.load(Ordering::SeqCst) {
            return Err(StoreError::Io("injected credential delete failure".into()));
        }
        self.inner.delete_credentials_while_locked()
    }

    fn load_approvals(&self) -> Result<ApprovalState, StoreError> {
        self.inner.load_approvals()
    }

    fn save_approvals(&self, approvals: &ApprovalState) -> Result<(), StoreError> {
        if self.fail_approval_save.load(Ordering::SeqCst) {
            return Err(StoreError::Io("injected approval save failure".into()));
        }
        self.block_approval_save_if_armed();
        self.inner.save_approvals(approvals)
    }

    fn load_service_policies(&self) -> Result<mxcat_runtime::ServicePolicyState, StoreError> {
        self.block_service_policy_load_if_armed();
        self.inner.load_service_policies()
    }

    fn save_service_policy(
        &self,
        record: &mxcat_runtime::ServicePolicyRecord,
    ) -> Result<(), StoreError> {
        self.block_service_policy_save_if_armed();
        if self.fail_service_policy_save.load(Ordering::SeqCst) {
            return Err(StoreError::Io("injected policy save failure".into()));
        }
        self.inner.save_service_policy(record)
    }

    fn load_audit_log(&self) -> Result<AuditLog, StoreError> {
        if self.fail_audit_load.load(Ordering::SeqCst) {
            return Err(StoreError::Io("injected audit load failure".into()));
        }
        self.inner.load_audit_log()
    }

    fn save_audit_log(&self, audit: &AuditLog) -> Result<(), StoreError> {
        self.block_audit_save_if_armed();
        if self.fail_audit_save.load(Ordering::SeqCst) {
            return Err(StoreError::Io("injected audit save failure".into()));
        }
        self.inner.save_audit_log(audit)
    }

    fn unlock(&self, passphrase: &str) -> Result<(), StoreError> {
        self.inner.unlock(passphrase)
    }

    fn unlock_for_new_login(&self, passphrase: &str) -> Result<(), StoreError> {
        self.inner.unlock_for_new_login(passphrase)
    }

    fn lock(&self) {
        self.block_store_lock_if_armed();
        self.inner.lock();
    }

    fn is_locked(&self) -> bool {
        self.block_is_locked_if_armed();
        let locked = self.inner.is_locked();
        self.block_is_locked_after_read_if_armed();
        locked
    }

    fn key_material_unlocked(&self) -> bool {
        self.inner.key_material_unlocked()
    }

    fn load_device_trust(&self) -> Result<mxcat_runtime::DeviceTrustState, StoreError> {
        self.inner.load_device_trust()
    }

    fn save_device_trust(&self, trust: &mxcat_runtime::DeviceTrustState) -> Result<(), StoreError> {
        if self.fail_device_trust_save.load(Ordering::SeqCst) {
            return Err(StoreError::Io("injected device trust save failure".into()));
        }
        self.inner.save_device_trust(trust)
    }

    fn load_account_binding(&self) -> Result<Option<mxcat_runtime::AccountBinding>, StoreError> {
        self.inner.load_account_binding()
    }

    fn save_account_binding(
        &self,
        binding: &mxcat_runtime::AccountBinding,
    ) -> Result<(), StoreError> {
        if self.fail_account_binding_save.load(Ordering::SeqCst) {
            return Err(StoreError::Io(
                "injected account binding save failure".into(),
            ));
        }
        self.inner.save_account_binding(binding)
    }

    fn delete_account_binding(&self) -> Result<(), StoreError> {
        self.inner.delete_account_binding()
    }

    fn load_enrollment_replay(
        &self,
    ) -> Result<mxcat_runtime::store::EnrollmentReplayState, StoreError> {
        self.inner.load_enrollment_replay()
    }

    fn save_enrollment_replay(
        &self,
        replay: &mxcat_runtime::store::EnrollmentReplayState,
    ) -> Result<(), StoreError> {
        if self.fail_enrollment_replay_save.load(Ordering::SeqCst) {
            return Err(StoreError::Io(
                "injected enrollment replay save failure".into(),
            ));
        }
        self.inner.save_enrollment_replay(replay)
    }

    fn load_restored(&self) -> Result<RestoredState, StoreError> {
        self.inner.load_restored()
    }

    fn approval_poison_reason(&self) -> Result<Option<String>, StoreError> {
        self.inner.approval_poison_reason()
    }

    fn mark_approvals_poisoned(&self, reason: &str) -> Result<(), StoreError> {
        self.inner.mark_approvals_poisoned(reason)
    }

    fn credentials_revoked_reason(&self) -> Result<Option<String>, StoreError> {
        self.inner.credentials_revoked_reason()
    }

    fn mark_credentials_revoked(&self, reason: &str) -> Result<(), StoreError> {
        if self.fail_mark_credentials_revoked.load(Ordering::SeqCst) {
            return Err(StoreError::Io(
                "injected credential revocation marker failure".into(),
            ));
        }
        self.inner.mark_credentials_revoked(reason)
    }

    fn clear_credentials_revoked(&self) -> Result<(), StoreError> {
        self.inner.clear_credentials_revoked()
    }

    fn active_credentials_revoked_reason(&self) -> Result<Option<String>, StoreError> {
        self.inner.active_credentials_revoked_reason()
    }
}

pub fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set permissions");
}

pub fn credentials_for(user: &str, device: &str) -> StoredCredentials {
    StoredCredentials {
        schema_version: 1,
        user_id: user.to_owned(),
        device_id: device.to_owned(),
        homeserver: "https://matrix.example.org".to_owned(),
        access_token: SecretText::new(format!("access-{device}")),
        refresh_token: Some(SecretText::new(format!("refresh-{device}"))),
        oauth_session_json: None,
        access_token_expires_at_ms: None,
        saved_at_ms: 1,
    }
}

pub fn approvals_for(peers: &[(&str, &str)]) -> ApprovalState {
    approvals_and_approvers(peers, &[])
}

pub fn approvals_and_approvers(
    peers: &[(&str, &str)],
    approvers: &[(&str, &str)],
) -> ApprovalState {
    ApprovalState {
        schema_version: APPROVALS_SCHEMA_VERSION,
        approved_devices: peers
            .iter()
            .map(|(device, fingerprint)| ApprovedDevice {
                device_id: (*device).to_owned(),
                key_fingerprint: (*fingerprint).to_owned(),
                delegated_by: None,
                approved_at_ms: 10,
            })
            .collect(),
        approvers: approvers
            .iter()
            .map(
                |(device, fingerprint)| mxcat_runtime::store::ApproverRecord {
                    device_id: (*device).to_owned(),
                    key_fingerprint: (*fingerprint).to_owned(),
                    granted_at_ms: 10,
                },
            )
            .collect(),
    }
}

pub fn device_v1_policy(service: &str) -> ServicePolicyRecord {
    ServicePolicyRecord {
        schema_version: 1,
        service: service.to_owned(),
        required_method: "device-v1".to_owned(),
        require_verified_device: true,
    }
}

pub fn key_fingerprint(device_key: &str) -> String {
    DeviceKey::parse(device_key)
        .expect("valid device key")
        .full_fingerprint()
}

pub fn short_key_fingerprint(device_key: &str) -> String {
    DeviceKey::parse(device_key)
        .expect("valid device key")
        .short_fingerprint()
}

#[derive(Clone)]
pub struct LoopbackDevice {
    pub user_id: String,
    pub label: Option<String>,
    pub key: String,
    pub verified: bool,
    pub cross_signed_by_owner: bool,
}

fn loopback_protocol_event(
    guard: &HubState,
    sender_device: &str,
    recipient: &str,
    message: Message,
) -> Result<InboundEvent, EngineError> {
    let sender = guard
        .devices
        .get(sender_device)
        .ok_or_else(|| EngineError::Backend("unknown loopback sender".into()))?;
    let key = DeviceKey::parse(&sender.key)
        .map_err(|_| EngineError::Backend("invalid loopback key".into()))?;
    let fingerprint = key.full_fingerprint();
    let approved = guard
        .inbound_approval_overrides
        .get(sender_device)
        .copied()
        .unwrap_or_else(|| {
            guard
                .synced_approvals
                .iter()
                .rev()
                .find(|(device, _)| device == recipient)
                .is_some_and(|(_, approvals)| {
                    approvals.approved_devices.iter().any(|device| {
                        device.device_id == sender_device && device.key_fingerprint == fingerprint
                    })
                })
        });
    Ok(InboundEvent::Protocol(InboundProtocol {
        sender_device: sender_device.to_owned(),
        sender_key: sender.key.clone(),
        sender_key_fingerprint: fingerprint,
        verified: sender.verified,
        approved,
        message,
    }))
}

struct PendingRtc {
    conn_to_list_rx: mpsc::Receiver<Vec<u8>>,
    list_to_conn_tx: mpsc::Sender<Vec<u8>>,
    incoming_rx: mpsc::Receiver<LoopbackStreamEndpoint>,
    link: CancellationToken,
}

pub struct LoopbackHub {
    inner: Mutex<HubState>,
}

pub struct ListDevicesBlock {
    entered: Arc<tokio::sync::Semaphore>,
    release: Arc<tokio::sync::Semaphore>,
}

impl ListDevicesBlock {
    pub async fn wait_entered(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, self.entered.acquire())
            .await
            .is_ok_and(|permit| permit.is_ok())
    }

    pub fn release(&self) {
        self.release.add_permits(1);
    }
}

struct ListDevicesGate {
    device_id: String,
    block: ListDevicesBlock,
}

#[derive(Clone, Debug)]
pub enum LoopbackVerificationStartError {
    Unsupported(String),
    Denied(String),
    Backend(String),
}

struct LoopbackVerification {
    device: String,
    status: VerificationStatus,
    poll_script: VecDeque<VerificationStatus>,
}

struct HubState {
    inboxes: BTreeMap<String, mpsc::UnboundedSender<InboundEvent>>,
    devices: BTreeMap<String, LoopbackDevice>,
    frozen_control: BTreeSet<String>,
    tamper_hello_method: Option<String>,
    fail_protocol_once: BTreeSet<(String, String)>,
    drop_protocol_once: BTreeSet<(String, String)>,
    forge_ready_devices: BTreeSet<String>,
    drop_ready_control_devices: BTreeSet<String>,
    rtc_pending: BTreeMap<String, PendingRtc>,
    turn_scripts: BTreeMap<String, VecDeque<Result<TurnCredentialsLease, String>>>,
    turn_lease_calls: BTreeMap<String, usize>,
    turn_refresh_calls: BTreeMap<String, usize>,
    turn_provider_results: BTreeMap<String, String>,
    turn_policies: BTreeMap<String, Vec<String>>,
    enrollment_sent: Vec<(String, String, EnrollmentMessage)>,
    protocol_sent: Vec<(String, String, Message)>,
    synced_approvals: Vec<(String, ApprovalState)>,
    inbound_approval_overrides: BTreeMap<String, bool>,
    path_kind_errors: BTreeMap<String, String>,
    wait_connected_no_ice_path: BTreeMap<String, String>,
    create_session_no_ice_path: BTreeMap<String, String>,
    candidate_gated_devices: BTreeSet<String>,
    local_candidate_devices: BTreeSet<String>,
    remote_candidate_gates: BTreeMap<String, ListDevicesBlock>,
    stalled_ice_gathering_devices: BTreeSet<String>,
    applied_remote_candidates: BTreeMap<String, usize>,
    applied_candidate_strings: BTreeMap<String, Vec<String>>,
    fail_approval_sync: BTreeSet<String>,
    defer_rtc_offer_until_ice_done: BTreeSet<String>,
    deferred_protocol: BTreeMap<String, (String, Message)>,
    wait_connected_stalled: BTreeSet<String>,
    multi_local_candidate_devices: BTreeSet<String>,
    verifications: BTreeMap<String, LoopbackVerification>,
    verification_scripts: BTreeMap<String, VecDeque<VerificationStatus>>,
    verification_start_errors: BTreeMap<String, LoopbackVerificationStartError>,
    verification_mismatch_errors: BTreeMap<String, String>,
    verification_confirm_calls: BTreeMap<String, usize>,
    verification_mismatch_calls: BTreeMap<String, usize>,
    verification_cancel_calls: BTreeMap<String, usize>,
    verification_counter: u64,
    list_devices_calls: usize,
    list_devices_calls_by_device: BTreeMap<String, usize>,
    list_devices_errors: BTreeMap<String, String>,
    list_devices_gates: VecDeque<ListDevicesGate>,
    verification_cancel_gates: VecDeque<ListDevicesGate>,
    mark_device_verified_gates: VecDeque<ListDevicesGate>,
}

impl LoopbackHub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(HubState {
                inboxes: BTreeMap::new(),
                devices: BTreeMap::new(),
                frozen_control: BTreeSet::new(),
                tamper_hello_method: None,
                fail_protocol_once: BTreeSet::new(),
                drop_protocol_once: BTreeSet::new(),
                forge_ready_devices: BTreeSet::new(),
                drop_ready_control_devices: BTreeSet::new(),
                rtc_pending: BTreeMap::new(),
                turn_scripts: BTreeMap::new(),
                turn_lease_calls: BTreeMap::new(),
                turn_refresh_calls: BTreeMap::new(),
                turn_provider_results: BTreeMap::new(),
                turn_policies: BTreeMap::new(),
                enrollment_sent: Vec::new(),
                protocol_sent: Vec::new(),
                synced_approvals: Vec::new(),
                inbound_approval_overrides: BTreeMap::new(),
                path_kind_errors: BTreeMap::new(),
                wait_connected_no_ice_path: BTreeMap::new(),
                create_session_no_ice_path: BTreeMap::new(),
                candidate_gated_devices: BTreeSet::new(),
                local_candidate_devices: BTreeSet::new(),
                remote_candidate_gates: BTreeMap::new(),
                stalled_ice_gathering_devices: BTreeSet::new(),
                applied_remote_candidates: BTreeMap::new(),
                applied_candidate_strings: BTreeMap::new(),
                fail_approval_sync: BTreeSet::new(),
                defer_rtc_offer_until_ice_done: BTreeSet::new(),
                deferred_protocol: BTreeMap::new(),
                wait_connected_stalled: BTreeSet::new(),
                multi_local_candidate_devices: BTreeSet::new(),
                verifications: BTreeMap::new(),
                verification_scripts: BTreeMap::new(),
                verification_start_errors: BTreeMap::new(),
                verification_mismatch_errors: BTreeMap::new(),
                verification_confirm_calls: BTreeMap::new(),
                verification_mismatch_calls: BTreeMap::new(),
                verification_cancel_calls: BTreeMap::new(),
                verification_counter: 0,
                list_devices_calls: 0,
                list_devices_calls_by_device: BTreeMap::new(),
                list_devices_errors: BTreeMap::new(),
                list_devices_gates: VecDeque::new(),
                verification_cancel_gates: VecDeque::new(),
                mark_device_verified_gates: VecDeque::new(),
            }),
        })
    }

    pub fn add_device(
        &self,
        user_id: &str,
        device_id: &str,
        key: &str,
        label: Option<&str>,
        verified: bool,
    ) {
        self.inner.lock().unwrap().devices.insert(
            device_id.to_owned(),
            LoopbackDevice {
                user_id: user_id.to_owned(),
                label: label.map(str::to_owned),
                key: key.to_owned(),
                verified,
                cross_signed_by_owner: false,
            },
        );
    }

    pub fn set_verified(&self, device_id: &str, verified: bool) {
        if let Some(device) = self.inner.lock().unwrap().devices.get_mut(device_id) {
            device.verified = verified;
        }
    }

    pub fn device_verified(&self, device_id: &str) -> Option<bool> {
        self.inner
            .lock()
            .unwrap()
            .devices
            .get(device_id)
            .map(|device| device.verified)
    }

    /// Override the backend-reported approval flag for inbound protocol events
    /// sent by `sender_device`, independently of local engine approval state.
    pub fn set_inbound_approval(&self, sender_device: &str, approved: bool) {
        self.inner
            .lock()
            .unwrap()
            .inbound_approval_overrides
            .insert(sender_device.to_owned(), approved);
    }

    pub fn set_device_key(&self, device_id: &str, key: &str, verified: bool) {
        if let Some(device) = self.inner.lock().unwrap().devices.get_mut(device_id) {
            device.key = key.to_owned();
            device.verified = verified;
        }
    }

    pub fn remove_device(&self, device_id: &str) {
        self.inner.lock().unwrap().devices.remove(device_id);
    }

    pub fn set_cross_signed_by_owner(&self, device_id: &str, cross_signed_by_owner: bool) {
        if let Some(device) = self.inner.lock().unwrap().devices.get_mut(device_id) {
            device.cross_signed_by_owner = cross_signed_by_owner;
        }
    }

    pub fn sent_enrollments(&self) -> Vec<(String, String, EnrollmentMessage)> {
        self.inner.lock().unwrap().enrollment_sent.clone()
    }

    pub fn sent_protocol(&self) -> Vec<(String, String, Message)> {
        self.inner.lock().unwrap().protocol_sent.clone()
    }

    /// Inject one protocol event straight into a device inbox with explicit
    /// authenticated sender verification/approval flags.
    pub fn inject_protocol(
        &self,
        sender_device: &str,
        recipient: &str,
        verified: bool,
        approved: bool,
        message: Message,
    ) {
        let guard = self.inner.lock().unwrap();
        let Some(sender) = guard.devices.get(sender_device) else {
            return;
        };
        let fingerprint = key_fingerprint(&sender.key);
        let event = InboundEvent::Protocol(InboundProtocol {
            sender_device: sender_device.to_owned(),
            sender_key: sender.key.clone(),
            sender_key_fingerprint: fingerprint,
            verified,
            approved,
            message,
        });
        if let Some(inbox) = guard.inboxes.get(recipient) {
            let _ = inbox.send(event);
        }
    }

    pub fn approvals_synced_to(&self, device_id: &str) -> Option<ApprovalState> {
        self.inner
            .lock()
            .unwrap()
            .synced_approvals
            .iter()
            .rev()
            .find(|(device, _)| device == device_id)
            .map(|(_, approvals)| approvals.clone())
    }

    pub fn set_path_kind_error(&self, device_id: &str, message: Option<&str>) {
        let mut guard = self.inner.lock().unwrap();
        match message {
            Some(message) => {
                guard
                    .path_kind_errors
                    .insert(device_id.to_owned(), message.to_owned());
            }
            None => {
                guard.path_kind_errors.remove(device_id);
            }
        }
    }

    pub fn set_wait_connected_no_ice_path(&self, device_id: &str, message: Option<&str>) {
        let mut guard = self.inner.lock().unwrap();
        match message {
            Some(message) => {
                guard
                    .wait_connected_no_ice_path
                    .insert(device_id.to_owned(), message.to_owned());
            }
            None => {
                guard.wait_connected_no_ice_path.remove(device_id);
            }
        }
    }

    pub fn set_create_session_no_ice_path(&self, device_id: &str, message: Option<&str>) {
        let mut guard = self.inner.lock().unwrap();
        match message {
            Some(message) => {
                guard
                    .create_session_no_ice_path
                    .insert(device_id.to_owned(), message.to_owned());
            }
            None => {
                guard.create_session_no_ice_path.remove(device_id);
            }
        }
    }

    fn take_wait_connected_no_ice_path(&self, device_id: &str) -> Option<String> {
        self.inner
            .lock()
            .unwrap()
            .wait_connected_no_ice_path
            .remove(device_id)
    }

    fn take_create_session_no_ice_path(&self, device_id: &str) -> Option<String> {
        self.inner
            .lock()
            .unwrap()
            .create_session_no_ice_path
            .remove(device_id)
    }

    pub fn require_remote_candidate_before_connected(&self, device_id: &str) {
        self.inner
            .lock()
            .unwrap()
            .candidate_gated_devices
            .insert(device_id.to_owned());
    }

    pub fn emit_local_candidate_events(&self, device_id: &str) {
        self.inner
            .lock()
            .unwrap()
            .local_candidate_devices
            .insert(device_id.to_owned());
    }

    /// Keep a loopback RTC peer's signaling-event pump pending so tests can
    /// inject protocol ICE messages before its automatic `ice_done`.
    pub fn stall_local_ice_gathering(&self, device_id: &str) {
        self.inner
            .lock()
            .unwrap()
            .stalled_ice_gathering_devices
            .insert(device_id.to_owned());
    }

    pub fn block_next_remote_candidate(&self, device_id: &str) -> ListDevicesBlock {
        let block = ListDevicesBlock {
            entered: Arc::new(tokio::sync::Semaphore::new(0)),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        self.inner.lock().unwrap().remote_candidate_gates.insert(
            device_id.to_owned(),
            ListDevicesBlock {
                entered: Arc::clone(&block.entered),
                release: Arc::clone(&block.release),
            },
        );
        block
    }

    fn take_remote_candidate_gate(&self, device_id: &str) -> Option<ListDevicesBlock> {
        self.inner
            .lock()
            .unwrap()
            .remote_candidate_gates
            .remove(device_id)
    }

    pub fn remote_candidates_applied(&self, device_id: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .applied_remote_candidates
            .get(device_id)
            .copied()
            .unwrap_or(0)
    }

    pub fn remote_candidates_seen(&self, device_id: &str) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .applied_candidate_strings
            .get(device_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn set_fail_approval_sync(&self, device_id: &str, fail: bool) {
        let mut guard = self.inner.lock().unwrap();
        if fail {
            guard.fail_approval_sync.insert(device_id.to_owned());
        } else {
            guard.fail_approval_sync.remove(device_id);
        }
    }

    fn should_fail_approval_sync(&self, device_id: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .fail_approval_sync
            .contains(device_id)
    }

    pub fn defer_rtc_offer_until_ice_done(&self, device_id: &str) {
        self.inner
            .lock()
            .unwrap()
            .defer_rtc_offer_until_ice_done
            .insert(device_id.to_owned());
    }

    pub fn stall_wait_connected(&self, device_id: &str) {
        self.inner
            .lock()
            .unwrap()
            .wait_connected_stalled
            .insert(device_id.to_owned());
    }

    pub fn emit_multiple_local_candidates(&self, device_id: &str) {
        self.inner
            .lock()
            .unwrap()
            .multi_local_candidate_devices
            .insert(device_id.to_owned());
    }

    fn multi_local_candidates(&self, device_id: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .multi_local_candidate_devices
            .contains(device_id)
    }

    fn wait_connected_stalled(&self, device_id: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .wait_connected_stalled
            .contains(device_id)
    }

    fn remote_candidate_required(&self, device_id: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .candidate_gated_devices
            .contains(device_id)
    }

    fn local_candidate_events_enabled(&self, device_id: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .local_candidate_devices
            .contains(device_id)
    }

    fn record_remote_candidate(&self, device_id: &str, candidate: String) {
        let mut guard = self.inner.lock().unwrap();
        *guard
            .applied_remote_candidates
            .entry(device_id.to_owned())
            .or_default() += 1;
        guard
            .applied_candidate_strings
            .entry(device_id.to_owned())
            .or_default()
            .push(candidate);
    }

    pub fn script_verification_polls(
        &self,
        device: &str,
        states: impl IntoIterator<Item = VerificationStatus>,
    ) {
        self.inner
            .lock()
            .unwrap()
            .verification_scripts
            .insert(device.to_owned(), states.into_iter().collect());
    }

    pub fn set_verification_start_error(
        &self,
        device: &str,
        error: LoopbackVerificationStartError,
    ) {
        self.inner
            .lock()
            .unwrap()
            .verification_start_errors
            .insert(device.to_owned(), error);
    }

    pub fn set_list_devices_error(&self, device: &str, message: Option<&str>) {
        let mut guard = self.inner.lock().unwrap();
        match message {
            Some(message) => {
                guard
                    .list_devices_errors
                    .insert(device.to_owned(), message.to_owned());
            }
            None => {
                guard.list_devices_errors.remove(device);
            }
        }
    }

    fn list_devices_error(&self, device_id: &str) -> Option<String> {
        self.inner
            .lock()
            .unwrap()
            .list_devices_errors
            .get(device_id)
            .cloned()
    }

    pub fn set_verification_mismatch_error(&self, device: &str, message: Option<&str>) {
        let mut guard = self.inner.lock().unwrap();
        match message {
            Some(message) => {
                guard
                    .verification_mismatch_errors
                    .insert(device.to_owned(), message.to_owned());
            }
            None => {
                guard.verification_mismatch_errors.remove(device);
            }
        }
    }

    pub fn verification_status_for(&self, device: &str) -> Option<VerificationStatus> {
        self.inner
            .lock()
            .unwrap()
            .verifications
            .values()
            .find(|record| record.device == device)
            .map(|record| record.status.clone())
    }

    pub fn active_verification_count(&self) -> usize {
        self.inner.lock().unwrap().verifications.len()
    }

    pub fn block_next_verification_cancel(&self, device_id: &str) -> ListDevicesBlock {
        let block = ListDevicesBlock {
            entered: Arc::new(tokio::sync::Semaphore::new(0)),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        let gate = ListDevicesGate {
            device_id: device_id.to_owned(),
            block: ListDevicesBlock {
                entered: Arc::clone(&block.entered),
                release: Arc::clone(&block.release),
            },
        };
        self.inner
            .lock()
            .unwrap()
            .verification_cancel_gates
            .push_back(gate);
        block
    }

    fn take_verification_cancel_gate(&self, device_id: &str) -> Option<ListDevicesBlock> {
        let mut guard = self.inner.lock().unwrap();
        let index = guard
            .verification_cancel_gates
            .iter()
            .position(|gate| gate.device_id == device_id)?;
        guard
            .verification_cancel_gates
            .remove(index)
            .map(|gate| gate.block)
    }

    pub fn block_next_mark_device_verified(&self, device_id: &str) -> ListDevicesBlock {
        let block = ListDevicesBlock {
            entered: Arc::new(tokio::sync::Semaphore::new(0)),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        let gate = ListDevicesGate {
            device_id: device_id.to_owned(),
            block: ListDevicesBlock {
                entered: Arc::clone(&block.entered),
                release: Arc::clone(&block.release),
            },
        };
        self.inner
            .lock()
            .unwrap()
            .mark_device_verified_gates
            .push_back(gate);
        block
    }

    fn take_mark_device_verified_gate(&self, device_id: &str) -> Option<ListDevicesBlock> {
        let mut guard = self.inner.lock().unwrap();
        let index = guard
            .mark_device_verified_gates
            .iter()
            .position(|gate| gate.device_id == device_id)?;
        guard
            .mark_device_verified_gates
            .remove(index)
            .map(|gate| gate.block)
    }

    pub fn verification_confirm_calls(&self, device: &str) -> usize {
        *self
            .inner
            .lock()
            .unwrap()
            .verification_confirm_calls
            .get(device)
            .unwrap_or(&0)
    }

    pub fn verification_mismatch_calls(&self, device: &str) -> usize {
        *self
            .inner
            .lock()
            .unwrap()
            .verification_mismatch_calls
            .get(device)
            .unwrap_or(&0)
    }

    pub fn verification_cancel_calls(&self, device: &str) -> usize {
        *self
            .inner
            .lock()
            .unwrap()
            .verification_cancel_calls
            .get(device)
            .unwrap_or(&0)
    }

    pub fn list_devices_calls(&self) -> usize {
        self.inner.lock().unwrap().list_devices_calls
    }

    pub fn list_devices_calls_for(&self, device_id: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .list_devices_calls_by_device
            .get(device_id)
            .copied()
            .unwrap_or(0)
    }

    pub fn approvals_sync_count(&self, device_id: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .synced_approvals
            .iter()
            .filter(|(device, _)| device == device_id)
            .count()
    }

    pub fn block_next_list_devices(&self, device_id: &str) -> ListDevicesBlock {
        let block = ListDevicesBlock {
            entered: Arc::new(tokio::sync::Semaphore::new(0)),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        let gate = ListDevicesGate {
            device_id: device_id.to_owned(),
            block: ListDevicesBlock {
                entered: Arc::clone(&block.entered),
                release: Arc::clone(&block.release),
            },
        };
        self.inner
            .lock()
            .unwrap()
            .list_devices_gates
            .push_back(gate);
        block
    }

    fn take_list_devices_gate(&self, device_id: &str) -> Option<ListDevicesBlock> {
        let mut guard = self.inner.lock().unwrap();
        let index = guard
            .list_devices_gates
            .iter()
            .position(|gate| gate.device_id == device_id)?;
        guard
            .list_devices_gates
            .remove(index)
            .map(|gate| gate.block)
    }

    pub fn inject_inbound_event(&self, recipient: &str, event: InboundEvent) {
        let guard = self.inner.lock().unwrap();
        if let Some(inbox) = guard.inboxes.get(recipient) {
            let _ = inbox.send(event);
        }
    }

    pub fn deliver_enrollment_message(
        &self,
        sender: &str,
        recipient: &str,
        message: EnrollmentMessage,
    ) -> Result<(), EngineError> {
        self.deliver_enrollment(sender, recipient, message)
    }

    pub fn freeze_control(&self, device_id: &str, frozen: bool) {
        let mut guard = self.inner.lock().unwrap();
        if frozen {
            guard.frozen_control.insert(device_id.to_owned());
        } else {
            guard.frozen_control.remove(device_id);
        }
    }

    pub fn set_tamper_hello_method(&self, method: Option<&str>) {
        self.inner.lock().unwrap().tamper_hello_method = method.map(str::to_owned);
    }

    /// Fail the next outgoing protocol message of `kind` from `device_id`.
    pub fn fail_protocol_once(&self, device_id: &str, kind: &str) {
        self.inner
            .lock()
            .unwrap()
            .fail_protocol_once
            .insert((device_id.to_owned(), kind.to_owned()));
    }

    fn take_protocol_failure(&self, device_id: &str, kind: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .fail_protocol_once
            .remove(&(device_id.to_owned(), kind.to_owned()))
    }

    /// Silently drop the next outgoing protocol message of `kind` from `device_id`.
    pub fn drop_protocol_once(&self, device_id: &str, kind: &str) {
        self.inner
            .lock()
            .unwrap()
            .drop_protocol_once
            .insert((device_id.to_owned(), kind.to_owned()));
    }

    fn take_protocol_drop(&self, device_id: &str, kind: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .drop_protocol_once
            .remove(&(device_id.to_owned(), kind.to_owned()))
    }

    pub fn set_forge_ready_before_totp(&self, device_id: &str, enabled: bool) {
        let mut guard = self.inner.lock().unwrap();
        if enabled {
            guard.forge_ready_devices.insert(device_id.to_owned());
        } else {
            guard.forge_ready_devices.remove(device_id);
        }
    }

    fn forge_ready_before_totp(&self, device_id: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .forge_ready_devices
            .contains(device_id)
    }

    pub fn set_drop_ready_control(&self, device_id: &str, enabled: bool) {
        let mut guard = self.inner.lock().unwrap();
        if enabled {
            guard
                .drop_ready_control_devices
                .insert(device_id.to_owned());
        } else {
            guard.drop_ready_control_devices.remove(device_id);
        }
    }

    fn drop_ready_control(&self, device_id: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .drop_ready_control_devices
            .contains(device_id)
    }

    pub fn push_turn_lease(&self, device_id: &str, lease: TurnCredentialsLease) {
        self.inner
            .lock()
            .unwrap()
            .turn_scripts
            .entry(device_id.to_owned())
            .or_default()
            .push_back(Ok(lease));
    }

    pub fn push_turn_error(&self, device_id: &str, message: &str) {
        self.inner
            .lock()
            .unwrap()
            .turn_scripts
            .entry(device_id.to_owned())
            .or_default()
            .push_back(Err(message.to_owned()));
    }

    pub fn turn_lease_calls(&self, device_id: &str) -> usize {
        *self
            .inner
            .lock()
            .unwrap()
            .turn_lease_calls
            .get(device_id)
            .unwrap_or(&0)
    }

    pub fn turn_refresh_calls(&self, device_id: &str) -> usize {
        *self
            .inner
            .lock()
            .unwrap()
            .turn_refresh_calls
            .get(device_id)
            .unwrap_or(&0)
    }

    pub fn turn_provider_result(&self, device_id: &str) -> Option<String> {
        self.inner
            .lock()
            .unwrap()
            .turn_provider_results
            .get(device_id)
            .cloned()
    }

    pub fn turn_request_stun(&self, device_id: &str) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .turn_policies
            .get(device_id)
            .cloned()
            .unwrap_or_default()
    }

    fn is_frozen(&self, device_id: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .frozen_control
            .contains(device_id)
    }

    fn tamper_hello_method(&self) -> Option<String> {
        self.inner.lock().unwrap().tamper_hello_method.clone()
    }

    fn register_inbox(&self, device_id: &str) -> mpsc::UnboundedReceiver<InboundEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.inner
            .lock()
            .unwrap()
            .inboxes
            .insert(device_id.to_owned(), tx);
        rx
    }

    fn deliver_protocol(
        &self,
        sender_device: &str,
        recipient: &str,
        message: Message,
    ) -> Result<(), EngineError> {
        let mut guard = self.inner.lock().unwrap();
        if guard.frozen_control.contains(sender_device) {
            return Ok(());
        }
        let record = (
            sender_device.to_owned(),
            recipient.to_owned(),
            message.clone(),
        );
        if guard.protocol_sent.len() < 2048 {
            guard.protocol_sent.push(record);
        }
        if guard.defer_rtc_offer_until_ice_done.contains(sender_device)
            && message.kind == mxcat_protocol::MessageKind::RtcOffer
        {
            guard
                .deferred_protocol
                .insert(recipient.to_owned(), (sender_device.to_owned(), message));
            return Ok(());
        }
        let release_deferred = message.kind == mxcat_protocol::MessageKind::IceDone;
        let event = loopback_protocol_event(&guard, sender_device, recipient, message)?;
        let inbox = guard
            .inboxes
            .get(recipient)
            .cloned()
            .ok_or_else(|| EngineError::Backend("unknown loopback recipient".into()))?;
        inbox
            .send(event)
            .map_err(|_| EngineError::BackendUnavailable("loopback inbox closed".into()))?;
        if release_deferred
            && let Some((deferred_sender, deferred_message)) =
                guard.deferred_protocol.remove(recipient)
        {
            let deferred_event =
                loopback_protocol_event(&guard, &deferred_sender, recipient, deferred_message)?;
            let deferred_inbox = guard
                .inboxes
                .get(recipient)
                .cloned()
                .ok_or_else(|| EngineError::Backend("unknown loopback recipient".into()))?;
            deferred_inbox
                .send(deferred_event)
                .map_err(|_| EngineError::BackendUnavailable("loopback inbox closed".into()))?;
        }
        Ok(())
    }

    fn deliver_enrollment(
        &self,
        sender_device: &str,
        recipient: &str,
        message: EnrollmentMessage,
    ) -> Result<(), EngineError> {
        let mut guard = self.inner.lock().unwrap();
        if guard.frozen_control.contains(sender_device) {
            return Ok(());
        }
        let sender = guard
            .devices
            .get(sender_device)
            .ok_or_else(|| EngineError::Backend("unknown loopback sender".into()))?;
        let sender_key = sender.key.clone();
        let verified = sender.verified;
        let inbox = guard
            .inboxes
            .get(recipient)
            .cloned()
            .ok_or_else(|| EngineError::Backend("unknown loopback recipient".into()))?;
        let key = DeviceKey::parse(&sender_key)
            .map_err(|_| EngineError::Backend("invalid loopback key".into()))?;
        inbox
            .send(InboundEvent::Enrollment(InboundEnrollment {
                sender_device: sender_device.to_owned(),
                sender_key,
                sender_key_fingerprint: key.full_fingerprint(),
                verified,
                message: message.clone(),
            }))
            .map_err(|_| EngineError::BackendUnavailable("loopback inbox closed".into()))?;
        guard
            .enrollment_sent
            .push((sender_device.to_owned(), recipient.to_owned(), message));
        Ok(())
    }

    pub fn deliver_sync_control(&self, recipient: &str, control: mxcat_runtime::SyncControl) {
        let guard = self.inner.lock().unwrap();
        if let Some(inbox) = guard.inboxes.get(recipient) {
            let _ = inbox.send(InboundEvent::Sync(control));
        }
    }

    fn list_devices(&self, device_id: &str) -> Vec<DirectoryDevice> {
        let mut guard = self.inner.lock().unwrap();
        guard.list_devices_calls += 1;
        *guard
            .list_devices_calls_by_device
            .entry(device_id.to_owned())
            .or_default() += 1;
        guard
            .devices
            .iter()
            .map(|(device_id, device)| DirectoryDevice {
                device_id: device_id.clone(),
                label: device.label.clone(),
                key: Some(device.key.clone()),
                verified: device.verified,
                cross_signed_by_owner: device.cross_signed_by_owner,
            })
            .collect()
    }

    fn insert_rtc(&self, session_id: String, pending: PendingRtc) {
        self.inner
            .lock()
            .unwrap()
            .rtc_pending
            .insert(session_id, pending);
    }

    fn take_rtc(&self, session_id: &str) -> Option<PendingRtc> {
        self.inner.lock().unwrap().rtc_pending.remove(session_id)
    }
}

pub fn sample_sas_prompt() -> SasPrompt {
    SasPrompt {
        emojis: vec![
            SasEmojiPrompt {
                symbol: "🐶".into(),
                description: "Dog".into(),
            },
            SasEmojiPrompt {
                symbol: "🐱".into(),
                description: "Cat".into(),
            },
            SasEmojiPrompt {
                symbol: "🦁".into(),
                description: "Lion".into(),
            },
            SasEmojiPrompt {
                symbol: "🐎".into(),
                description: "Horse".into(),
            },
            SasEmojiPrompt {
                symbol: "🦄".into(),
                description: "Unicorn".into(),
            },
            SasEmojiPrompt {
                symbol: "🐷".into(),
                description: "Pig".into(),
            },
            SasEmojiPrompt {
                symbol: "🐘".into(),
                description: "Elephant".into(),
            },
        ],
        decimals: [12345, 54321, 11111],
    }
}

pub struct LoopbackBackend {
    hub: Arc<LoopbackHub>,
    identity: OwnIdentity,
    session_generation: AtomicU64,
    inbox: tokio::sync::Mutex<mpsc::UnboundedReceiver<InboundEvent>>,
    session_live: AtomicBool,
    session_detached: CancellationToken,
    refresh_outcomes: Mutex<VecDeque<RefreshOutcome>>,
    refresh_calls: AtomicU64,
    discard_calls: AtomicU64,
}

impl LoopbackBackend {
    pub fn new(hub: Arc<LoopbackHub>, identity: OwnIdentity) -> Arc<Self> {
        let inbox = hub.register_inbox(&identity.device_id);
        Arc::new(Self {
            hub,
            identity,
            session_generation: AtomicU64::new(0),
            inbox: tokio::sync::Mutex::new(inbox),
            session_live: AtomicBool::new(true),
            session_detached: CancellationToken::new(),
            refresh_outcomes: Mutex::new(VecDeque::new()),
            refresh_calls: AtomicU64::new(0),
            discard_calls: AtomicU64::new(0),
        })
    }

    pub fn bump_session_generation(&self) -> u64 {
        self.session_generation
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1)
    }

    pub fn push_refresh_outcome(&self, outcome: RefreshOutcome) {
        self.refresh_outcomes.lock().unwrap().push_back(outcome);
    }

    pub fn refresh_calls(&self) -> u64 {
        self.refresh_calls.load(Ordering::SeqCst)
    }

    pub fn discard_calls(&self) -> u64 {
        self.discard_calls.load(Ordering::SeqCst)
    }
}

impl MatrixBackend for LoopbackBackend {
    fn start_login<'a>(&'a self, request: LoginStartRequest) -> BackendFuture<'a, LoginStart> {
        Box::pin(async move {
            UserId::parse(&request.user)
                .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
            Ok(LoginStart {
                state: "loopback_login_started".to_owned(),
                method: "device_code".to_owned(),
                credentials: None,
                verification_uri: Some("https://example.invalid/verify".to_owned()),
                verification_uri_complete: None,
                user_code: Some("LOOP-BACK".to_owned()),
                interval_ms: None,
                expires_in_ms: None,
                expected_device: None,
                homeserver: request.homeserver,
            })
        })
    }

    fn list_devices<'a>(&'a self) -> BackendFuture<'a, Vec<DirectoryDevice>> {
        let hub = Arc::clone(&self.hub);
        let device_id = self.identity.device_id.clone();
        Box::pin(async move {
            let snapshot = hub.list_devices(&device_id);
            if let Some(block) = hub.take_list_devices_gate(&device_id) {
                block.entered.add_permits(1);
                let _permit = block.release.acquire().await;
            }
            if let Some(message) = hub.list_devices_error(&device_id) {
                return Err(EngineError::Backend(message));
            }
            Ok(snapshot)
        })
    }

    fn logout<'a>(&'a self) -> BackendFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn logout_session<'a>(
        &'a self,
        expected: &'a mxcat_runtime::InstalledSession,
    ) -> BackendFuture<'a, bool> {
        Box::pin(async move {
            Ok(expected.generation == 0
                && expected.identity.user_id == self.identity.user_id
                && expected.identity.device_id == self.identity.device_id)
        })
    }

    fn send_protocol<'a>(&'a self, recipient: &'a str, message: Message) -> BackendFuture<'a, ()> {
        Box::pin(async move {
            message
                .validate()
                .map_err(|err| EngineError::Protocol(err.to_string()))?;
            if self
                .hub
                .take_protocol_failure(&self.identity.device_id, message.kind.as_str())
            {
                return Err(EngineError::Backend(
                    "injected protocol send failure".into(),
                ));
            }
            if self
                .hub
                .take_protocol_drop(&self.identity.device_id, message.kind.as_str())
            {
                return Ok(());
            }
            self.hub
                .deliver_protocol(&self.identity.device_id, recipient, message)
        })
    }

    fn send_enrollment<'a>(
        &'a self,
        recipient: &'a str,
        message: EnrollmentMessage,
    ) -> BackendFuture<'a, ()> {
        Box::pin(async move {
            mxcat_runtime::engine::backend::validate_enrollment_send(
                &self.identity.device_id,
                recipient,
                &message,
            )?;
            self.hub
                .deliver_enrollment(&self.identity.device_id, recipient, message)
        })
    }

    fn refresh_session<'a>(&'a self, _now_ms: u64) -> BackendFuture<'a, RefreshOutcome> {
        Box::pin(async move {
            self.refresh_calls.fetch_add(1, Ordering::SeqCst);
            let outcome = self.refresh_outcomes.lock().unwrap().pop_front();
            outcome.ok_or_else(|| {
                EngineError::BackendUnavailable("loopback refresh is not scripted".into())
            })
        })
    }

    fn next_inbound<'a>(&'a self) -> BackendFuture<'a, Option<InboundEvent>> {
        Box::pin(async move {
            if !self.session_live.load(Ordering::SeqCst) {
                return Err(EngineError::BackendUnavailable(
                    "no live Matrix session is attached".into(),
                ));
            }
            let mut guard = self.inbox.lock().await;
            let event = tokio::select! {
                biased;
                () = self.session_detached.cancelled() => {
                    return Err(EngineError::BackendUnavailable(
                        "no live Matrix session is attached".into(),
                    ));
                }
                event = guard.recv() => event,
            };
            Ok(event)
        })
    }

    fn turn_credentials<'a>(&'a self) -> BackendFuture<'a, mxcat_rtc::TurnCredentials> {
        Box::pin(async {
            Err(EngineError::BackendUnavailable(
                "loopback backend has no TURN credentials".into(),
            ))
        })
    }

    fn turn_lease<'a>(&'a self, _now_ms: u64) -> BackendFuture<'a, TurnCredentialsLease> {
        Box::pin(async move {
            let device_id = self.identity.device_id.clone();
            let mut guard = self.hub.inner.lock().unwrap();
            *guard.turn_lease_calls.entry(device_id.clone()).or_default() += 1;
            let next = guard
                .turn_scripts
                .get_mut(&device_id)
                .and_then(VecDeque::pop_front);
            match next {
                Some(Ok(lease)) => Ok(lease),
                Some(Err(message)) => Err(EngineError::Backend(message)),
                None => Err(EngineError::BackendUnavailable(
                    "loopback backend has no TURN lease".into(),
                )),
            }
        })
    }

    fn sync_approvals<'a>(&'a self, approvals: &'a ApprovalState) -> BackendFuture<'a, ()> {
        Box::pin(async move {
            if self.hub.should_fail_approval_sync(&self.identity.device_id) {
                return Err(EngineError::Backend(
                    "injected approval sync failure".into(),
                ));
            }
            self.hub
                .inner
                .lock()
                .unwrap()
                .synced_approvals
                .push((self.identity.device_id.clone(), approvals.clone()));
            Ok(())
        })
    }

    fn own_identity(&self) -> Option<OwnIdentity> {
        if self.session_live.load(Ordering::SeqCst) {
            Some(self.identity.clone())
        } else {
            None
        }
    }

    fn live_session(&self) -> Option<mxcat_runtime::InstalledSession> {
        self.own_identity()
            .map(|identity| mxcat_runtime::InstalledSession {
                identity,
                generation: self.session_generation.load(Ordering::SeqCst),
            })
    }

    fn discard_session<'a>(
        &'a self,
        session: &'a mxcat_runtime::InstalledSession,
    ) -> BackendFuture<'a, ()> {
        Box::pin(async move {
            let matches = self.session_live.load(Ordering::SeqCst)
                && session.generation == self.session_generation.load(Ordering::SeqCst)
                && session.identity.user_id == self.identity.user_id
                && session.identity.device_id == self.identity.device_id;
            if matches {
                self.session_live.store(false, Ordering::SeqCst);
                self.discard_calls.fetch_add(1, Ordering::SeqCst);
                self.session_detached.cancel();
            }
            Ok(())
        })
    }

    fn verification_start<'a>(&'a self, device: String) -> BackendFuture<'a, VerificationSnapshot> {
        Box::pin(async move {
            let mut guard = self.hub.inner.lock().unwrap();
            if device == self.identity.device_id {
                return Err(EngineError::InvalidRequest(
                    "cannot verify the current device itself".into(),
                ));
            }
            if !guard.devices.contains_key(&device) {
                return Err(EngineError::NotFound(
                    "target device is not known in this account".into(),
                ));
            }
            if let Some(error) = guard.verification_start_errors.get(&device).cloned() {
                return Err(match error {
                    LoopbackVerificationStartError::Unsupported(message) => {
                        EngineError::VerificationUnsupported(message)
                    }
                    LoopbackVerificationStartError::Denied(message) => {
                        EngineError::VerificationDenied(message)
                    }
                    LoopbackVerificationStartError::Backend(message) => {
                        EngineError::Backend(message)
                    }
                });
            }
            guard.verification_counter += 1;
            let verification_id = format!("verify-{}-{}", device, guard.verification_counter);
            let script = guard
                .verification_scripts
                .remove(&device)
                .unwrap_or_default();
            let status = VerificationStatus::Requested;
            guard.verifications.insert(
                verification_id.clone(),
                LoopbackVerification {
                    device: device.clone(),
                    status: status.clone(),
                    poll_script: script,
                },
            );
            Ok(VerificationSnapshot {
                verification_id,
                device,
                status,
            })
        })
    }

    fn verification_poll<'a>(
        &'a self,
        verification_id: String,
    ) -> BackendFuture<'a, VerificationSnapshot> {
        Box::pin(async move {
            let mut guard = self.hub.inner.lock().unwrap();
            let record = guard
                .verifications
                .get_mut(&verification_id)
                .ok_or_else(|| EngineError::NotFound("verification flow is not active".into()))?;
            if let Some(next) = record.poll_script.pop_front() {
                record.status = next;
            }
            Ok(VerificationSnapshot {
                verification_id,
                device: record.device.clone(),
                status: record.status.clone(),
            })
        })
    }

    fn verification_confirm<'a>(
        &'a self,
        verification_id: String,
    ) -> BackendFuture<'a, VerificationSnapshot> {
        Box::pin(async move {
            let mut guard = self.hub.inner.lock().unwrap();
            let device = guard
                .verifications
                .get(&verification_id)
                .map(|record| record.device.clone())
                .ok_or_else(|| EngineError::NotFound("verification flow is not active".into()))?;
            *guard
                .verification_confirm_calls
                .entry(device.clone())
                .or_default() += 1;
            let record = guard
                .verifications
                .get_mut(&verification_id)
                .ok_or_else(|| EngineError::NotFound("verification flow is not active".into()))?;
            if !matches!(record.status, VerificationStatus::Prompt(_)) {
                return Err(EngineError::VerificationUnsupported(
                    "SAS symbols are not ready for confirmation".into(),
                ));
            }
            record.status = VerificationStatus::Done;
            guard.verifications.remove(&verification_id);
            Ok(VerificationSnapshot {
                verification_id,
                device,
                status: VerificationStatus::Done,
            })
        })
    }

    fn verification_mismatch<'a>(
        &'a self,
        verification_id: String,
    ) -> BackendFuture<'a, VerificationSnapshot> {
        Box::pin(async move {
            let mut guard = self.hub.inner.lock().unwrap();
            let device = guard
                .verifications
                .get(&verification_id)
                .map(|record| record.device.clone())
                .ok_or_else(|| EngineError::NotFound("verification flow is not active".into()))?;
            *guard
                .verification_mismatch_calls
                .entry(device.clone())
                .or_default() += 1;
            if let Some(message) = guard.verification_mismatch_errors.get(&device).cloned() {
                return Err(EngineError::VerificationMismatch(message));
            }
            let status = VerificationStatus::Cancelled {
                kind: VerificationCancelKind::Mismatch,
                reason: "SAS symbols did not match".into(),
            };
            let record = guard
                .verifications
                .get_mut(&verification_id)
                .ok_or_else(|| EngineError::NotFound("verification flow is not active".into()))?;
            record.status = status.clone();
            guard.verifications.remove(&verification_id);
            Ok(VerificationSnapshot {
                verification_id,
                device,
                status,
            })
        })
    }

    fn mark_device_verified<'a>(
        &'a self,
        device: String,
        expected_key_fingerprint: String,
    ) -> BackendFuture<'a, DeviceVerificationMark> {
        let hub = Arc::clone(&self.hub);
        Box::pin(async move {
            if let Some(block) = hub.take_mark_device_verified_gate(&device) {
                block.entered.add_permits(1);
                let _permit = block.release.acquire().await;
            }
            let mut guard = hub.inner.lock().unwrap();
            let current = guard
                .devices
                .get(&device)
                .ok_or_else(|| EngineError::NotFound("target device is not known".into()))?;
            let fingerprint = DeviceKey::parse(&current.key)
                .map_err(|error| EngineError::TrustRequired(error.to_string()))?
                .full_fingerprint();
            if fingerprint != expected_key_fingerprint {
                return Err(EngineError::TrustRequired(
                    "device key changed during verification; verification cannot restore trust"
                        .into(),
                ));
            }
            let entry = guard
                .devices
                .get_mut(&device)
                .ok_or_else(|| EngineError::NotFound("target device is not known".into()))?;
            let mark = if entry.verified {
                DeviceVerificationMark::AlreadyVerified
            } else {
                DeviceVerificationMark::Changed {
                    previous: DeviceVerificationState::Unverified,
                }
            };
            entry.verified = true;
            Ok(mark)
        })
    }

    fn restore_device_verification<'a>(
        &'a self,
        device: String,
        previous: DeviceVerificationState,
        expected_key_fingerprint: String,
        session: Option<mxcat_runtime::InstalledSession>,
    ) -> BackendFuture<'a, ()> {
        let hub = Arc::clone(&self.hub);
        Box::pin(async move {
            let Some(expected) = session else {
                return Ok(());
            };
            let Some(current) = self.live_session() else {
                return Ok(());
            };
            if !current.matches(&expected) {
                return Ok(());
            }
            let mut guard = hub.inner.lock().unwrap();
            let Some(entry) = guard.devices.get(&device) else {
                return Ok(());
            };
            let fingerprint = DeviceKey::parse(&entry.key)
                .map_err(|error| EngineError::TrustRequired(error.to_string()))?
                .full_fingerprint();
            if fingerprint != expected_key_fingerprint {
                return Ok(());
            }
            let entry = guard
                .devices
                .get_mut(&device)
                .ok_or_else(|| EngineError::NotFound("target device is not known".into()))?;
            if entry.verified && previous != DeviceVerificationState::Verified {
                entry.verified = false;
            }
            Ok(())
        })
    }

    fn reset_device_verification<'a>(
        &'a self,
        device: String,
        session: Option<mxcat_runtime::InstalledSession>,
    ) -> BackendFuture<'a, ()> {
        let hub = Arc::clone(&self.hub);
        Box::pin(async move {
            let Some(expected) = session else {
                return Ok(());
            };
            let Some(current) = self.live_session() else {
                return Ok(());
            };
            if !current.matches(&expected) {
                return Ok(());
            }
            let mut guard = hub.inner.lock().unwrap();
            if let Some(entry) = guard.devices.get_mut(&device) {
                entry.verified = false;
            }
            Ok(())
        })
    }

    fn verification_cancel<'a>(&'a self, verification_id: String) -> BackendFuture<'a, ()> {
        let hub = Arc::clone(&self.hub);
        Box::pin(async move {
            let device = {
                let mut guard = hub.inner.lock().unwrap();
                let entry = guard.verifications.remove(&verification_id);
                if let Some(entry) = entry {
                    *guard
                        .verification_cancel_calls
                        .entry(entry.device.clone())
                        .or_default() += 1;
                    Some(entry.device)
                } else {
                    None
                }
            };
            if let Some(device) = device
                && let Some(block) = hub.take_verification_cancel_gate(&device)
            {
                block.entered.add_permits(1);
                let _permit = block.release.acquire().await;
            }
            Ok(())
        })
    }

    fn probe_network<'a>(&'a self) -> BackendFuture<'a, String> {
        Box::pin(async { Ok("loopback signaling reachable".to_owned()) })
    }
}

fn loopback_fingerprint(session_id: &str, role: RtcRole) -> String {
    use sha2::{Digest, Sha256};
    let label = match role {
        RtcRole::Connector => "connector",
        RtcRole::Listener => "listener",
    };
    let digest = Sha256::digest(format!("mxcat-loopback-{label}-{session_id}").as_bytes());
    digest
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn loopback_sdp(session_id: &str, role: RtcRole, fingerprint: &str) -> String {
    format!(
        "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=mxcat-loopback\r\nt=0 0\r\na=ice-ufrag:loopback\r\na=ice-pwd:loopback-password\r\na=fingerprint:sha-256 {fingerprint}\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 127.0.0.1\r\na=mid:0\r\na=setup:actpass\r\na=mxcat-role:{}\r\na=mxcat-token:{session_id}\r\n",
        match role {
            RtcRole::Connector => "connector",
            RtcRole::Listener => "listener",
        }
    )
}

fn loopback_dtls(fingerprint: &str) -> DtlsFingerprint {
    DtlsFingerprint::new("sha-256", fingerprint).expect("valid loopback fingerprint")
}

struct LoopbackStreamEndpoint {
    channel: LoopbackChannel,
}

struct LoopbackChannel {
    label: String,
    send_tx: mpsc::Sender<Vec<u8>>,
    recv_rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    self_closed: CancellationToken,
    session_closed: CancellationToken,
    hub: Arc<LoopbackHub>,
    local_device: String,
    is_control: bool,
    tamper_hello: bool,
    forged_ready: Mutex<Option<Vec<u8>>>,
}

impl LoopbackChannel {
    fn closed_error() -> EngineError {
        EngineError::Backend("loopback channel closed".into())
    }
}

impl RtcChannel for LoopbackChannel {
    fn label(&self) -> &str {
        &self.label
    }

    fn send<'a>(&'a self, mut data: Vec<u8>) -> RtcFuture<'a, ()> {
        Box::pin(async move {
            if self.self_closed.is_cancelled() || self.session_closed.is_cancelled() {
                return Err(Self::closed_error());
            }
            if self.is_control && self.hub.is_frozen(&self.local_device) {
                return Ok(());
            }
            if self.is_control
                && self.hub.drop_ready_control(&self.local_device)
                && let Ok(value) = serde_json::from_slice::<serde_json::Value>(&data)
                && value.get("type").and_then(serde_json::Value::as_str) == Some("READY")
            {
                return Ok(());
            }
            if self.is_control
                && self.tamper_hello
                && let Some(method) = self.hub.tamper_hello_method()
                && let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&data)
                && value.get("type").and_then(serde_json::Value::as_str) == Some("HELLO")
            {
                value["method"] = serde_json::Value::String(method);
                if let Ok(bytes) = serde_json::to_vec(&value) {
                    data = bytes;
                }
            }
            tokio::select! {
                biased;
                () = self.self_closed.cancelled() => Err(Self::closed_error()),
                () = self.session_closed.cancelled() => Err(Self::closed_error()),
                result = self.send_tx.send(data) => result.map_err(|_| Self::closed_error()),
            }
        })
    }

    fn recv<'a>(&'a self) -> RtcFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            if let Some(forged) = self.forged_ready.lock().unwrap().take() {
                return Ok(Some(forged));
            }
            let mut guard = self.recv_rx.lock().await;
            if let Ok(message) = guard.try_recv() {
                return Ok(Some(message));
            }
            tokio::select! {
                biased;
                () = self.self_closed.cancelled() => Ok(guard.try_recv().ok()),
                () = self.session_closed.cancelled() => Ok(guard.try_recv().ok()),
                message = guard.recv() => Ok(message),
            }
        })
    }

    fn close<'a>(&'a self) -> RtcFuture<'a, ()> {
        Box::pin(async move {
            self.self_closed.cancel();
            Ok(())
        })
    }
}

pub struct LoopbackRtcBackend {
    hub: Arc<LoopbackHub>,
    local_device: String,
}

impl LoopbackRtcBackend {
    pub fn new(hub: Arc<LoopbackHub>, local_device: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            hub,
            local_device: local_device.into(),
        })
    }
}

fn loopback_candidate_fields(candidate: &str) -> Option<(&str, &str, &str)> {
    let value = candidate.strip_prefix("candidate:").unwrap_or(candidate);
    let fields: Vec<&str> = value.split_whitespace().collect();
    if fields.len() < 8 || fields[6] != "typ" {
        return None;
    }
    Some((fields[4], fields[2], fields[7]))
}

fn loopback_candidate_allowed(policy: &NetworkPolicy, candidate: &str) -> bool {
    let parsed = loopback_candidate_fields(candidate);
    if policy.is_local_only() {
        let Some((address, protocol, candidate_type)) = parsed else {
            return false;
        };
        if !protocol.eq_ignore_ascii_case("udp") {
            return false;
        }
        let kind = match candidate_type.to_ascii_lowercase().as_str() {
            "host" => CandidateKind::Host,
            "srflx" => CandidateKind::ServerReflexive,
            "prflx" => CandidateKind::PeerReflexive,
            "relay" => CandidateKind::Relay,
            _ => CandidateKind::Unknown,
        };
        policy.allows_remote_candidate_kind(kind, Some(address))
    } else {
        policy.allows_address_family(parsed.map(|(address, _, _)| address))
    }
}

struct LoopbackRtcPeer {
    hub: Arc<LoopbackHub>,
    local_device: String,
    role: RtcRole,
    session_id: String,
    generation: RtcGeneration,
    control_send: tokio::sync::Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    control_recv: tokio::sync::Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    incoming_tx: tokio::sync::Mutex<Option<mpsc::Sender<LoopbackStreamEndpoint>>>,
    incoming_rx: tokio::sync::Mutex<Option<mpsc::Receiver<LoopbackStreamEndpoint>>>,
    link: Mutex<Option<CancellationToken>>,
    offered: AtomicBool,
    accepted: AtomicBool,
    connected: AtomicBool,
    fingerprint_ok: AtomicBool,
    admitted: AtomicBool,
    used_stream_ids: Mutex<HashSet<u64>>,
    network_policy: NetworkPolicy,
    turn_provider: Option<Arc<dyn TurnCredentialProvider>>,
    require_remote_candidate: bool,
    emit_local_candidate: bool,
    remote_candidate_applied: AtomicBool,
    local_candidate_index: AtomicU64,
    candidate_notify: tokio::sync::Notify,
}

impl LoopbackRtcPeer {
    fn link_token(&self) -> Result<CancellationToken, EngineError> {
        self.link
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| EngineError::Negotiation("loopback session link unavailable".into()))
    }
}

impl RtcBackend for LoopbackRtcBackend {
    fn create_session<'a>(&'a self, request: RtcSessionRequest) -> RtcFuture<'a, Arc<dyn RtcPeer>> {
        Box::pin(async move {
            if let Some(message) = self.hub.take_create_session_no_ice_path(&self.local_device) {
                return Err(EngineError::NoIcePath(message));
            }
            let stun: Vec<String> = request
                .network_policy
                .stun_uris()
                .into_iter()
                .map(str::to_owned)
                .collect();
            self.hub
                .inner
                .lock()
                .unwrap()
                .turn_policies
                .insert(self.local_device.clone(), stun);
            let require_remote_candidate = self.hub.remote_candidate_required(&self.local_device);
            let emit_local_candidate = self.hub.local_candidate_events_enabled(&self.local_device);
            Ok(Arc::new(LoopbackRtcPeer {
                hub: self.hub.clone(),
                local_device: self.local_device.clone(),
                role: request.role,
                session_id: request.session_id,
                generation: RtcGeneration::new(request.generation.get()),
                control_send: tokio::sync::Mutex::new(None),
                control_recv: tokio::sync::Mutex::new(None),
                incoming_tx: tokio::sync::Mutex::new(None),
                incoming_rx: tokio::sync::Mutex::new(None),
                link: Mutex::new(None),
                offered: AtomicBool::new(false),
                accepted: AtomicBool::new(false),
                connected: AtomicBool::new(false),
                fingerprint_ok: AtomicBool::new(false),
                admitted: AtomicBool::new(false),
                used_stream_ids: Mutex::new(HashSet::new()),
                network_policy: request.network_policy,
                turn_provider: request.turn_provider,
                require_remote_candidate,
                emit_local_candidate,
                remote_candidate_applied: AtomicBool::new(false),
                local_candidate_index: AtomicU64::new(0),
                candidate_notify: tokio::sync::Notify::new(),
            }) as Arc<dyn RtcPeer>)
        })
    }
}

impl RtcPeer for LoopbackRtcPeer {
    fn create_offer<'a>(&'a self) -> RtcFuture<'a, LocalDescriptionSignal> {
        Box::pin(async move {
            if self.role != RtcRole::Connector {
                return Err(EngineError::Negotiation(
                    "listener cannot create an RTC offer".into(),
                ));
            }
            if self.offered.swap(true, Ordering::AcqRel) {
                return Err(EngineError::Negotiation(
                    "loopback offer already created".into(),
                ));
            }
            let (conn_to_list_tx, conn_to_list_rx) = mpsc::channel(64);
            let (list_to_conn_tx, list_to_conn_rx) = mpsc::channel(64);
            let (incoming_tx, incoming_rx) = mpsc::channel(16);
            let link = CancellationToken::new();
            *self.control_send.lock().await = Some(conn_to_list_tx);
            *self.control_recv.lock().await = Some(list_to_conn_rx);
            *self.incoming_tx.lock().await = Some(incoming_tx);
            *self.link.lock().unwrap() = Some(link.clone());
            self.hub.insert_rtc(
                self.session_id.clone(),
                PendingRtc {
                    conn_to_list_rx,
                    list_to_conn_tx,
                    incoming_rx,
                    link,
                },
            );
            let fingerprint = loopback_fingerprint(&self.session_id, RtcRole::Connector);
            let sdp = loopback_sdp(&self.session_id, RtcRole::Connector, &fingerprint);
            Ok(LocalDescriptionSignal {
                version: SIGNAL_VERSION,
                generation: self.generation,
                sdp_type: SdpType::Offer,
                sdp,
                fingerprint: loopback_dtls(&fingerprint),
            })
        })
    }

    fn accept_remote_description<'a>(
        &'a self,
        remote: &'a RemoteDescription,
        expected_fingerprint: &'a DtlsFingerprint,
    ) -> RtcFuture<'a, Option<LocalDescriptionSignal>> {
        Box::pin(async move {
            if remote.version != SIGNAL_VERSION {
                return Err(EngineError::Negotiation(
                    "unsupported loopback signaling version".into(),
                ));
            }
            if remote.generation != self.generation {
                return Err(EngineError::Negotiation(
                    "stale loopback signaling generation".into(),
                ));
            }
            let parsed = DtlsFingerprint::parse_sdp(&remote.sdp)
                .map_err(|err| EngineError::Negotiation(err.to_string()))?;
            if parsed != *expected_fingerprint {
                return Err(EngineError::Negotiation(
                    "DTLS fingerprint from signaling does not match SDP".into(),
                ));
            }
            if self.accepted.swap(true, Ordering::AcqRel) {
                return Err(EngineError::Negotiation(
                    "unsolicited loopback reoffer".into(),
                ));
            }
            match self.role {
                RtcRole::Connector => {
                    if remote.sdp_type != SdpType::Answer {
                        return Err(EngineError::Negotiation(
                            "connector expected an SDP answer".into(),
                        ));
                    }
                    self.connected.store(true, Ordering::Release);
                    self.fingerprint_ok.store(true, Ordering::Release);
                    Ok(None)
                }
                RtcRole::Listener => {
                    if remote.sdp_type != SdpType::Offer {
                        return Err(EngineError::Negotiation(
                            "listener expected an SDP offer".into(),
                        ));
                    }
                    if self.link.lock().unwrap().is_none() {
                        let pending = self.hub.take_rtc(&self.session_id).ok_or_else(|| {
                            EngineError::Negotiation(
                                "loopback offer is not available for this session".into(),
                            )
                        })?;
                        *self.control_send.lock().await = Some(pending.list_to_conn_tx);
                        *self.control_recv.lock().await = Some(pending.conn_to_list_rx);
                        *self.incoming_rx.lock().await = Some(pending.incoming_rx);
                        *self.link.lock().unwrap() = Some(pending.link);
                    }
                    self.connected.store(true, Ordering::Release);
                    self.fingerprint_ok.store(true, Ordering::Release);
                    let fingerprint = loopback_fingerprint(&self.session_id, RtcRole::Listener);
                    let sdp = loopback_sdp(&self.session_id, RtcRole::Listener, &fingerprint);
                    Ok(Some(LocalDescriptionSignal {
                        version: SIGNAL_VERSION,
                        generation: self.generation,
                        sdp_type: SdpType::Answer,
                        sdp,
                        fingerprint: loopback_dtls(&fingerprint),
                    }))
                }
            }
        })
    }

    fn add_remote_candidate<'a>(
        &'a self,
        candidate: &'a RemoteCandidate,
    ) -> RtcFuture<'a, CandidateOutcome> {
        Box::pin(async move {
            if candidate.version != SIGNAL_VERSION {
                return Err(EngineError::Negotiation(format!(
                    "unsupported loopback candidate version {} (expected {SIGNAL_VERSION})",
                    candidate.version
                )));
            }
            if candidate.generation != self.generation {
                return Ok(CandidateOutcome::DroppedStaleGeneration);
            }
            if !loopback_candidate_allowed(&self.network_policy, &candidate.candidate.candidate) {
                return Ok(CandidateOutcome::DroppedPolicy);
            }
            if let Some(block) = self.hub.take_remote_candidate_gate(&self.local_device) {
                block.entered.add_permits(1);
                let _permit = block.release.acquire().await;
            }
            self.hub
                .record_remote_candidate(&self.local_device, candidate.candidate.candidate.clone());
            if self.require_remote_candidate {
                self.remote_candidate_applied.store(true, Ordering::Release);
                self.candidate_notify.notify_waiters();
            }
            Ok(CandidateOutcome::Applied)
        })
    }

    fn next_signaling_event<'a>(&'a self) -> RtcFuture<'a, SignalingEvent> {
        Box::pin(async move {
            if self
                .hub
                .inner
                .lock()
                .unwrap()
                .stalled_ice_gathering_devices
                .contains(&self.local_device)
            {
                std::future::pending::<()>().await;
            }
            if self.emit_local_candidate {
                let index = self.local_candidate_index.fetch_add(1, Ordering::AcqRel);
                let limit = if self.hub.multi_local_candidates(&self.local_device) {
                    2
                } else {
                    1
                };
                if index < limit {
                    let port = 40_000 + index;
                    return Ok(SignalingEvent::LocalCandidate(LocalCandidateEvent {
                        generation: self.generation,
                        candidate: CandidateInit {
                            candidate: format!(
                                "candidate:1 1 udp 2122260223 127.0.0.1 {port} typ host"
                            ),
                            ..CandidateInit::default()
                        },
                        candidate_type: CandidateKind::Host,
                        address: None,
                        port: None,
                        protocol: None,
                        relay_protocol: None,
                        url: None,
                    }));
                }
            }
            Ok(SignalingEvent::IceGatheringComplete {
                generation: self.generation,
            })
        })
    }

    fn control_channel<'a>(&'a self) -> RtcFuture<'a, Arc<dyn RtcChannel>> {
        Box::pin(async move {
            let link = self.link_token()?;
            let send_tx = self.control_send.lock().await.take().ok_or_else(|| {
                EngineError::Negotiation("loopback control sender unavailable".into())
            })?;
            let recv_rx = self.control_recv.lock().await.take().ok_or_else(|| {
                EngineError::Negotiation("loopback control receiver unavailable".into())
            })?;
            let forged_ready = if self.role == RtcRole::Connector
                && self.hub.forge_ready_before_totp(&self.local_device)
            {
                let instance = format!("{:016x}{:016x}", 0u64, self.generation.get());
                serde_json::to_vec(&serde_json::json!({
                    "v": 1,
                    "type": "READY",
                    "session": self.session_id,
                    "instance": instance,
                    "max_streams": 32,
                    "initial_receive_credit": 65536u32,
                }))
                .ok()
            } else {
                None
            };
            Ok(Arc::new(LoopbackChannel {
                label: "mxcat.v1.control".to_owned(),
                send_tx,
                recv_rx: tokio::sync::Mutex::new(recv_rx),
                self_closed: CancellationToken::new(),
                session_closed: link,
                hub: self.hub.clone(),
                local_device: self.local_device.clone(),
                is_control: true,
                tamper_hello: self.role == RtcRole::Connector,
                forged_ready: Mutex::new(forged_ready),
            }) as Arc<dyn RtcChannel>)
        })
    }

    fn wait_connected<'a>(&'a self) -> RtcFuture<'a, ()> {
        Box::pin(async move {
            if let Some(message) = self.hub.take_wait_connected_no_ice_path(&self.local_device) {
                return Err(EngineError::NoIcePath(message));
            }
            if self.hub.wait_connected_stalled(&self.local_device) {
                return std::future::pending::<Result<(), EngineError>>().await;
            }
            if !self.connected.load(Ordering::Acquire) {
                return Err(EngineError::Negotiation(
                    "loopback RTC session is not connected".into(),
                ));
            }
            if !self.require_remote_candidate {
                return Ok(());
            }
            let link = self.link_token()?;
            loop {
                if self.remote_candidate_applied.load(Ordering::Acquire) {
                    return Ok(());
                }
                let notified = self.candidate_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.remote_candidate_applied.load(Ordering::Acquire) {
                    return Ok(());
                }
                tokio::select! {
                    () = link.cancelled() => {
                        return Err(EngineError::Negotiation(
                            "loopback RTC session closed while waiting for remote candidate".into(),
                        ));
                    }
                    () = &mut notified => {}
                }
            }
        })
    }

    fn fingerprint_verified(&self) -> bool {
        self.fingerprint_ok.load(Ordering::Acquire)
    }

    fn admit_streams<'a>(&'a self) -> RtcFuture<'a, ()> {
        Box::pin(async move {
            self.admitted.store(true, Ordering::Release);
            Ok(())
        })
    }

    fn create_stream_channel<'a>(&'a self, id: u64) -> RtcFuture<'a, Arc<dyn RtcChannel>> {
        Box::pin(async move {
            if self.role != RtcRole::Connector {
                return Err(EngineError::Negotiation(
                    "only the connector opens stream channels".into(),
                ));
            }
            if !self.admitted.load(Ordering::Acquire) {
                return Err(EngineError::Negotiation(
                    "stream channels are not admitted yet".into(),
                ));
            }
            if id == 0 {
                return Err(EngineError::Negotiation("invalid stream id".into()));
            }
            {
                let mut used = self.used_stream_ids.lock().unwrap();
                if !used.insert(id) {
                    return Err(EngineError::Negotiation(
                        "duplicate loopback stream id".into(),
                    ));
                }
            }
            let link = self.link_token()?;
            let (conn_to_list_tx, conn_to_list_rx) = mpsc::channel(64);
            let (list_to_conn_tx, list_to_conn_rx) = mpsc::channel(64);
            let label = format!("mxcat.v1.tcp.{id}");
            let connector_channel = LoopbackChannel {
                label: label.clone(),
                send_tx: conn_to_list_tx,
                recv_rx: tokio::sync::Mutex::new(list_to_conn_rx),
                self_closed: CancellationToken::new(),
                session_closed: link.clone(),
                hub: self.hub.clone(),
                local_device: self.local_device.clone(),
                is_control: false,
                tamper_hello: false,
                forged_ready: Mutex::new(None),
            };
            let listener_channel = LoopbackChannel {
                label,
                send_tx: list_to_conn_tx,
                recv_rx: tokio::sync::Mutex::new(conn_to_list_rx),
                self_closed: CancellationToken::new(),
                session_closed: link,
                hub: self.hub.clone(),
                local_device: self.local_device.clone(),
                is_control: false,
                tamper_hello: false,
                forged_ready: Mutex::new(None),
            };
            let incoming_tx =
                self.incoming_tx.lock().await.clone().ok_or_else(|| {
                    EngineError::Negotiation("listener stream queue closed".into())
                })?;
            incoming_tx
                .send(LoopbackStreamEndpoint {
                    channel: listener_channel,
                })
                .await
                .map_err(|_| EngineError::Negotiation("listener stream queue closed".into()))?;
            Ok(Arc::new(connector_channel) as Arc<dyn RtcChannel>)
        })
    }

    fn next_stream_channel<'a>(&'a self) -> RtcFuture<'a, Option<Arc<dyn RtcChannel>>> {
        Box::pin(async move {
            if self.role != RtcRole::Listener {
                return Err(EngineError::Negotiation(
                    "only the listener accepts stream channels".into(),
                ));
            }
            if !self.admitted.load(Ordering::Acquire) {
                return Err(EngineError::Negotiation(
                    "stream channels are not admitted yet".into(),
                ));
            }
            let link = self.link_token()?;
            let mut guard = self.incoming_rx.lock().await;
            let Some(rx) = guard.as_mut() else {
                return Ok(None);
            };
            tokio::select! {
                biased;
                () = link.cancelled() => Ok(None),
                endpoint = rx.recv() => Ok(endpoint.map(|endpoint| Arc::new(endpoint.channel) as Arc<dyn RtcChannel>)),
            }
        })
    }

    fn path_kind<'a>(&'a self) -> RtcFuture<'a, String> {
        Box::pin(async move {
            let error = self
                .hub
                .inner
                .lock()
                .unwrap()
                .path_kind_errors
                .get(&self.local_device)
                .cloned();
            if let Some(message) = error {
                return Err(EngineError::NoIcePath(message));
            }
            if self.connected.load(Ordering::Acquire) {
                Ok("direct".to_owned())
            } else {
                Ok("unknown".to_owned())
            }
        })
    }

    fn refresh_turn_credentials<'a>(&'a self) -> RtcFuture<'a, ()> {
        Box::pin(async move {
            let result = match &self.turn_provider {
                Some(provider) => provider
                    .credentials()
                    .map(|_| ())
                    .map_err(|err| err.to_string()),
                None => Err("no Matrix TURN credential provider configured".to_owned()),
            };
            {
                let mut guard = self.hub.inner.lock().unwrap();
                *guard
                    .turn_refresh_calls
                    .entry(self.local_device.clone())
                    .or_default() += 1;
                let text = match &result {
                    Ok(()) => "ok".to_owned(),
                    Err(reason) => reason.clone(),
                };
                guard
                    .turn_provider_results
                    .insert(self.local_device.clone(), text);
            }
            match result {
                Ok(()) => Ok(()),
                Err(reason) => {
                    if self.network_policy.relay_only() {
                        Err(EngineError::NoIcePath(format!(
                            "relay-only requires an effective TURN relay: {reason}"
                        )))
                    } else {
                        Ok(())
                    }
                }
            }
        })
    }

    fn close<'a>(&'a self) -> RtcFuture<'a, ()> {
        Box::pin(async move {
            self.connected.store(false, Ordering::Release);
            if let Some(link) = self.link.lock().unwrap().take() {
                link.cancel();
            }
            Ok(())
        })
    }
}

pub fn loopback_identity(user: &str, device: &str, key: &str) -> OwnIdentity {
    OwnIdentity {
        user_id: user.to_owned(),
        device_id: device.to_owned(),
        device_key: Some(key.to_owned()),
    }
}

pub type EngineFutureAlias<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub async fn spawn_engine_daemon(
    config: mxcat_runtime::DaemonConfig,
    engine: Arc<mxcat_runtime::RuntimeEngine>,
    store: Arc<dyn StateStore>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>> {
    let engine_trait: Arc<dyn mxcat_runtime::EngineHandler> = engine;
    let daemon = mxcat_runtime::Daemon::new(config, engine_trait, store);
    tokio::spawn(async move { daemon.run_until(cancel).await })
}

pub async fn ready_client(paths: &ProfilePaths) -> mxcat_runtime::IpcClient {
    mxcat_runtime::wait_for_ready(paths, Duration::from_secs(15))
        .await
        .expect("daemon ready")
}

/// Return a currently free loopback port reserved for this test process.
///
/// Ports are drawn from a fixed loopback range outside the kernel's ephemeral
/// port range whenever the platform exposes one. This keeps parallel
/// `TcpListener::bind("127.0.0.1:0")` fixtures and product ephemeral listeners
/// from claiming a returned port during the often long window before the
/// engine binds it (for example after TOTP approval). The process-wide set
/// prevents two helpers in the same test binary from returning the same port.
/// Callers that can observe a bind failure should still retry (for example
/// with [`connect_job_with_bind_retry`]).
pub async fn free_loopback_port() -> u16 {
    allocate_loopback_port()
}

/// Synchronous variant of [`free_loopback_port`] for non-async test helpers.
pub fn allocate_loopback_port() -> u16 {
    static RESERVED: std::sync::OnceLock<Mutex<HashSet<u16>>> = std::sync::OnceLock::new();
    let reserved = RESERVED.get_or_init(|| Mutex::new(HashSet::new()));
    let ephemeral = kernel_ephemeral_port_range();
    const POOL_START: u32 = 20_000;
    const POOL_SPAN: u32 = 8_000;
    let offset = std::process::id() % 4_000;
    let mut guard = reserved.lock().expect("reserved port mutex");
    for step in 0..POOL_SPAN {
        let port = (POOL_START + (offset + step) % POOL_SPAN) as u16;
        if guard.contains(&port) {
            continue;
        }
        if ephemeral.is_some_and(|(low, high)| (low..=high).contains(&port)) {
            continue;
        }
        if std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_ok() {
            guard.insert(port);
            return port;
        }
    }
    loop {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind free port");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        if guard.insert(port) {
            return port;
        }
    }
}

fn kernel_ephemeral_port_range() -> Option<(u16, u16)> {
    let raw = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").ok()?;
    let mut values = raw.split_whitespace();
    let low = values.next()?.parse().ok()?;
    let high = values.next()?.parse().ok()?;
    (low <= high).then_some((low, high))
}

/// Outcome of one connector job started on a candidate loopback bind port.
#[derive(Debug)]
pub enum ConnectAttemptOutcome {
    Ready {
        job: String,
        local: Option<String>,
        peer: Option<String>,
        path: Option<String>,
    },
    Ended {
        job: String,
        status: String,
        error: Option<mxcat_runtime::IpcError>,
    },
}

pub async fn wait_for_connect_attempt(
    client: &mut mxcat_runtime::IpcClient,
    job: &str,
    timeout: Duration,
) -> ConnectAttemptOutcome {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for connect job {job} outcome"
        );
        match tokio::time::timeout(remaining, client.next_event()).await {
            Ok(Ok(mxcat_runtime::IpcEvent::Ready {
                job: ready_job,
                local,
                peer,
                path,
                role,
                ..
            })) if ready_job == job && role == "connect" => {
                return ConnectAttemptOutcome::Ready {
                    job: ready_job,
                    local,
                    peer,
                    path,
                };
            }
            Ok(Ok(mxcat_runtime::IpcEvent::JobEnded {
                job: ended_job,
                status,
                error,
            })) if ended_job == job => {
                return ConnectAttemptOutcome::Ended {
                    job: ended_job,
                    status,
                    error,
                };
            }
            Ok(Ok(_)) => {}
            Ok(Err(error)) => panic!("event error: {error}"),
            Err(_) => panic!("timed out waiting for connect job {job} outcome"),
        }
    }
}

/// Start a connector job on a fresh loopback port, retrying only when the
/// engine reports that another process/test claimed the candidate port before
/// its bind. This avoids relying on a released placeholder socket as a
/// reservation.
pub async fn connect_job_with_bind_retry<F>(
    client: &mut mxcat_runtime::IpcClient,
    timeout: Duration,
    mut build: F,
) -> ConnectAttemptOutcome
where
    F: FnMut(&str) -> mxcat_runtime::ConnectRequest,
{
    const MAX_ATTEMPTS: usize = 16;
    for attempt in 0..MAX_ATTEMPTS {
        let port = free_loopback_port().await;
        let bind = format!("127.0.0.1:{port}");
        let request = build(&bind);
        let job = match client
            .call(mxcat_runtime::IpcRequest::Connect { job: request })
            .await
            .expect("connect request")
        {
            mxcat_runtime::IpcResult::JobAccepted { job, .. } => job,
            other => panic!("expected JobAccepted, got {other:?}"),
        };
        let outcome = wait_for_connect_attempt(client, &job, timeout).await;
        if let ConnectAttemptOutcome::Ended {
            error: Some(error), ..
        } = &outcome
            && error.code == "ADDRESS_IN_USE"
            && attempt + 1 < MAX_ATTEMPTS
        {
            continue;
        }
        return outcome;
    }
    unreachable!("connect bind retry attempts exhausted")
}

pub async fn wait_for_job_state(client: &mut mxcat_runtime::IpcClient, job_state: &str) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for job state {job_state}"
        );
        let request = mxcat_runtime::IpcRequest::Status { job: None };
        if let Ok(mxcat_runtime::IpcResult::Status { jobs }) = client.call(request).await
            && let Some(job) = jobs.iter().find(|job| job.state == job_state)
        {
            return job.job.clone();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

pub async fn wait_for_ready_event(
    client: &mut mxcat_runtime::IpcClient,
    role: &str,
) -> (String, Option<String>, Option<String>, Option<String>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for ready event role {role}"
        );
        match tokio::time::timeout(remaining, client.next_event()).await {
            Ok(Ok(mxcat_runtime::IpcEvent::Ready {
                job,
                local,
                peer,
                path,
                role: event_role,
                ..
            })) if event_role == role => return (job, local, peer, path),
            Ok(Ok(mxcat_runtime::IpcEvent::JobEnded { job, status, error })) => panic!(
                "job {job} ended with status {status} before ready event role {role}: {error:?}"
            ),
            Ok(Ok(_)) => {}
            Ok(Err(error)) => panic!("event error: {error}"),
            Err(_) => panic!("timed out waiting for ready event role {role}"),
        }
    }
}

pub async fn status_jobs(client: &mut mxcat_runtime::IpcClient) -> Vec<mxcat_runtime::JobInfo> {
    match client
        .call(mxcat_runtime::IpcRequest::Status { job: None })
        .await
        .expect("status")
    {
        mxcat_runtime::IpcResult::Status { jobs } => jobs,
        other => panic!("expected status, got {other:?}"),
    }
}

pub fn listen_request(
    name: &str,
    target: &str,
    heartbeat_ms: u64,
    timeout_ms: u64,
    handshake_timeout_ms: u64,
) -> mxcat_runtime::ListenRequest {
    mxcat_runtime::ListenRequest {
        name: name.to_owned(),
        target: target.to_owned(),
        mode: mxcat_runtime::ListenerModeWire::Exclusive,
        max_clients: None,
        heartbeat_ms,
        timeout_ms,
        handshake_timeout_ms,
        ice: mxcat_runtime::IcePolicyWire {
            stun: Vec::new(),
            no_stun: true,
            turn: mxcat_runtime::TurnModeWire::Off,
            relay_only: false,
            ip_family: mxcat_runtime::IpFamilyWire::Auto,
            network_consent: false,
        },
    }
}

pub fn connect_request(
    name: &str,
    bind: &str,
    wait_ms: u64,
    discovery_timeout_ms: u64,
) -> mxcat_runtime::ConnectRequest {
    mxcat_runtime::ConnectRequest {
        name: name.to_owned(),
        bind: Some(bind.to_owned()),
        interface: None,
        port: None,
        allow_from: Vec::new(),
        device: None,
        wait_ms,
        discovery_timeout_ms,
        ice: mxcat_runtime::IcePolicyWire {
            stun: Vec::new(),
            no_stun: true,
            turn: mxcat_runtime::TurnModeWire::Off,
            relay_only: false,
            ip_family: mxcat_runtime::IpFamilyWire::Auto,
            network_consent: false,
        },
    }
}

pub async fn wait_for_job_ended(
    client: &mut mxcat_runtime::IpcClient,
    job_id: &str,
    timeout: Duration,
) -> Option<mxcat_runtime::IpcError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for job {job_id} to end"
        );
        match tokio::time::timeout(remaining, client.next_event()).await {
            Ok(Ok(mxcat_runtime::IpcEvent::JobEnded { job, error, .. })) if job == job_id => {
                return error;
            }
            Ok(Ok(_)) => {}
            Ok(Err(error)) => panic!("event error: {error}"),
            Err(_) => panic!("timed out waiting for job {job_id} to end"),
        }
    }
}

pub async fn wait_until<F, Fut>(timeout: Duration, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if check().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "condition did not become true"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
