// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Keyring fallback and injected-store tests; no D-Bus session is required.

use std::collections::BTreeMap;
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::time::{Duration, Instant};

use mxcat_totp::{
    KEYRING_ACCOUNT, KEYRING_SERVICE, KeyNamespace, KeyringStatus, KeyringVault, PassphraseVault,
    VaultBackend, VaultError, VaultKeyStore, keyring_status, scoped_keyring_identity,
    select_backend_with, select_vault_backend,
};
use secrecy::SecretString;
use zeroize::Zeroizing;

struct FakeStore {
    available: bool,
    fail_load: bool,
    fail_store: bool,
    entries: Mutex<BTreeMap<(String, String), Vec<u8>>>,
}

impl FakeStore {
    fn new(available: bool) -> Self {
        Self {
            available,
            fail_load: false,
            fail_store: false,
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    fn corrupt(&self, service: &str, account: &str, bytes: Vec<u8>) {
        self.entries
            .lock()
            .expect("lock")
            .insert((service.to_string(), account.to_string()), bytes);
    }
}

impl VaultKeyStore for FakeStore {
    fn is_available(&self) -> bool {
        self.available
    }

    fn load_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        if self.fail_load {
            return Err(VaultError::KeyringUnavailable);
        }
        Ok(self
            .entries
            .lock()
            .expect("lock")
            .get(&(service.to_string(), account.to_string()))
            .map(|bytes| Zeroizing::new(bytes.clone())))
    }

    fn store_key(&self, service: &str, account: &str, key: &[u8]) -> Result<(), VaultError> {
        if self.fail_store {
            return Err(VaultError::KeyringUnavailable);
        }
        self.entries
            .lock()
            .expect("lock")
            .insert((service.to_string(), account.to_string()), key.to_vec());
        Ok(())
    }

    fn delete_key(&self, service: &str, account: &str) -> Result<(), VaultError> {
        self.entries
            .lock()
            .expect("lock")
            .remove(&(service.to_string(), account.to_string()));
        Ok(())
    }
}

#[test]
fn unavailable_keyring_fails_closed_to_passphrase_vault() {
    let store = FakeStore::new(false);
    assert_eq!(
        select_backend_with(&store),
        VaultBackend::PassphraseRequired
    );
    assert!(matches!(
        KeyringVault::open_or_create_with(&store, KEYRING_SERVICE, KEYRING_ACCOUNT),
        Err(VaultError::KeyringUnavailable)
    ));
    assert!(
        store.entries.lock().expect("lock").is_empty(),
        "no fallback key material created in unavailable store"
    );

    // Callers fall back to the Argon2id passphrase vault.
    let passphrase = SecretString::from("synthetic fallback passphrase");
    let vault = PassphraseVault::create(&passphrase).expect("passphrase vault");
    let envelope = vault
        .seal_data(KeyNamespace::Totp, 1, b"synthetic fallback data")
        .expect("seal");
    let unlocked = PassphraseVault::unlock(&passphrase, vault.wrapped()).expect("unlock");
    assert_eq!(
        &unlocked.open_data(&envelope).expect("open")[..],
        b"synthetic fallback data"
    );
}

#[test]
fn available_keyring_roundtrip_and_reopen() {
    let store = FakeStore::new(true);
    assert_eq!(select_backend_with(&store), VaultBackend::SecretService);
    let vault = KeyringVault::open_or_create_with(&store, KEYRING_SERVICE, KEYRING_ACCOUNT)
        .expect("create keyring vault");
    let stored = store
        .load_key(KEYRING_SERVICE, KEYRING_ACCOUNT)
        .expect("load")
        .expect("entry exists");
    assert_eq!(stored.len(), 32);
    let envelope = vault
        .seal_data(KeyNamespace::Matrix, 1, b"synthetic keyring payload")
        .expect("seal");
    assert_eq!(
        &vault.open_data(&envelope).expect("open")[..],
        b"synthetic keyring payload"
    );

    let reopened = KeyringVault::open_or_create_with(&store, KEYRING_SERVICE, KEYRING_ACCOUNT)
        .expect("reopen keyring vault");
    assert_eq!(
        &reopened
            .open_data(&envelope)
            .expect("open with reopened key")[..],
        b"synthetic keyring payload"
    );
    let second = reopened
        .seal_data(KeyNamespace::Totp, 1, b"second")
        .expect("seal2");
    assert_eq!(&vault.open_data(&second).expect("open2")[..], b"second");
}

#[test]
fn open_existing_never_creates_a_missing_keyring_entry() {
    let store = FakeStore::new(true);
    assert!(matches!(
        KeyringVault::open_existing_with(&store, KEYRING_SERVICE, KEYRING_ACCOUNT),
        Err(VaultError::KeyringKeyInvalid)
    ));
    assert!(store.entries.lock().expect("lock").is_empty());
    let unavailable = FakeStore::new(false);
    assert!(matches!(
        KeyringVault::open_existing_with(&unavailable, KEYRING_SERVICE, KEYRING_ACCOUNT),
        Err(VaultError::KeyringUnavailable)
    ));
}

#[test]
fn keyring_errors_and_invalid_keys_fail_closed() {
    let store = FakeStore::new(false);
    assert!(matches!(
        KeyringVault::open_or_create_with(&store, KEYRING_SERVICE, KEYRING_ACCOUNT),
        Err(VaultError::KeyringUnavailable)
    ));

    let store = FakeStore::new(true);
    store.corrupt(KEYRING_SERVICE, KEYRING_ACCOUNT, vec![0u8; 16]);
    assert!(matches!(
        KeyringVault::open_or_create_with(&store, KEYRING_SERVICE, KEYRING_ACCOUNT),
        Err(VaultError::KeyringKeyInvalid)
    ));

    let mut store = FakeStore::new(true);
    store.fail_load = true;
    assert!(matches!(
        KeyringVault::open_or_create_with(&store, KEYRING_SERVICE, KEYRING_ACCOUNT),
        Err(VaultError::KeyringUnavailable)
    ));

    let mut store = FakeStore::new(true);
    store.fail_store = true;
    assert!(matches!(
        KeyringVault::open_or_create_with(&store, KEYRING_SERVICE, KEYRING_ACCOUNT),
        Err(VaultError::KeyringUnavailable)
    ));
}

#[test]
fn real_keyring_probe_never_panics_or_requires_dbus() {
    let start = Instant::now();
    let status = keyring_status();
    assert!(matches!(
        status,
        KeyringStatus::Available | KeyringStatus::Unavailable | KeyringStatus::Unsupported
    ));
    let backend = select_vault_backend();
    match status {
        KeyringStatus::Available => assert_eq!(backend, VaultBackend::SecretService),
        KeyringStatus::Unavailable | KeyringStatus::Unsupported => {
            assert_eq!(backend, VaultBackend::PassphraseRequired);
            assert!(matches!(
                KeyringVault::open_or_create(),
                Err(VaultError::KeyringUnavailable)
            ));
        }
    }
    assert!(
        start.elapsed() < Duration::from_secs(15),
        "keyring probe unexpectedly slow"
    );
    eprintln!("keyring probe: {status:?}, elapsed {:?}", start.elapsed());
}

#[test]
fn scoped_keyring_identity_is_stable_and_profile_separated() {
    let first = scoped_keyring_identity(
        "default",
        std::path::Path::new("/home/a/state/mxcat/default"),
    );
    let again = scoped_keyring_identity(
        "default",
        std::path::Path::new("/home/a/state/mxcat/default"),
    );
    let other_profile =
        scoped_keyring_identity("work", std::path::Path::new("/home/a/state/mxcat/work"));
    let other_root = scoped_keyring_identity(
        "default",
        std::path::Path::new("/home/b/state/mxcat/default"),
    );
    assert_eq!(first, again);
    assert_eq!(first.0, KEYRING_SERVICE);
    assert_ne!(first.1, other_profile.1);
    assert_ne!(first.1, other_root.1);
    assert!(first.1.starts_with(KEYRING_ACCOUNT));

    let store = FakeStore::new(true);
    let scoped = KeyringVault::open_or_create_with(&store, &first.0, &first.1)
        .expect("scoped keyring create");
    let envelope = scoped
        .seal_data(KeyNamespace::Totp, 1, b"profile-scoped payload")
        .expect("seal");
    assert!(store.load_key(&first.0, &first.1).expect("load").is_some());
    assert!(
        store
            .load_key(KEYRING_SERVICE, KEYRING_ACCOUNT)
            .expect("legacy slot")
            .is_none(),
        "scoped profile must not use the global keyring slot"
    );
    let reopened =
        KeyringVault::open_existing_with(&store, &first.0, &first.1).expect("scoped reopen");
    assert_eq!(
        &reopened.open_data(&envelope).expect("open")[..],
        b"profile-scoped payload"
    );
}

struct RendezvousStore {
    entries: Mutex<BTreeMap<(String, String), Vec<u8>>>,
    parties: usize,
    timeout: Duration,
    missing_loads: (Mutex<usize>, Condvar),
    stores: (Mutex<usize>, Condvar),
}

impl RendezvousStore {
    fn new(parties: usize, timeout: Duration) -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            parties,
            timeout,
            missing_loads: (Mutex::new(0), Condvar::new()),
            stores: (Mutex::new(0), Condvar::new()),
        }
    }

    fn rendezvous(&self, counter: &(Mutex<usize>, Condvar)) {
        let mut count = counter.0.lock().expect("counter lock");
        *count += 1;
        counter.1.notify_all();
        let deadline = Instant::now() + self.timeout;
        while *count < self.parties {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let (guard, _) = counter
                .1
                .wait_timeout(count, remaining)
                .expect("counter wait");
            count = guard;
        }
    }
}

impl VaultKeyStore for RendezvousStore {
    fn is_available(&self) -> bool {
        true
    }

    fn load_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        let loaded = self
            .entries
            .lock()
            .expect("entries lock")
            .get(&(service.to_string(), account.to_string()))
            .map(|bytes| Zeroizing::new(bytes.clone()));
        if loaded.is_none() {
            self.rendezvous(&self.missing_loads);
        }
        Ok(loaded)
    }

    fn store_key(&self, service: &str, account: &str, key: &[u8]) -> Result<(), VaultError> {
        self.rendezvous(&self.stores);
        self.entries
            .lock()
            .expect("entries lock")
            .insert((service.to_string(), account.to_string()), key.to_vec());
        Ok(())
    }

    fn delete_key(&self, service: &str, account: &str) -> Result<(), VaultError> {
        self.entries
            .lock()
            .expect("entries lock")
            .remove(&(service.to_string(), account.to_string()));
        Ok(())
    }
}

#[test]
fn concurrent_first_open_serializes_creation_and_reopens_one_key() {
    let store = Arc::new(RendezvousStore::new(2, Duration::from_millis(150)));
    let start = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let store = Arc::clone(&store);
        let start = Arc::clone(&start);
        handles.push(std::thread::spawn(move || {
            start.wait();
            KeyringVault::open_or_create_with(store.as_ref(), KEYRING_SERVICE, KEYRING_ACCOUNT)
        }));
    }
    let vaults: Vec<KeyringVault> = handles
        .into_iter()
        .map(|handle| {
            handle
                .join()
                .expect("join")
                .expect("concurrent first open must share one key")
        })
        .collect();
    assert_eq!(store.entries.lock().expect("entries").len(), 1);
    let envelope = vaults[0]
        .seal_data(KeyNamespace::Totp, 1, b"consistent first-open payload")
        .expect("seal");
    for (index, vault) in vaults.iter().enumerate() {
        assert_eq!(
            &vault.open_data(&envelope).expect("shared key opens")[..],
            b"consistent first-open payload",
            "concurrent opener {index} received a different key"
        );
    }
    let reopened =
        KeyringVault::open_existing_with(store.as_ref(), KEYRING_SERVICE, KEYRING_ACCOUNT)
            .expect("reopen created key");
    assert_eq!(
        &reopened.open_data(&envelope).expect("reopen opens")[..],
        b"consistent first-open payload"
    );
}
