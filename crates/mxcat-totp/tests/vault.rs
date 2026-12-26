// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Vault envelope, Argon2id/AEAD, atomic store and rollback tests.
//!
//! Passphrases and plaintexts are synthetic test-only strings.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use mxcat_totp::{
    AEAD_TAG_LEN, ARGON2_SALT_LEN, ARGON2_VERSION, AeadAlgorithm, Argon2Params, DataEnvelope,
    KdfAlgorithm, KeyNamespace, PassphraseVault, VaultError, VaultKey, VaultStore, WrappedVaultKey,
    XNONCE_LEN, benchmark_recommended_derivation, detect_schema_version, migrate_data_envelope,
    migrate_wrapped_key,
};
use secrecy::SecretString;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "mxcat-totp-test-{}-{}-{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&path);
        Self { path }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn passphrase() -> SecretString {
    SecretString::from("synthetic test passphrase not a real credential")
}

fn other_passphrase() -> SecretString {
    SecretString::from("another synthetic test passphrase")
}

fn decode_b64(value: &str) -> Vec<u8> {
    data_encoding::BASE64
        .decode(value.as_bytes())
        .expect("base64")
}

fn encode_b64(bytes: &[u8]) -> String {
    data_encoding::BASE64.encode(bytes)
}

fn flip_first_byte(encoded: &str) -> String {
    let mut bytes = decode_b64(encoded);
    bytes[0] ^= 0x01;
    encode_b64(&bytes)
}

#[test]
fn argon2id_params_and_benchmark() {
    let params = Argon2Params::recommended();
    assert_eq!(params, Argon2Params::default());
    assert!(params.validate().is_ok());
    assert_eq!(params.m_cost_kib, 19 * 1024);
    assert_eq!(params.t_cost, 2);
    assert_eq!(params.p_cost, 1);
    assert!(
        Argon2Params {
            m_cost_kib: 1024,
            t_cost: 2,
            p_cost: 1
        }
        .validate()
        .is_err()
    );
    assert!(
        Argon2Params {
            m_cost_kib: 19 * 1024,
            t_cost: 1,
            p_cost: 1
        }
        .validate()
        .is_err()
    );
    assert!(
        Argon2Params {
            m_cost_kib: Argon2Params::MAX_M_COST_KIB + 1,
            t_cost: 2,
            p_cost: 1
        }
        .validate()
        .is_err()
    );
    assert!(
        Argon2Params {
            m_cost_kib: 19 * 1024,
            t_cost: 2,
            p_cost: 0
        }
        .validate()
        .is_err()
    );
    assert!(
        Argon2Params {
            m_cost_kib: 19 * 1024,
            t_cost: 2,
            p_cost: 17
        }
        .validate()
        .is_err()
    );

    let encoded = serde_json::to_string(&params).expect("serialize params");
    let decoded: Argon2Params = serde_json::from_str(&encoded).expect("deserialize params");
    assert_eq!(decoded, params);

    let elapsed = benchmark_recommended_derivation().expect("benchmark derivation");
    assert!(elapsed > Duration::ZERO);
    assert!(
        elapsed < Duration::from_secs(10),
        "benchmark unexpectedly slow"
    );
    eprintln!("argon2id recommended derivation: {elapsed:?}");
}

#[test]
fn passphrase_vault_roundtrip_and_fresh_salt() {
    let vault = PassphraseVault::create(&passphrase()).expect("create vault");
    let wrapped = vault.wrapped();
    assert_eq!(wrapped.schema_version, 1);
    assert_eq!(wrapped.generation, 1);
    assert_eq!(wrapped.kdf, KdfAlgorithm::Argon2id);
    assert_eq!(wrapped.kdf_version, ARGON2_VERSION);
    assert_eq!(wrapped.kdf_params, Argon2Params::recommended());
    assert_eq!(wrapped.aead, AeadAlgorithm::XChaCha20Poly1305);
    assert_eq!(decode_b64(&wrapped.salt).len(), ARGON2_SALT_LEN);
    assert_eq!(decode_b64(&wrapped.nonce).len(), XNONCE_LEN);
    assert_eq!(decode_b64(&wrapped.ciphertext).len(), 32 + AEAD_TAG_LEN);

    let secret = b"synthetic totp seed payload";
    let envelope = vault
        .seal_data(KeyNamespace::Totp, 1, secret)
        .expect("seal");
    assert_eq!(envelope.namespace, KeyNamespace::Totp);
    assert_eq!(envelope.schema_version, 1);
    assert_eq!(envelope.aead, AeadAlgorithm::XChaCha20Poly1305);
    assert_eq!(decode_b64(&envelope.nonce).len(), XNONCE_LEN);
    assert_eq!(
        decode_b64(&envelope.ciphertext).len(),
        secret.len() + AEAD_TAG_LEN
    );
    let serialized = envelope.to_bytes().expect("envelope bytes");
    assert!(
        !String::from_utf8_lossy(&serialized).contains("synthetic totp seed payload"),
        "plaintext must not appear in envelope"
    );

    let unlocked = PassphraseVault::unlock(&passphrase(), wrapped).expect("unlock");
    let opened = unlocked.open_data(&envelope).expect("open");
    assert_eq!(&opened[..], secret);

    let second = vault
        .seal_data(KeyNamespace::Totp, 1, secret)
        .expect("seal");
    assert_ne!(envelope.nonce, second.nonce);
    assert_ne!(envelope.ciphertext, second.ciphertext);

    let other_vault = PassphraseVault::create(&passphrase()).expect("second vault");
    assert_ne!(wrapped.salt, other_vault.wrapped().salt);
    assert_ne!(wrapped.nonce, other_vault.wrapped().nonce);
    assert_ne!(wrapped.ciphertext, other_vault.wrapped().ciphertext);
    let other_envelope = other_vault
        .seal_data(KeyNamespace::Totp, 1, secret)
        .expect("seal");
    assert!(matches!(
        vault.open_data(&other_envelope),
        Err(VaultError::AuthenticationFailed)
    ));
}

#[test]
fn wrong_passphrase_tamper_and_metadata_failures() {
    let vault = PassphraseVault::create(&passphrase()).expect("create");
    let wrapped = vault.wrapped().clone();
    assert_eq!(
        PassphraseVault::unlock(&other_passphrase(), &wrapped)
            .err()
            .expect("wrong passphrase fails")
            .to_string(),
        "authentication failed"
    );
    assert!(matches!(
        PassphraseVault::create(&SecretString::from("")),
        Err(VaultError::InvalidPassphrase)
    ));
    assert!(matches!(
        PassphraseVault::unlock(&SecretString::from(""), &wrapped),
        Err(VaultError::InvalidPassphrase)
    ));
    assert!(matches!(
        wrapped.unwrap_key(&SecretString::from("")),
        Err(VaultError::InvalidPassphrase)
    ));

    let mut tampered = wrapped.clone();
    tampered.ciphertext = flip_first_byte(&tampered.ciphertext);
    assert!(matches!(
        tampered.unwrap_key(&passphrase()),
        Err(VaultError::AuthenticationFailed)
    ));

    let mut tampered = wrapped.clone();
    tampered.salt = flip_first_byte(&tampered.salt);
    assert!(matches!(
        tampered.unwrap_key(&passphrase()),
        Err(VaultError::AuthenticationFailed)
    ));

    let mut tampered = wrapped.clone();
    tampered.nonce = flip_first_byte(&tampered.nonce);
    assert!(matches!(
        tampered.unwrap_key(&passphrase()),
        Err(VaultError::AuthenticationFailed)
    ));

    let mut weak = wrapped.clone();
    weak.kdf_params.m_cost_kib = 1024;
    assert!(matches!(
        weak.unwrap_key(&passphrase()),
        Err(VaultError::InvalidKdfParams)
    ));

    let mut bad_version = wrapped.clone();
    bad_version.schema_version = 2;
    let bytes = serde_json::to_vec(&bad_version).expect("serialize");
    assert!(matches!(
        WrappedVaultKey::from_bytes(&bytes),
        Err(VaultError::UnsupportedSchemaVersion(2))
    ));

    let mut bad_kdf_version = wrapped.clone();
    bad_kdf_version.kdf_version = 0x10;
    assert!(matches!(
        bad_kdf_version.unwrap_key(&passphrase()),
        Err(VaultError::UnsupportedKdfVersion)
    ));

    let mut json: serde_json::Value =
        serde_json::from_slice(&wrapped.to_bytes().expect("bytes")).expect("json");
    json.as_object_mut()
        .expect("object")
        .insert("extra".to_string(), serde_json::Value::Bool(true));
    let unknown = serde_json::to_vec(&json).expect("serialize unknown field");
    assert!(matches!(
        WrappedVaultKey::from_bytes(&unknown),
        Err(VaultError::InvalidEnvelope)
    ));
    assert_eq!(detect_schema_version(&unknown).expect("peek version"), 1);
}

#[test]
fn envelope_aead_binding_and_tamper() {
    let key = VaultKey::generate().expect("key");
    let envelope = key
        .seal(KeyNamespace::Totp, 7, b"synthetic bound plaintext")
        .expect("seal");
    assert_eq!(
        &key.open(&envelope).expect("open")[..],
        b"synthetic bound plaintext"
    );

    let mut wrong_namespace = envelope.clone();
    wrong_namespace.namespace = KeyNamespace::Matrix;
    assert!(matches!(
        key.open(&wrong_namespace),
        Err(VaultError::AuthenticationFailed)
    ));

    let mut wrong_generation = envelope.clone();
    wrong_generation.generation = 8;
    assert!(matches!(
        key.open(&wrong_generation),
        Err(VaultError::AuthenticationFailed)
    ));

    let mut zero_generation = envelope.clone();
    zero_generation.generation = 0;
    assert!(matches!(
        key.open(&zero_generation),
        Err(VaultError::InvalidGeneration)
    ));

    let mut tampered = envelope.clone();
    tampered.ciphertext = flip_first_byte(&tampered.ciphertext);
    assert!(matches!(
        key.open(&tampered),
        Err(VaultError::AuthenticationFailed)
    ));

    let mut bad_version = envelope.clone();
    bad_version.schema_version = 99;
    assert!(matches!(
        key.open(&bad_version),
        Err(VaultError::UnsupportedSchemaVersion(99))
    ));

    let mut short_ciphertext = envelope.clone();
    short_ciphertext.ciphertext = encode_b64(&[0u8; 4]);
    assert!(matches!(
        key.open(&short_ciphertext),
        Err(VaultError::InvalidCiphertext)
    ));

    let mut short_nonce = envelope.clone();
    short_nonce.nonce = encode_b64(&[0u8; 12]);
    assert!(matches!(
        key.open(&short_nonce),
        Err(VaultError::InvalidNonce)
    ));

    assert_eq!(
        key.seal(KeyNamespace::Totp, 0, b"x")
            .err()
            .map(|e| e.to_string()),
        Some("invalid generation".to_string())
    );
}

#[test]
fn versioned_migration_and_unknown_fields() {
    let vault = PassphraseVault::create(&passphrase()).expect("create");
    let wrapped = vault.wrapped().clone();
    let wrapped_bytes = wrapped.to_bytes().expect("wrapped bytes");
    assert_eq!(
        migrate_wrapped_key(&wrapped_bytes).expect("migrate wrapped"),
        wrapped
    );
    assert_eq!(detect_schema_version(&wrapped_bytes).expect("detect"), 1);

    let envelope = vault
        .seal_data(KeyNamespace::Matrix, 1, b"synthetic matrix payload")
        .expect("seal");
    let envelope_bytes = envelope.to_bytes().expect("envelope bytes");
    assert_eq!(
        migrate_data_envelope(&envelope_bytes).expect("migrate data"),
        envelope
    );

    let mut json: serde_json::Value = serde_json::from_slice(&envelope_bytes).expect("json");
    json.as_object_mut().expect("object").insert(
        "unexpected".to_string(),
        serde_json::Value::String("x".to_string()),
    );
    let unknown = serde_json::to_vec(&json).expect("serialize");
    assert!(matches!(
        DataEnvelope::from_bytes(&unknown),
        Err(VaultError::InvalidEnvelope)
    ));

    let mut json: serde_json::Value = serde_json::from_slice(&envelope_bytes).expect("json");
    json.as_object_mut()
        .expect("object")
        .insert("schema_version".to_string(), serde_json::Value::from(2));
    let future = serde_json::to_vec(&json).expect("serialize");
    assert!(matches!(
        migrate_data_envelope(&future),
        Err(VaultError::UnsupportedSchemaVersion(2))
    ));
    assert!(matches!(
        DataEnvelope::from_bytes(b"not json"),
        Err(VaultError::InvalidEnvelope)
    ));
}

#[test]
fn rewrap_generation_and_passphrase_change() {
    let vault = PassphraseVault::create(&passphrase()).expect("create");
    let envelope = vault
        .seal_data(KeyNamespace::Totp, 1, b"synthetic payload")
        .expect("seal");
    assert!(matches!(
        vault.rewrap(&other_passphrase(), 1),
        Err(VaultError::NonMonotonicGeneration)
    ));
    assert!(matches!(
        vault.rewrap(&SecretString::from(""), 2),
        Err(VaultError::InvalidPassphrase)
    ));
    let rewrapped = vault
        .rewrap(&other_passphrase(), 2)
        .expect("rewrap generation 2");
    assert_eq!(rewrapped.generation, 2);
    assert_ne!(rewrapped.salt, vault.wrapped().salt);
    assert!(matches!(
        PassphraseVault::unlock(&passphrase(), &rewrapped),
        Err(VaultError::AuthenticationFailed)
    ));
    let unlocked = PassphraseVault::unlock(&other_passphrase(), &rewrapped).expect("unlock");
    assert_eq!(
        &unlocked.open_data(&envelope).expect("open")[..],
        b"synthetic payload"
    );
}

#[test]
fn debug_and_serialization_redact_secrets() {
    let vault = PassphraseVault::create(&passphrase()).expect("create");
    let key_debug = format!("{:?}", VaultKey::generate().expect("key"));
    assert!(key_debug.contains("REDACTED"));
    let wrapped_debug = format!("{:?}", vault.wrapped());
    assert!(!wrapped_debug.contains("synthetic test passphrase"));
    assert!(!wrapped_debug.contains("secret"));
    let envelope = vault
        .seal_data(KeyNamespace::Totp, 1, b"synthetic plaintext body")
        .expect("seal");
    let debug = format!("{envelope:?}");
    assert!(!debug.contains("synthetic plaintext body"));
    assert!(!debug.contains("synthetic test passphrase"));
    let bytes = envelope.to_bytes().expect("bytes");
    assert!(!String::from_utf8_lossy(&bytes).contains("synthetic plaintext body"));
    let wrapped_bytes = vault.wrapped().to_bytes().expect("wrapped bytes");
    assert!(!String::from_utf8_lossy(&wrapped_bytes).contains("synthetic test passphrase"));
}

#[cfg(unix)]
fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::symlink_metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

#[test]
fn atomic_store_roundtrip_backup_and_rollback_markers() {
    let dir = TestDir::new("store");
    let store = VaultStore::open(&dir.path).expect("open store");
    let vault = PassphraseVault::create(&passphrase()).expect("vault");
    assert!(
        store
            .load_data(KeyNamespace::Totp)
            .expect("empty")
            .is_none()
    );
    assert!(store.load_wrapped_key().expect("empty").is_none());

    let envelope1 = vault
        .seal_data(KeyNamespace::Totp, 1, b"synthetic generation one")
        .expect("seal1");
    let marker1 = store.store_data_atomic(&envelope1).expect("store1");
    assert_eq!(marker1.generation, 1);
    assert_eq!(marker1.artifact, "totp");
    let loaded = store
        .load_data(KeyNamespace::Totp)
        .expect("load")
        .expect("present");
    assert_eq!(loaded.envelope, envelope1);
    assert_eq!(loaded.marker, marker1);

    let envelope2 = vault
        .seal_data(KeyNamespace::Totp, 2, b"synthetic generation two")
        .expect("seal2");
    let marker2 = store.store_data_atomic(&envelope2).expect("store2");
    assert_eq!(marker2.generation, 2);
    assert!(store.current_path_for_test("totp").is_file());
    assert!(store.backup_path_for_test("totp").is_file());
    #[cfg(unix)]
    {
        assert_eq!(mode_of(store.root()), 0o700);
        assert_eq!(mode_of(&store.current_path_for_test("totp")), 0o600);
        assert_eq!(mode_of(&store.backup_path_for_test("totp")), 0o600);
        assert_eq!(mode_of(&store.marker_path_for_test("totp")), 0o600);
    }
    let backup_bytes = fs::read(store.backup_path_for_test("totp")).expect("read backup");
    assert_eq!(
        DataEnvelope::from_bytes(&backup_bytes).expect("backup envelope"),
        envelope1
    );
    assert!(
        !String::from_utf8_lossy(&fs::read(store.current_path_for_test("totp")).expect("read"))
            .contains("synthetic generation two")
    );

    // Restoring an older backup over the current artifact must fail closed.
    fs::write(store.current_path_for_test("totp"), &backup_bytes).expect("restore old");
    assert!(matches!(
        store.load_data(KeyNamespace::Totp),
        Err(VaultError::RollbackDetected)
    ));
}

#[test]
fn store_data_atomic_rejects_rollback_and_tamper_without_mutation() {
    let dir = TestDir::new("data-fail-closed");
    let store = VaultStore::open(&dir.path).expect("open");
    let vault = PassphraseVault::create(&passphrase()).expect("vault");
    let envelope1 = vault
        .seal_data(KeyNamespace::Totp, 1, b"one")
        .expect("seal1");
    let envelope2 = vault
        .seal_data(KeyNamespace::Totp, 2, b"two")
        .expect("seal2");
    let envelope3 = vault
        .seal_data(KeyNamespace::Totp, 3, b"three")
        .expect("seal3");
    store.store_data_atomic(&envelope1).expect("store1");
    store.store_data_atomic(&envelope2).expect("store2");

    let current = store.current_path_for_test("totp");
    let backup = store.backup_path_for_test("totp");
    let marker = store.marker_path_for_test("totp");
    let gen2_bytes = fs::read(&current).expect("read gen2");
    let gen1_bytes = fs::read(&backup).expect("read gen1");
    let marker_bytes = fs::read(&marker).expect("read marker");

    // Rolled-back current must fail closed without rewriting or deleting state.
    fs::write(&current, &gen1_bytes).expect("restore-old current");
    assert!(matches!(
        store.load_data(KeyNamespace::Totp),
        Err(VaultError::RollbackDetected)
    ));
    assert!(matches!(
        store.store_data_atomic(&envelope3),
        Err(VaultError::RollbackDetected)
    ));
    assert_eq!(fs::read(&current).expect("current"), gen1_bytes);
    assert_eq!(fs::read(&backup).expect("backup"), gen1_bytes);
    assert_eq!(fs::read(&marker).expect("marker"), marker_bytes);
    assert!(matches!(
        store.load_data(KeyNamespace::Totp),
        Err(VaultError::RollbackDetected)
    ));

    // Tampered current must fail parsing before any mutation.
    fs::write(&current, &gen2_bytes).expect("restore gen2");
    assert!(store.load_data(KeyNamespace::Totp).is_ok());
    fs::write(&current, b"tampered current").expect("tamper current");
    assert!(matches!(
        store.load_data(KeyNamespace::Totp),
        Err(VaultError::InvalidEnvelope)
    ));
    assert!(matches!(
        store.store_data_atomic(&envelope3),
        Err(VaultError::InvalidEnvelope)
    ));
    assert_eq!(fs::read(&current).expect("current"), b"tampered current");
    assert_eq!(fs::read(&backup).expect("backup"), gen1_bytes);
    assert_eq!(fs::read(&marker).expect("marker"), marker_bytes);

    // Tampered backup must also be validated before mutation.
    fs::write(&current, &gen2_bytes).expect("restore gen2");
    fs::write(&backup, b"tampered backup").expect("tamper backup");
    assert!(matches!(
        store.load_data(KeyNamespace::Totp),
        Err(VaultError::InvalidEnvelope)
    ));
    assert!(matches!(
        store.store_data_atomic(&envelope3),
        Err(VaultError::InvalidEnvelope)
    ));
    assert_eq!(fs::read(&backup).expect("backup"), b"tampered backup");

    // Namespace mismatch is validated per artifact before mutation.
    let cross = vault
        .seal_data(KeyNamespace::Matrix, 2, b"cross")
        .expect("cross");
    let cross_bytes = cross.to_bytes().expect("cross bytes");
    fs::write(&current, &cross_bytes).expect("cross current");
    assert!(matches!(
        store.load_data(KeyNamespace::Totp),
        Err(VaultError::NamespaceMismatch)
    ));
    assert!(matches!(
        store.store_data_atomic(&envelope3),
        Err(VaultError::NamespaceMismatch)
    ));
    assert_eq!(fs::read(&current).expect("current"), cross_bytes);
}

#[test]
fn store_wrapped_key_atomic_rejects_rollback_and_tamper_without_mutation() {
    let dir = TestDir::new("wrapped-fail-closed");
    let store = VaultStore::open(&dir.path).expect("open");
    let vault = PassphraseVault::create(&passphrase()).expect("vault");
    let wrapped1 = vault.wrapped().clone();
    let wrapped2 = vault.rewrap(&other_passphrase(), 2).expect("rewrap2");
    let wrapped3 = {
        let third = SecretString::from("third synthetic passphrase");
        PassphraseVault::unlock(&other_passphrase(), &wrapped2)
            .expect("unlock")
            .rewrap(&third, 3)
            .expect("rewrap3")
    };
    store
        .store_wrapped_key_atomic(&wrapped1)
        .expect("store key1");
    store
        .store_wrapped_key_atomic(&wrapped2)
        .expect("store key2");

    let current = store.current_path_for_test("vault-key");
    let backup = store.backup_path_for_test("vault-key");
    let marker = store.marker_path_for_test("vault-key");
    let gen1_bytes = wrapped1.to_bytes().expect("gen1 bytes");
    let gen2_bytes = fs::read(&current).expect("read gen2");
    let marker_bytes = fs::read(&marker).expect("read marker");

    // Rolled-back wrapped key must fail closed without replacing the artifact.
    fs::write(&current, &gen1_bytes).expect("restore-old current");
    assert!(matches!(
        store.load_wrapped_key(),
        Err(VaultError::RollbackDetected)
    ));
    assert!(matches!(
        store.store_wrapped_key_atomic(&wrapped3),
        Err(VaultError::RollbackDetected)
    ));
    assert_eq!(fs::read(&current).expect("current"), gen1_bytes);
    assert_eq!(fs::read(&marker).expect("marker"), marker_bytes);
    assert!(!backup.exists());
    assert!(matches!(
        store.load_wrapped_key(),
        Err(VaultError::RollbackDetected)
    ));

    // Tampered current fails parsing before mutation.
    fs::write(&current, &gen2_bytes).expect("restore gen2");
    assert!(store.load_wrapped_key().is_ok());
    fs::write(&current, b"tampered wrapped").expect("tamper current");
    assert!(matches!(
        store.load_wrapped_key(),
        Err(VaultError::InvalidEnvelope)
    ));
    assert!(matches!(
        store.store_wrapped_key_atomic(&wrapped3),
        Err(VaultError::InvalidEnvelope)
    ));
    assert_eq!(fs::read(&current).expect("current"), b"tampered wrapped");
    assert_eq!(fs::read(&marker).expect("marker"), marker_bytes);
    assert!(!backup.exists());

    // A leftover backup must fail closed and must not be deleted by a commit.
    fs::write(&current, &gen2_bytes).expect("restore gen2");
    fs::write(&backup, &gen1_bytes).expect("plant backup");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&backup, fs::Permissions::from_mode(0o600))
            .expect("planted backup mode");
    }
    assert!(matches!(
        store.load_wrapped_key(),
        Err(VaultError::StoreInconsistent)
    ));
    assert!(matches!(
        store.store_wrapped_key_atomic(&wrapped3),
        Err(VaultError::StoreInconsistent)
    ));
    assert_eq!(fs::read(&backup).expect("backup"), gen1_bytes);
    assert_eq!(fs::read(&current).expect("current"), gen2_bytes);
    assert_eq!(fs::read(&marker).expect("marker"), marker_bytes);
    assert!(matches!(
        store.load_wrapped_key(),
        Err(VaultError::StoreInconsistent)
    ));
}

fn assert_no_temp_files(root: &std::path::Path) {
    let leftovers: Vec<String> = fs::read_dir(root)
        .expect("read root")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".tmp"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temporary files leaked: {leftovers:?}"
    );
}

#[test]
fn rollback_data_generation_restores_previous_or_removes_first() {
    let dir = TestDir::new("rollback-data");
    let store = VaultStore::open(&dir.path).expect("open");
    let vault = PassphraseVault::create(&passphrase()).expect("vault");
    let envelope1 = vault
        .seal_data(KeyNamespace::Totp, 1, b"one")
        .expect("seal1");
    let envelope2 = vault
        .seal_data(KeyNamespace::Totp, 2, b"two")
        .expect("seal2");
    store.store_data_atomic(&envelope1).expect("store1");
    store.store_data_atomic(&envelope2).expect("store2");
    store
        .rollback_data_generation(KeyNamespace::Totp, 2)
        .expect("rollback2");
    let loaded = store
        .load_data(KeyNamespace::Totp)
        .expect("load")
        .expect("present");
    assert_eq!(loaded.envelope, envelope1);
    assert_eq!(loaded.marker.generation, 1);
    assert_no_temp_files(&dir.path);
    store
        .rollback_data_generation(KeyNamespace::Totp, 1)
        .expect("rollback1");
    assert!(
        store
            .load_data(KeyNamespace::Totp)
            .expect("empty")
            .is_none()
    );
    assert!(!store.current_path_for_test("totp").exists());
    assert!(!store.backup_path_for_test("totp").exists());
    assert!(!store.marker_path_for_test("totp").exists());
    assert_no_temp_files(&dir.path);
    let envelope3 = vault
        .seal_data(KeyNamespace::Totp, 1, b"again")
        .expect("seal1b");
    store.store_data_atomic(&envelope3).expect("store1b");
    assert_no_temp_files(&dir.path);
    assert!(matches!(
        store.rollback_data_generation(KeyNamespace::Totp, 2),
        Err(VaultError::StoreInconsistent)
    ));
}

#[test]
fn atomic_store_generation_and_namespace_rules() {
    let dir = TestDir::new("monotonic");
    let store = VaultStore::open(&dir.path).expect("open");
    let vault = PassphraseVault::create(&passphrase()).expect("vault");
    let envelope1 = vault
        .seal_data(KeyNamespace::Totp, 1, b"one")
        .expect("seal");
    let matrix1 = vault
        .seal_data(KeyNamespace::Matrix, 1, b"matrix")
        .expect("seal");
    let early = vault
        .seal_data(KeyNamespace::Totp, 2, b"two")
        .expect("seal");
    assert!(matches!(
        store.store_data_atomic(&early),
        Err(VaultError::NonMonotonicGeneration)
    ));
    store.store_data_atomic(&envelope1).expect("store totp1");
    assert!(matches!(
        store.store_data_atomic(&envelope1),
        Err(VaultError::NonMonotonicGeneration)
    ));
    let zero = DataEnvelope {
        schema_version: 1,
        namespace: KeyNamespace::Totp,
        generation: 0,
        aead: AeadAlgorithm::XChaCha20Poly1305,
        nonce: envelope1.nonce.clone(),
        ciphertext: envelope1.ciphertext.clone(),
    };
    assert!(matches!(
        store.store_data_atomic(&zero),
        Err(VaultError::InvalidGeneration)
    ));
    store.store_data_atomic(&matrix1).expect("store matrix1");
    assert_eq!(
        store
            .load_data(KeyNamespace::Matrix)
            .expect("load matrix")
            .expect("present")
            .envelope,
        matrix1
    );
    assert_eq!(
        store
            .load_data(KeyNamespace::Totp)
            .expect("load totp")
            .expect("present")
            .envelope,
        envelope1
    );
    let cross = DataEnvelope {
        namespace: KeyNamespace::Matrix,
        ..envelope1.clone()
    };
    assert!(matches!(
        vault.open_data(&cross),
        Err(VaultError::AuthenticationFailed)
    ));
}

#[test]
fn atomic_store_wrapped_key_and_rollback() {
    let dir = TestDir::new("wrapped");
    let store = VaultStore::open(&dir.path).expect("open");
    let vault = PassphraseVault::create(&passphrase()).expect("vault");
    let rewrapped = vault.rewrap(&other_passphrase(), 2).expect("rewrap");
    let rewrapped2 = {
        let third = SecretString::from("third synthetic passphrase");
        PassphraseVault::unlock(&other_passphrase(), &rewrapped)
            .expect("unlock")
            .rewrap(&third, 3)
            .expect("rewrap3")
    };
    assert!(matches!(
        store.store_wrapped_key_atomic(&rewrapped2),
        Err(VaultError::NonMonotonicGeneration)
    ));
    store
        .store_wrapped_key_atomic(vault.wrapped())
        .expect("store key1");
    store
        .store_wrapped_key_atomic(&rewrapped)
        .expect("store key2");
    let loaded = store
        .load_wrapped_key()
        .expect("load key")
        .expect("present");
    assert_eq!(loaded.wrapped, rewrapped);
    assert_eq!(loaded.marker.generation, 2);
    assert!(
        !store.backup_path_for_test("vault-key").exists(),
        "passphrase rewrap must remove the superseded wrapped-key backup"
    );
    assert!(matches!(
        PassphraseVault::unlock(&passphrase(), &loaded.wrapped),
        Err(VaultError::AuthenticationFailed)
    ));
    // Even a backup file planted after the fact is rejected fail-closed.
    let old_envelope = vault.wrapped().to_bytes().expect("old envelope bytes");
    let backup_path = store.backup_path_for_test("vault-key");
    fs::write(&backup_path, &old_envelope).expect("plant old backup");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o600))
            .expect("planted backup mode");
    }
    assert!(matches!(
        store.load_wrapped_key(),
        Err(VaultError::StoreInconsistent)
    ));
    fs::remove_file(store.backup_path_for_test("vault-key")).expect("remove backup");
    fs::write(store.current_path_for_test("vault-key"), old_envelope).expect("restore old");
    assert!(matches!(
        store.load_wrapped_key(),
        Err(VaultError::RollbackDetected)
    ));
}

#[test]
fn store_inconsistency_version_and_permission_failures() {
    let dir = TestDir::new("inconsistent");
    let store = VaultStore::open(&dir.path).expect("open");
    let vault = PassphraseVault::create(&passphrase()).expect("vault");
    let envelope1 = vault
        .seal_data(KeyNamespace::Totp, 1, b"one")
        .expect("seal");
    store.store_data_atomic(&envelope1).expect("store1");

    // Missing marker fails closed.
    fs::remove_file(store.marker_path_for_test("totp")).expect("remove marker");
    assert!(matches!(
        store.load_data(KeyNamespace::Totp),
        Err(VaultError::StoreInconsistent)
    ));

    // Recreate a clean artifact and tamper the marker version.
    let dir2 = TestDir::new("inconsistent2");
    let store2 = VaultStore::open(&dir2.path).expect("open2");
    store2.store_data_atomic(&envelope1).expect("store");
    fs::write(
        store2.marker_path_for_test("totp"),
        br#"{"schema_version":2,"artifact":"totp","generation":1}"#,
    )
    .expect("write marker");
    assert!(matches!(
        store2.load_data(KeyNamespace::Totp),
        Err(VaultError::UnsupportedSchemaVersion(2))
    ));

    // A newer backup generation than the marker is inconsistent.
    let dir3 = TestDir::new("inconsistent3");
    let store3 = VaultStore::open(&dir3.path).expect("open3");
    let envelope2 = vault
        .seal_data(KeyNamespace::Totp, 2, b"two")
        .expect("seal2");
    let envelope3 = vault
        .seal_data(KeyNamespace::Totp, 3, b"three")
        .expect("seal3");
    store3.store_data_atomic(&envelope1).expect("store1");
    store3.store_data_atomic(&envelope2).expect("store2");
    fs::write(
        store3.backup_path_for_test("totp"),
        envelope3.to_bytes().expect("bytes"),
    )
    .expect("write backup");
    assert!(matches!(
        store3.load_data(KeyNamespace::Totp),
        Err(VaultError::StoreInconsistent)
    ));

    // Symlink and insecure permissions fail closed on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir4 = TestDir::new("symlink");
        let store4 = VaultStore::open(&dir4.path).expect("open4");
        store4.store_data_atomic(&envelope1).expect("store");
        let outside = dir4.path.join("outside.txt");
        fs::write(&outside, b"x").expect("write outside");
        fs::remove_file(store4.current_path_for_test("totp")).expect("remove current");
        symlink(&outside, store4.current_path_for_test("totp")).expect("symlink");
        assert!(matches!(
            store4.load_data(KeyNamespace::Totp),
            Err(VaultError::InvalidPath)
        ));

        let dir5 = TestDir::new("perm");
        let store5 = VaultStore::open(&dir5.path).expect("open5");
        store5.store_data_atomic(&envelope1).expect("store");
        fs::set_permissions(
            store5.current_path_for_test("totp"),
            fs::Permissions::from_mode(0o644),
        )
        .expect("chmod");
        assert!(matches!(
            store5.load_data(KeyNamespace::Totp),
            Err(VaultError::InsecurePermissions)
        ));

        let wide = TestDir::new("wide");
        fs::create_dir_all(&wide.path).expect("mkdir");
        fs::set_permissions(&wide.path, fs::Permissions::from_mode(0o755)).expect("chmod dir");
        assert!(matches!(
            VaultStore::open(&wide.path),
            Err(VaultError::InsecurePermissions)
        ));

        let link_parent = TestDir::new("rootlink");
        fs::create_dir_all(&link_parent.path).expect("mkdir");
        let real = link_parent.path.join("real");
        fs::create_dir(&real).expect("mkdir real");
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).expect("chmod real");
        let link = link_parent.path.join("link");
        symlink(&real, &link).expect("symlink root");
        assert!(matches!(
            VaultStore::open(&link),
            Err(VaultError::InvalidPath)
        ));
        fs::set_permissions(&link_parent.path, fs::Permissions::from_mode(0o700))
            .expect("chmod parent");
    }
}

trait StoreTestPaths {
    fn current_path_for_test(&self, artifact: &str) -> PathBuf;
    fn backup_path_for_test(&self, artifact: &str) -> PathBuf;
    fn marker_path_for_test(&self, artifact: &str) -> PathBuf;
}

impl StoreTestPaths for VaultStore {
    fn current_path_for_test(&self, artifact: &str) -> PathBuf {
        self.root().join(format!("{artifact}.vault"))
    }
    fn backup_path_for_test(&self, artifact: &str) -> PathBuf {
        self.root().join(format!("{artifact}.vault.bak"))
    }
    fn marker_path_for_test(&self, artifact: &str) -> PathBuf {
        self.root().join(format!("{artifact}.vault.meta"))
    }
}
