// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Secret redaction checks for Debug, Display, errors and serialized output.
//!
//! All fixtures are synthetic test-only values.

use mxcat_totp::{
    KeyNamespace, OtpCode, PassphraseVault, TotpError, TotpSeed, VaultError, VaultKey,
};
use secrecy::SecretString;

const TEST_SEED: [u8; 20] = *b"12345678901234567890";
const TEST_PASSPHRASE: &str = "synthetic hygiene passphrase";
const TEST_PLAINTEXT: &str = "synthetic hygiene plaintext";

#[test]
fn debug_and_display_never_expose_secrets() {
    let seed = TotpSeed::from_bytes(TEST_SEED);
    let seed_b32 = data_encoding::BASE32_NOPAD.encode(&TEST_SEED);
    let code = OtpCode::parse("081804").expect("synthetic code");
    let uri = seed.otpauth_uri("mxcat", "WORK-opencode").expect("uri");
    let qr = uri.render_terminal_qr().expect("qr");
    let passphrase = SecretString::from(TEST_PASSPHRASE);
    let vault = PassphraseVault::create(&passphrase).expect("vault");
    let envelope = vault
        .seal_data(KeyNamespace::Totp, 1, TEST_PLAINTEXT.as_bytes())
        .expect("seal");
    let key = VaultKey::generate().expect("key");

    let texts = [
        format!("{seed:?}"),
        format!("{code:?}"),
        format!("{uri:?}"),
        format!("{qr:?}"),
        format!("{key:?}"),
        format!("{:?}", vault.wrapped()),
        format!("{envelope:?}"),
        format!("{}", TotpError::InvalidCode),
        format!("{}", TotpError::InvalidWallTime),
        format!("{}", VaultError::AuthenticationFailed),
        format!("{}", VaultError::KeyringUnavailable),
    ];
    for text in &texts {
        assert!(!text.contains(&seed_b32));
        assert!(!text.contains(TEST_PASSPHRASE));
        assert!(!text.contains(TEST_PLAINTEXT));
        assert!(!text.contains("081804"));
        assert!(!text.contains("otpauth"));
    }
    assert!(format!("{seed:?}").contains("REDACTED"));
    assert!(format!("{code:?}").contains("REDACTED"));
    assert!(format!("{uri:?}").contains("REDACTED"));
    assert!(format!("{qr:?}").contains("REDACTED"));
    assert!(format!("{key:?}").contains("REDACTED"));

    let wrapped_bytes = vault.wrapped().to_bytes().expect("wrapped bytes");
    let envelope_bytes = envelope.to_bytes().expect("envelope bytes");
    for bytes in [&wrapped_bytes, &envelope_bytes] {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains(TEST_SEED_STR));
        assert!(!text.contains(&seed_b32));
        assert!(!text.contains(TEST_PASSPHRASE));
        assert!(!text.contains(TEST_PLAINTEXT));
    }
}

const TEST_SEED_STR: &str = "12345678901234567890";

#[test]
fn error_messages_do_not_echo_inputs() {
    let seed = TotpSeed::from_bytes(TEST_SEED);
    let error = seed
        .verify_str("synthetic-invalid-code", 59)
        .expect_err("reject");
    let rendered = error.to_string();
    assert!(!rendered.contains("synthetic-invalid-code"));
    assert!(rendered.contains("invalid authenticator code"));

    let error = seed
        .otpauth_uri("bad:issuer", "SECRET_ACCOUNT_INPUT")
        .expect_err("reject");
    let rendered = error.to_string();
    assert!(!rendered.contains("bad:issuer"));
    assert!(!rendered.contains("SECRET_ACCOUNT_INPUT"));
    assert!(rendered.contains("invalid issuer or account label"));
}
