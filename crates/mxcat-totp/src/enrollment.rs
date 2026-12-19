// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Enrollment `otpauth` URI construction and in-memory terminal QR rendering.
//!
//! The `otpauth` label and query values are percent-encoded by `totp-rs` (via
//! its maintained `percent-encoding` dependency) and the QR code is encoded by
//! `qrcode`. The URI lives only in redacted memory; it has no `Display`,
//! `Serialize` or logging path.

use std::fmt;

use zeroize::Zeroizing;

use crate::error::TotpError;
use crate::qr::{TerminalQr, render_qr_payload};
use crate::totp::TotpSeed;

/// Default issuer displayed by authenticator applications.
pub const DEFAULT_ISSUER: &str = "mxcat";
const ISSUER_MAX_BYTES: usize = 128;
const ACCOUNT_MAX_BYTES: usize = 256;

/// `otpauth://totp/...` enrollment URI held in zeroizing memory.
///
/// `Debug` is redacted. The URI contains the secret and is intended only for
/// [`OtpAuthUri::render_terminal_qr`] inside trusted memory; never print it,
/// serialize it, store it or send it over IPC or the network.
pub struct OtpAuthUri {
    uri: Zeroizing<String>,
}

impl OtpAuthUri {
    pub(crate) fn as_str(&self) -> &str {
        &self.uri
    }

    /// Render the URI as an in-memory Unicode terminal QR code.
    ///
    /// # Errors
    ///
    /// Returns [`TotpError::Qr`] if QR encoding fails.
    pub fn render_terminal_qr(&self) -> Result<TerminalQr, TotpError> {
        render_qr_payload(self.as_str())
    }
}

impl fmt::Debug for OtpAuthUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpAuthUri([REDACTED])")
    }
}

fn validate_component(value: &str, max_bytes: usize) -> Result<(), TotpError> {
    if value.is_empty()
        || value.len() > max_bytes
        || value.contains(':')
        || value.chars().any(char::is_control)
    {
        return Err(TotpError::InvalidLabel);
    }
    Ok(())
}

impl TotpSeed {
    /// Build the `otpauth` enrollment URI for the fixed SHA-1/6-digit/30-second
    /// profile.
    ///
    /// The label `issuer:account` and the `issuer` query parameter are
    /// percent-encoded separately. The canonical explicit `algorithm=SHA1`,
    /// `digits=6` and `period=30` parameters are appended because `totp-rs`
    /// omits default parameters from its URL output.
    ///
    /// # Errors
    ///
    /// Returns [`TotpError::InvalidLabel`] for an empty, overlong or rejected
    /// issuer/account and [`TotpError::Uri`] if the URI cannot be built.
    pub fn otpauth_uri(&self, issuer: &str, account: &str) -> Result<OtpAuthUri, TotpError> {
        validate_component(issuer, ISSUER_MAX_BYTES)?;
        validate_component(account, ACCOUNT_MAX_BYTES)?;
        let totp = self.build_enrollment_totp(issuer, account)?;
        let base = Zeroizing::new(totp.to_url().map_err(|_| TotpError::Uri)?);
        let mut uri = Zeroizing::new(String::with_capacity(base.len() + 40));
        uri.push_str(&base);
        uri.push_str("&algorithm=SHA1&digits=6&period=30");
        Ok(OtpAuthUri { uri })
    }

    /// Build the enrollment URI and render it as a terminal QR code.
    ///
    /// # Errors
    ///
    /// Propagates URI and QR generation errors.
    pub fn enrollment_terminal_qr(
        &self,
        issuer: &str,
        account: &str,
    ) -> Result<TerminalQr, TotpError> {
        self.otpauth_uri(issuer, account)?.render_terminal_qr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::BASE32_NOPAD;
    use totp_rs::{Algorithm, Totp};

    const TEST_SEED: [u8; 20] = *b"12345678901234567890";

    #[test]
    fn uri_matches_canonical_template_and_parses() {
        let seed = TotpSeed::from_bytes(TEST_SEED);
        let uri = seed
            .otpauth_uri(DEFAULT_ISSUER, "WORK-opencode")
            .expect("URI");
        let expected = format!(
            "otpauth://totp/mxcat:WORK-opencode?secret={}&issuer=mxcat&algorithm=SHA1&digits=6&period=30",
            BASE32_NOPAD.encode(&TEST_SEED)
        );
        assert_eq!(uri.as_str(), expected);

        let parsed = Totp::from_url(uri.as_str()).expect("uri parses");
        assert_eq!(parsed.algorithm(), Algorithm::SHA1);
        assert_eq!(parsed.digits(), 6);
        assert_eq!(parsed.step(), 30);
        assert_eq!(parsed.issuer(), Some("mxcat"));
        assert_eq!(parsed.account_name(), "WORK-opencode");
        assert_eq!(parsed.secret().as_bytes(), TEST_SEED.as_slice());
    }

    #[test]
    fn special_label_round_trips_through_parser() {
        let seed = TotpSeed::from_bytes(TEST_SEED);
        let uri = seed.otpauth_uri("mx cat", "WORK op/é%").expect("URI");
        let parsed = Totp::from_url(uri.as_str()).expect("uri parses");
        assert_eq!(parsed.issuer(), Some("mx cat"));
        assert_eq!(parsed.account_name(), "WORK op/é%");
        assert_eq!(parsed.algorithm(), Algorithm::SHA1);
        assert_eq!(parsed.digits(), 6);
        assert_eq!(parsed.step(), 30);
    }

    #[test]
    fn base32_payload_is_uppercase_unpadded() {
        let seed = TotpSeed::from_bytes(TEST_SEED);
        let uri = seed.otpauth_uri("mxcat", "label").expect("URI");
        let encoded = BASE32_NOPAD.encode(&TEST_SEED);
        assert_eq!(encoded.len(), 32);
        assert!(encoded.chars().all(|c| !c.is_ascii_lowercase() && c != '='));
        assert!(uri.as_str().contains(&format!("secret={encoded}&")));
    }
}
