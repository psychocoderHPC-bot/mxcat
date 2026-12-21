// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! In-memory terminal rendering of enrollment QR codes.
//!
//! QR encoding uses the maintained `qrcode` crate. Rendering returns a
//! [`TerminalQr`] value that owns the Unicode text in memory and never writes
//! files, contacts the network or serializes its payload. The text is derived
//! from the TOTP secret, so it must only be written to a trusted interactive
//! terminal.

use std::fmt;
use std::io::Write;

use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;
use zeroize::Zeroizing;

use crate::error::TotpError;

/// Reset inherited SGR attributes (reverse video, bold, conceal), then set
/// explicit black foreground on white background for scanner polarity,
/// independent of the terminal's configured light or dark palette.
const QR_SGR_BLACK_ON_WHITE: &[u8] = b"\x1b[0;30;47m";
/// Reset any SGR attributes after the QR block.
const QR_SGR_RESET: &[u8] = b"\x1b[0m";

/// Rendered terminal QR code.
///
/// `Debug` is redacted. Use [`TerminalQr::write_to`] or
/// [`TerminalQr::as_str`] only for a trusted terminal; never log, persist,
/// serialize or send the contents.
pub struct TerminalQr {
    text: Zeroizing<String>,
}

impl TerminalQr {
    /// Write the rendered QR code to a writer such as a trusted terminal.
    ///
    /// Emits explicit black-on-white SGR attributes before the matrix and
    /// resets them afterwards so terminal light/dark profiles cannot invert
    /// the QR polarity. The reset is attempted even when writing the body
    /// fails.
    ///
    /// # Errors
    ///
    /// Returns the writer error unchanged.
    pub fn write_to<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        writer.write_all(QR_SGR_BLACK_ON_WHITE)?;
        let result = writer
            .write_all(self.text.as_bytes())
            .and_then(|()| writer.write_all(QR_SGR_RESET));
        if result.is_err() {
            let _ = writer.write_all(QR_SGR_RESET);
            return result;
        }
        writer.flush()
    }

    /// Borrow the rendered Unicode text for a trusted terminal write.
    ///
    /// The returned string contains the enrollment secret in QR form. Never
    /// log, persist, serialize or transmit it.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl fmt::Debug for TerminalQr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TerminalQr([REDACTED])")
    }
}

pub(crate) fn render_qr_payload(payload: &str) -> Result<TerminalQr, TotpError> {
    let code = QrCode::with_error_correction_level(payload.as_bytes(), qrcode::EcLevel::M)
        .map_err(|_| TotpError::Qr)?;
    let text = code
        .render::<Dense1x2>()
        .quiet_zone(true)
        .dark_color(Dense1x2::Dark)
        .light_color(Dense1x2::Light)
        .module_dimensions(1, 1)
        .build();
    Ok(TerminalQr {
        text: Zeroizing::new(text),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted_and_rendering_is_in_memory() {
        let payload = "otpauth://totp/TEST:label?secret=SYNTHETIC";
        let qr = render_qr_payload(payload).expect("render");
        let debug = format!("{qr:?}");
        assert_eq!(debug, "TerminalQr([REDACTED])");
        assert!(!debug.contains("SYNTHETIC"));
        assert!(qr.as_str().contains('█'));
        let mut out = Vec::new();
        qr.write_to(&mut out).expect("write");
        assert_eq!(QR_SGR_BLACK_ON_WHITE, b"\x1b[0;30;47m");
        assert!(out.starts_with(QR_SGR_BLACK_ON_WHITE));
        assert!(out.ends_with(QR_SGR_RESET));
        assert_eq!(
            &out[QR_SGR_BLACK_ON_WHITE.len()..out.len() - QR_SGR_RESET.len()],
            qr.as_str().as_bytes()
        );
    }
}
