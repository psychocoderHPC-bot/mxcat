// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! TOTP private input parsing, terminal echo-off prompts and offline
//! enrollment display.
//!
//! Secret codes, enrollment QR text, URIs and passphrases are never written to
//! stdout, stderr, logs, files or shell history. The strict stdin parser reads
//! exactly one bounded line after a verified challenge, preserves leading
//! zeros and rejects malformed, overlong or premature input without retrying.

use std::fs::OpenOptions;
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use mxcat_runtime::SecretText;
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::termios::{LocalFlags, SetArg, Termios, tcgetattr, tcsetattr};

/// Stable error code for missing interactive input.
pub const AUTH_INPUT_REQUIRED: &str = "AUTH_INPUT_REQUIRED";
/// Stable error code for malformed private input.
pub const INVALID_REQUEST: &str = "INVALID_REQUEST";

/// Maximum accepted TOTP input bytes (six digits plus CRLF).
pub const MAX_TOTP_INPUT_BYTES: usize = 8;

/// Enrollment terminal warning shown before displaying the secret QR.
pub const ENROLLMENT_WARNING: &str = "TOTP enrollment displays a secret QR code in this terminal. Scrollback, terminal multiplexers, terminal recording and authenticator cloud synchronization may retain the secret; erasing the visible QR cannot guarantee deletion.";

/// Error from private TOTP input or trusted-terminal display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpInputError {
    /// Input ended before six digits arrived.
    PrematureEof,
    /// A newline arrived before six digits.
    Short,
    /// More than six digits or bytes arrived.
    Overlong,
    /// Spaces, signs, Unicode digits or other unexpected bytes arrived.
    Malformed,
    /// The input deadline elapsed.
    TimedOut,
    /// The prompt was cancelled by a signal.
    Canceled,
    /// No controlling terminal is available.
    NoTerminal,
    /// Terminal or stream I/O failed.
    Io,
}

impl TotpInputError {
    /// Stable CLI error code for this failure.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoTerminal => AUTH_INPUT_REQUIRED,
            _ => INVALID_REQUEST,
        }
    }

    /// Bounded error message that never includes input bytes.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::PrematureEof => {
                "TOTP input ended before six ASCII digits were received (premature EOF)"
            }
            Self::Short => "TOTP input must be exactly six ASCII digits (short line)",
            Self::Overlong => "TOTP input is overlong; expected exactly six ASCII digits",
            Self::Malformed => {
                "TOTP input is malformed; expected exactly six ASCII digits with no spaces, signs, Unicode digits or extra characters"
            }
            Self::TimedOut => "timed out waiting for TOTP input",
            Self::Canceled => "TOTP input was cancelled",
            Self::NoTerminal => {
                "a controlling terminal is required to read the authenticator code with echo disabled; for connections use `mxcat connect --2fa-stdin` with a protected pipe"
            }
            Self::Io => "failed to read TOTP input",
        }
    }

    /// Whether this failure means no controlling terminal is available.
    #[must_use]
    pub const fn is_no_terminal(self) -> bool {
        matches!(self, Self::NoTerminal)
    }
}

/// Strict single-line six-ASCII-digit parser.
///
/// LF, CRLF or EOF is accepted only after exactly six digits. Leading zeros
/// are preserved. The parser zeroizes its temporary digit buffer on drop.
pub struct TotpCodeParser {
    digits: [u8; 6],
    len: usize,
    await_lf: bool,
}

impl Default for TotpCodeParser {
    fn default() -> Self {
        Self::new()
    }
}

impl TotpCodeParser {
    /// Create an empty parser.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            digits: [0u8; 6],
            len: 0,
            await_lf: false,
        }
    }

    /// Consume one byte; returns the secret code when the line is complete.
    pub fn feed(&mut self, byte: u8) -> Result<Option<SecretText>, TotpInputError> {
        if self.await_lf {
            return if byte == b'\n' {
                Ok(Some(self.finish()))
            } else {
                Err(TotpInputError::Malformed)
            };
        }
        match byte {
            b'\n' => {
                if self.len == 6 {
                    Ok(Some(self.finish()))
                } else {
                    Err(TotpInputError::Short)
                }
            }
            b'\r' => {
                if self.len == 6 {
                    self.await_lf = true;
                    Ok(None)
                } else {
                    Err(TotpInputError::Malformed)
                }
            }
            b'0'..=b'9' => {
                if self.len >= 6 {
                    Err(TotpInputError::Overlong)
                } else {
                    self.digits[self.len] = byte;
                    self.len += 1;
                    Ok(None)
                }
            }
            _ => Err(TotpInputError::Malformed),
        }
    }

    /// Finish EOF input.
    pub fn finish_eof(mut self) -> Result<SecretText, TotpInputError> {
        if self.await_lf {
            return Err(TotpInputError::PrematureEof);
        }
        if self.len == 6 {
            Ok(self.finish())
        } else {
            Err(TotpInputError::PrematureEof)
        }
    }

    fn finish(&mut self) -> SecretText {
        let code = std::str::from_utf8(&self.digits[..6])
            .expect("six ASCII digits are valid UTF-8")
            .to_owned();
        self.len = 0;
        self.await_lf = false;
        SecretText::new(code)
    }
}

impl Drop for TotpCodeParser {
    fn drop(&mut self) {
        self.digits.fill(0);
    }
}

/// Parse a bounded one-line input buffer using the strict stdin contract.
///
/// Reading stops at the first completed line so trailing lines are ignored,
/// matching the streaming reader.
pub fn parse_totp_input_bytes(raw: &[u8]) -> Result<SecretText, TotpInputError> {
    let mut parser = TotpCodeParser::new();
    for &byte in raw {
        if let Some(code) = parser.feed(byte)? {
            return Ok(code);
        }
    }
    parser.finish_eof()
}

struct EchoOffGuard {
    fd: OwnedFd,
    original: Termios,
}

impl EchoOffGuard {
    fn new<F: AsFd>(fd: F) -> io::Result<Self> {
        let original = tcgetattr(fd.as_fd()).map_err(io::Error::from)?;
        let owned = fd.as_fd().try_clone_to_owned()?;
        let mut quiet = original.clone();
        quiet.local_flags.remove(LocalFlags::ECHO);
        tcsetattr(fd.as_fd(), SetArg::TCSANOW, &quiet).map_err(io::Error::from)?;
        Ok(Self {
            fd: owned,
            original,
        })
    }
}

impl Drop for EchoOffGuard {
    fn drop(&mut self) {
        let _ = tcsetattr(self.fd.as_fd(), SetArg::TCSANOW, &self.original);
    }
}

enum WaitResult {
    Ready,
    Timeout,
    Canceled,
}

fn wait_readable(
    fd: std::os::fd::BorrowedFd<'_>,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
) -> Result<WaitResult, TotpInputError> {
    loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Ok(WaitResult::Canceled);
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(WaitResult::Timeout);
        }
        let slice_ms = (deadline - now)
            .as_millis()
            .clamp(1, 50)
            .try_into()
            .unwrap_or(50u16);
        let mut fds = [PollFd::new(fd, PollFlags::POLLIN)];
        match poll(&mut fds, PollTimeout::from(slice_ms)) {
            Ok(0) => continue,
            Ok(_) => return Ok(WaitResult::Ready),
            Err(Errno::EINTR) => continue,
            Err(_) => return Err(TotpInputError::Io),
        }
    }
}

fn read_one_byte(
    fd: std::os::fd::BorrowedFd<'_>,
    byte: &mut [u8; 1],
) -> Result<usize, TotpInputError> {
    loop {
        match nix::unistd::read(fd, byte) {
            Ok(count) => return Ok(count),
            Err(Errno::EINTR) => continue,
            Err(_) => return Err(TotpInputError::Io),
        }
    }
}

/// Read one strict TOTP line from stdin with a bounded deadline.
///
/// If stdin is a terminal, echo is disabled for the read and restored through
/// an RAII guard on every exit path. Input is read only when this function is
/// called, which the command flow does only after a verified challenge.
pub fn read_stdin_totp_blocking(
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<SecretText, TotpInputError> {
    let stdin = io::stdin();
    let terminal_guard = if stdin.is_terminal() {
        Some(EchoOffGuard::new(stdin.as_fd()).map_err(|_| TotpInputError::Io)?)
    } else {
        None
    };
    let fd = stdin.as_fd();
    let deadline = Instant::now() + timeout;
    let mut parser = TotpCodeParser::new();
    let result = loop {
        match wait_readable(fd, deadline, Some(cancel))? {
            WaitResult::Ready => {}
            WaitResult::Timeout => break Err(TotpInputError::TimedOut),
            WaitResult::Canceled => break Err(TotpInputError::Canceled),
        }
        let mut byte = [0u8; 1];
        match read_one_byte(fd, &mut byte)? {
            0 => break parser.finish_eof(),
            _ => match parser.feed(byte[0]) {
                Ok(Some(secret)) => break Ok(secret),
                Ok(None) => {}
                Err(error) => break Err(error),
            },
        }
    };
    drop(terminal_guard);
    result
}

/// Prompt for a six-digit code on the controlling terminal with echo disabled.
///
/// Returns `Ok(None)` when no controlling terminal is available so the caller
/// fails closed with `AUTH_INPUT_REQUIRED`.
pub fn prompt_totp_code_tty_blocking(
    prompt_text: &str,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<Option<SecretText>, TotpInputError> {
    let mut tty = match OpenOptions::new().read(true).write(true).open("/dev/tty") {
        Ok(tty) => tty,
        Err(_) => return Ok(None),
    };
    if !tty.is_terminal() {
        return Ok(None);
    }
    if tty.write_all(prompt_text.as_bytes()).is_err() || tty.flush().is_err() {
        return Err(TotpInputError::Io);
    }
    let guard = match EchoOffGuard::new(tty.as_fd()) {
        Ok(guard) => guard,
        Err(_) => {
            let _ = tty.write_all(b"\n");
            let _ = tty.flush();
            return Err(TotpInputError::Io);
        }
    };
    let deadline = Instant::now() + timeout;
    let mut parser = TotpCodeParser::new();
    let result = loop {
        match wait_readable(tty.as_fd(), deadline, Some(cancel)) {
            Ok(WaitResult::Ready) => {}
            Ok(WaitResult::Timeout) => break Err(TotpInputError::TimedOut),
            Ok(WaitResult::Canceled) => break Err(TotpInputError::Canceled),
            Err(error) => break Err(error),
        }
        let mut byte = [0u8; 1];
        match tty.read(&mut byte) {
            Ok(0) => break parser.finish_eof(),
            Ok(_) => match parser.feed(byte[0]) {
                Ok(Some(secret)) => break Ok(secret),
                Ok(None) => {}
                Err(error) => break Err(error),
            },
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break Err(TotpInputError::Io),
        }
    };
    drop(guard);
    let _ = tty.write_all(b"\n");
    let _ = tty.flush();
    result.map(Some)
}

/// Display the private nonce-scoped enrollment QR text on the controlling
/// terminal only.
///
/// This function never falls back to stderr or stdout and never writes the QR
/// to a file.
pub fn write_enrollment_qr_tty(qr: &SecretText) -> Result<(), TotpInputError> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| TotpInputError::NoTerminal)?;
    if !tty.is_terminal() {
        return Err(TotpInputError::NoTerminal);
    }
    tty.write_all(ENROLLMENT_WARNING.as_bytes())
        .map_err(|_| TotpInputError::Io)?;
    tty.write_all(b"\n").map_err(|_| TotpInputError::Io)?;
    tty.write_all(qr.expose().as_bytes())
        .map_err(|_| TotpInputError::Io)?;
    if !qr.expose().ends_with('\n') {
        tty.write_all(b"\n").map_err(|_| TotpInputError::Io)?;
    }
    tty.flush().map_err(|_| TotpInputError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &[u8]) -> Result<String, TotpInputError> {
        parse_totp_input_bytes(raw).map(|secret| secret.expose().to_owned())
    }

    #[test]
    fn strict_stdin_parser_accepts_exact_six_digit_lines() {
        assert_eq!(parse(b"012345\n").unwrap(), "012345");
        assert_eq!(parse(b"012345\r\n").unwrap(), "012345");
        assert_eq!(parse(b"012345").unwrap(), "012345");
        assert_eq!(parse(b"000123\n").unwrap(), "000123");
        assert_eq!(parse(b"012345\nignored-second-line").unwrap(), "012345");
        assert_eq!(parse(b"012345\r\nignored-second-line").unwrap(), "012345");
    }

    #[test]
    fn strict_stdin_parser_rejects_malformed_and_overlong_input() {
        for raw in [
            &b""[..],
            b"12345",
            b"12345\n",
            b"1234567\n",
            b"12345678901234567890\n",
            b" 123456\n",
            b"123456 \n",
            b"+123456\n",
            b"-123456\n",
            b"12 456\n",
            b"12345a\n",
            b"12345.6\n",
            b"\xef\xbc\x91\xef\xbc\x92\xef\xbc\x93\xef\xbc\x94\xef\xbc\x95\xef\xbc\x96\n",
            b"\xd9\xa1\xd9\xa2\xd9\xa3\xd9\xa4\xd9\xa5\xd9\xa6\n",
            b"\n",
            b"123456\r",
            b"123456\rX\n",
        ] {
            assert!(parse(raw).is_err(), "expected reject for {raw:?}");
        }
    }
}
