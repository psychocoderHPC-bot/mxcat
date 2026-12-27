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
use std::time::{Duration, Instant};

use mxcat_runtime::{IpcRequest, IpcResult, PrivateFrame, SecretText};
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::termios::{
    FlushArg, InputFlags, LocalFlags, SetArg, Termios, tcflush, tcgetattr, tcsetattr,
};
use tokio_util::sync::CancellationToken;

/// Stable error code for missing interactive input.
pub const AUTH_INPUT_REQUIRED: &str = "AUTH_INPUT_REQUIRED";
/// Stable error code for malformed private input.
pub const INVALID_REQUEST: &str = "INVALID_REQUEST";

/// Maximum accepted TOTP input bytes (six digits plus CRLF).
pub const MAX_TOTP_INPUT_BYTES: usize = 8;

/// Reset inherited SGR attributes (reverse video, bold, conceal), then set
/// explicit black foreground on white background so terminal light/dark
/// profiles cannot invert the QR polarity.
const QR_SGR_BLACK_ON_WHITE: &[u8] = b"\x1b[0;30;47m";
/// Reset SGR attributes after the QR block.
const QR_SGR_RESET: &[u8] = b"\x1b[0m";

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
    /// The terminal cannot display the QR without line wrapping.
    TerminalTooNarrow,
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
            Self::TerminalTooNarrow => {
                "terminal width is too small to display the enrollment QR code without wrapping; widen the terminal and retry"
            }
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
        quiet.input_flags.insert(InputFlags::ICRNL);
        quiet.input_flags.remove(InputFlags::IGNCR);
        tcsetattr(fd.as_fd(), SetArg::TCSANOW, &quiet).map_err(io::Error::from)?;
        Ok(Self {
            fd: owned,
            original,
        })
    }
}

impl Drop for EchoOffGuard {
    fn drop(&mut self) {
        // Discard bytes left in the terminal input queue (for example the tail
        // of a pasted malformed/overlong line) before restoring echo so they
        // cannot be consumed by the shell after the CLI exits.
        let _ = tcflush(self.fd.as_fd(), FlushArg::TCIFLUSH);
        let _ = tcsetattr(self.fd.as_fd(), SetArg::TCSANOW, &self.original);
    }
}

/// Disable terminal echo, then write and flush the prompt through an RAII guard.
///
/// Constructing the guard first ensures the prompt is entered after echo is
/// disabled and that echo is restored if writing or flushing fails.
fn write_prompt_with_echo_off<T>(tty: &mut T, prompt_text: &str) -> io::Result<EchoOffGuard>
where
    T: Write + AsFd,
{
    let guard = EchoOffGuard::new(tty.as_fd())?;
    tty.write_all(prompt_text.as_bytes())?;
    tty.flush()?;
    Ok(guard)
}

enum WaitResult {
    Ready,
    Timeout,
    Canceled,
}

fn wait_readable(
    fd: std::os::fd::BorrowedFd<'_>,
    deadline: Instant,
    cancel: Option<&CancellationToken>,
) -> Result<WaitResult, TotpInputError> {
    loop {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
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
    cancel: &CancellationToken,
) -> Result<SecretText, TotpInputError> {
    if cancel.is_cancelled() {
        return Err(TotpInputError::Canceled);
    }
    let stdin = io::stdin();
    let stdin_is_terminal = stdin.is_terminal();
    let terminal_guard = if stdin_is_terminal {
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
            _ => {
                let input = if stdin_is_terminal && byte[0] == b'\r' {
                    b'\n'
                } else {
                    byte[0]
                };
                match parser.feed(input) {
                    Ok(Some(secret)) => break Ok(secret),
                    Ok(None) => {}
                    Err(error) => break Err(error),
                }
            }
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
    cancel: &CancellationToken,
) -> Result<Option<SecretText>, TotpInputError> {
    if cancel.is_cancelled() {
        return Err(TotpInputError::Canceled);
    }
    let mut tty = match OpenOptions::new().read(true).write(true).open("/dev/tty") {
        Ok(tty) => tty,
        Err(_) => return Ok(None),
    };
    if !tty.is_terminal() {
        return Ok(None);
    }
    let guard = match write_prompt_with_echo_off(&mut tty, prompt_text) {
        Ok(guard) => guard,
        Err(_) => return Err(TotpInputError::Io),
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
            Ok(_) => {
                let input = if byte[0] == b'\r' { b'\n' } else { byte[0] };
                match parser.feed(input) {
                    Ok(Some(secret)) => break Ok(secret),
                    Ok(None) => {}
                    Err(error) => break Err(error),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break Err(TotpInputError::Io),
        }
    };
    drop(guard);
    let _ = tty.write_all(b"\n");
    let _ = tty.flush();
    result.map(Some)
}

/// Build a `TotpRotateBegin` request honoring the runtime rotation contract.
///
/// Normal rotation copies the current code into the request. Explicit
/// loss-of-authenticator recovery omits the current code and sets
/// `confirm_recovery` alongside the local reauthentication value.
pub fn rotate_begin_request(
    name: &str,
    issuer: Option<&str>,
    account: Option<&str>,
    recovery: bool,
    current_code: Option<&SecretText>,
    reauth: Option<&SecretText>,
) -> IpcRequest {
    IpcRequest::TotpRotateBegin {
        name: name.to_owned(),
        issuer: issuer.map(ToOwned::to_owned),
        account: account.map(ToOwned::to_owned),
        current_code: if recovery {
            None
        } else {
            current_code.map(|code| SecretText::new(code.expose().to_owned()))
        },
        recovery,
        confirm_recovery: recovery,
        reauth: reauth.map(|value| SecretText::new(value.expose().to_owned())),
    }
}

/// Validate the JSON acknowledgement and private frame of a TOTP enrollment
/// QR exchange and return the private frame only after its kind and enrollment
/// binding match the request.
///
/// The request-ID binding is enforced by `IpcClient::call_with_private`. The
/// caller must render `payload().expose()` only on a trusted terminal and drop
/// the frame without serializing or logging it.
pub fn validate_private_enrollment_qr(
    result: IpcResult,
    private: Option<PrivateFrame>,
    expected_enrollment_id: &str,
) -> Result<PrivateFrame, &'static str> {
    match result {
        IpcResult::TotpEnrollmentQr { enrollment_id }
            if enrollment_id == expected_enrollment_id => {}
        _ => return Err("daemon returned an unexpected TOTP enrollment response"),
    }
    let Some(private) = private else {
        return Err("daemon did not return the required private TOTP enrollment QR frame");
    };
    if private.kind() != "totp_enrollment_qr" || private.enrollment_id() != expected_enrollment_id {
        return Err("daemon returned an invalid private TOTP enrollment QR frame");
    }
    Ok(private)
}

/// Display a non-secret local warning on the controlling terminal only.
///
/// This function never falls back to stderr or stdout.
pub fn write_warning_tty(text: &str) -> Result<(), TotpInputError> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| TotpInputError::NoTerminal)?;
    if !tty.is_terminal() {
        return Err(TotpInputError::NoTerminal);
    }
    tty.write_all(text.as_bytes())
        .map_err(|_| TotpInputError::Io)?;
    if !text.ends_with('\n') {
        tty.write_all(b"\n").map_err(|_| TotpInputError::Io)?;
    }
    tty.flush().map_err(|_| TotpInputError::Io)
}

/// Display the private nonce-scoped enrollment QR text on the controlling
/// terminal only.
///
/// This function never falls back to stderr or stdout and never writes the QR
/// to a file. It queries the TTY width before writing anything and fails
/// closed with [`TotpInputError::TerminalTooNarrow`] when the widest QR row
/// would exceed the terminal columns, because terminal line wrapping destroys
/// the QR geometry. The caller cancels the pending enrollment on error, so
/// the secret is neither committed nor displayed. Output wraps the matrix in
/// explicit black-on-white SGR attributes and resets them afterwards.
pub fn write_enrollment_qr_tty(qr: &SecretText) -> Result<(), TotpInputError> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| TotpInputError::NoTerminal)?;
    if !tty.is_terminal() {
        return Err(TotpInputError::NoTerminal);
    }
    let winsize = rustix::termios::tcgetwinsize(tty.as_fd()).map_err(|_| TotpInputError::Io)?;
    let columns = usize::from(winsize.ws_col);
    let widest_row = qr
        .expose()
        .lines()
        .map(|line| line.chars().count())
        .max()
        .unwrap_or(0);
    if columns == 0 || widest_row > columns {
        return Err(TotpInputError::TerminalTooNarrow);
    }
    tty.write_all(ENROLLMENT_WARNING.as_bytes())
        .map_err(|_| TotpInputError::Io)?;
    tty.write_all(b"\n").map_err(|_| TotpInputError::Io)?;
    tty.write_all(QR_SGR_BLACK_ON_WHITE)
        .map_err(|_| TotpInputError::Io)?;
    let body = tty.write_all(qr.expose().as_bytes()).and_then(|()| {
        if qr.expose().ends_with('\n') {
            Ok(())
        } else {
            tty.write_all(b"\n")
        }
    });
    let reset = tty.write_all(QR_SGR_RESET).and_then(|()| tty.flush());
    body.map_err(|_| TotpInputError::Io)?;
    reset.map_err(|_| TotpInputError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &[u8]) -> Result<String, TotpInputError> {
        parse_totp_input_bytes(raw).map(|secret| secret.expose().to_owned())
    }

    struct PromptWriteProbe {
        inner: std::fs::File,
        probe: std::fs::File,
        echo_disabled_during_write: bool,
        echo_disabled_during_flush: bool,
        fail_write: bool,
    }

    impl Write for PromptWriteProbe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let termios = tcgetattr(self.probe.as_fd()).map_err(io::Error::from)?;
            assert!(
                !termios.local_flags.contains(LocalFlags::ECHO),
                "prompt write ran while terminal echo was enabled"
            );
            self.echo_disabled_during_write = true;
            if self.fail_write {
                return Err(io::Error::other("injected prompt write failure"));
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            let termios = tcgetattr(self.probe.as_fd()).map_err(io::Error::from)?;
            assert!(
                !termios.local_flags.contains(LocalFlags::ECHO),
                "prompt flush ran while terminal echo was enabled"
            );
            self.echo_disabled_during_flush = true;
            self.inner.flush()
        }
    }

    impl AsFd for PromptWriteProbe {
        fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
            self.inner.as_fd()
        }
    }

    fn prompt_write_probe(fail_write: bool) -> (std::fs::File, PromptWriteProbe, Termios) {
        let pty = nix::pty::openpty(None, None).expect("open pty");
        let master = std::fs::File::from(pty.master);
        let inner = std::fs::File::from(pty.slave);
        let probe = inner.try_clone().expect("clone pty slave probe");
        let original = tcgetattr(probe.as_fd()).expect("original termios");
        let writer = PromptWriteProbe {
            inner,
            probe: probe.try_clone().expect("clone pty slave for writes"),
            echo_disabled_during_write: false,
            echo_disabled_during_flush: false,
            fail_write,
        };
        (master, writer, original)
    }

    #[test]
    fn prompt_write_and_flush_run_after_echo_disabled() {
        let (_master, mut writer, original) = prompt_write_probe(false);
        let guard =
            write_prompt_with_echo_off(&mut writer, "Authenticator code: ").expect("prompt");
        assert!(writer.echo_disabled_during_write);
        assert!(writer.echo_disabled_during_flush);
        let during = tcgetattr(writer.probe.as_fd()).expect("termios during prompt");
        assert!(!during.local_flags.contains(LocalFlags::ECHO));
        drop(guard);
        let restored = tcgetattr(writer.probe.as_fd()).expect("termios restored");
        assert_eq!(restored.local_flags, original.local_flags);
    }

    #[test]
    fn prompt_write_failure_restores_echo() {
        let (_master, mut writer, original) = prompt_write_probe(true);
        assert!(write_prompt_with_echo_off(&mut writer, "Authenticator code: ").is_err());
        let restored = tcgetattr(writer.probe.as_fd()).expect("termios restored");
        assert!(restored.local_flags.contains(LocalFlags::ECHO));
        assert_eq!(restored.local_flags, original.local_flags);
    }

    #[test]
    fn qr_sgr_prefix_resets_inherited_attributes_before_colors() {
        assert_eq!(QR_SGR_BLACK_ON_WHITE, b"\x1b[0;30;47m");
        assert_eq!(QR_SGR_RESET, b"\x1b[0m");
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

    #[test]
    fn private_enrollment_qr_requires_matching_ack_and_private_frame() {
        use mxcat_runtime::RequestId;

        let enrollment_id = "a".repeat(32);
        let result = IpcResult::TotpEnrollmentQr {
            enrollment_id: enrollment_id.clone(),
        };
        let json = serde_json::to_string(&result).expect("serialize result");
        assert!(!json.contains("otpauth://"));

        let request_id = RequestId::new("req-private-qr").expect("request id");
        let private = PrivateFrame::totp_enrollment_qr(
            request_id,
            enrollment_id.clone(),
            SecretText::new("otpauth://totp/mxcat:work?secret=SYNTHETIC"),
        )
        .expect("private frame");

        let accepted =
            validate_private_enrollment_qr(result.clone(), Some(private), &enrollment_id)
                .expect("matching private frame");
        assert_eq!(accepted.kind(), "totp_enrollment_qr");
        assert_eq!(accepted.enrollment_id(), enrollment_id);
        assert!(accepted.payload().expose().contains("otpauth://"));
        assert!(!format!("{accepted:?}").contains("SYNTHETIC"));

        let missing = validate_private_enrollment_qr(result.clone(), None, &enrollment_id).err();
        assert!(missing.unwrap().contains("required private"));

        let wrong_event = IpcResult::TotpEnrollmentQr {
            enrollment_id: "b".repeat(32),
        };
        assert!(
            validate_private_enrollment_qr(wrong_event, None, &enrollment_id).is_err(),
            "mismatched ack enrollment id must fail"
        );

        let other_id = "b".repeat(32);
        let mismatched_private = PrivateFrame::totp_enrollment_qr(
            RequestId::new("req-private-qr-2").expect("request id"),
            other_id,
            SecretText::new("otpauth://totp/mxcat:work?secret=SYNTHETIC"),
        )
        .expect("private frame");
        assert!(
            validate_private_enrollment_qr(result, Some(mismatched_private), &enrollment_id)
                .is_err(),
            "mismatched private frame enrollment id must fail"
        );

        let wrong_result = IpcResult::TotpList {
            vault_state: "unlocked".into(),
            backend: "passphrase".into(),
            installation_id: None,
            profiles: Vec::new(),
            bindings: Vec::new(),
            clock_jump_warning: None,
        };
        assert!(validate_private_enrollment_qr(wrong_result, None, &enrollment_id).is_err());
    }

    #[test]
    fn rotate_begin_request_contract_matches_runtime_fields() {
        let code = SecretText::new("012345");
        let reauth = SecretText::new("SYNTHETIC-PASSPHRASE");
        let normal = rotate_begin_request(
            "work",
            Some("mxcat"),
            Some("laptop"),
            false,
            Some(&code),
            Some(&reauth),
        );
        assert!(normal.requires_private_transport());
        let json = serde_json::to_string(&normal).expect("serialize request");
        assert!(
            !json.contains("012345") && !json.contains("SYNTHETIC-PASSPHRASE"),
            "JSON request leaked a secret: {json}"
        );
        assert!(
            !format!("{normal:?}").contains("012345"),
            "request debug leaked code"
        );
        assert!(
            !format!("{normal:?}").contains("SYNTHETIC-PASSPHRASE"),
            "request debug leaked passphrase"
        );
        let private = mxcat_runtime::PrivateRequestFrame::new(
            mxcat_runtime::RequestId::new("rotate-secret").expect("id"),
            normal,
        )
        .expect("private frame");
        let encoded = private.encode_body().expect("encode private");
        assert!(
            !String::from_utf8_lossy(&encoded).contains("\"op\"")
                && encoded.starts_with(mxcat_runtime::PRIVATE_REQUEST_MAGIC),
            "secret request must use the binary private frame"
        );
        let debug = format!("{private:?}");
        assert!(!debug.contains("012345") && !debug.contains("SYNTHETIC-PASSPHRASE"));

        let recovery = rotate_begin_request("work", None, None, true, Some(&code), Some(&reauth));
        assert!(recovery.requires_private_transport());
        let json = serde_json::to_string(&recovery).expect("serialize recovery request");
        assert!(!json.contains("012345") && !json.contains("SYNTHETIC-PASSPHRASE"));
        assert!(json.contains("\"recovery\":true"));
        assert!(json.contains("\"confirm_recovery\":true"));
        assert!(!json.contains("current_code"));
        assert!(!json.contains("reauth"));

        let keyring = rotate_begin_request("work", None, None, true, None, None);
        let json = serde_json::to_string(&keyring).expect("serialize keyring request");
        assert!(!json.contains("reauth") && !json.contains("current_code"));
        assert!(json.contains("\"recovery\":true"));
    }
}
