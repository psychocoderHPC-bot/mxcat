// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Graceful shutdown, task tracking, idle timers, redacted logging and exit
//! status mapping.

use std::future::Future;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mxcat_core::{CoreError, ExitStatus};
use mxcat_tcp::TcpError;
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing_subscriber::fmt::MakeWriter;

use crate::ipc::IpcError;
use crate::store::{StoreError, open_private_log_file};

/// Default idle daemon exit delay with no jobs (60 s).
pub const DEFAULT_IDLE_EXIT: Duration = Duration::from_secs(60);
/// Default graceful shutdown wait before reporting a timeout.
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum buffered bytes for one redacted log line.
pub const MAX_LOG_LINE_BYTES: usize = 8 * 1024;

/// Maximum raw bytes captured for one log line before switching to a bounded
/// overflow placeholder.
const MAX_RAW_LOG_LINE_BYTES: usize = MAX_LOG_LINE_BYTES * 4;

/// Cancellation token and task tracker for one runtime owner.
#[derive(Debug, Clone)]
pub struct Shutdown {
    cancel: CancellationToken,
    tasks: TaskTracker,
}

impl Default for Shutdown {
    fn default() -> Self {
        Self::new()
    }
}

impl Shutdown {
    /// Create a fresh shutdown coordinator.
    pub fn new() -> Self {
        Self {
            cancel: CancellationToken::new(),
            tasks: TaskTracker::new(),
        }
    }

    /// Shared cancellation token.
    pub fn token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Request cancellation.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// Whether cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Spawn a tracked task.
    pub fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.tasks.spawn(future)
    }

    /// Close the tracker and wait briefly for tracked tasks. Returns a report
    /// with the number of tasks still alive if the wait timed out.
    pub async fn shutdown(&self, timeout: Duration) -> ShutdownReport {
        self.cancel.cancel();
        self.tasks.close();
        let timed_out = tokio::time::timeout(timeout, self.tasks.wait())
            .await
            .is_err();
        ShutdownReport {
            timed_out,
            remaining_tasks: self.tasks.len(),
        }
    }

    /// Number of tracked tasks that have not completed.
    pub fn remaining_tasks(&self) -> usize {
        self.tasks.len()
    }
}

/// Result of a graceful shutdown wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Whether tracked tasks were still running at the deadline.
    pub timed_out: bool,
    /// Tracked tasks not yet completed when the wait ended.
    pub remaining_tasks: usize,
}

/// Spawn Unix SIGINT/SIGTERM forwarding into a cancellation token.
///
/// The first signal cancels the token to request graceful shutdown. The
/// listener stays alive for the runtime lifetime and continues draining
/// signals, so Tokio does not swallow later deliveries after the first one.
/// Any signal arriving after cancellation already started force-exits the
/// process immediately with status `128 + signal` (130 for SIGINT, 143 for
/// SIGTERM). The task is detached rather than tracked so a live signal
/// listener cannot hold [`Shutdown::shutdown`] open.
pub fn spawn_signal_handler(shutdown: &Shutdown) {
    let cancel = shutdown.token();
    #[cfg(unix)]
    {
        const SIGINT: i32 = 2;
        const SIGTERM: i32 = 15;

        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt = signal(SignalKind::interrupt()).ok();
        let mut terminate = signal(SignalKind::terminate()).ok();
        if interrupt.is_none() && terminate.is_none() {
            return;
        }
        tokio::spawn(async move {
            loop {
                let signum = tokio::select! {
                    result = recv_signal(&mut interrupt, SIGINT) => match result {
                        Some(signum) => signum,
                        None => break,
                    },
                    result = recv_signal(&mut terminate, SIGTERM) => match result {
                        Some(signum) => signum,
                        None => break,
                    },
                };
                if cancel.is_cancelled() {
                    std::process::exit(128 + signum);
                }
                cancel.cancel();
            }
        });
    }
    #[cfg(not(unix))]
    {
        tokio::spawn(async move {
            loop {
                if tokio::signal::ctrl_c().await.is_err() {
                    break;
                }
                if cancel.is_cancelled() {
                    std::process::exit(130);
                }
                cancel.cancel();
            }
        });
    }
}

#[cfg(unix)]
async fn recv_signal(stream: &mut Option<tokio::signal::unix::Signal>, signum: i32) -> Option<i32> {
    match stream {
        Some(stream) => stream.recv().await.map(|()| signum),
        None => std::future::pending::<Option<i32>>().await,
    }
}

/// Idle timer with a notification-driven reset. Uses Tokio's clock so tests
/// can pause and advance time deterministically.
#[derive(Debug)]
pub struct IdleTimer {
    timeout: Duration,
    version: watch::Sender<u64>,
}

impl IdleTimer {
    /// Create an idle timer with the given timeout.
    pub fn new(timeout: Duration) -> Self {
        let (version, _receiver) = watch::channel(0_u64);
        Self { timeout, version }
    }

    /// Timeout configured for this timer.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Mark activity, resetting the idle deadline.
    pub fn touch(&self) {
        self.version
            .send_modify(|version| *version = version.wrapping_add(1));
    }

    /// Wait until `is_idle()` remains true without activity for the timeout,
    /// or until cancellation. Returns true when the idle timeout fired.
    pub async fn wait_until_idle<F>(&self, is_idle: F, cancel: &CancellationToken) -> bool
    where
        F: Fn() -> bool + Send + Sync,
    {
        let mut version = self.version.subscribe();
        loop {
            let observed = *version.borrow_and_update();
            if !is_idle() {
                tokio::select! {
                    changed = version.changed() => {
                        if changed.is_err() {
                            return false;
                        }
                        continue;
                    }
                    _ = cancel.cancelled() => return false,
                }
            }
            let sleep = tokio::time::sleep(self.timeout);
            tokio::pin!(sleep);
            tokio::select! {
                changed = version.changed() => {
                    if changed.is_err() {
                        return false;
                    }
                    continue;
                }
                _ = &mut sleep => {
                    if *version.borrow() == observed && is_idle() {
                        return true;
                    }
                }
                _ = cancel.cancelled() => return false,
            }
        }
    }
}

/// Log level names matching the CLI contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    /// Error only.
    Error,
    /// Warnings and errors.
    Warn,
    /// Informational messages.
    Info,
    /// Debug messages.
    Debug,
    /// Trace messages.
    Trace,
}

impl LogLevel {
    /// Parse a lowercase level name.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "error" => Some(Self::Error),
            "warn" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            "trace" => Some(Self::Trace),
            _ => None,
        }
    }

    /// Stable lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    /// Corresponding tracing filter level.
    pub const fn as_tracing(self) -> tracing::Level {
        match self {
            Self::Error => tracing::Level::ERROR,
            Self::Warn => tracing::Level::WARN,
            Self::Info => tracing::Level::INFO,
            Self::Debug => tracing::Level::DEBUG,
            Self::Trace => tracing::Level::TRACE,
        }
    }
}

/// Logging options matching the CLI quiet/verbose/log-level hook.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LogOptions {
    /// Verbose count (0-3).
    pub verbose: u8,
    /// Quiet flag.
    pub quiet: bool,
    /// Explicit level from `--log-level`.
    pub level: Option<LogLevel>,
    /// Optional private append-only log file.
    pub log_file: Option<PathBuf>,
}

/// Resolve the effective level using the CLI precedence: explicit level,
/// verbose count, quiet, then warn.
pub fn resolve_log_level(options: &LogOptions) -> Result<LogLevel, LogError> {
    if options.verbose > 3 {
        return Err(LogError::InvalidOptions(
            "verbose may be specified at most three times".into(),
        ));
    }
    if options.quiet && options.verbose > 0 {
        return Err(LogError::InvalidOptions(
            "quiet and verbose are mutually exclusive".into(),
        ));
    }
    if options.level.is_some() && (options.quiet || options.verbose > 0) {
        return Err(LogError::InvalidOptions(
            "log level cannot be combined with quiet or verbose".into(),
        ));
    }
    if let Some(level) = options.level {
        return Ok(level);
    }
    if options.verbose > 0 {
        return Ok(match options.verbose {
            1 => LogLevel::Info,
            2 => LogLevel::Debug,
            _ => LogLevel::Trace,
        });
    }
    if options.quiet {
        return Ok(LogLevel::Error);
    }
    Ok(LogLevel::Warn)
}

/// Logging setup error.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LogError {
    /// Invalid quiet/verbose/level combination.
    #[error("invalid logging options: {0}")]
    InvalidOptions(String),
    /// Log file failed path or permission validation.
    #[error("unsafe log file: {0}")]
    UnsafeLogFile(StoreError),
    /// Global subscriber was already initialized.
    #[error("logging subscriber already initialized")]
    AlreadyInitialized,
}

/// Redact secrets, SDP, payload markers, IP addresses and long tokens from a
/// single log line before it reaches any sink.
pub fn redact_log_line(line: &str) -> String {
    let lowercase = line.to_ascii_lowercase();
    const SDP_MARKERS: &[&str] = &[
        "a=candidate:",
        "a=fingerprint:",
        "a=ice-ufrag:",
        "a=ice-pwd:",
        "a=setup:",
        "a=mid:",
        "m=application",
        "c=in ip4",
        "c=in ip6",
        "v=0\r",
        "v=0\n",
    ];
    if SDP_MARKERS.iter().any(|marker| lowercase.contains(marker)) {
        return "[redacted: sdp or payload omitted]".to_owned();
    }
    let mut text = line.to_owned();
    text = redact_bearer(&text);
    for key in [
        "access_token",
        "refresh_token",
        "device_code",
        "user_code",
        "authorization",
        "passphrase",
        "password",
        "secret",
        "token",
        "otp",
        "totp",
        "sdp",
        "payload",
        "raw_payload",
    ] {
        text = redact_key(&text, key);
    }
    text = redact_ipv4(&text);
    text = redact_ipv6(&text);
    text = redact_uri_userinfo_line(&text);
    text = redact_long_tokens(&text);
    text
}

fn redact_uri_userinfo_line(line: &str) -> String {
    const SCHEMES: &[&str] = &["stuns", "stun", "turns", "turn", "https", "http"];
    let bytes = line.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let mut matched = false;
        for scheme in SCHEMES {
            let scheme_bytes = scheme.as_bytes();
            let end = index + scheme_bytes.len();
            if end > bytes.len()
                || !eq_ignore_ascii_case_at(bytes, index, scheme_bytes)
                || (index > 0 && is_token_byte(bytes[index - 1]))
                || bytes.get(end) != Some(&b':')
            {
                continue;
            }
            let mut authority_start = end + 1;
            if bytes.get(authority_start) == Some(&b'/')
                && bytes.get(authority_start + 1) == Some(&b'/')
            {
                authority_start += 2;
            }
            let mut authority_end = authority_start;
            while authority_end < bytes.len() {
                let byte = bytes[authority_end];
                // RFC 3986 sub-delimiters (including , ; ' ( )) are valid in
                // userinfo and host, so only structural line delimiters end
                // the authority scan before the last '@'. A following scheme
                // after a comma/semicolon separator is a new URI, not part of
                // this authority; stop before it so both URLs are redacted.
                let after_separator = authority_end > authority_start
                    && matches!(
                        bytes[authority_end - 1],
                        b',' | b';' | b')' | b'(' | b']' | b'[' | b'}' | b'{' | b'>'
                    );
                if after_separator
                    && bytes[authority_start..authority_end].contains(&b'@')
                    && starts_uri_scheme(bytes, authority_end)
                {
                    break;
                }
                if byte.is_ascii_whitespace()
                    || matches!(byte, b'/' | b'?' | b'#' | b'"' | b'}' | b']' | b'>')
                {
                    break;
                }
                authority_end += 1;
            }
            if let Some(at) = bytes[authority_start..authority_end]
                .iter()
                .rposition(|byte| *byte == b'@')
            {
                out.extend_from_slice(&bytes[index..authority_start]);
                out.extend_from_slice(b"<redacted>@");
                out.extend_from_slice(&bytes[authority_start + at + 1..authority_end]);
                index = authority_end;
                matched = true;
                break;
            }
        }
        if matched {
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn starts_uri_scheme(bytes: &[u8], start: usize) -> bool {
    const SCHEMES: &[&str] = &["stuns", "stun", "turns", "turn", "https", "http"];
    SCHEMES.iter().any(|scheme| {
        let end = start + scheme.len();
        end < bytes.len()
            && bytes[end] == b':'
            && eq_ignore_ascii_case_at(bytes, start, scheme.as_bytes())
    })
}

fn eq_ignore_ascii_case_at(bytes: &[u8], start: usize, needle: &[u8]) -> bool {
    bytes
        .get(start..start + needle.len())
        .is_some_and(|slice| slice.eq_ignore_ascii_case(needle))
}

fn redact_bearer(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if index + 7 <= bytes.len()
            && eq_ignore_ascii_case_at(bytes, index, b"bearer")
            && (index == 0 || !is_token_byte(bytes[index - 1]))
        {
            let mut probe = index + 6;
            let spaces_start = probe;
            while probe < bytes.len() && bytes[probe] == b' ' {
                probe += 1;
            }
            if probe > spaces_start {
                let start = probe;
                while probe < bytes.len()
                    && !bytes[probe].is_ascii_whitespace()
                    && !matches!(bytes[probe], b',' | b'}' | b']' | b'"' | b'\'')
                {
                    probe += 1;
                }
                if probe > start {
                    out.extend_from_slice(&bytes[index..spaces_start]);
                    out.extend_from_slice(b" <redacted>");
                    index = probe;
                    continue;
                }
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn redact_key(line: &str, key: &str) -> String {
    let bytes = line.as_bytes();
    let needle = key.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if index + needle.len() <= bytes.len()
            && eq_ignore_ascii_case_at(bytes, index, needle)
            && (index == 0 || !is_token_byte(bytes[index - 1]))
        {
            let mut cursor = index + needle.len();
            let key_end = cursor;
            let mut saw_separator = false;
            // Skip optional closing quote, spaces and an assignment separator.
            let mut probe = cursor;
            if probe < bytes.len() && matches!(bytes[probe], b'"' | b'\'') {
                probe += 1;
            }
            while probe < bytes.len() && bytes[probe] == b' ' {
                probe += 1;
            }
            if probe < bytes.len() && matches!(bytes[probe], b'=' | b':') {
                saw_separator = true;
                probe += 1;
                while probe < bytes.len() && bytes[probe] == b' ' {
                    probe += 1;
                }
            }
            if saw_separator {
                out.extend_from_slice(&bytes[index..key_end]);
                out.extend_from_slice(&bytes[key_end..probe]);
                let quote = bytes
                    .get(probe)
                    .copied()
                    .filter(|b| *b == b'"' || *b == b'\'');
                if let Some(q) = quote {
                    out.push(q);
                    probe += 1;
                }
                let authorization = key == "authorization";
                let digest_value = authorization
                    && probe + 6 <= bytes.len()
                    && eq_ignore_ascii_case_at(bytes, probe, b"digest")
                    && (probe + 6 == bytes.len() || !is_token_byte(bytes[probe + 6]));
                let spaced_value =
                    authorization || matches!(key, "passphrase" | "password" | "secret");
                let mut end = probe;
                while end < bytes.len() {
                    let b = bytes[end];
                    if let Some(q) = quote {
                        if b == b'\\' {
                            // Skip the escaped byte so \" and \\ do not end
                            // the quoted value early.
                            end = (end + 2).min(bytes.len());
                            continue;
                        }
                        if b == q {
                            break;
                        }
                    } else {
                        let stops = if digest_value {
                            matches!(b, b'\r' | b'\n')
                        } else if spaced_value {
                            matches!(b, b',' | b'}' | b']' | b'&' | b';' | b'\r' | b'\n')
                        } else {
                            b.is_ascii_whitespace() || matches!(b, b',' | b'}' | b']' | b'&' | b';')
                        };
                        if stops {
                            break;
                        }
                    }
                    end += 1;
                }
                out.extend_from_slice(b"<redacted>");
                if let Some(q) = quote
                    && end < bytes.len()
                {
                    out.push(q);
                    end += 1;
                }
                index = end;
                cursor = end;
                let _ = cursor;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn redact_ipv4(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_digit()
            && (index == 0 || !matches!(bytes[index - 1], b'0'..=b'9' | b'.'))
            && let Some(len) = ipv4_len(&bytes[index..])
        {
            out.extend_from_slice(b"<redacted-ip>");
            index += len;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn ipv4_len(input: &[u8]) -> Option<usize> {
    let mut pos = 0;
    for part in 0..4 {
        let start = pos;
        while pos < input.len() && input[pos].is_ascii_digit() && pos - start < 3 {
            pos += 1;
        }
        if pos == start {
            return None;
        }
        let octet: u16 = std::str::from_utf8(&input[start..pos]).ok()?.parse().ok()?;
        if octet > 255 {
            return None;
        }
        if part < 3 {
            if input.get(pos) != Some(&b'.') {
                return None;
            }
            pos += 1;
        }
    }
    if input
        .get(pos)
        .is_some_and(|b| b.is_ascii_digit() || *b == b'.')
    {
        return None;
    }
    Some(pos)
}

fn redact_ipv6(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'['
            && let Some(close) = bytes[index + 1..]
                .iter()
                .position(|b| *b == b']')
                .map(|offset| index + 1 + offset)
            && std::str::from_utf8(&bytes[index + 1..close]).is_ok_and(is_ipv6_literal)
        {
            out.extend_from_slice(b"[<redacted-ip>]");
            index = close + 1;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    let candidate = String::from_utf8_lossy(&out).into_owned();
    let mut result = Vec::new();
    let mut start = 0;
    for (position, byte) in candidate.bytes().enumerate() {
        if byte.is_ascii() && !is_ipv6_token_byte(byte) {
            result.extend_from_slice(redact_ipv6_token(&candidate[start..position]).as_bytes());
            result.push(byte);
            start = position + 1;
        }
    }
    if start <= candidate.len() {
        result.extend_from_slice(redact_ipv6_token(&candidate[start..]).as_bytes());
    }
    String::from_utf8_lossy(&result).into_owned()
}

fn is_ipv6_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'.' | b'%' | b'_' | b'-')
}

fn redact_ipv6_token(token: &str) -> String {
    if is_ipv6_literal(token) {
        "<redacted-ip>".to_owned()
    } else {
        token.to_owned()
    }
}

fn is_ipv6_literal(token: &str) -> bool {
    let address = match token.split_once('%') {
        Some((address, zone)) => {
            if zone.is_empty()
                || !zone
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return false;
            }
            address
        }
        None => token,
    };
    address.parse::<std::net::Ipv6Addr>().is_ok()
}

fn redact_long_tokens(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'_' | b'-') {
            let start = index;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric()
                    || matches!(bytes[index], b'+' | b'/' | b'=' | b'_' | b'-'))
            {
                index += 1;
            }
            if index - start >= 32 {
                out.extend_from_slice(b"<redacted-token>");
            } else {
                out.extend_from_slice(&bytes[start..index]);
            }
            continue;
        }
        out.push(byte);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Debug, Clone)]
enum LogSink {
    File(Arc<std::sync::Mutex<std::fs::File>>),
    Stderr,
}

impl LogSink {
    fn write_line(&self, line: &str) {
        let mut bytes = Vec::with_capacity(line.len() + 1);
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');
        match self {
            Self::File(file) => {
                if let Ok(mut guard) = file.lock() {
                    let _ = guard.write_all(&bytes);
                    let _ = guard.flush();
                }
            }
            Self::Stderr => {
                let _ = io::stderr().write_all(&bytes);
            }
        }
    }

    fn flush(&self) {
        if let Self::File(file) = self
            && let Ok(mut guard) = file.lock()
        {
            let _ = guard.flush();
        }
    }
}

/// Line-buffered writer that redacts before forwarding to a sink.
pub struct RedactingWriter {
    sink: LogSink,
    line: Vec<u8>,
    truncated: bool,
    overflowed: bool,
}

impl Write for RedactingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for &byte in buf {
            if byte == b'\n' {
                self.emit_line();
            } else if self.overflowed {
                continue;
            } else if self.line.len() < MAX_RAW_LOG_LINE_BYTES {
                self.line.push(byte);
                if self.line.len() > MAX_LOG_LINE_BYTES {
                    self.truncated = true;
                }
            } else {
                self.overflowed = true;
                self.truncated = true;
                self.line.clear();
                self.line.shrink_to_fit();
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sink.flush();
        Ok(())
    }
}

impl Drop for RedactingWriter {
    fn drop(&mut self) {
        if self.overflowed || !self.line.is_empty() || self.truncated {
            self.emit_line();
        }
    }
}

impl RedactingWriter {
    fn emit_line(&mut self) {
        if self.overflowed {
            self.sink.write_line("<redacted-long-line> [truncated]");
            self.line.clear();
            self.truncated = false;
            self.overflowed = false;
            return;
        }
        let raw = String::from_utf8_lossy(&self.line);
        let mut redacted = redact_log_line(&raw);
        if redacted.len() > MAX_LOG_LINE_BYTES {
            let mut boundary = MAX_LOG_LINE_BYTES;
            while !redacted.is_char_boundary(boundary) {
                boundary -= 1;
            }
            redacted.truncate(boundary);
            self.truncated = true;
        }
        if self.truncated {
            redacted.push_str(" [truncated]");
        }
        self.sink.write_line(&redacted);
        self.line.clear();
        self.truncated = false;
    }
}

/// MakeWriter producing redacted line writers.
#[derive(Debug, Clone)]
pub struct RedactingMakeWriter {
    sink: LogSink,
}

impl<'a> MakeWriter<'a> for RedactingMakeWriter {
    type Writer = RedactingWriter;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter {
            sink: self.sink.clone(),
            line: Vec::new(),
            truncated: false,
            overflowed: false,
        }
    }
}

/// Build a tracing dispatcher with redaction and the resolved level. When a
/// log file is configured it is validated as private and non-symlink.
pub fn build_dispatch(options: &LogOptions) -> Result<tracing::Dispatch, LogError> {
    let level = resolve_log_level(options)?;
    let sink = match &options.log_file {
        Some(path) => {
            let file = open_private_log_file(path).map_err(LogError::UnsafeLogFile)?;
            LogSink::File(Arc::new(std::sync::Mutex::new(file)))
        }
        None => LogSink::Stderr,
    };
    let make_writer = RedactingMakeWriter { sink };
    let subscriber = tracing_subscriber::fmt()
        .with_writer(make_writer)
        .with_max_level(level.as_tracing())
        .with_ansi(false)
        .with_target(false)
        .with_file(false)
        .with_line_number(false)
        .finish();
    Ok(tracing::Dispatch::new(subscriber))
}

/// Install the redacted global subscriber.
pub fn init_logging(options: &LogOptions) -> Result<(), LogError> {
    let dispatch = build_dispatch(options)?;
    tracing::dispatcher::set_global_default(dispatch).map_err(|_| LogError::AlreadyInitialized)
}

/// Map a core exit status to the numeric process status.
pub const fn exit_code_for_status(status: ExitStatus) -> i32 {
    status.code() as i32
}

/// Map a core error to its process exit status.
pub fn exit_code_for_core(error: &CoreError) -> i32 {
    exit_code_for_status(error.exit_status())
}

/// Map a TCP adapter error to its process exit status.
pub fn exit_code_for_tcp(error: &TcpError) -> i32 {
    exit_code_for_status(error.exit_status())
}

/// Map an IPC error to its process exit status.
pub fn exit_code_for_ipc(error: &IpcError) -> i32 {
    error.exit_code()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn idle_timer_observes_touch_during_non_idle_predicate_check() {
        let timer = IdleTimer::new(Duration::from_secs(60));
        let cancel = CancellationToken::new();
        let checks = AtomicUsize::new(0);
        let wait = timer.wait_until_idle(
            || {
                if checks.fetch_add(1, Ordering::SeqCst) == 0 {
                    // Simulate a concurrent accept/activity update landing
                    // between reading the epoch and registering the wait.
                    timer.touch();
                    false
                } else {
                    true
                }
            },
            &cancel,
        );
        let fired = tokio::time::timeout(Duration::from_secs(90), wait)
            .await
            .expect("touch during non-idle check must not be lost");
        assert!(fired);
        assert!(checks.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timer_touch_resets_idle_deadline() {
        let timer = IdleTimer::new(Duration::from_secs(60));
        let cancel = CancellationToken::new();
        let checks = AtomicUsize::new(0);
        let wait = timer.wait_until_idle(
            || {
                checks.fetch_add(1, Ordering::SeqCst);
                true
            },
            &cancel,
        );
        tokio::pin!(wait);
        assert!(!tokio::select! {
            fired = &mut wait => fired,
            _ = tokio::time::sleep(Duration::from_secs(30)) => false,
        });
        timer.touch();
        let fired = tokio::time::timeout(Duration::from_secs(90), wait)
            .await
            .expect("idle timeout after activity reset");
        assert!(fired);
    }
}
