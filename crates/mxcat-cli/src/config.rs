// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Per-invocation configuration resolution.
//!
//! Settings are resolved for every invocation from four tiers in increasing
//! priority:
//!
//! 1. built-in defaults,
//! 2. the selected TOML profile,
//! 3. allow-listed `MXCAT_` environment overrides,
//! 4. explicit command-line options.
//!
//! The config path and profile are selected before the configuration file is
//! read. The top-level `[ice]`, `[session]`, `[discovery]`, `[log]`,
//! `[privacy]` and `[login]` tables define the `default` profile, matching
//! `examples/config.toml`; named profiles live under `[profiles.<name>]` with
//! the same nested tables.
//!
//! The resolver never reads identity grants, OTPs, secrets, device pins or
//! tokens from the environment and never exposes a serialization of the full
//! environment or configuration.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use mxcat_runtime::{DeviceDisplayName, default_device_display_name};

use crate::cli::{
    Action, DEFAULT_DISCOVERY_TIMEOUT_MS, DEFAULT_HANDSHAKE_TIMEOUT_MS, DEFAULT_HEARTBEAT_MS,
    DEFAULT_PROFILE, DEFAULT_STUN_URI, DEFAULT_TIMEOUT_MS, DEFAULT_WAIT_MS, DurationMs, IceFamily,
    IcePolicy, LogLevel, ParsedInvocation, StunEndpoint, TurnMode, parse_duration, parse_stun_uri,
    validate_service_name, validate_timeout,
};
use crate::render::escape_control;

/// Environment variable selecting the TOML configuration file.
pub const ENV_CONFIG: &str = "MXCAT_CONFIG";
/// Environment variable selecting the Matrix installation profile.
pub const ENV_PROFILE: &str = "MXCAT_PROFILE";
/// Environment variable replacing the complete STUN list (comma-separated;
/// empty disables STUN).
pub const ENV_STUN: &str = "MXCAT_STUN";
/// Environment variable selecting the TURN mode (`off` or `matrix`).
pub const ENV_TURN: &str = "MXCAT_TURN";
/// Environment variable overriding the listener heartbeat interval.
pub const ENV_HEARTBEAT: &str = "MXCAT_HEARTBEAT";
/// Environment variable overriding the listener lease timeout.
pub const ENV_TIMEOUT: &str = "MXCAT_TIMEOUT";
/// Environment variable overriding the listener handshake timeout.
pub const ENV_HANDSHAKE_TIMEOUT: &str = "MXCAT_HANDSHAKE_TIMEOUT";
/// Environment variable overriding the connector busy-wait budget.
pub const ENV_WAIT: &str = "MXCAT_WAIT";
/// Environment variable overriding the discovery round timeout.
pub const ENV_DISCOVERY_TIMEOUT: &str = "MXCAT_DISCOVERY_TIMEOUT";
/// Environment variable overriding the log level.
pub const ENV_LOG_LEVEL: &str = "MXCAT_LOG_LEVEL";
/// Environment variable disabling ANSI color output.
pub const ENV_NO_COLOR: &str = "MXCAT_NO_COLOR";
/// Environment variable selecting the Matrix device display name.
pub const ENV_DEVICE_NAME: &str = "MXCAT_DEVICE_NAME";
/// Environment variable disabling daemon auto-start for client commands.
pub const ENV_NO_AUTO_START: &str = "MXCAT_NO_AUTO_START";

/// Default configuration path relative to the XDG config directory.
pub const DEFAULT_CONFIG_RELATIVE_PATH: &str = "mxcat/config.toml";

/// Maximum configuration file size in bytes read into memory.
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Mandatory listener authorization method for v1. Configuration and
/// environment values cannot lower it.
pub const MANDATORY_AUTH_METHOD: &str = "device-v1";

/// Stable error code for an explicitly selected missing config file.
pub const CONFIG_NOT_FOUND: &str = "CONFIG_NOT_FOUND";
/// Stable error code for invalid TOML syntax or configuration fields.
pub const CONFIG_INVALID: &str = "CONFIG_INVALID";
/// Stable error code for a malformed allow-listed environment variable.
pub const ENV_INVALID: &str = "ENV_INVALID";
/// Stable error code for a secret-bearing environment variable.
pub const ENV_FORBIDDEN: &str = "ENV_FORBIDDEN";
/// Stable error code for incompatible effective settings across tiers.
pub const INVALID_SETTINGS: &str = "INVALID_SETTINGS";

/// Configuration resolution error carrying a stable code and exit status 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    code: &'static str,
    message: String,
}

impl ConfigError {
    /// Construct an error with a stable code.
    #[must_use]
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Return the stable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Return the human-readable message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Return the invalid-input exit status.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        2
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ConfigError {}

/// Effective logging and color settings after resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLogConfig {
    /// Verbose count from the command line.
    pub verbose: u8,
    /// Quiet flag from the command line.
    pub quiet: bool,
    /// Explicit `--log-level` value from the command line, if any.
    pub cli_level: Option<LogLevel>,
    /// Effective log level after applying all tiers.
    pub level: LogLevel,
    /// Optional diagnostic log file path from the command line.
    pub log_file: Option<PathBuf>,
    /// Newline-delimited JSON output flag from the command line.
    pub json: bool,
    /// Effective ANSI color suppression flag.
    pub no_color: bool,
}

/// Effective privacy/isolation policy selected from configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPrivacyConfig {
    /// Request strict server-enforced isolation at login; broad-scope tokens
    /// are refused with dedicated-account guidance.
    pub strict_isolation: bool,
}

/// Effective Matrix login display-name policy selected from configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLoginConfig {
    /// Validated device display name applied after a new login is confirmed.
    /// Built-in default is `mxcat on <hostname>` (falling back to `mxcat` when
    /// no safe hostname is available).
    pub device_name: String,
}

/// Effective settings for one invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSettings {
    /// Selected Matrix installation profile.
    pub profile: String,
    /// Selected configuration path, including the computed default path.
    pub config_path: Option<PathBuf>,
    /// Whether the config path came from `--config` or `MXCAT_CONFIG`.
    pub config_explicit: bool,
    /// Whether the selected configuration file was found and parsed.
    pub config_loaded: bool,
    /// Effective ICE policy. Its explicit markers preserve the CLI markers
    /// from the original invocation.
    pub ice: IcePolicy,
    /// Effective listener heartbeat interval.
    pub heartbeat: DurationMs,
    /// Effective listener lease timeout.
    pub timeout: DurationMs,
    /// Effective listener handshake timeout.
    pub handshake_timeout: DurationMs,
    /// Effective connector busy-wait budget.
    pub wait: DurationMs,
    /// Effective discovery round timeout.
    pub discovery_timeout: DurationMs,
    /// Effective privacy/isolation policy.
    pub privacy: ResolvedPrivacyConfig,
    /// Effective Matrix login device display-name setting.
    pub login: ResolvedLoginConfig,
    /// Whether client commands may auto-start the profile daemon.
    pub auto_start_daemon: bool,
    /// Effective logging and color configuration.
    pub log: ResolvedLogConfig,
}

/// A parsed invocation together with its effective resolved settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedInvocation {
    /// Original parsed invocation with CLI explicit markers preserved.
    pub invocation: ParsedInvocation,
    /// Effective settings selected for this invocation.
    pub settings: ResolvedSettings,
}

impl ResolvedInvocation {
    /// Build the effective action by applying resolved settings while keeping
    /// the original command-line explicit markers.
    #[must_use]
    pub fn effective_action(&self) -> Action {
        let mut action = self.invocation.action.clone();
        match &mut action {
            Action::Listen(job) => {
                job.heartbeat = self.settings.heartbeat;
                job.timeout = self.settings.timeout;
                job.handshake_timeout = self.settings.handshake_timeout;
                job.ice = self.settings.ice.clone();
            }
            Action::Connect(job) => {
                job.wait = self.settings.wait;
                job.discovery_timeout = self.settings.discovery_timeout;
                job.ice = self.settings.ice.clone();
            }
            Action::Discover(spec) => {
                spec.discovery_timeout = self.settings.discovery_timeout;
            }
            Action::Login(spec) => {
                if self.settings.privacy.strict_isolation {
                    spec.strict_isolation = true;
                }
                spec.device_name = Some(self.settings.login.device_name.clone());
            }
            _ => {}
        }
        action
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PartialSettings {
    stun: Option<Vec<StunEndpoint>>,
    turn: Option<TurnMode>,
    heartbeat: Option<DurationMs>,
    timeout: Option<DurationMs>,
    handshake_timeout: Option<DurationMs>,
    wait: Option<DurationMs>,
    discovery_timeout: Option<DurationMs>,
    log_level: Option<LogLevel>,
    strict_isolation: Option<bool>,
    device_name: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct EnvSettings {
    stun: Option<Vec<StunEndpoint>>,
    turn: Option<TurnMode>,
    heartbeat: Option<DurationMs>,
    timeout: Option<DurationMs>,
    handshake_timeout: Option<DurationMs>,
    wait: Option<DurationMs>,
    discovery_timeout: Option<DurationMs>,
    log_level: Option<LogLevel>,
    no_color: Option<bool>,
    device_name: Option<String>,
    no_auto_start: Option<bool>,
}

/// Resolve settings for one invocation using the process environment.
pub fn resolve_invocation(
    invocation: &ParsedInvocation,
) -> Result<ResolvedInvocation, ConfigError> {
    let env = read_process_env()?;
    resolve_invocation_with_env(invocation, &env)
}

/// Resolve settings for one invocation using a supplied environment map.
///
/// This pure entry point makes precedence and validation deterministic in
/// tests. The only side effect is reading the selected configuration file.
pub fn resolve_invocation_with_env(
    invocation: &ParsedInvocation,
    env: &BTreeMap<String, String>,
) -> Result<ResolvedInvocation, ConfigError> {
    validate_no_secret_env(env)?;
    validate_cli_group_conflicts(invocation)?;

    let (config_path, config_explicit) = select_config_path(invocation, env)?;
    let profile = select_profile(invocation, env)?;

    let (toml_settings, config_loaded) = match &config_path {
        Some(path) => load_config_file(path, config_explicit, &profile)?,
        None => (PartialSettings::default(), false),
    };
    let env_settings = parse_env_settings(env)?;

    let cli_ice = match &invocation.action {
        Action::Listen(job) => Some(&job.ice),
        Action::Connect(job) => Some(&job.ice),
        _ => None,
    };
    let cli_stun_explicit = cli_ice.is_some_and(|ice| ice.stun_explicit);
    let cli_turn_explicit = cli_ice.is_some_and(|ice| ice.turn_explicit);
    let relay_only = cli_ice.is_some_and(|ice| ice.relay_only);
    let (family, family_explicit) = match cli_ice {
        Some(ice) => (ice.family, ice.family_explicit),
        None => (IceFamily::Auto, false),
    };

    let builtin_stun = vec![parse_stun_uri(DEFAULT_STUN_URI).map_err(|error| {
        ConfigError::new(
            INVALID_SETTINGS,
            format!("built-in STUN URI is invalid: {}", error.message()),
        )
    })?];
    let stun = if cli_stun_explicit {
        cli_ice
            .expect("explicit CLI STUN requires an ICE action")
            .stun
            .clone()
    } else if let Some(stun) = env_settings.stun {
        stun
    } else if let Some(stun) = toml_settings.stun {
        stun
    } else {
        builtin_stun
    };
    let turn = if cli_turn_explicit {
        cli_ice
            .expect("explicit CLI TURN requires an ICE action")
            .turn
    } else if let Some(turn) = env_settings.turn {
        turn
    } else if let Some(turn) = toml_settings.turn {
        turn
    } else {
        TurnMode::Off
    };
    if relay_only && turn != TurnMode::Matrix {
        return Err(ConfigError::new(
            INVALID_SETTINGS,
            "`--relay-only` requires an effective `matrix` TURN policy",
        ));
    }
    if relay_only && !stun.is_empty() {
        return Err(ConfigError::new(
            INVALID_SETTINGS,
            "`--relay-only` suppresses standalone STUN and rejects explicit STUN settings",
        ));
    }
    let ice = IcePolicy {
        stun,
        stun_explicit: cli_stun_explicit,
        turn,
        turn_explicit: cli_turn_explicit,
        relay_only,
        family,
        family_explicit,
    };

    let listen_job = match &invocation.action {
        Action::Listen(job) => Some(job),
        _ => None,
    };
    let connect_job = match &invocation.action {
        Action::Connect(job) => Some(job),
        _ => None,
    };
    let discover_spec = match &invocation.action {
        Action::Discover(spec) => Some(spec),
        _ => None,
    };

    let heartbeat = pick_duration(
        listen_job
            .filter(|job| job.heartbeat_explicit)
            .map(|job| job.heartbeat),
        env_settings.heartbeat,
        toml_settings.heartbeat,
        DEFAULT_HEARTBEAT_MS,
    );
    let timeout = pick_duration(
        listen_job
            .filter(|job| job.timeout_explicit)
            .map(|job| job.timeout),
        env_settings.timeout,
        toml_settings.timeout,
        DEFAULT_TIMEOUT_MS,
    );
    let handshake_timeout = pick_duration(
        listen_job
            .filter(|job| job.handshake_timeout_explicit)
            .map(|job| job.handshake_timeout),
        env_settings.handshake_timeout,
        toml_settings.handshake_timeout,
        DEFAULT_HANDSHAKE_TIMEOUT_MS,
    );
    let wait = pick_duration(
        connect_job
            .filter(|job| job.wait_explicit)
            .map(|job| job.wait),
        env_settings.wait,
        toml_settings.wait,
        DEFAULT_WAIT_MS,
    );
    let cli_discovery = connect_job
        .filter(|job| job.discovery_timeout_explicit)
        .map(|job| job.discovery_timeout)
        .or_else(|| {
            discover_spec
                .filter(|spec| spec.discovery_timeout_explicit)
                .map(|spec| spec.discovery_timeout)
        });
    let discovery_timeout = pick_duration(
        cli_discovery,
        env_settings.discovery_timeout,
        toml_settings.discovery_timeout,
        DEFAULT_DISCOVERY_TIMEOUT_MS,
    );

    validate_timeout(timeout, heartbeat).map_err(|error| {
        ConfigError::new(
            INVALID_SETTINGS,
            format!("effective session timers are invalid: {}", error.message()),
        )
    })?;

    let cli_log_level = if let Some(level) = invocation.log.level {
        Some(level)
    } else if invocation.log.verbose > 0 {
        Some(match invocation.log.verbose {
            1 => LogLevel::Info,
            2 => LogLevel::Debug,
            _ => LogLevel::Trace,
        })
    } else if invocation.log.quiet {
        Some(LogLevel::Error)
    } else {
        None
    };
    let level = cli_log_level
        .or(env_settings.log_level)
        .or(toml_settings.log_level)
        .unwrap_or(LogLevel::Warn);
    let no_color = if invocation.log.no_color {
        true
    } else {
        env_settings.no_color.unwrap_or(false)
    };

    let strict_isolation = toml_settings.strict_isolation.unwrap_or(false);
    let cli_device_name = match &invocation.action {
        Action::Login(spec) => spec.device_name.clone(),
        _ => None,
    };
    let device_name = if let Some(device_name) = cli_device_name {
        device_name
    } else if let Some(device_name) = env_settings.device_name {
        device_name
    } else if let Some(device_name) = toml_settings.device_name {
        device_name
    } else {
        default_device_display_name()
            .map_err(|error| {
                ConfigError::new(
                    INVALID_SETTINGS,
                    format!("default device name is invalid: {error}"),
                )
            })?
            .as_str()
            .to_owned()
    };
    let settings = ResolvedSettings {
        profile,
        config_path,
        config_explicit,
        config_loaded,
        ice,
        heartbeat,
        timeout,
        handshake_timeout,
        wait,
        discovery_timeout,
        privacy: ResolvedPrivacyConfig { strict_isolation },
        login: ResolvedLoginConfig { device_name },
        auto_start_daemon: !env_settings.no_auto_start.unwrap_or(false),
        log: ResolvedLogConfig {
            verbose: invocation.log.verbose,
            quiet: invocation.log.quiet,
            cli_level: invocation.log.level,
            level,
            log_file: invocation.log.log_file.clone(),
            json: invocation.log.json,
            no_color,
        },
    };

    Ok(ResolvedInvocation {
        invocation: invocation.clone(),
        settings,
    })
}

fn pick_duration(
    cli: Option<DurationMs>,
    env: Option<DurationMs>,
    toml: Option<DurationMs>,
    default_ms: u64,
) -> DurationMs {
    cli.or(env)
        .or(toml)
        .unwrap_or_else(|| DurationMs::from_millis(default_ms))
}

fn validate_cli_group_conflicts(invocation: &ParsedInvocation) -> Result<(), ConfigError> {
    let log = &invocation.log;
    if log.verbose > 3 {
        return Err(ConfigError::new(
            INVALID_SETTINGS,
            "`-v/--verbose` may be specified at most three times",
        ));
    }
    if log.quiet && log.verbose > 0 {
        return Err(ConfigError::new(
            INVALID_SETTINGS,
            "`-q/--quiet` and `-v/--verbose` cannot be used together",
        ));
    }
    if log.level.is_some() && (log.quiet || log.verbose > 0) {
        return Err(ConfigError::new(
            INVALID_SETTINGS,
            "`--log-level` cannot be combined with `-v/--verbose` or `-q/--quiet`",
        ));
    }
    Ok(())
}

fn select_config_path(
    invocation: &ParsedInvocation,
    env: &BTreeMap<String, String>,
) -> Result<(Option<PathBuf>, bool), ConfigError> {
    if let Some(path) = &invocation.config {
        return Ok((Some(path.clone()), true));
    }
    if let Some(raw) = env.get(ENV_CONFIG) {
        if raw.is_empty() {
            return Err(ConfigError::new(
                ENV_INVALID,
                format!("{ENV_CONFIG} must not be empty"),
            ));
        }
        if raw
            .chars()
            .any(|ch| ch.is_control() || crate::render::is_bidi_format_control(ch))
        {
            return Err(ConfigError::new(
                ENV_INVALID,
                format!(
                    "{ENV_CONFIG} path {} contains control characters",
                    crate::render::escape_control(raw)
                ),
            ));
        }
        return Ok((Some(PathBuf::from(raw)), true));
    }
    let default_path = if let Some(xdg) = env.get("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(absolute_default_base(xdg, "XDG_CONFIG_HOME")?.join(DEFAULT_CONFIG_RELATIVE_PATH))
    } else if let Some(home) = env.get("HOME").filter(|v| !v.is_empty()) {
        Some(
            absolute_default_base(home, "HOME")?
                .join(".config")
                .join(DEFAULT_CONFIG_RELATIVE_PATH),
        )
    } else {
        None
    };
    Ok((default_path, false))
}

fn absolute_default_base(raw: &str, key: &str) -> Result<PathBuf, ConfigError> {
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(ConfigError::new(
            ENV_INVALID,
            match key {
                "HOME" => "HOME must point to an absolute directory".to_owned(),
                _ => format!("{key} must be an absolute path"),
            },
        ));
    }
    Ok(path)
}

fn select_profile(
    invocation: &ParsedInvocation,
    env: &BTreeMap<String, String>,
) -> Result<String, ConfigError> {
    if invocation.profile_explicit {
        return validate_service_name(&invocation.profile, "profile").map_err(|error| {
            ConfigError::new(
                INVALID_SETTINGS,
                format!("invalid profile: {}", error.message()),
            )
        });
    }
    if let Some(raw) = env.get(ENV_PROFILE) {
        if raw.is_empty() {
            return Err(ConfigError::new(
                ENV_INVALID,
                format!("{ENV_PROFILE} must not be empty"),
            ));
        }
        return validate_service_name(raw, "profile").map_err(|error| {
            ConfigError::new(ENV_INVALID, format!("{ENV_PROFILE}: {}", error.message()))
        });
    }
    Ok(DEFAULT_PROFILE.to_string())
}

fn load_config_file(
    path: &Path,
    explicit: bool,
    profile: &str,
) -> Result<(PartialSettings, bool), ConfigError> {
    let text = if explicit {
        read_explicit_config_file(path)?
    } else {
        match read_default_config_file(path)? {
            Some(text) => text,
            None => return Ok((PartialSettings::default(), false)),
        }
    };
    let table: toml::Table = text
        .parse()
        .map_err(|error| format_toml_error(path, &text, &error))?;
    let settings = parse_config_table(&table, profile)?;
    Ok((settings, true))
}

fn escaped_path(path: &Path) -> String {
    crate::render::escape_control(&path.to_string_lossy())
}

fn read_explicit_config_file(path: &Path) -> Result<String, ConfigError> {
    let file = match mxcat_runtime::open_private_read(path) {
        Ok(Some(file)) => file,
        Ok(None) => {
            return Err(ConfigError::new(
                CONFIG_NOT_FOUND,
                format!("configuration file {} does not exist", escaped_path(path)),
            ));
        }
        Err(error) => {
            return Err(ConfigError::new(
                CONFIG_INVALID,
                format!(
                    "explicit configuration file {} must be a private 0600 regular file owned by the current user with no symlink: {error}",
                    escaped_path(path)
                ),
            ));
        }
    };
    read_bounded_config_text(path, file)
}

fn read_default_config_file(path: &Path) -> Result<Option<String>, ConfigError> {
    let Some(file) = open_default_config_file(path)? else {
        return Ok(None);
    };
    read_bounded_config_text(path, file).map(Some)
}

fn open_default_config_file(path: &Path) -> Result<Option<fs::File>, ConfigError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(config_read_error(path, &error)),
    };
    validate_default_config_meta(path, &meta)?;
    use nix::errno::Errno;
    use nix::fcntl::{OFlag, open};
    use nix::sys::stat::Mode;
    let flags = OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK;
    let fd = match open(path, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::ENOENT) => return Ok(None),
        Err(error) => {
            return Err(ConfigError::new(
                CONFIG_INVALID,
                format!(
                    "failed to open configuration file {}: {error}",
                    escaped_path(path)
                ),
            ));
        }
    };
    let file = fs::File::from(fd);
    let opened_meta = file
        .metadata()
        .map_err(|error| config_read_error(path, &error))?;
    validate_default_config_meta(path, &opened_meta)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != opened_meta.dev() || meta.ino() != opened_meta.ino() {
            return Err(ConfigError::new(
                CONFIG_INVALID,
                format!(
                    "configuration file {} changed while it was being opened",
                    escaped_path(path)
                ),
            ));
        }
    }
    Ok(Some(file))
}

fn validate_default_config_meta(path: &Path, meta: &fs::Metadata) -> Result<(), ConfigError> {
    let reason = if meta.file_type().is_symlink() {
        Some("refusing symlink at configuration path")
    } else if !meta.is_file() {
        Some("configuration path is not a regular file")
    } else {
        None
    };
    if let Some(reason) = reason {
        return Err(ConfigError::new(
            CONFIG_INVALID,
            format!(
                "configuration file {} must be a regular file owned by the current user with no symlink: {reason}",
                escaped_path(path)
            ),
        ));
    }
    let uid = mxcat_runtime::current_uid().map_err(|error| config_read_error(path, &error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != uid {
            return Err(ConfigError::new(
                CONFIG_INVALID,
                format!(
                    "configuration file {} must be a regular file owned by the current user with no symlink: configuration file is owned by another user",
                    escaped_path(path)
                ),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = uid;
    Ok(())
}

fn read_bounded_config_text(path: &Path, mut file: fs::File) -> Result<String, ConfigError> {
    let metadata_len = file
        .metadata()
        .map_err(|error| config_read_error(path, &error))?
        .len();
    if metadata_len > MAX_CONFIG_BYTES {
        return Err(config_too_large_error(path));
    }
    let mut bytes = Vec::new();
    {
        use std::io::Read;
        file.by_ref()
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| config_read_error(path, &error))?;
    }
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(config_too_large_error(path));
    }
    String::from_utf8(bytes).map_err(|_| {
        ConfigError::new(
            CONFIG_INVALID,
            format!(
                "failed to read configuration file {}: stream did not contain valid UTF-8",
                escaped_path(path)
            ),
        )
    })
}

fn config_too_large_error(path: &Path) -> ConfigError {
    ConfigError::new(
        CONFIG_INVALID,
        format!(
            "configuration file {} exceeds maximum size of {MAX_CONFIG_BYTES} bytes",
            escaped_path(path)
        ),
    )
}

fn config_read_error(path: &Path, error: &dyn fmt::Display) -> ConfigError {
    ConfigError::new(
        CONFIG_INVALID,
        format!(
            "failed to read configuration file {}: {error}",
            escaped_path(path)
        ),
    )
}

fn format_toml_error(path: &Path, text: &str, error: &toml::de::Error) -> ConfigError {
    let mut message = format!(
        "invalid TOML in {}: {}",
        escaped_path(path),
        error.message()
    );
    if let Some(span) = error.span() {
        let (line, column) = line_column(text, span.start);
        message.push_str(&format!(
            " (line {line}, column {column}, byte span {}..{})",
            span.start, span.end
        ));
    }
    ConfigError::new(CONFIG_INVALID, message)
}

fn line_column(text: &str, offset: usize) -> (usize, usize) {
    let mut line = 1usize;
    let mut column = 1usize;
    for (index, ch) in text.char_indices() {
        if index >= offset {
            break;
        }
        if ch == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    (line, column)
}

fn parse_config_table(table: &toml::Table, profile: &str) -> Result<PartialSettings, ConfigError> {
    let mut top = PartialSettings::default();
    let mut top_defined = false;
    let mut profiles_table: Option<&toml::Table> = None;
    for (key, value) in table {
        match key.as_str() {
            "ice" => {
                top_defined = true;
                apply_ice_table(require_table(value, "ice")?, &mut top)?;
            }
            "session" => {
                top_defined = true;
                apply_session_table(require_table(value, "session")?, &mut top)?;
            }
            "discovery" => {
                top_defined = true;
                apply_discovery_table(require_table(value, "discovery")?, &mut top)?;
            }
            "log" => {
                top_defined = true;
                apply_log_table(require_table(value, "log")?, &mut top)?;
            }
            "privacy" => {
                top_defined = true;
                apply_privacy_table(require_table(value, "privacy")?, &mut top)?;
            }
            "login" => {
                top_defined = true;
                apply_login_table(require_table(value, "login")?, &mut top)?;
            }
            "profiles" => {
                profiles_table = Some(require_table(value, "profiles")?);
            }
            other => {
                return Err(config_invalid(format!(
                    "unknown configuration field `{}`",
                    escape_control(other)
                )));
            }
        }
    }

    let mut default_in_profiles = false;
    let mut selected: Option<PartialSettings> = None;
    if let Some(profiles) = profiles_table {
        for (name, value) in profiles {
            validate_service_name(name, "profile").map_err(|error| {
                config_invalid(format!(
                    "invalid profile name {name:?}: {}",
                    error.message()
                ))
            })?;
            let profile_table = require_table(value, &format!("profiles.{name}"))?;
            let parsed = parse_profile_table(profile_table, name)?;
            if name == DEFAULT_PROFILE {
                default_in_profiles = true;
            }
            if name == profile {
                selected = Some(parsed);
            }
        }
    }

    if top_defined && default_in_profiles {
        return Err(config_invalid(
            "profile `default` is defined both at the top level and under `[profiles.default]`",
        ));
    }
    if profile == DEFAULT_PROFILE {
        Ok(selected.unwrap_or(top))
    } else {
        Ok(selected.unwrap_or_default())
    }
}

fn parse_profile_table(table: &toml::Table, profile: &str) -> Result<PartialSettings, ConfigError> {
    let mut out = PartialSettings::default();
    for (key, value) in table {
        match key.as_str() {
            "ice" => {
                apply_ice_table(
                    require_table(value, &format!("profiles.{profile}.ice"))?,
                    &mut out,
                )?;
            }
            "session" => {
                apply_session_table(
                    require_table(value, &format!("profiles.{profile}.session"))?,
                    &mut out,
                )?;
            }
            "discovery" => {
                apply_discovery_table(
                    require_table(value, &format!("profiles.{profile}.discovery"))?,
                    &mut out,
                )?;
            }
            "log" => {
                apply_log_table(
                    require_table(value, &format!("profiles.{profile}.log"))?,
                    &mut out,
                )?;
            }
            "privacy" => {
                apply_privacy_table(
                    require_table(value, &format!("profiles.{profile}.privacy"))?,
                    &mut out,
                )?;
            }
            "login" => {
                apply_login_table(
                    require_table(value, &format!("profiles.{profile}.login"))?,
                    &mut out,
                )?;
            }
            other => {
                return Err(config_invalid(format!(
                    "unknown field `{}` in profile `{}`",
                    escape_control(other),
                    escape_control(profile)
                )));
            }
        }
    }
    Ok(out)
}

fn require_table<'a>(value: &'a toml::Value, name: &str) -> Result<&'a toml::Table, ConfigError> {
    value
        .as_table()
        .ok_or_else(|| config_invalid(format!("`{name}` must be a table")))
}

fn apply_ice_table(table: &toml::Table, out: &mut PartialSettings) -> Result<(), ConfigError> {
    for (key, value) in table {
        match key.as_str() {
            "stun" => {
                let array = value.as_array().ok_or_else(|| {
                    config_invalid("`ice.stun` must be an array of STUN URI strings")
                })?;
                let mut stun = Vec::with_capacity(array.len());
                for (index, item) in array.iter().enumerate() {
                    let raw = item.as_str().ok_or_else(|| {
                        config_invalid(format!("`ice.stun[{index}]` must be a string"))
                    })?;
                    let endpoint = parse_stun_uri(raw).map_err(|error| {
                        config_invalid(format!("`ice.stun[{index}]`: {}", error.message()))
                    })?;
                    stun.push(endpoint);
                }
                out.stun = Some(stun);
            }
            "turn" => {
                let raw = value
                    .as_str()
                    .ok_or_else(|| config_invalid("`ice.turn` must be a string"))?;
                out.turn = Some(parse_turn_mode(raw, CONFIG_INVALID, "ice.turn")?);
            }
            other => {
                return Err(config_invalid(format!(
                    "unknown field `ice.{}`",
                    escape_control(other)
                )));
            }
        }
    }
    Ok(())
}

fn apply_session_table(table: &toml::Table, out: &mut PartialSettings) -> Result<(), ConfigError> {
    for (key, value) in table {
        match key.as_str() {
            "heartbeat_seconds" => {
                out.heartbeat = Some(parse_seconds_field(
                    "session.heartbeat_seconds",
                    value,
                    false,
                )?);
            }
            "timeout_seconds" => {
                out.timeout = Some(parse_seconds_field(
                    "session.timeout_seconds",
                    value,
                    false,
                )?);
            }
            "handshake_seconds" => {
                out.handshake_timeout = Some(parse_seconds_field(
                    "session.handshake_seconds",
                    value,
                    false,
                )?);
            }
            "wait_seconds" => {
                out.wait = Some(parse_seconds_field("session.wait_seconds", value, true)?);
            }
            other => {
                return Err(config_invalid(format!(
                    "unknown field `session.{}`",
                    escape_control(other)
                )));
            }
        }
    }
    Ok(())
}

fn apply_discovery_table(
    table: &toml::Table,
    out: &mut PartialSettings,
) -> Result<(), ConfigError> {
    for (key, value) in table {
        match key.as_str() {
            "timeout_seconds" => {
                out.discovery_timeout = Some(parse_seconds_field(
                    "discovery.timeout_seconds",
                    value,
                    false,
                )?);
            }
            other => {
                return Err(config_invalid(format!(
                    "unknown field `discovery.{}`",
                    escape_control(other)
                )));
            }
        }
    }
    Ok(())
}

fn apply_privacy_table(table: &toml::Table, out: &mut PartialSettings) -> Result<(), ConfigError> {
    for (key, value) in table {
        match key.as_str() {
            "strict_isolation" => {
                let flag = value.as_bool().ok_or_else(|| {
                    config_invalid("`privacy.strict_isolation` must be a boolean")
                })?;
                out.strict_isolation = Some(flag);
            }
            other => {
                return Err(config_invalid(format!(
                    "unknown field `privacy.{}`",
                    escape_control(other)
                )));
            }
        }
    }
    Ok(())
}

fn apply_login_table(table: &toml::Table, out: &mut PartialSettings) -> Result<(), ConfigError> {
    for (key, value) in table {
        match key.as_str() {
            "device_name" => {
                let raw = value
                    .as_str()
                    .ok_or_else(|| config_invalid("`login.device_name` must be a string"))?;
                let parsed = DeviceDisplayName::parse(raw).map_err(|_| {
                    config_invalid(
                        "`login.device_name` must be 1-100 characters with no leading/trailing whitespace or control characters",
                    )
                })?;
                out.device_name = Some(parsed.as_str().to_owned());
            }
            other => {
                return Err(config_invalid(format!(
                    "unknown field `login.{}`",
                    escape_control(other)
                )));
            }
        }
    }
    Ok(())
}

fn apply_log_table(table: &toml::Table, out: &mut PartialSettings) -> Result<(), ConfigError> {
    for (key, value) in table {
        match key.as_str() {
            "level" => {
                let raw = value
                    .as_str()
                    .ok_or_else(|| config_invalid("`log.level` must be a string"))?;
                out.log_level = Some(parse_log_level(raw, CONFIG_INVALID, "log.level")?);
            }
            other => {
                return Err(config_invalid(format!(
                    "unknown field `log.{}`",
                    escape_control(other)
                )));
            }
        }
    }
    Ok(())
}

fn parse_seconds_field(
    field: &str,
    value: &toml::Value,
    allow_zero: bool,
) -> Result<DurationMs, ConfigError> {
    let seconds = value
        .as_integer()
        .ok_or_else(|| config_invalid(format!("`{field}` must be an integer number of seconds")))?;
    if seconds < 0 {
        return Err(config_invalid(format!(
            "`{field}` must be a non-negative integer number of seconds"
        )));
    }
    let seconds = u64::try_from(seconds)
        .map_err(|_| config_invalid(format!("`{field}` overflows seconds")))?;
    if seconds == 0 && !allow_zero {
        return Err(config_invalid(format!("`{field}` must be positive")));
    }
    let millis = seconds
        .checked_mul(1_000)
        .ok_or_else(|| config_invalid(format!("`{field}` overflows checked milliseconds")))?;
    Ok(DurationMs::from_millis(millis))
}

fn parse_turn_mode(raw: &str, code: &'static str, context: &str) -> Result<TurnMode, ConfigError> {
    match raw {
        "off" => Ok(TurnMode::Off),
        "matrix" => Ok(TurnMode::Matrix),
        other => Err(ConfigError::new(
            code,
            format!("{context} must be `off` or `matrix`, got {other:?}"),
        )),
    }
}

fn parse_log_level(raw: &str, code: &'static str, context: &str) -> Result<LogLevel, ConfigError> {
    match raw {
        "error" => Ok(LogLevel::Error),
        "warn" => Ok(LogLevel::Warn),
        "info" => Ok(LogLevel::Info),
        "debug" => Ok(LogLevel::Debug),
        "trace" => Ok(LogLevel::Trace),
        other => Err(ConfigError::new(
            code,
            format!("{context} must be error, warn, info, debug or trace, got {other:?}"),
        )),
    }
}

fn parse_env_settings(env: &BTreeMap<String, String>) -> Result<EnvSettings, ConfigError> {
    let stun = match env.get(ENV_STUN) {
        Some(raw) => Some(parse_env_stun(raw)?),
        None => None,
    };
    let turn = match env.get(ENV_TURN) {
        Some(raw) => Some(parse_turn_mode(raw, ENV_INVALID, ENV_TURN)?),
        None => None,
    };
    let heartbeat = env_duration(env, ENV_HEARTBEAT, false)?;
    let timeout = env_duration(env, ENV_TIMEOUT, false)?;
    let handshake_timeout = env_duration(env, ENV_HANDSHAKE_TIMEOUT, false)?;
    let wait = env_duration(env, ENV_WAIT, true)?;
    let discovery_timeout = env_duration(env, ENV_DISCOVERY_TIMEOUT, false)?;
    let log_level = match env.get(ENV_LOG_LEVEL) {
        Some(raw) => Some(parse_log_level(raw, ENV_INVALID, ENV_LOG_LEVEL)?),
        None => None,
    };
    let no_color = match env.get(ENV_NO_COLOR) {
        Some(raw) => Some(parse_env_bool(raw).ok_or_else(|| {
            ConfigError::new(
                ENV_INVALID,
                format!("{ENV_NO_COLOR} must be one of true/false, 1/0, yes/no or on/off"),
            )
        })?),
        None => None,
    };
    let no_auto_start = match env.get(ENV_NO_AUTO_START) {
        Some(raw) => Some(parse_env_bool(raw).ok_or_else(|| {
            ConfigError::new(
                ENV_INVALID,
                format!("{ENV_NO_AUTO_START} must be one of true/false, 1/0, yes/no or on/off"),
            )
        })?),
        None => None,
    };
    let device_name = match env.get(ENV_DEVICE_NAME) {
        Some(raw) => Some(
            DeviceDisplayName::parse(raw)
                .map_err(|_| {
                    ConfigError::new(
                        ENV_INVALID,
                        format!(
                            "{ENV_DEVICE_NAME} must be 1-100 characters with no leading/trailing whitespace or control characters"
                        ),
                    )
                })?
                .as_str()
                .to_owned(),
        ),
        None => None,
    };
    Ok(EnvSettings {
        stun,
        turn,
        heartbeat,
        timeout,
        handshake_timeout,
        wait,
        discovery_timeout,
        log_level,
        no_color,
        device_name,
        no_auto_start,
    })
}

fn parse_env_stun(raw: &str) -> Result<Vec<StunEndpoint>, ConfigError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut endpoints = Vec::new();
    for (index, part) in raw.split(',').enumerate() {
        if part.is_empty() {
            return Err(ConfigError::new(
                ENV_INVALID,
                format!(
                    "{ENV_STUN} contains an empty entry at position {}",
                    index + 1
                ),
            ));
        }
        let endpoint = parse_stun_uri(part).map_err(|error| {
            ConfigError::new(ENV_INVALID, format!("{ENV_STUN}: {}", error.message()))
        })?;
        endpoints.push(endpoint);
    }
    Ok(endpoints)
}

fn env_duration(
    env: &BTreeMap<String, String>,
    key: &'static str,
    allow_zero: bool,
) -> Result<Option<DurationMs>, ConfigError> {
    match env.get(key) {
        Some(raw) => parse_duration(raw, key, allow_zero)
            .map(Some)
            .map_err(|error| ConfigError::new(ENV_INVALID, format!("{key}: {}", error.message()))),
        None => Ok(None),
    }
}

/// Honor `MXCAT_NO_COLOR` for early argument/config errors before full
/// resolution. Malformed values are ignored here; normal resolution reports
/// them as `ENV_INVALID`.
#[must_use]
pub fn early_no_color(explicit: bool) -> bool {
    explicit
        || std::env::var(ENV_NO_COLOR)
            .ok()
            .and_then(|raw| parse_env_bool(&raw))
            .unwrap_or(false)
}

fn parse_env_bool(raw: &str) -> Option<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn validate_no_secret_env(env: &BTreeMap<String, String>) -> Result<(), ConfigError> {
    for key in env.keys() {
        if is_secret_env_key(key) {
            return Err(forbidden_env_error(key));
        }
    }
    Ok(())
}

fn read_process_env() -> Result<BTreeMap<String, String>, ConfigError> {
    let mut map = BTreeMap::new();
    for (key_os, value_os) in std::env::vars_os() {
        let Some(key) = key_os.to_str() else {
            continue;
        };
        if is_secret_env_key(key) {
            return Err(forbidden_env_error(key));
        }
        if is_relevant_env_key(key) {
            let value = value_os
                .into_string()
                .map_err(|_| ConfigError::new(ENV_INVALID, format!("{key} must be valid UTF-8")))?;
            map.insert(key.to_string(), value);
        }
    }
    Ok(map)
}

fn is_relevant_env_key(key: &str) -> bool {
    matches!(
        key,
        ENV_CONFIG
            | ENV_PROFILE
            | ENV_STUN
            | ENV_TURN
            | ENV_HEARTBEAT
            | ENV_TIMEOUT
            | ENV_HANDSHAKE_TIMEOUT
            | ENV_WAIT
            | ENV_DISCOVERY_TIMEOUT
            | ENV_LOG_LEVEL
            | ENV_NO_COLOR
            | ENV_DEVICE_NAME
            | ENV_NO_AUTO_START
            | "XDG_CONFIG_HOME"
            | "HOME"
    )
}

fn is_secret_env_key(key: &str) -> bool {
    let Some(rest) = key.strip_prefix("MXCAT_") else {
        return false;
    };
    rest.split('_').any(|segment| {
        matches!(
            segment,
            "TOKEN"
                | "TOKENS"
                | "SECRET"
                | "SECRETS"
                | "PASSWORD"
                | "PASSWORDS"
                | "PASSPHRASE"
                | "OTP"
                | "TOTP"
                | "PIN"
                | "PINS"
                | "GRANT"
                | "GRANTS"
                | "KEY"
                | "KEYS"
                | "CREDENTIAL"
                | "CREDENTIALS"
                | "AUTH"
                | "AUTHENTICATION"
                | "AUTHORIZATION"
        )
    })
}

fn forbidden_env_error(key: &str) -> ConfigError {
    ConfigError::new(
        ENV_FORBIDDEN,
        format!(
            "{key} is not accepted; mxcat never reads identity grants, OTPs, secrets, device pins or tokens from the environment"
        ),
    )
}

fn config_invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::new(CONFIG_INVALID, message)
}
