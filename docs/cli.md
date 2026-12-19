<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Command-line reference

This page documents the actual `mxcat` command model implemented in `mxcat-cli` at merged main `f67a2e684709717479cf33dc5ca4ba8d2c806270` (tree `7694c14986d4fd2fd3ffceba3810df6871321693`, same tree as PR #2 head `9b3dbcabbf975511eba217bb508c1ad50882b60b`): help, completions, man-page generation functions, command and option reference, ordering rules, configuration precedence, exit statuses, JSON schema 1 events, daemon/IPC behavior, login, device display naming, strict isolation, pre-gathering network disclosure, OAuth refresh reporting, doctor, unlock flows, default-off local-signaling (`--signaling direct|mdns`), optional default-off `totp-v1` (`2fa`, `lock`, `unlock`, `--2fa`/`--2fa-stdin`), and configuration examples. Current-tree release binaries at PR #2 head `9b3dbca` are default SHA-256 `e627e85fad9c48938234291ab6b088c0011a2649ad7de9460f9764c87e078ea4` (98,686,296 bytes) and all-features SHA-256 `f046fc4e71b14add58f0572618235a7fa5c36fa2d1ab3d6c937a362f7d01c546` (106,573,104 bytes); surface checks verified `--version`, `login --help` with `--device-name <NAME>`, `2fa --help`, and `listen`/`connect` local-signaling flags. The earlier I24 binary captured at pre-PR #1/#2 main `e3a5025` (SHA-256 `2c0206e6...`) predates `--device-name`, local-signaling, and `totp-v1`, so its historical offline captures are retained below as historical evidence. I31 CLI tests passed 72 default / 86 `totp-v1` / 76 `local-signaling` / 90 all-features. Live onboarding/request-access and relay/SSH/STUN-NAT behavior is separately documented in [Testing and verification](testing.md).

## Generated help, man pages, and completions

The single clap command model in `crates/mxcat-cli/src/args.rs` generates help, shell completions, and the man page. `help` and `version` are handled by clap before configuration, environment, or daemon activity and work offline. Subcommand help works offline the same way.

```text
mxcat --help
mxcat listen --help
mxcat connect --help
mxcat --version
```

Top-level `--help` output for the current command model (including the feature-gated `2fa`, `lock`, and `unlock` commands; historical I24 binary captures and PR #2 validation cover subcommand help, completions, man-page generation, and sample outputs):

```text
Reach a named TCP service on another computer through MXCAT

Usage: mxcat [OPTIONS] <COMMAND>

Commands:
  login           Sign in to Matrix using device authorization or SSO
  devices         List this account's Matrix devices and mxcat approvals
  trust           Trust and pin a verified peer device
  revoke          Revoke local approval for a device
  verify          Verify this device with an existing verified Matrix device
  discover        Ask trusted peers for available services
  listen          Offer a persistent named service to trusted clients
  connect         Open a local TCP socket backed by a remote service session
  status          Show local jobs and session statistics
  stop            Stop one unique local job in this profile
  daemon          Run the per-user engine in the foreground
  logout          Cancel profile jobs and erase local Matrix credentials
  2fa             Manage local TOTP two-factor authentication profiles and bindings
  lock            Cancel profile jobs and drop unlocked Matrix and TOTP vault keys
  unlock          Unlock a passphrase-backed profile and TOTP vault
  doctor          Run offline configuration, store and permission checks
  completions     Generate shell completions to stdout
  approver        Manage delegated enrollment approvers
  request-access  Request delegated enrollment from an approver
  approvals       List outstanding enrollment requests
  approve         Approve a pending enrollment request
  deny            Decline a pending enrollment request

Options:
  -v, --verbose...         Increase verbosity: -v info, -vv debug, -vvv trace
  -q, --quiet              Suppress informational chatter
      --log-level <LEVEL>  Explicit log level: error, warn, info, debug or trace [possible values: error, warn, info, debug, trace]
      --log-file <PATH>    Append redacted diagnostics to a private file
  -c, --config <PATH>      Select a TOML configuration file
      --profile <NAME>     Select a Matrix installation profile (default: default)
      --json               Emit versioned newline-delimited JSON on stdout
      --no-color           Disable ANSI formatting
  -h, --help               Print help
  -V, --version            Print version
```

Shell completions are generated to stdout without login or daemon startup. Normal configuration/environment resolution and logging setup still run first, so an explicitly missing or malformed config file or malformed `MXCAT_` setting can still fail before completions are written.

```bash
# Print to stdout and inspect.
mxcat completions --shell bash
mxcat completions --shell zsh
mxcat completions --shell fish

# Typical user-local install examples.
mxcat completions --shell bash > ~/.local/share/bash-completion/completions/mxcat
source <(mxcat completions --shell bash)
mxcat completions --shell zsh > "${fpath[1]}/_mxcat"
mxcat completions --shell fish > ~/.config/fish/completions/mxcat.fish
```

There is no `mxcat man` subcommand. The man page is generated from the same clap model through the library functions `mxcat_cli::output::man_page()` and `mxcat_cli::output::write_man_page()`, which are exercised by the CLI tests. The `mxcat-cli` example `crates/mxcat-cli/examples/mxcat-man.rs` calls `mxcat_cli::output::man_page()`, and `scripts/package-release.sh` uses it to generate `mxcat.1` and install it at `share/man/man1/mxcat.1` in the binary package; do not expect a binary flag for man generation.

## Command reference

Global options apply before or after the subcommand:

| Option | Behavior |
|---|---|
| `-v, --verbose` | Count: once info, twice debug, three times trace. More than three is invalid (`INVALID_ARGUMENT`, exit 2). Conflicts with `-q/--quiet` and `--log-level`. |
| `-q, --quiet` | Suppress informational chatter; keeps required prompts, errors, and requested results. Conflicts with verbose and `--log-level`. |
| `--log-level LEVEL` | `error`, `warn`, `info`, `debug`, or `trace`. Conflicts with verbose and quiet. |
| `--log-file PATH` | Append redacted diagnostics to a private user-owned file; symlinks and unsafe permissions are refused. |
| `-c, --config PATH` | Select a TOML config file. An explicitly selected missing file is `CONFIG_NOT_FOUND` (exit 2). |
| `--profile NAME` | Select a Matrix installation profile, default `default`; same name grammar as service names. |
| `--json` | Emit schema-1 newline-delimited JSON on stdout; errors go to stderr as JSON error events; prompts stay on the terminal. |
| `--no-color` | Disable ANSI formatting; also disabled for JSON and redirected/non-terminal output. |
| `-h, --help`, `-V, --version` | Offline help/version; exit 0. |

Command-specific arguments and options:

| Command | Arguments and options |
|---|---|
| `login` | Required `-u/--user MATRIX_ID` (full `@local:server` Matrix ID). Optional `--homeserver HTTPS_URL` (HTTPS only, no credentials/query/fragment, host equal to the server-name host or a subdomain; skips well-known). Optional `--strict-isolation` requests strict server-enforced isolation; mxcat refuses the broad-scope token before store unlock or authorization with `STRICT_ISOLATION_REFUSED` (exit 10) and explains the dedicated-account option. Optional `--device-name NAME` sets the Matrix device display name exactly after validation (1-100 characters, no leading/trailing whitespace or control characters); when omitted, the default is `mxcat on <hostname>` using the sanitized current OS hostname (for example `mxcat on my-laptop`), falling back to `mxcat` when no safe hostname is available. Precedence is CLI, then `MXCAT_DEVICE_NAME`, then `[login] device_name`, then the default. Queries `auth_metadata`: prefers device-code, falls back to browser PKCE with a loopback callback, rejects legacy SSO/unavailable methods with `LOGIN_UNSUPPORTED`. Emits the broad OAuth scope warning before the passphrase prompt and authorization. |
| `devices` | No command options. Lists own device IDs, labels, verification, mxcat approval state, and short fingerprints. Labels are display names only; select devices by device ID. The current profile's own device can show `verified=true` from the own-device self-view even before account cross-signing; other profiles and Element require Matrix verification. |
| `trust` | Required `-d/--device ID`. Emits the broad OAuth scope warning before pinning, requires a known Matrix-verified device, and pins its key after the local user selects the device ID. Labels and the own-profile `verified=true` self-view are not substitutes for Matrix verification; verify and compare the fingerprint first. |
| `revoke` | Required `-d/--device ID`. Revokes local approval, persists approvals, and closes active sessions for that peer. |
| `verify` | Required `-d/--device ID`. Starts one outgoing Matrix SAS verification request toward an existing verified or owner-cross-signed same-account device that can accept it, such as the current Element session. Rejects the current mxcat device, unknown devices, and unverified non-owner-cross-signed targets (`VERIFICATION_DENIED`). Does not accept Element-initiated verification requests and has no incoming verification accept flow; an existing verified mxcat device cannot verify a new mxcat device directly, so `newdev verify --device <existing mxcat ID>` stalls until cancel or the 120-second timeout. Starting parallel SAS requests cancels each other. Displays SAS emoji/decimal symbols only on the controlling terminal, prompts `Matches the other device? [y/N]` with echo disabled, sends explicit confirm or mismatch, waits for completion and refreshes device state. Never auto-confirms; JSON mode omits SAS symbols and requires a terminal for confirmation. Ctrl+C cancels (exit 130). |
| `discover` | Optional positional `NAME` or `-n/--name NAME`, never both; neither lists all available services. Optional `--discovery-timeout DURATION` (default `3s`). |
| `listen` | Exactly one of positional `NAME` or `-n/--name NAME`. Required target selector: `-T/--target HOST:PORT` or `-p/--port PORT` (expands to `127.0.0.1:PORT`); the two conflict. Mode: `-m/--multi` or `--exclusive` (default exclusive; mutually exclusive). `--max-clients N` (only with multi; 1..16; default 4). Timers: `--heartbeat DURATION` (default `20s`), `-t/--timeout DURATION` (default `120s`, at least 3x heartbeat), `--handshake-timeout DURATION` (default `30s`). Network policy: repeatable `-s/--stun URI` (replaces default list), `--no-stun` (conflicts with `--stun`), `--turn off|matrix` (default `off`), `--relay-only` (conflicts with `--stun`, requires effective `turn = matrix`), `-4/--ipv4` or `-6/--ipv6` (mutually exclusive). |
| `connect` | Exactly one of positional `NAME` or `-n/--name NAME`. Local socket: `-p/--port PORT` (loopback port), `-b/--bind IP:PORT` (conflicts with `--interface` and `--port`), or `-i/--interface IFNAME` (with optional `-p PORT`). `--allow-from CIDR` is repeatable and required for non-loopback binds; rejected for loopback. Optional `-d/--device ID`; if omitted, ambiguity fails. `-w/--wait DURATION` (default `150s`, zero allowed) or `--no-wait` (= `0s`, conflicts with `--wait`). `--discovery-timeout DURATION`. Network policy options are the same as `listen`: `--stun`, `--no-stun`, `--turn`, `--relay-only`, `-4`, `-6`. |
| `status` | No command options. Prints job table or JSON status event. |
| `stop` | Exactly one of `-n/--name NAME` or `--job JOB`; never both. Ambiguous name selection lists job IDs and exits 5. |
| `daemon` | No command options. Runs the per-profile engine in the foreground. |
| `logout` | No command options. Cancels profile jobs, attempts server logout only for the exact cleared backend session generation, erases local credentials once in the engine under the credential operation lock only for the observed generation, and reports incomplete remote invalidation; a concurrent fresh login keeps its new credentials and live session. |
| `2fa` | TOTP management subcommands `init`, `list`, `verify`, `rotate`, `remove`, `bind`, `unbind`; requires the `totp-v1` Cargo feature and a controlling terminal for QR, code, confirmation and passphrase input. |
| `lock` | Requires the `totp-v1` Cargo feature. Cancels profile jobs and drops unlocked Matrix/TOTP vault keys without deleting credentials or bindings. |
| `unlock` | Requires the `totp-v1` Cargo feature. Prompts for the profile/vault passphrase on `/dev/tty` with echo disabled and unlocks the store and TOTP vault. |
| `doctor` | Optional `--network`. Offline checks by default: profile, state directory, credentials/locked store, automatic OAuth refresh status (`auth_refresh`), approvals, authorization policy, explicit config path, effective account, privacy mode, isolation mode, token mode, and skipped network line. `--network` attempts an authenticated Matrix homeserver probe (`whoami`) through a live session; it does not probe STUN/TURN. |
| `completions` | Required `--shell bash|zsh|fish`. Writes the completion script to stdout. |
| `approver add` | Required `-d/--device ID`. Requires an already locally trusted, Matrix-verified device that is a directly approved local root; run `mxcat trust --device ADMIN_ID` on the listener first. Unverified or untrusted admin devices fail with `TRUST_REQUIRED`. |
| `approver list` | No subcommand options. Lists configured approver device IDs. |
| `approver remove` | Required `-d/--device ID`. Removes the approver, invalidates its pending requests, and revokes grants derived from it by default. |
| `request-access` | Required `-d/--device ID` naming the listener. Requires login to the same Matrix account, an attached live Matrix session, a Matrix-verified requester device, a target listener already trusted locally (`mxcat trust --device LISTENER_ID` on the requester), and a local device key; sends a validated enrollment request over encrypted to-device enrollment events. The printed request ID is the canonical enrollment message ID used by the listener, approver, audit log, and confirmation, and matches the approver-visible pending request ID (`approvals`/`approve`); malformed or replayed request IDs are rejected. The listener does not need to pre-approve the requester. Configured approvers are routed; with no approver configured the listener self-approves locally. Requests expire after 120 seconds. Live request-access/approver delivery succeeded on matrix.org (~8.3 s; fourth device ~20.8 s); the earlier printed-ID mismatch was fixed by SEC-FIX. |
| `approvals` | Lists bounded pending enrollment requests with the effective account, device label, device ID, short fingerprint, expiry and confirmation phrase. |
| `approve` | Required `--request REQUEST_ID`. Rechecks fresh requester listing, Matrix verification, and key fingerprint before persisting a non-delegable grant, sends confirmation, and appends an audit record. Requests are single-use, expire after 120 seconds, allow one pending request per requester, cap pending requests at 16, and allow 5 requests per 60 seconds per requester. |
| `deny` | Required `--request REQUEST_ID`. Removes a pending request, attempts a denial message, and appends an audit record. |

The `approvals` output displays each pending prompt's effective Matrix account, device label, device ID, short key fingerprint, remaining expiry and confirmation phrase; the same fields are carried in the `ApprovalRequestInfo` IPC result and are not written to logs.

The `ApprovalPending` IPC event carries `request`, `account`, `device_label`, `device`, `fingerprint`, and `expires_in_ms`; its wire schema and CLI rendering are tested. The runtime engine does not currently emit `ApprovalPending` events (pending requests are exposed through `mxcat approvals` and `ApprovalRequestInfo`), so spawned approval-event delivery remains unexercised. Delegated enrollment is wired over single-recipient encrypted enrollment events with authenticated sender user/key/verification, recipient, deduplication, and schema checks; the engine enforces the verified same-account enrollment-request exception, named approver authority, challenge/expiry/single-use checks, and approve/deny decisions. Loopback tests cover the remote approver flow, and live matrix.org request-access/approver delivery succeeded (requested, approved, confirmed, persisted; requester verified and trusting the listener; listener need not pre-approve); the production backend fails closed without an attached live session. Live deny and SDK recipient-failure behavior remain pending; the earlier CLI printed request-ID mismatch is fixed by SEC-FIX. Enrollment, approval, denial, approver add/remove, revocation, expiry, and cancellation decisions append to private `audit.json` (max 512 records, timestamps/decisions/identifiers only; no secrets).

The retired two-positional syntax such as `mxcat listen foo 4096` or `mxcat connect foo 8080` is rejected by a hidden legacy positional with an actionable error and exit status 2. No compatibility alias is provided.

## Local signaling (`local-signaling` feature)

`listen`, `connect` and `discover` accept `--signaling matrix|direct|mdns` (default `matrix`; `memory` is test-only and rejected by the CLI). The `mxcat-cli` `local-signaling` Cargo feature is off by default and enables `mxcat-runtime/local-signaling`. A build without it still parses local flags and validates combinations, then rejects local commands before daemon socket or state creation with `LOCAL_SIGNALING_UNSUPPORTED` (exit 10); default Matrix behavior and help remain unchanged. Matrix never falls back to a local mode, and local modes never switch to Matrix.

Local options are public only on `listen`, `connect` and `discover`: `--signal-bind IP:PORT` (required direct listener, explicit nonzero port), `--peer IP:PORT` (required direct connect/discover), `--signal-interface IFNAME` (required mDNS), `--signal-port PORT` (mDNS listener only, default `0` for an ephemeral mDNS port), `--ice-interface IFNAME` (local ICE interface; direct full-session connect requires it and runtime rejects a missing interface with `ICE_INTERFACE_REQUIRED`), `--identity-dir DIR` (required local identity directory), and `--startup-timeout DURATION` (local connect/discover only, default `15s`, bounds `100ms` to `3600s`; it bounds the full discovery/endpoint-appearance window independent of the five-second authenticated signaling handshake). Passing any of these with Matrix mode is an error. Signal bind and peer addresses must be numeric loopback or private unicast endpoints; wildcards, multicast, broadcast, public addresses, DNS names and zero-port peers are rejected before sockets. The public CLI rejects `--signal-bind IP:0` with `INVALID_SPEC` (exit 2): the ephemeral-port and loopback test harness is daemon-internal and not exposed over IPC or CLI, and no public `--test-harness` or `--test-loopback` option exists.

In `mdns` mode, candidate filtering and default local/remote ICE subnets use the configured lab subnet when present, otherwise the selected interface network and prefix derived from its IPv4 netmask. Passing `--startup-timeout` with a connector that starts first allows a listener to appear anywhere in the full window; discovery does not stop at half the timeout.

Local modes force host-only ICE (`--no-stun --turn off` semantics), ignore inherited TOML/environment Matrix STUN/TURN defaults and reject explicit `--stun`, `--turn matrix`, `--relay-only` and `--device` with `LOCAL_POLICY_UNSUPPORTED` (exit 10). Local requests map to `local_discover`, `local_listen` and `local_connect` IPC, declare the mandatory `signaling.local.v1` (and `forwarding.v1` for jobs) capabilities, ping the daemon and reconnect once if needed to verify `signaling.local.v1` before any local operation, skip Matrix login, store unlock, passphrase prompts and network-disclosure consent, and keep `--profile` config/state/runtime isolation. A daemon that lacks the capability closes the connection after `UNSUPPORTED_FEATURE`; the CLI rejects before sending a local request. A feature-off CLI rejects local commands before configuration resolution, daemon socket creation, store access, or Matrix credentials. No test harness or loopback flag is exposed on the public CLI; loopback end-to-end coverage uses runtime tests with the hidden daemon test harness, while same-host private-IP CLI end-to-end runs use explicit nonzero ports.

## Optional TOTP two-factor authentication (`totp-v1` feature)

The TOTP CLI surface is compiled from the same clap command model, with the `mxcat-cli` `totp-v1` Cargo feature off by default and enabling `mxcat-runtime/totp-v1`. A build without the feature still parses the model and rejects every `2fa` subcommand, `--2fa`, `--2fa-stdin`, `lock` and `unlock` with `AUTH_UNSUPPORTED` (exit 10) before configuration resolution, daemon socket creation, store access or Matrix credentials. A feature-on CLI also requires the daemon to advertise the `authz.totp-v1` capability before sending TOTP management or protected job requests; a daemon without it returns `AUTH_UNSUPPORTED` without a TOTP request. Default Matrix `device-v1` behavior and local signaling without TOTP are unchanged.

Command and flag reference:

| Command or option | Behavior |
|---|---|
| `2fa init -n NAME [--issuer LABEL] [--account LABEL]` | Create a fresh random TOTP profile, fetch the private nonce-scoped terminal QR, display it only on the controlling terminal, prompt for one current code with echo disabled, and activate the profile. Refuses overwrite. |
| `2fa list` | Show vault state, backend, profile names/generations/states and binding names/states. Never prints seeds, URIs, QR text, codes, passphrases or nonces. When the daemon reports `clock_jump_warning`, the CLI emits a local non-secret `warning` result event after the list. |
| `2fa verify -n NAME` | Prompt for one current code on the controlling terminal and verify it under the local replay and rate controls; a successful step is consumed. |
| `2fa rotate -n NAME [--issuer LABEL] [--account LABEL] [--recovery]` | Query `totp_list` for the vault backend, then prompt for the current authenticator code on the controlling terminal with echo disabled, stage a new TOTP seed, display its QR only on the trusted terminal, confirm one code, switch generations atomically and report invalidated services. Normal rotation may use the unlocked OS-keyring vault (current code required); `--recovery` is explicit local loss-of-authenticator recovery: it omits the current code, sets `confirm_recovery`, displays the daemon's non-secret recovery warning on the trusted terminal (the server audits `totp:recovery_begin`), and requires a passphrase-backed vault reauthentication (the keyring admin path fails closed with `AUTH_UNSUPPORTED`); the old working secret stays active on failure. |
| `2fa remove -n NAME` | Require local confirmation and one current code on the controlling terminal; refuse when the profile is bound. |
| `2fa bind --name SERVICE --factor NAME` | Require passphrase reauthentication (the keyring admin path fails closed with `AUTH_UNSUPPORTED`), refuse an active service, and transactionally bind or replace a stopped service's TOTP factor and policy with rollback on persistence failure. |
| `2fa unbind --name SERVICE` | Require local confirmation and passphrase reauthentication (the keyring admin path fails closed with `AUTH_UNSUPPORTED` because a bare keyring read is not user presence), refuse an active service, then transactionally remove the binding and policy with rollback on persistence failure. |
| `listen ... --2fa` | Require TOTP with the profile named after the service. Bare `--2fa` resolves to the positional or `--name` service. Persist the binding before advertising. |
| `listen ... --2fa=NAME` | Require the existing factor `NAME`; refuses silent replacement of a different existing binding. |
| `connect ... --2fa` | Mark an explicit TOTP-capable connector (interactive terminal prompt on challenge). `--2fa=NAME` accepts the same equals-only factor grammar for symmetry; the authenticated listener policy remains authoritative. |
| `connect ... --2fa-stdin` | Read exactly one six-digit line from stdin only after a verified TOTP challenge. Fails without consuming input when the listener requires no code. Conflicts with `--2fa`. |
| `lock` | Cancel profile jobs and drop unlocked Matrix and TOTP keys. |
| `unlock` | Prompt for the profile/vault passphrase on `/dev/tty` with echo disabled, then unlock the store and TOTP vault. |

Selectors and grammar:

- Management commands use `-n/--name` for the TOTP factor name (or service name for `bind`/`unbind`); `--factor NAME` selects the factor for `bind`. `--profile` remains the global Matrix installation selector and is independent of the factor name. Factor names and service names use the same case-sensitive `^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$` grammar. Issuer labels are 1..128 bytes and account labels 1..256 bytes without `:` or control characters.
- `--2fa` is clap `num_args(0..=1)` with `require_equals(true)`: an explicit factor must be written `--2fa=NAME`; a separated token is never consumed as the factor value. Bare `--2fa` always means the service's own name. Empty explicit values, repeated flags, conflicting flags and any `--no-2fa` spelling are rejected. An explicit factor always needs `=`.
- Sticky local policy is enforced by the daemon. Creating a profile alone does not bind it; an unbound service retains `device-v1`. Once bound, omitting `--2fa` still requires the factor. An unreadable or missing policy, locked vault with an initialized binding marker, missing bound secret, policy/binding or marker/anchor mismatch or incompatible daemon prevents advertisement; `device-v1` authorization rejects stored TOTP policy. Bind/unbind refuse an active service and roll back vault/policy changes on save failure.
- Local signaling modes (`direct`, `mdns`) reject required TOTP with `AUTH_UNSUPPORTED` (exit 10) instead of weakening it to `local-mtls-v1`; `--2fa`/`--2fa-stdin` with `--signaling direct|mdns` fail before daemon IPC. Local signaling without TOTP keeps its existing `local-mtls-v1` behavior.

Trusted-terminal and private-input contract:

- Enrollment QR text comes only from a private non-JSON `totp_enrollment_qr` IPC frame (the CLI enforces the trusted-terminal check; the daemon binds delivery to the connection, request ID, enrollment ID and nonce but cannot attest that a same-UID process has a controlling TTY) requested with `IpcClient::call_with_private` and bound to the same local IPC connection, request ID, enrollment ID and nonce. The generic response is only `totp_enrollment_qr { enrollment_id }`; the CLI requires the private frame, verifies its `kind()`, `enrollment_id()` and request-ID binding, rejects missing or unexpected frames fail-closed, and renders `PrivateFrame::payload().expose()` only on `/dev/tty` with a warning that scrollback, multiplexers, terminal recording and authenticator cloud synchronization may retain the secret. Redirected enrollment without a controlling terminal fails with `AUTH_INPUT_REQUIRED` (exit 10). Seed, QR, `otpauth` URI, six-digit code, passphrase and nonce are never printed to stdout/stderr, included in JSON/status/errors, written to logs or files, passed as arguments or environment variables, or echoed by prompts. `TotpEnrollmentStarted.warning` is displayed on the trusted terminal; `TotpList.clock_jump_warning` is a local non-secret warning event.
- Enrollment, verification, rotation, removal, binding, unbinding, unlock and interactive connection prompts read from the controlling terminal with echo disabled and restore terminal state through an RAII termios guard on normal and error exits. A signal-aware wrapper installs INT/TERM/HUP handling before echo is disabled, cancels the prompt and waits for the guard to restore flags; PTY tests cover each signal. No controlling terminal fails with `AUTH_INPUT_REQUIRED` and instructions for explicit stdin use.
- `connect --2fa-stdin` never reads stdin before a verified `totp_challenge` event. It reads one bounded line only: exactly six ASCII digits followed by LF, CRLF or EOF; leading zeros are preserved. Spaces, signs, Unicode digits, internal or trailing characters, overlong input and premature EOF are rejected with `INVALID_REQUEST` and no retry. Echo is disabled and restored if stdin is a terminal. A malformed or failed stdin read ends the attempt without sending `totp_respond`. If the listener requires no TOTP, the job ends without consuming stdin.
- A `totp_challenge` event only triggers the trusted input path; the CLI sends `totp_respond` with the event's job ID and single-use nonce plus the six-digit code only after input succeeds. Events, status, logs and JSON never carry the code or nonce. Only the attached job owner may answer; an unexpected job/method or a challenge for a non-connect job fails closed.

Feature-on IPC mapping:

| CLI operation | IPC request/response |
|---|---|
| `2fa list` | `totp_list` -> `totp_list` vault state, backend, profiles, bindings and optional `clock_jump_warning` (non-secret) |
| `2fa init` | `totp_init` -> `totp_enrollment_started`; private `totp_enrollment_qr` via `call_with_private` + JSON `totp_enrollment_qr` acknowledgement; `totp_init_confirm` -> `totp_profile` |
| `2fa verify` | `totp_verify` -> `totp_verified` |
| `2fa rotate` | `totp_list` backend query; `totp_rotate_begin` with `current_code` (normal, optional `reauth` passphrase for passphrase vault or omitted for keyring) or `recovery=true` + `confirm_recovery=true` with required passphrase-backed `reauth` -> `totp_enrollment_started` with optional recovery `warning`; secrets use the private client frame; private QR as above; `totp_rotate_confirm` -> `totp_rotated` |
| `2fa remove` | `totp_remove` -> `totp_removed` |
| `2fa bind` / `2fa unbind` | `totp_list` backend query; passphrase-backed `reauth` required via private client frame (keyring admin fails closed with `AUTH_UNSUPPORTED`); active service refused; transactional vault/policy update with rollback -> `totp_bound` / `totp_unbound` |
| `listen --2fa[=NAME]` | `listen_totp` with optional resolved factor -> `job_accepted` |
| `connect --2fa[=NAME]` / `--2fa-stdin` | `connect_totp` with `stdin` flag -> `job_accepted` |
| challenge response | `totp_respond` with job, single-use nonce and `SecretText` code -> `totp_responded` |
| `lock` / `unlock` | `lock` -> `locked` / `unlock` -> `unlocked` |

TOTP failures use stable codes and exit statuses: `AUTH_UNSUPPORTED` (feature/capability/method denied, exit 10), `STORE_LOCKED` (exit 3), `AUTH_DENIED` (wrong code, replay/rate limit, declined confirmation or failed local reauthentication, exit 10), `AUTH_INPUT_REQUIRED` (missing controlling terminal, exit 10), `STORAGE_FAILURE` (vault/storage fail-closed, exit 9), `INVALID_REQUEST` (malformed input or invalid state transition, exit 2) and `NOT_FOUND` (unknown profile or binding, exit 2). JSON mode emits schema-1 `result` events with action `2fa`/`lock`/`unlocked`/`warning` carrying only non-secret metadata; QR and code material never appear in JSON, human output, status, debug formatting or error text. Completions and `man_page()` include the new `2fa`, `lock`, `unlock` commands and `--2fa`/`--2fa-stdin` flags. Management reauthentication queries `totp_list` for the vault backend: bind, unbind and recovery require a non-empty passphrase and fail closed on the keyring backend (`AUTH_UNSUPPORTED`); normal rotation may use the unlocked keyring vault with a current code. Secret-bearing requests use private client frames and never JSON. If the Matrix profile store itself is locked, unlock it with the profile passphrase via `mxcat unlock` before administration.

## Ordering, spelling, and validation rules

- Exactly one action subcommand is required. Global options may precede or follow the action; action-specific options follow the action and may appear in any order around the service name. All of the design's listener permutations normalize to the same job.
- Long options accept `--option value` and `--option=value`. Short options are documented in space-separated form (for example `-p 4096`, `-d DEVICE_ID`). Long-option abbreviation is disabled (`infer_long_args = false`).
- `--` terminates option parsing, so paths and values starting with `-` can follow it. `-c/--config` and `--log-file` keep OS-string paths where the platform supports non-UTF-8 paths.
- Singleton options are rejected if repeated, even with equal values. Only explicit list/count options repeat: `-v/--verbose` (count up to 3), `-s/--stun URI`, and `--allow-from CIDR`.
- Service names and profile names are case-sensitive and match `^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`. Device, request, and job selectors are 1..256 printable ASCII non-whitespace characters.
- Names use an argument group: positional name and `-n/--name` are mutually exclusive; `listen`/`connect` require exactly one; `discover` allows zero or one; `stop` requires exactly one of `-n/--name` and `--job`.
- Durations are unsigned integers with exactly one unit: `ms`, `s`, `m`, or `h`. Bare numbers, negative values, zero where not allowed, and overflow are rejected (`INVALID_DURATION`, exit 2). Only `--wait`/`wait_seconds`/`MXCAT_WAIT` allow zero.
- Ports are decimal 1..65535. `--timeout` must be at least three heartbeat intervals (`--timeout` 120s default with 20s heartbeat).
- Listener targets accept canonical dotted IPv4, bracketed IPv6, and DNS names including single-label container names, always with an explicit port. Reject abbreviated numeric hosts such as `127.0.01`, raw unbracketed IPv6, zone IDs, URLs, credentials, paths, CIDR targets, and wildcards. Literal target addresses must be loopback, RFC 1918 IPv4, or IPv6 unique-local.
- Explicit binds require a literal currently assigned local IP; DNS names are rejected for bind. `--interface` resolves to exactly one eligible IPv4 address in the daemon namespace; zero or several fail with `BIND_ADDRESS_REQUIRED` and suggest `--bind`.
- Non-loopback binds require at least one `--allow-from CIDR` matching the bind address family and lying within RFC 1918 or IPv6 unique-local ranges. Catch-all prefixes are rejected; `--allow-from` is rejected for loopback binds.
- Conflict rules enforced before side effects: `--target` vs `-p`; `--bind` vs `-p` and vs `--interface`; `--multi` vs `--exclusive`; `--max-clients` outside multi; `--stun` vs `--no-stun`; `--relay-only` with explicit `--stun` or without effective `--turn matrix`; `-4` vs `-6`; `--wait` vs `--no-wait`; log verbosity options with each other; `login --homeserver` must be HTTPS without credentials, query, or fragment and its host must equal the server-name host or a subdomain beneath it.
- `--stun` accepts URI syntax `stun:HOST:PORT` or `stuns:HOST:PORT` with an explicit port and no embedded credentials in the CLI/config parser. The current WebRTC network policy validates only `stun:` URIs and rejects other schemes before use; use `stun:`.

## Configuration and precedence

Settings are resolved per invocation in increasing priority:

1. built-in defaults;
2. selected TOML profile;
3. allow-listed `MXCAT_` environment overrides;
4. explicit command-line options.

Config path and profile are selected before reading configuration: `-c/--config` overrides `MXCAT_CONFIG`, otherwise `$XDG_CONFIG_HOME/mxcat/config.toml` (or `$HOME/.config/mxcat/config.toml`); `--profile` overrides `MXCAT_PROFILE`, otherwise `default`. An explicitly selected missing config file is an error; a missing default config file is ignored. Malformed TOML, unknown fields, invalid values, and a malformed effective timer combination are rejected with exit 2.

Top-level `[ice]`, `[session]`, `[discovery]`, `[log]`, `[privacy]`, and `[login]` define the built-in `default` profile. Named profiles live under `[profiles.<name>]` with the same nested tables. A named profile does not inherit top-level tables; include its desired fields explicitly. Defining both top-level tables and `[profiles.default]` is an error.

Environment overrides allowed by the resolver:

| Variable | Value |
|---|---|
| `MXCAT_CONFIG` | Config file path (must be non-empty). |
| `MXCAT_PROFILE` | Profile name. |
| `MXCAT_STUN` | Comma-separated replacement STUN list; empty disables STUN; malformed entries rejected. |
| `MXCAT_TURN` | `off` or `matrix`. |
| `MXCAT_HEARTBEAT` | Duration, positive. |
| `MXCAT_TIMEOUT` | Duration, positive. |
| `MXCAT_HANDSHAKE_TIMEOUT` | Duration, positive. |
| `MXCAT_WAIT` | Duration, zero allowed. |
| `MXCAT_DISCOVERY_TIMEOUT` | Duration, positive. |
| `MXCAT_LOG_LEVEL` | `error`, `warn`, `info`, `debug`, or `trace`. |
| `MXCAT_NO_COLOR` | Boolean: `true/false`, `1/0`, `yes/no`, or `on/off`. |
| `MXCAT_DEVICE_NAME` | Matrix device display name for `login`; 1-100 characters, no leading/trailing whitespace or control characters. |

Any `MXCAT_` variable whose underscore-separated name contains a secret-like segment such as `TOKEN`, `SECRET`, `PASSWORD`, `PASSPHRASE`, `OTP`, `TOTP`, `PIN`, `GRANT`, `KEY`, `CREDENTIAL`, `AUTH`, or `AUTHORIZATION` is rejected with `ENV_FORBIDDEN` (exit 2). Identity grants, device pins, OTPs, and tokens are never read from the environment. A malformed relevant value is `ENV_INVALID`.

For an exclusive option group, a higher-priority explicit choice replaces the entire lower-priority group rather than merging it. This applies to the STUN list and TURN mode; an explicit CLI choice also survives config/env resolution. Conflicting choices at the same level are rejected. `--relay-only` always requires an effective `matrix` TURN policy and empty standalone STUN after resolution. Settings resolve per invocation even when an existing daemon is reused; the daemon owns profile identity and secrets, and no full configuration or process environment is serialized over IPC.

Configuration example with the default profile, named profile, and all supported tables:

```toml
[ice]
# Complete replacement list; empty array disables standalone STUN.
stun = ["stun:stun.cloudflare.com:3478"]
# "off" (default) or "matrix".
turn = "off"

[session]
# Integer seconds. timeout_seconds must be at least 3 * heartbeat_seconds.
heartbeat_seconds = 20
timeout_seconds = 120
handshake_seconds = 30
wait_seconds = 150

[discovery]
timeout_seconds = 3

[log]
# error, warn, info, debug, or trace.
level = "warn"

[privacy]
# true refuses the general broad-scope login token with STRICT_ISOLATION_REFUSED.
strict_isolation = false

[login]
# Matrix device display name shown in Element and device lists after login.
# Built-in default is "mxcat on <hostname>" (for example
# "mxcat on my-laptop"); --device-name and MXCAT_DEVICE_NAME win.
# Set device_name to override the default exactly after validation.
# device_name = "mxcat on my-laptop"

[profiles.work]
# Named profiles are independent of the top-level tables.
[profiles.work.ice]
stun = ["stun:stun.example.org:3478"]
turn = "matrix"

[profiles.work.session]
heartbeat_seconds = 30
timeout_seconds = 180
handshake_seconds = 30
wait_seconds = 60

[profiles.work.discovery]
timeout_seconds = 5

[profiles.work.log]
level = "info"

[profiles.work.privacy]
strict_isolation = false

[profiles.work.login]
# device_name = "mxcat on work-laptop"
```

TOML fields ending in `_seconds` take integer seconds and must be positive except `wait_seconds`, which may be zero. `privacy.strict_isolation` is a boolean; when true, `mxcat login` refuses the general broad-scope Matrix token before store unlock or backend authorization with `STRICT_ISOLATION_REFUSED` (exit 10) and explains the dedicated-account option. `login.device_name` is a string of 1-100 characters with no leading/trailing whitespace or control characters; when omitted the built-in default is `mxcat on <hostname>` (for example `mxcat on my-laptop`), independent of the profile name and using the current OS hostname without adding an OS username, Matrix ID or IP address. The hostname is trimmed, stripped of a trailing dot, rejected if it is an IP literal or contains whitespace, control characters or `@`/`:`/path/bracket/quotes, and truncated if needed to fit the 100-character bound; if no safe hostname remains, the default falls back to `mxcat`. An explicit `--device-name`, `MXCAT_DEVICE_NAME` or `login.device_name` value is used exactly after validation, with precedence CLI > environment > config > default. The daemon also loads the selected profile's privacy setting at startup as authoritative login policy, so a raw or legacy Login IPC frame that omits the request field cannot bypass a configured `strict_isolation = true`; the explicit `login --strict-isolation` flag still refuses when the configured value is false. Restart a running daemon to load a changed config value. Unknown tables or fields are rejected. Secrets, device pins, and tokens do not belong in configuration files or environment variables. Existing devices are renamed in Element or the Matrix client device manager. See [examples/config.toml](../examples/config.toml).

## Exit statuses and stable error codes

| Exit | Meaning | Typical codes and recovery |
|---:|---|---|
| 0 | Clean stop, help/version, successful result | `OK`; completions/help/version. |
| 2 | Invalid input or configuration | `INVALID_ARGUMENT`, `INVALID_ENDPOINT`, `INVALID_DURATION`, `TARGET_ADDRESS_DENIED`, `SOURCE_POLICY_REQUIRED`, `NETWORK_DISCLOSURE_REQUIRED`, `NETWORK_DISCLOSURE_DECLINED`, `UNIMPLEMENTED_AUTH_FLAG`, `INVALID_SELECTOR`, `INVALID_SPEC`, `ICE_INTERFACE_REQUIRED`, `INVALID_REQUEST`, `NOT_FOUND`, `CONFIG_NOT_FOUND`, `CONFIG_INVALID`, `ENV_INVALID`, `ENV_FORBIDDEN`, `INVALID_SETTINGS`. Correct syntax, endpoint/network policy, TOTP input, disclosure confirmation, or config/env values. |
| 3 | Login or trust required | `LOGIN_REQUIRED`, `LOGIN_UNSUPPORTED`, `TRUST_REQUIRED`, `DEVICE_UNTRUSTED`, `VERIFICATION_REQUIRED`, `ENROLLMENT_REQUIRED`, `STORE_LOCKED`, `STORE_UNLOCK_FAILED`, `LOGIN_EXPIRED`. Run `mxcat login`, `mxcat unlock`, enter the correct store/vault passphrase, or verify and `mxcat trust` the peer. |
| 4 | No live matching response | `NO_LIVE_RESPONSE`, `NO_RESPONSE`, `PEER_UNREACHABLE`. Check peer online/trusted/reachable; a missing reply does not identify which condition applies. |
| 5 | Ambiguous selection | `AMBIGUOUS`, `AMBIGUOUS_SELECTION`, `AMBIGUOUS_SERVICE`, `AMBIGUOUS_JOB`. Run `mxcat discover NAME` or `mxcat status` and select a device ID or job ID. |
| 6 | Busy or queue deadline | `BUSY`, `BUSY_DEADLINE`, `QUEUE_DEADLINE`. Retry with `--wait`, enable `--multi`, or stop the existing job. |
| 7 | Negotiation or network failure | `NO_ICE_PATH`, `NEGOTIATION_FAILED`, `NETWORK_FAILURE`, `TARGET_RESOLUTION_FAILED`, `MATRIX_BACKEND_UNAVAILABLE`, `MATRIX_BACKEND_FAILURE`, `VERIFICATION_TIMEOUT`. Permit configured UDP/TURN, fix listener DNS, retry verification while the peer is online, or test on a LAN with `--no-stun --turn off`. |
| 8 | Local socket failure | `ADDRESS_IN_USE`, `BIND_ADDRESS_REQUIRED`, `BIND_NOT_LOCAL`, `LOCAL_SOCKET_FAILURE`. Choose another local port, explicit `--bind`, or correct local address/interface. |
| 9 | Daemon or storage failure | `DAEMON_FAILURE`, `STORAGE_FAILURE`, `IPC_FAILURE`, `RUNTIME_FAILURE`, unknown codes; also `doctor` check failures. Run `mxcat doctor`, fix private path ownership/permissions (0700/0600), or restart the daemon. A `credentials.revoked` marker with `credentials.enc` present requires retrying logout or removing the profile state directory (both files together plus the SDK store) while stopped before a fresh login; a stale marker without `credentials.enc` clears automatically at startup or login. |
| 10 | Session authorization denied or unsupported | `AUTH_DENIED`, `AUTH_INPUT_REQUIRED`, `AUTH_UNSUPPORTED`, `LOCAL_POLICY_UNSUPPORTED`, `LOCAL_SIGNALING_UNSUPPORTED`, `LOCAL_POLICY_VIOLATION`, `UNSUPPORTED_FEATURE`, `LOGIN_DENIED`, `LOGIN_ACCOUNT_MISMATCH`, `STRICT_ISOLATION_REFUSED`, `VERIFICATION_DENIED`, `VERIFICATION_UNSUPPORTED`, `VERIFICATION_MISMATCH`, `VERIFICATION_CANCELLED`, `VERIFICATION_INTERACTIVE_REQUIRED`. Verify/approve the device; `device-v1` remains the default and TOTP requires the `totp-v1` feature/capability (local signaling only supports `local-mtls-v1`), login denial stores no session, strict isolation refuses broad-scope tokens with dedicated-account guidance, local policy substitutions are rejected, SAS verification never auto-confirms, and TOTP prompts require a controlling terminal or protected `--2fa-stdin` pipe. |
| 130 | Interrupted foreground command | `INTERRUPTED`, `CANCELLED` (Ctrl+C/SIGTERM on foreground command, login, verification, or attach flow). Rerun when ready. |

Errors print a stable code, message, recovery action, and exit status. In JSON mode the error is an `error` event on stderr with the same `exit_status` field. Unknown error codes fall back to exit 9.

## JSON schema 1

`--json` produces one newline-terminated JSON object per event with `"schema":1` and an `"event"` discriminator. Prompts never go to stdout; errors go to stderr; color is disabled. Events never carry tokens, passphrases, device codes, SDP, or raw payload bytes.

| Event | Fields |
|---|---|
| `ready` | `schema` (1), `event` (`"ready"`), `job` (string), `name` (string), `local` (string, bound address or port hint), `peer` (string, selected device ID or `-`), `path` (string: `direct`, `relay`, `unknown`, or `-`). Emitted after local bind succeeds. For local jobs, optional local fields (`backend`, `principal_kind`, `signaling_endpoint`, `signaling_port`, `signal_interface`, `ice_interfaces`, `selected_pair_local_type`, `selected_pair_remote_type`, `selected_pair_local_interface`, `selected_pair_local_address`, `selected_pair_remote_address`, `effective_tcp_bind`, `sessions`, `accepted`, `denied`, `open_requests`, `target_dials`, `last_error_code`) are appended when set and omitted for Matrix. |
| `status` | `schema`, `event` (`"status"`), `jobs` (array). Each job object has `job`, `role` (`listener` or `connect`), `name`, `local_port` (number or null), `service_port` (number or null), `peer` (string or null), `path` (string or null), `state` (string), `age_seconds` (number), `streams` (number), `bytes_in` (number), `bytes_out` (number), and, only when candidates have been gathered, an optional `observed_candidates` array with `candidate_type` (`host`, `srflx`, `prflx`, `relay` or `unknown`). For the IPC connection that owns the job, candidate objects also include optional `address`, `port`, and `protocol`; for other same-UID daemon connections those three fields are omitted. Local jobs add optional `backend`, `principal_kind`, `signaling_endpoint`, `signaling_port`, `signal_interface`, `ice_interfaces`, selected-pair type/interface/address fields, `effective_tcp_bind`, `sessions`, `accepted`, `denied`, `open_requests`, `target_dials` and `last_error_code`; address-bearing fields (`signaling_endpoint`, selected-pair addresses, `effective_tcp_bind`) are omitted for non-owner connections. Optional fields are omitted when unset so existing schema-1 job objects remain unchanged. |
| `result` | `schema`, `event` (`"result"`), `action` (string such as `login`, `login_completed`, `login_pending`, `login_cancelled`, `unlocked`, `devices`, `trust`, `revoke`, `verify_waiting`, `verify_prompt`, `verify`, `verify_cancelled`, `discover`, `stop`, `daemon`, `logout`, `doctor`, `approver-list`, `approver-add`, `approver-remove`, `request-access`, `approvals`, `approve`, `deny`, `job`, `job_state`, `job_ended`, `attach`, `detach`, `warning`, `2fa`, `lock`, `unlocked`), `message` (safe text), and optional `backend`/`principal_kind` for local signaling results omitted for Matrix. TOTP `2fa` result messages carry only non-secret profile/binding/state metadata; QR, code, passphrase, seed and nonce never appear. |
| `error` | `schema`, `event` (`"error"`), `code` (stable string), `message` (safe text), `recovery` (action text), `exit_status` (number). Written to stderr, never stdout. |

Examples matching the implemented serializer:

```json
{"schema":1,"event":"ready","job":"c7","name":"foo","local":"127.0.0.1:8080","peer":"WORK_ID","path":"direct"}
{"schema":1,"event":"status","jobs":[{"job":"c7","role":"connect","name":"foo","local_port":8080,"service_port":4096,"peer":"WORK_ID","path":"direct","state":"active","age_seconds":42,"streams":2,"bytes_in":100,"bytes_out":200}]}
{"schema":1,"event":"result","action":"stop","message":"stopped job c7"}
{"schema":1,"event":"error","code":"BUSY","message":"exclusive listener is busy","recovery":"Wait with `--wait DURATION`, use `--multi` on the listener, or stop the existing job.","exit_status":6}
```

`login` and `trust` emit a `result` event with `action: "warning"` containing the broad OAuth scope warning before their normal result; human mode prints the same warning as `warning: ...` on stdout. The warning is shown even with `--quiet` or redirected output and requires no terminal response. Login in JSON mode then emits a `result` event with `action: "login"` containing the safe verification URL, user code, optional complete URL, poll interval and expiry, then `login_completed` on success. Pending polls are not emitted as separate events by the CLI loop. The internal device code, tokens, OAuth session JSON, and store passphrase are never placed in any event or log.

SAS verification JSON mode emits safe `verify_waiting`, `verify_prompt`, `verify`, and `verify_cancelled` result actions without emoji or decimal values. Prompts and SAS symbols stay on the controlling terminal, and no confirmation is sent without an explicit terminal answer.

## Concurrent jobs, profiles, daemon, and IPC

One daemon runs per Linux user and validated profile. Paths are profile-isolated:

- Config: `$XDG_CONFIG_HOME/mxcat/config.toml` or `~/.config/mxcat/config.toml`.
- State: `$XDG_STATE_HOME/mxcat/<profile>/` or `~/.local/state/mxcat/<profile>/`; encrypted credentials (`credentials.enc`, schema v2 including OAuth session material and optional modeled access-token expiry; v1 readable), private `approvals.json`, `policies.json`, and bounded `audit.json` metadata, the encrypted SDK store, and a private bounded `credentials.revoked` fail-closed marker written only when credential deletion fails.
- Runtime: `$XDG_RUNTIME_DIR/mxcat/<profile>/` with `daemon.sock` (`0600`) and `daemon.lock`; `HOME` must be absolute and `XDG_RUNTIME_DIR` must already exist as a private directory owned by the user.

The daemon holds an exclusive profile lock, verifies local IPC peer UID with `SO_PEERCRED`, and rejects symlinks, foreign owners, and unsafe modes. IPC uses 4-byte big-endian length-prefixed JSON frames with a 64 KiB limit, protocol version 1, required capability features (`forwarding.v1`, `authz.device-v1`, `enrollment.v1`, `attach.v1`, `login.device-code.v1`, `verify.sas.v1`, plus `authz.totp-v1` when the `totp-v1` feature is enabled), request IDs with duplicate detection, duplicate-JSON-key rejection, and bounded event queues. Passphrase- and TOTP-code-bearing requests use binary private client frames (`MXCATCV1`) instead of JSON; `SecretText` has no general serializer, generic JSON secret-bearing requests are rejected, and private frame/request buffers are zeroized where practical. Unknown fields, unknown required features, and protocol mismatches fail closed.

Any client action that is not `daemon` auto-starts the daemon from the current executable when no daemon is reachable (5 s startup wait), forwarding `--profile`, explicit `--config`, effective `--log-level`, and `--log-file`. Concurrent callers serialize on the profile lock and connect to the winner. `help`, `version`, and `completions` do not start a daemon. An idle daemon without jobs exits after 60 seconds; credentials and approvals persist, but live jobs/sessions do not.

Job ownership and foreground behavior:

- `listen` jobs are daemon-owned and survive client disconnect. A foreground `listen` command attaches for events; SIGINT/SIGTERM/SIGHUP detaches it, reports `INTERRUPTED` with exit 130, and leaves the listener active in the daemon. Stop it explicitly with `mxcat stop`. Interactive passphrase, confirmation and TOTP code prompts install signal handling before disabling echo and restore the original terminal flags on every exit path, including INT/TERM/HUP.
- `connect` jobs are foreground client-owned. If the CLI connection ends (normal exit, crash, or Ctrl+C detach followed by process exit), the daemon cancels that connect job and removes its registration; it never terminates listeners. Closing the connector closes its local listener socket.
- `mxcat stop -n/--name NAME` stops the unique local job with that name; if several jobs match, it lists job IDs and returns `AMBIGUOUS_JOB` (exit 5) without stopping any. `mxcat stop --job JOB` requires an exact unique job ID. Stopping a listener cancels pending attempts, closes its sessions, and invalidates the generation; stopping a connector closes the local socket.
- `status` reports local jobs and counters. Observed local ICE candidate summaries include type, IP/address, port, and protocol only on the IPC connection that owns the job; other same-UID daemon connections receive candidate type only. Job metadata itself remains visible to same-UID daemon clients. A foreground `ready` event is emitted only after the local bind succeeds; `connect` prints a LAN-sharing warning to the terminal (or a `warning` result event in JSON) for non-loopback binds.
- Before starting a `listen` or `connect` job whose effective STUN/TURN policy contacts an external service (any configured STUN host or `--turn matrix`), the daemon returns the typed `network_disclosure_required` result without creating a job. On a locked store this disclosure is returned before any store unlock or Matrix session restore/sync; refusal leaves the store locked and starts no unlock, backend session, job, or network gathering. The result carries the configured STUN hosts (URI with scheme/host/port), TURN mode, relay-only/family settings, and stable metadata lines describing observed/contacted local interface IP/port candidates, STUN public source IP/UDP port and timing, server-reflexive candidates, Matrix TURN relay IP/port candidates and relayed volume/endpoints, and Matrix routing metadata. The CLI prints this disclosure on `/dev/tty` (never stdout, including `--json`) and prompts `Allow mxcat to contact these STUN/TURN services and gather ICE candidates? [y/N]` with echo off; only `y` or `yes` resends the request with `network_consent = true`. Refusal, empty input, or a missing controlling terminal returns `NETWORK_DISCLOSURE_DECLINED` or `NETWORK_DISCLOSURE_REQUIRED` (exit 2) and starts no job or network gathering. Host-only `--no-stun --turn off` needs no confirmation and keeps the prior locked-store behavior.
- A running profile is bound to its account and state directory. Attempting to attach another account or state directory is rejected. `logout` cancels profile jobs, attempts server logout, erases local Matrix credentials, and reports if remote invalidation could not be confirmed. If credential deletion fails, `logout` returns `STORAGE_FAILURE` and leaves a private `credentials.revoked` marker; retry `logout` after the I/O error clears to remove both files and marker. While the marker and `credentials.enc` both exist, startup, unlock, and login fail closed. A stale marker with no `credentials.enc` (for example after credentials were deleted before marker removal) is cleared safely at startup or login, and a fresh authenticated login stores new credentials. If both files remain after restart, stop the daemon and discard the profile state directory (or delete both `credentials.enc` and `credentials.revoked` together plus the SDK crypto store) before `mxcat login`; never delete only the marker while credentials remain. If marker persistence itself fails, approval state is poisoned fail-closed.
- Per-invocation config/env/CLI settings resolve before the request is sent; the daemon receives typed validated options and revalidates them. The effective STUN/TURN policy from CLI, `MXCAT_` environment and TOML profile determines the disclosure; `network_consent` defaults to false and is omitted from strict wire JSON when false, so older frames remain canonical and fail closed until confirmed. Logs are redacted and exclude tokens, passphrases, device codes, SDP, raw payloads, and persistent private addresses. `--log-file` refuses symlinks and files not owned privately with `0600` permissions.

## Pre-gathering STUN/TURN disclosure and consent

For `listen` and `connect`, the daemon evaluates the effective job network policy from the validated request. When the policy configures at least one STUN host (default or replacement) or `--turn matrix`, the daemon returns `network_disclosure_required` instead of creating a job or starting the engine. This check runs before the locked-store check, so a locked store is not unlocked and no Matrix session restore or sync starts before external-policy disclosure consent. The disclosure lists every configured STUN host with its port, states whether TURN is off or uses homeserver-provided Matrix relays, notes relay-only/family settings, and describes what is observed or contacted: local interface IP/ports, STUN-observed source IP/port/timing and server-reflexive candidates, Matrix TURN relay IP/ports and relayed volume/endpoints, and Matrix routing metadata. Actual Matrix TURN relay URI(s) are fetched only after confirmation.

The CLI writes the disclosure and the prompt `Allow mxcat to contact these STUN/TURN services and gather ICE candidates? [y/N]` to `/dev/tty` with echo off; `--json` leaves stdout machine-readable and keeps prompts on the terminal. Only an explicit `y` or `yes` resends the job request with `network_consent = true`. Empty input, any other answer, a missing controlling terminal, or a prompt read error returns `NETWORK_DISCLOSURE_DECLINED`/`NETWORK_DISCLOSURE_REQUIRED` (exit 2) with the disclosure in the error message and starts no unlock, Matrix session restore/sync, job, TURN fetch, or STUN/TURN gathering; a locked store stays locked. The runtime validates the same policy again before RTC session creation and the RTC adapter refuses unconfirmed external STUN/TURN sessions before any TURN provider call or candidate gathering. Host-only `--no-stun --turn off` contacts no external STUN/TURN host and needs no confirmation. `mxcat status` includes observed local candidate type/address/port/protocol only on the IPC connection that owns the job; other same-UID daemon connections receive candidate type only, with `address`, `port`, and `protocol` omitted. Live interactive confirmation and a controlled STUN/TURN lab remain pending; deterministic tests use mock/injected backends and make no public STUN/TURN calls.

## Login, device code, browser PKCE, passphrase, and unlock flows

`mxcat login --user MATRIX_ID [--homeserver HTTPS_URL] [--strict-isolation] [--device-name NAME]`:

`--device-name` sets the Matrix device display name shown in Element and device lists exactly after validation (1-100 characters, no leading/trailing whitespace or control characters); `MXCAT_DEVICE_NAME` and `[login] device_name` provide lower-precedence settings, and the default is `mxcat on <hostname>` from the sanitized current OS hostname (falling back to `mxcat` when no safe hostname is available; no OS username, Matrix ID, or IP address is added). Precedence is CLI > environment > config > default. This applies only to the newly logged-in device; rename existing devices in Element or the homeserver device manager.

Before any authorization, the CLI prints the broad OAuth scope warning as a warning result event in JSON mode or `warning: ...` on stdout in human mode; it is shown even for non-interactive/redirected output and requires no terminal confirmation. When `--strict-isolation` is supplied or the daemon loaded `[privacy] strict_isolation = true`, the daemon refuses the general broad-scope Matrix token before store unlock or starting authorization with `STRICT_ISOLATION_REFUSED` (exit 10) and recovery text directing the user to a dedicated Matrix account without personal rooms; no session is stored or authorization started, and legacy/raw Login frames omitting the field cannot bypass the configured policy. The `login_started` IPC result also carries the warning text.

1. The CLI prompts for the profile store passphrase on `/dev/tty` with echo disabled (`Matrix profile store passphrase:`) and sends it only over peer-verified local IPC. An empty entry or unavailable `/dev/tty` sends no passphrase; a fresh production login without a passphrase fails because the SDK store needs a passphrase.
2. The daemon validates the full Matrix ID and optional HTTPS homeserver URL. By default the homeserver is resolved through `https://<server-name>/.well-known/matrix/client` with HTTPS base URL validation. An explicit override must be HTTPS without credentials/query/fragment, normalized, and have a host equal to the Matrix server-name host or a subdomain beneath it; it skips the well-known request, the SDK is built with well-known lookup disabled, and the effective client homeserver must match the approved base URL. Login reports the resolved homeserver URL. Live override behavior is unverified.
3. The production Matrix backend queries `GET /_matrix/client/v1/auth_metadata` and selects the method: OAuth device authorization is preferred; if unavailable, browser PKCE is selected when authorization/token endpoints and `S256` are advertised; otherwise login returns `LOGIN_UNSUPPORTED` (also used for legacy Matrix SSO, which this SDK build lacks). Password scraping and Element token import are not implemented. For device authorization it returns only user-safe fields: verification URL, optional complete verification URL, user code, display polling interval, expiry, expected device ID, safe `method` label, and resolved homeserver; the internal device code and tokens stay inside the SDK. For browser PKCE it binds a loopback callback listener on `127.0.0.1` with an ephemeral port, starts the SDK flow with `http://127.0.0.1:<port>/callback`, and returns only a safe HTTPS authorization URL, safe method label, 1000 ms display interval, 600000 ms expiry, and resolved homeserver; CSRF state stays internal and no user code is emitted.
4. The CLI prints a `login` result (or human line) including the safe method label and the URL; device authorization also includes the user code. Open the URL on a browser-capable device and, for device-code, enter the code; browser approval may require SSO. For browser PKCE, complete the flow in a browser on the same machine so the loopback callback is delivered. The internal device code, PKCE state, and tokens are never displayed.
5. The CLI polls over IPC according to the reported interval. Device-code login uses a fixed 5000 ms daemon/IPC display interval (the SDK `finish` task owns actual token polling and slow-down; the transport-neutral scheduler enforces wait/slow-down/expiry transitions and is covered with mock-clock tests). Browser PKCE uses a 1000 ms display interval. Ctrl+C cancels the pending flow and exits 130 (`INTERRUPTED`); denial exits 10 (`LOGIN_DENIED`); expiry exits 3 (`LOGIN_EXPIRED`); account/device/homeserver mismatch cancels and deletes any local session with exit 10 (`LOGIN_ACCOUNT_MISMATCH`). Denial, expiry, cancellation, and mismatch leave no stored session. Device-code login approval was exercised live on matrix.org for fresh profiles; browser PKCE callback and live auth-metadata fallback remain unverified.
6. The production Matrix SDK login APIs do not accept an initial device display name for OAuth device-code or browser PKCE, so immediately after `whoami` confirms the new own device the daemon sets the display name through the authenticated Matrix client API (`PUT /_matrix/client/v3/devices/{deviceId}`) and verifies the stored value with `GET /_matrix/client/v3/devices/{deviceId}`. Only the confirmed own device ID is renamed. A failed update or mismatched readback logs a redacted warning and preserves the confirmed login with the server-assigned name, so a cosmetic label never discards a valid session. The CLI accepts `--device-name NAME`; `MXCAT_DEVICE_NAME` and `[login] device_name` provide lower-precedence settings, and the default is `mxcat on <hostname>` from the sanitized current OS hostname (falling back to `mxcat` when no safe hostname is available; no OS username, Matrix ID, or IP address is added). The name is 1-100 characters with no leading/trailing whitespace or control characters; control characters, surrounding whitespace, empty values and overlong values fail with `INVALID_ARGUMENT` (CLI), `ENV_INVALID` (environment) or `CONFIG_INVALID` (configuration) before authorization. A legacy/raw Login IPC frame that omits the field uses the same hostname-based default in the engine, and `device_name` is optional on the wire.
7. On success, the validated credentials (including serialized SDK OAuth session JSON) are saved atomically to the encrypted profile store in schema v2, and the live SDK session is installed; the daemon starts its single filtered sync loop for the live session. The result is `login_completed` with confirmed user, device, and homeserver. The display name applies only to the new device registered by this login; rename existing devices in Element or the homeserver's device manager, or log in again on a fresh profile to create a newly named device. Login does not verify the new Matrix device or the account; complete Matrix verification separately.

## Adding a new device / Matrix verification

Login creates an unverified Matrix device. The current profile can show its own device as `verified=true` through the own-device compatibility rule in the Matrix adapter even before account cross-signing verification; other profiles and Element require full cross-signing trust and show the device unverified (red in Element) until verification completes. Do not treat the own-profile line as account-wide verification.

### Fresh account or no verified session

If the account is fresh or all old devices were deleted, verify one current Element session before verifying mxcat devices:

1. In Element, open **Device overview** (the client used for this workflow shows Device overview, not Settings -> Sessions), open current session details, and copy the **Device ID** of that Element session, not the mxcat device entry. That Element session ID is the target device ID for `mxcat verify --device`.
2. Verify the current Element session with the security key, recovery phrase/key, or account password. If no verified device remains and those steps cannot verify it, reset cross-signing in Element and verify the current session again.
3. Complete Matrix verification for each mxcat device afterward. Profiles isolate local state; multiple profiles on one Matrix account (`listener`, `admin`, `requester`) are separate devices on that account, not separate accounts. After listener and admin are verified, the listener profile sees them as `verified=true`, while the requester still needs its own SAS verification. The profile store passphrase is read from `/dev/tty` with echo off and is required again after a daemon restart; an idle daemon exits after 60 seconds without jobs while credentials and approvals persist.

### Device SAS verification

`mxcat verify --device DEVICE_ID` (also `-d DEVICE_ID`) initiates one outgoing Matrix SAS verification request with an existing verified or owner-cross-signed device of the same account, such as the current verified Element session. It does not accept Element-initiated verification requests; start the request from mxcat and accept it in Element.

**Outgoing-only limitation:** mxcat supports outgoing SAS only. `verify_start` requires the target to be `verified || cross_signed_by_owner`, the SDK only calls `request_verification_with_methods` (`crates/mxcat-matrix/src/sdk.rs:1096-1121`), and there is no incoming verification request subscription or IPC accept flow (`subscribe_signaling` subscribes only to custom signal/enrollment events at `sdk.rs:903-913`; IPC has only outgoing Verify/VerifyPoll/VerifyRespond/VerifyCancel at `daemon.rs:198-221`). Existing verified mxcat devices therefore cannot verify a new mxcat device directly: `newdev verify --device <existing mxcat ID>` stalls waiting for acceptance until cancel or the 120-second verification timeout (`crates/mxcat-runtime/src/engine/verify.rs:25`). Use the verified Element session as the target; supporting incoming SAS from mxcat would require a future feature.

**Client compatibility caveat:** live SAS verification worked with an Element on Chrome for Linux session. An Android Element X session repeatedly accepted the verification request but stalled after `start`/acceptance without presenting SAS symbols, ending in timeout or cancellation and leaving the Android device unverified. Use the verified Chrome/Element Web session as the target until the Element X path is investigated.

1. The engine refreshes the device directory, rejects the current device, unknown devices, and unverified devices that are not owner-cross-signed (`INVALID_REQUEST`, `NOT_FOUND`, or `VERIFICATION_DENIED`), and sends a single-device SAS request. The CLI reports `waiting for verification request to be accepted on the other device` until the peer accepts. Launch one SAS request at a time; parallel SAS requests cancel each other and can close the Element popup.
2. After the peer accepts and SAS keys are exchanged, the CLI writes the seven emoji symbols with descriptions and the three decimal numbers to `/dev/tty`, not stdout, and prompts `Matches the other device? [y/N]` with echo disabled. Only an explicit `y` or `yes` confirms; empty input, any other answer, a missing controlling terminal, or Ctrl+C declines or cancels. The answer is never echoed or logged, and the engine never auto-confirms.
3. On confirmation the engine submits the Matrix confirm and waits for the peer to finish. After Element accepts and the user confirms with `y`, mxcat can return `TRUST_REQUIRED: device trust state changed during refresh; retry` from the post-verification directory refresh (concurrent trust-refresh race); refresh with `mxcat devices`, then re-run `mxcat verify --device ELEMENT_DEVICE_ID` once to start a new SAS request and confirm the new symbols, which succeeds. On success it refreshes the device directory and exits 0. Mismatch sends a mismatch/cancel and exits 10 (`VERIFICATION_MISMATCH`); remote denial/cancellation exits 10; timeout exits 7 (`VERIFICATION_TIMEOUT`); an unverified non-owner-cross-signed target is denied with exit 10 (`VERIFICATION_DENIED`). Ctrl+C cancels and exits 130.
4. `--json` emits safe `verify_waiting`, `verify_prompt`, `verify`, and `verify_cancelled` result events without SAS symbols. Without a controlling terminal the prompt path fails closed with `VERIFICATION_INTERACTIVE_REQUIRED` (exit 10). The command requires the `verify.sas.v1` IPC capability.

### Verification and onboarding troubleshooting

| Symptom | Likely cause | What to do |
|---|---|---|
| Device is red in Element or `verified=false` in another profile | Device was logged in but never Matrix-verified | Verify one current Element session first, then run `mxcat verify --device ELEMENT_DEVICE_ID` from mxcat and compare SAS symbols in Element. |
| Own profile shows `verified=true`, peers show `verified=false` | Own-device self-view, not account cross-signing | Verify through Matrix SAS and check another profile or Element; do not use the own-profile line as proof. |
| Listener profile shows listener/admin `verified=true`, requester shows `verified=false` | Listener, admin, and requester are separate Matrix devices | Verify the requester profile with its own SAS flow; listener/admin verification does not verify requester. |
| Element popup closes quickly, requests cancel, or popup does not appear | Parallel SAS requests cancel each other; Element-initiated request is not accepted by mxcat; request expired or mismatched | Launch one outgoing `mxcat verify --device ELEMENT_DEVICE_ID` from mxcat at a time and accept one request in Element; wait for the previous request to end before retrying. |
| `newdev verify --device <existing mxcat ID>` stalls and ends in cancel or timeout | mxcat supports outgoing SAS only and has no incoming verification request subscription or IPC accept flow; the existing mxcat device cannot accept the request | Cancel the stalled verify and use the verified Element session ID from Device overview as the target. Existing verified mxcat devices cannot verify a new mxcat device directly unless incoming SAS support is added later. |
| `VERIFICATION_DENIED` | Target unknown, current mxcat device, unverified without owner cross-signing, or remote denial/cancellation | Copy the current Element session Device ID from Device overview (the Element session ID, not mxcat details), verify the Element session first, and use one outgoing request. |
| `TRUST_REQUIRED: device trust state changed during refresh; retry` after `y` | Concurrent trust refresh during post-verification directory refresh | Refresh with `mxcat devices`, then re-run `mxcat verify --device ELEMENT_DEVICE_ID` once; accept and confirm the new SAS request, which succeeds. |
| `TRUST_REQUIRED` | Device or approver not Matrix-verified, not locally trusted, not a directly approved local root, or key reset/changed | Verify the device, run `mxcat trust --device ID` locally, and check approver/request-access prerequisites: requester verified and trusting the listener; approver verified and directly approved locally; requester still verified at decision time. |
| Approvals request expired or list empty | 120-second expiry, one pending request per requester, 16 pending cap, or 5 requests per 60 seconds | Recheck verification and local trust of the listener, then send a fresh `mxcat request-access --device LISTENER_ID`. Live request-access delivery succeeded on matrix.org (~8.3 s and ~20.8 s); local `mxcat trust` remains available. |
| CLI `request-access` printed ID differed from the pending ID in older runs | Earlier CLI printed-ID mismatch fixed by SEC-FIX; CLI, approver/audit/confirmation now use the canonical enrollment message ID | Confirm the pending request with `mxcat approvals`; malformed or replayed request IDs are rejected. |
| Android Element X accepts SAS request then stalls or times out | Android Element X did not advance to SAS symbols after acceptance; Chrome Element worked | Verify against the verified Element on Chrome session from Device overview; the Android device stays unverified. |

Unlock and restore:

- When encrypted credentials exist, a newly started daemon opens the profile store locked. Any command that needs the store and receives `STORE_LOCKED` (exit 3) prompts on `/dev/tty` with echo off and sends an `Unlock` request over peer-verified IPC, then retries the original request. Feature-on builds also provide explicit `mxcat unlock` (passphrase prompt, unlock store and TOTP vault) and `mxcat lock` (cancel jobs, drop unlocked Matrix/TOTP keys) commands; feature-off builds reject both with `AUTH_UNSUPPORTED`. For `listen`/`connect` requiring external STUN/TURN disclosure, the daemon returns the disclosure before this locked-store check; refusal leaves the store locked with no unlock, Matrix restore/sync, job, or network gathering.
- A wrong passphrase returns `STORE_UNLOCK_FAILED` (exit 3) and keeps the store locked; storage falls back to no plaintext. With no controlling terminal or an empty passphrase, non-interactive use fails closed rather than reading secrets from stdin, arguments, or environment.
- Unlock verifies any existing encrypted credentials, then restores the live SDK session using the encrypted state directory and passphrase, without copying tokens manually. Unlock and startup restore are serialized, capture the credential/trust epoch and store snapshot before the backend restore await, revalidate them after it, and check the exact restored backend session generation; if concurrent logout, fail-closed clearing, another restore or a fresh login changed state, the stale result is discarded without installing credentials or identity and only that exact speculative backend session is cleared (never a newer same-device re-login or refresh). Live refresh persistence is serialized through the same restore section before the credential lock, so a refresh racing a live-profile unlock cannot persist new credentials against the generation the restore is replacing; the accepted state keeps matching credentials and live session. A successful login, unlock or restore resets a stale terminal/retry refresh status and wakes the scheduler. The daemon keeps the derived key in memory until it exits; `logout` removes local credentials and `lock` support exists in the key-provider layer.
- Credential revocation recovery: cancellation of restore/login is not needed for stale markers. If `credentials.revoked` exists without `credentials.enc`, startup or unlock/login clears the marker and continues with no stored credentials; a fresh authenticated login then saves new credentials and never restores the revoked ones. If `credentials.enc` still exists, the marker stays fail-closed on startup/unlock/login until a successful delete/logout clears both. Marker writes are private, atomic, bounded to 512 bytes of error text, reject symlinks/unsafe modes, and contain no tokens or secrets.
- The Matrix profile store has no Linux Secret Service/keyring backend in the workspace. The passphrase-backed encrypted file store uses PBKDF2-HMAC-SHA256 (at least 100,000 production iterations), an HMAC-SHA256 counter-mode keystream, and encrypt-then-MAC with HMAC-SHA256, with per-entry salt and nonce. The store primitive is private-file only: directories `0700`, files `0600`, atomic replacement. Separately, the optional `mxcat-totp` crate provides Argon2id/XChaCha20-Poly1305 TOTP-vault wrapping plus an optional Linux-only `keyring` Cargo feature (default-off, with fail-closed passphrase-vault fallback); its runtime/CLI integration is compiled only with the non-default `totp-v1` feature. Bind, unbind and loss-of-authenticator recovery require a passphrase-backed vault because keyring possession alone is not user presence; normal rotation with a current code can use the keyring. See [2FA authentication](2fa.md).
- Automatic OAuth access-token refresh scheduling is implemented in the daemon: one scheduler uses the injected clock/timer to refresh before modeled token expiry through the single-owner `refresh_session` primitive, persists refreshed credentials atomically, retries transient failures with bounded backoff, and fails closed only after a refresh attempt on terminal auth/revocation, missing refresh token, identity mismatch, or persistence failure; modeled expiry is a scheduling hint rather than a hard logout, and startup restore/unlock after idle exit also attempt refresh (with a restore 401 fallback). Mock-clock tests cover pre-expiry and past-deadline refresh, no overlapping concurrent refresh, persistence, failure/revocation, and shutdown. The SDK does not expose server token expiry, so optional stored expiry metadata and a bounded default lifetime are used; live OAuth refresh and terminal revocation propagation remain external pending checks. TURN credential refresh is separate and scheduled before expiry by the runtime.
- Private state metadata includes `audit.json`: schema-versioned, atomically written, capped at 512 records, storing only timestamps, decision labels, and device/request/challenge identifiers; secrets, tokens, keys, SDP, and payloads are excluded by schema. `mxcat logout` deletes credentials but not the SDK crypto store; a privacy-poisoned store requires discarding the profile state and logging in fresh.

## Doctor, daemon, and auto-start

`mxcat daemon` runs the engine in the foreground for debugging or service management. It resolves the selected profile configuration and loads `[privacy] strict_isolation` as authoritative login policy, opens the profile store with a locked deferred passphrase provider, starts the daemon singleton lock/socket, restores approvals, policies, and (only after unlock) credentials, and exits on signal or after 60 seconds idle without jobs. It does not install systemd units; optional manually installed user units are in [examples/systemd](../examples/systemd/mxcat-daemon@.service) and described in [systemd user units](systemd.md).

`mxcat doctor` sends offline checks to the daemon: valid profile name, private state directory, credentials status (locked store is reported as a failed check), safe automatic OAuth refresh status (`auth_refresh`: scheduled/healthy or a bounded failure/expired/revoked diagnostic; a successful fresh login, unlock or restore resets a stale terminal status and wakes the scheduler), approvals validity, authorization policy validity (`device-v1`; unknown or TOTP policy fails in default builds and TOTP policy is accepted only with the `totp-v1` feature), explicit config path existence/private permissions when selected, effective account (account/device/homeserver when readable, locked or not logged in otherwise), privacy mode (`filtered_sync_only; plaintext_room_fallback_disabled=true; server_enforced_isolation=false; dedicated_account_recommended=true`), isolation mode (`standard` or `strict_isolation_refused` when the daemon loaded `[privacy] strict_isolation = true`; always with `strict_isolation=unsupported_refused; dedicated_account_recommended=true`), token mode (`broad_oauth_client_scope` for `urn:matrix:client:api:*`), and a network line. The same fields are returned as structured IPC fields (`effective_account`, `privacy_mode`, `isolation_mode`, `token_mode`) and appear in the human and JSON `doctor` result message. Without `--network`, the network check is marked skipped. With `--network`, the backend attempts an authenticated homeserver operation (`whoami`) through a live Matrix session; it does not probe STUN or TURN. Any failed check yields exit status 9 with a trailing `STORAGE_FAILURE` error event; all checks passing yields 0. A locked store fails `doctor` until the profile is unlocked by a command that prompts for the passphrase or by logging in.

After login, restore/unlock, or live start, the daemon runs one filtered classic sync owner: it installs protocol/enrollment and device-list subscriptions before the first sync, revalidates the canonical room/presence/account-data exclusion on every request, backs off transient failures, emits typed sync-failure/restored/trust events (new admissions stop for at most a bounded 120-second grace period), refreshes trust on restore and device updates, and stops sync/admissions on a privacy violation until a fresh store is used. Live homeserver request shape/enforcement is unverified.

## Release-binary recheck

Current PR #2 code tree `7694c14986d4fd2fd3ffceba3810df6871321693` (PR #2 head
`9b3dbcabbf975511eba217bb508c1ad50882b60b`, identical to merged main
`f67a2e684709717479cf33dc5ca4ba8d2c806270`) release builds are default SHA-256
`e627e85fad9c48938234291ab6b088c0011a2649ad7de9460f9764c87e078ea4` (98,686,296
bytes) and `--all-features` SHA-256
`f046fc4e71b14add58f0572618235a7fa5c36fa2d1ab3d6c937a362f7d01c546` (106,573,104
bytes). Recorded current-tree surface checks:

- `--version` prints `mxcat 0.1.0` for both binaries.
- `login --help` includes `--device-name <NAME>`.
- `2fa --help` exits 0 and lists `init`, `list`, `verify`, `rotate`, `remove`, `bind`, and `unbind`; feature-off builds still reject execution with `AUTH_UNSUPPORTED` as documented above.
- `listen --help` and `connect --help` include `--signaling`, `--signal-bind`, `--peer`, `--signal-interface`, `--signal-port`, `--ice-interface`, `--identity-dir`, and `--startup-timeout`.
- I31 CLI tests passed 72 default / 86 `totp-v1` / 76 `local-signaling` / 90 all-features.

Historical I24 checks were run against the older pre-PR #1/#2 release binary at
main `e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree
`bfcb5e7e1099684400ba04c22e33b14562576aea`, SHA-256
`2c0206e64c0db1a6aca864ff549e75df77fea04c84ae0f9513921025a43ab999`, 96,828,920
bytes). That binary predates `--device-name`, local-signaling, and `totp-v1`.
Recorded checks:

- `--version` printed `mxcat 0.1.0`; top-level `--help` matched the historical block.
- `--help` was captured for all subcommands then present (`login`, `devices`, `trust`, `revoke`, `verify`, `discover`, `listen`, `connect`, `status`, `stop`, `daemon`, `logout`, `doctor`, `completions`, `approver`, `request-access`, `approvals`, `approve`, `deny`) and matched the option tables; later `feat/device-display-name` validation asserted `login --device-name` and `mxcat on HOSTNAME`, which the old I24 binary itself did not include.
- `completions --shell bash|zsh|fish` wrote three distinct non-empty scripts (39,522; 34,490; 39,094 bytes from the `mxcat` argv[0] copy) without starting a daemon.
- The man page was generated through `mxcat_cli::output::man_page()` by `crates/mxcat-cli/examples/mxcat-man.rs` (no `mxcat man` subcommand) and listed the top-level options, all then-present subcommands, and version `v0.1.0`.
- Sample runs without a live account or external network: retired two-positional `listen foo 4096`/`connect foo 8080` exit 2 with `INVALID_ARGUMENT`; invalid timeout relationships exit 2 with `INVALID_DURATION`; `--json doctor` on a fresh private profile returns the schema-1 `result` with account, privacy, isolation, token, and `auth_refresh` fields and exit 0; `--json status` returns schema-1 `status` with an empty job list; `login --strict-isolation` prints the broad-scope warning before authorization and fails closed with `STRICT_ISOLATION_REFUSED` (exit 10) in JSON and human modes; default external STUN `listen` without a controlling terminal fails closed with `NETWORK_DISCLOSURE_REQUIRED` (exit 2) and the configured-host/metadata disclosure message, while host-only `--no-stun --turn off` on a fresh profile proceeds to `LOGIN_REQUIRED` (exit 3) without external contact. The smoke left no mxcat process or socket.
- Live matrix.org behavior recorded in [Testing and verification](testing.md) includes fresh-profile device-code login, default device display naming, Element SAS verification (Chrome; Android Element X caveat), `TRUST_REQUIRED` retry, live `request-access`/approver delivery (~8.3 s and ~20.8 s), TURN-relayed listen/connect with byte-exact 0B–64 MiB/concurrent transfers, SSH/`scp -O`, and STUN-only direct failure with an independent NAT proof. A live final-binary smoke was blocked by a locked local profile and deferred by the user; live interactive disclosure and live OAuth refresh cannot be established from these offline checks and remain tracked in [Testing and verification](testing.md).
