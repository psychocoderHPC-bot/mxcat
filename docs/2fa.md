<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# Optional TOTP two-factor authentication

This page documents the optional TOTP authentication milestone: the user and
CLI contract from the companion `2fa.md` design, the implemented
core/protocol/crypto layers, and the feature-gated runtime and CLI TOTP
implementation. The `mxcat 2fa` commands and `--2fa` flags work when built
with the non-default `totp-v1` Cargo feature; default builds reject TOTP
requests and reserved identifiers/flags fail-closed. Android lifecycle work
and manual external authenticator enrollment remain pending.

## Current implementation status

| Area | State | Details |
|---|---|---|
| Core and protocol contract | Implemented | `mxcat-core` and `mxcat-protocol` define `totp-v1`, strict 1 KiB `AUTH_CHALLENGE`/`AUTH_RESPONSE`/`AUTH_DENIED` control frames, sticky service/factor policy metadata and generations, a 128-bit connection-bound challenge, a 60 s absolute monotonic authorization deadline separate from the 30 s handshake timer, three attempts per session, consumed-challenge rejection, verifier/replay/rate/rotation contracts and post-consumption recheck hooks. `device-v1` remains the default. |
| TOTP crypto adapter | Implemented | The `mxcat-totp` crate implements fixed-profile RFC 6238 TOTP (HMAC-SHA-1, six digits, 30 s step, one-step skew window), strict six-ASCII-digit parsing, in-memory `otpauth` URI/terminal QR generation, redacted/zeroizing secret types, a versioned XChaCha20-Poly1305 vault with Argon2id passphrase wrapping, owner-only atomic storage with backups/rollback markers, optional Linux keyring with fail-closed passphrase fallback, and pure replay/rate/rotation policy helpers. |
| Test fixtures and matrix | Implemented | `tests/2fa/` provides public RFC 6238 synthetic vectors, input cases, shared-profile replay/rate/clock fixtures, recovery/compatibility/downgrade/Android-lifecycle expectations, disposable vault/enrollment fixture generation, a leak scanner and the F01-F14 matrix runner. No real seeds, passphrases, codes, QR payloads or URIs are committed. |
| CI jobs | Implemented | `.github/workflows/ci.yml` adds `totp-v1-off`, `totp-v1-on`, `totp-v1-gates` and `totp-v1-leak-scan` while preserving existing jobs. `totp-v1-on` detects the `totp-v1` Cargo feature, runs feature-on runtime/CLI tests and matrix evidence when present, and emits an explicit SKIP notice if absent. |
| Runtime store, actor and commands | Implemented behind `totp-v1` | The default-off `totp-v1` feature wires listener-only encrypted storage, sticky policy, durable transactional replay/rate persistence, challenge execution, fail-closed locked-vault and policy-mismatch advertisement gates, suspend-aware monotonic rate limits with wall-clock jump warnings, a vault-key-authenticated rollback anchor and binding marker outside the state profile tree, pending-seed expiry/purge, private non-JSON client and QR IPC, active-service refusal and transactional binding/policy rollback, and enrollment/rotation/removal/binding commands. Default builds fail closed and keep `device-v1` only. |
| CLI commands and flags | Implemented behind `totp-v1` | The default-off CLI `totp-v1` feature wires `mxcat 2fa init/list/verify/rotate/remove/bind/unbind`, `--2fa[=NAME]`, `--2fa-stdin`, `lock` and `unlock`, with feature-off rejection before config/daemon/credentials, private-frame QR rendering only to a trusted terminal, current-code normal rotation, explicit confirmed recovery warning, clock-jump warning display, and TTY/stdin/echo/no-leak protections. |
| Local signaling TOTP | Fail-closed contract implemented | Local `direct`/`mdns` modes use `local-mtls-v1` and reject required TOTP rather than weakening it (`AUTH_UNSUPPORTED`/`LOCAL_POLICY_UNSUPPORTED`); `--2fa`/`--2fa-stdin` with local signaling fail before daemon IPC. Local mode never falls back to TOTP. |
| Android lifecycle | Pending | No Android app, UI, Keystore, UniFFI binding or lifecycle handler exists. Only the workspace arm64 compile probe is present; F14 remains pending. |

Crate/protocol/crypto evidence is recorded in
[Testing and verification](testing.md) under the I28 2FA contract integration
section; runtime and CLI evidence is recorded under W3F, I29, SEC-FIX and I31
(`mxcat-totp` 48 tests; runtime `totp-v1` 272; CLI `totp-v1` 86; workspace
all-features 789 passed/0 failed/8 ignored on `fwk394` with `--skip e15`). PR
#2 was merged into main at `f67a2e6` (tree `7694c14`, same as PR #2 head
`9b3dbca`). That automated evidence does not certify manual interactive
terminal operation, external authenticator enrollment, live TOTP Matrix/TURN
challenge delivery, or Android behavior.

## Enrollment and QR TTY rules

The listener generates the profile locally. No user-supplied key file, seed
export or import path is part of the design.

- Generate 20 random bytes with the operating-system cryptographic RNG. Use
  RFC 6238 with HMAC-SHA-1, six digits, Unix epoch and a 30 s interval. Encode
  the seed as unpadded uppercase Base32.
- Build the `otpauth` payload in memory. Percent-encode the label components
  and query parameters separately. The canonical template is:

```text
otpauth://totp/mxcat:WORK-opencode?secret=<seed-base32>&issuer=mxcat&algorithm=SHA1&digits=6&period=30
```

- Render the QR offline to a trusted interactive terminal only. Never pipe it
  through a web service, save an image, print the URI, expose an export
  command or include it in JSON. No external QR service is used; the
  `mxcat-totp` crate renders Unicode terminal QR text in memory and tests
  local decoding with synthetic payloads.
- Reject redirected enrollment without a controlling terminal. Warn that
  scrollback, terminal multiplexers, session recording and authenticator cloud
  synchronization may retain the secret. Erasing the visible QR cannot
  guarantee deletion from those copies.
- Prompt for a current six-digit code with echo disabled after the QR is
  shown. A successful confirmation activates the named profile and consumes
  its time step; wait for the next displayed code before the first
  connection.
- Keep a pending seed in memory only, expire it after five minutes, and
  discard it after cancellation or three invalid confirmations. Preserve the
  old working secret if rotation fails; never overwrite a working credential
  on a failed rotation.

The URI/QR generation, redaction, label validation and decoded-QR round trips
are implemented in `mxcat-totp` and covered by crate tests. Terminal QR
rendering, TTY redirection rejection, confirmation prompting and pending-seed
lifetime enforcement are implemented in the feature-gated runtime/CLI layer:
the daemon sends the QR only in a private non-JSON frame bound to the IPC
connection, request ID, enrollment ID and nonce, and the CLI renders
`PrivateFrame::payload().expose()` only to a trusted interactive terminal
with the warning above. Missing/mismatched private frames, redirected output
and missing controlling terminals fail closed with no QR/secret in JSON,
stdout/stderr, logs or status.

## CLI and policy lifecycle (`totp-v1` feature)

The following commands and options are implemented in the clap model and
enforced by the feature-gated runtime/CLI. A build without `totp-v1` parses
the model and rejects every `2fa` subcommand, `--2fa`, `--2fa-stdin`, `lock`
and `unlock` with `AUTH_UNSUPPORTED` before configuration, daemon socket,
store or credential access.

| Command | Contract |
|---|---|
| `mxcat 2fa init -n NAME` | Create a fresh random profile, show the offline terminal QR, confirm a current code, and refuse overwrite. |
| `mxcat 2fa list` | Show local profile names, binding names and state. Never show secrets, URIs or codes. |
| `mxcat 2fa verify -n NAME` | Perform a local verification test under the same replay and rate controls. Consume a successful step. |
| `mxcat 2fa rotate -n NAME` | Query `totp_list` for the vault backend, prompt for the current authenticator code (normal rotation; keyring or passphrase vault) or require explicit `--recovery` confirmation without a current code and a passphrase-backed vault, stage a new secret, confirm it, atomically switch generations, and invalidate old sessions and outstanding challenges. Recovery returns and displays a distinct local warning. |
| `mxcat 2fa remove -n NAME` | Refuse if bound. Require local confirmation before deletion. |
| `mxcat 2fa bind --name SERVICE --factor NAME` | Query `totp_list` for the vault backend, require non-empty passphrase reauthentication (the OS-keyring backend fails closed with `AUTH_UNSUPPORTED` because a bare keyring read does not prove user presence), refuse an active service, and transactionally add or replace a local binding and policy with rollback on persistence failure. |
| `mxcat 2fa unbind --name SERVICE` | Query `totp_list` for the vault backend, require local confirmation and passphrase reauthentication (keyring admin disabled), refuse an active service, and transactionally remove the binding and policy with rollback on persistence failure. |
| `mxcat listen foo -p 4096 --2fa` | Use the profile named `foo`. Persist the service binding before advertising. |
| `mxcat listen foo -p 4096 --2fa=work` | Use the existing profile named `work`. Refuse silent replacement of an existing different binding. |
| `mxcat connect foo --2fa-stdin` | Require a protected session and read one code from stdin after the verified challenge. If the listener requires no code, fail without consuming input. |
| `mxcat unlock`, `mxcat lock` | Unlock a passphrase-backed profile or close jobs and release in-memory keys. Keep Linux keyring integration available. |

Command syntax examples:

```text
mxcat 2fa init --name opencode
mxcat listen opencode -p 4096 --2fa
mxcat connect opencode -p 8080
mxcat connect --name opencode --port 8080 --2fa-stdin
mxcat 2fa init -n work
mxcat listen opencode -p 4096 --2fa=work
mxcat listen --2fa=work -p 8888 -n jupyter
```

### Option parsing and selectors

- Use `-n/--name` for management selectors. Apply the base profile and global
  options. The global `--profile` selects a Matrix installation; a factor name
  selects one credential inside that installation.
- Parse `--2fa` with an optional equals-only value using clap
  `num_args(0..=1)` and `require_equals(true)`. Bare `--2fa` always means the
  service's own name. In `mxcat listen --2fa foo -p 4096`, `foo` is the
  positional service. An explicit factor always needs the equals sign.
- Reject empty, repeated and conflicting flags. There is no `--no-2fa`
  override and no client-side switch that disables a listener requirement.
- `mxcat connect foo --2fa-stdin` fails without consuming input when the
  listener requires no code.

### Sticky local policy

- Creating a secret alone does not bind it. A service that has never been
  protected retains the device-only default.
- Once bound, omitting `--2fa` still requires that factor. On restart or reuse
  of that service name on the same listener installation, show the effective
  policy.
- The name remains reusable without any global registration. No policy follows
  the name to a different machine; re-enroll before using a replacement
  listener.
- An unreadable or missing policy record, locked vault with any initialized
  binding marker, missing bound secret, policy/binding mismatch, marker/anchor
  mismatch or incompatible daemon must prevent advertisement. Fail closed; a
  locked vault with a bound service or missing policy never advertises
  `device-v1`.
- Bind/unbind use the pending binding marker plus vault and policy rollback;
  they refuse an active listener/session and are serialized with listener
  start by a lifecycle lock. `authz.device-v1` authorization rejects a stored
  TOTP policy record.
- Keep binding metadata through logout. Treat a full installation reset or an
  older binary with separate state as a new deployment requiring explicit
  administrative checks.
- Only a local owner authenticated through the vault passphrase can
  administer protected bindings or run loss-of-authenticator recovery. The
  optional OS-keyring backend is disabled for bind/unbind/recovery because it
  cannot prove user presence; normal rotation with a current code may use the
  unlocked keyring vault. Require a current code for normal replacement or
  removal.
- For loss of the authenticator, allow explicit local recovery with OS or
  vault reauthentication, a clear warning and a new confirmed credential.
  Never authorize recovery by remote approval, Matrix login alone or an
  ordinary authenticated forwarding session. Log only the local
  administrative action and outcome. Fail closed if recovery authority cannot
  be established.

## Private input (`--2fa-stdin`) contract

The interactive default reads from the controlling terminal and restores the
terminal state on every exit path, including SIGINT, SIGTERM and SIGHUP: a
shared signal-aware prompt wrapper installs signal handling before echo is
disabled, cancels the blocking prompt, awaits its RAII termios guard and
restores the original flags. PTY tests assert echo restoration for passphrase
and TOTP code prompts under each signal. If no terminal is available, fail with
`AUTH_INPUT_REQUIRED` and instructions for explicit stdin use.

With `--2fa-stdin`:

- Read exactly one line only after the verified challenge. Never read before
  the listener has sent `AUTH_CHALLENGE` and the client has verified the
  authenticated WebRTC control channel.
- Preserve leading zeros. Accept LF, CRLF or EOF after exactly six ASCII
  digits.
- Reject spaces, signs, Unicode digits, internal or trailing characters,
  overlong input and premature EOF. Bound input length and time.
- Never print the code. If stdin is a terminal, disable echo there too. Apply
  no retry on stdin failure; a malformed or failed stdin read ends the
  attempt.
- A script should use a protected pipe from a trusted source. Never pass a
  code through arguments, environment variables, logs or shell history. Keep
  interactive prompts separate from machine-readable output.

`tests/2fa/private_input_harness.py` validates these synthetic input cases
against the contract model and probes whether a supplied binary exposes the
2FA CLI surface. The CLI test suite executes stdin LF/CRLF/EOF, malformed,
overlong/leading-zero and no-read-before-challenge flows with synthetic
fixtures without live Matrix credentials; positive interactive terminal
echo-off operation is covered by the implementation and RAII termios guard
but is not asserted by the headless matrix runner.

## Protocol challenge, deadline, retry, rate and replay

Use the existing `mxcat.v1.control` reliable ordered DataChannel. WebRTC
supplies the authenticated encrypted transport; TOTP is an application-level
authorization policy. Require the base Matrix and DTLS checks before
requesting user input.

1. The encrypted Matrix grant announces `totp-v1` only. No secret name, seed,
   code or OTP challenge appears in Matrix. A device-only client returns an
   unsupported-method error and never retries under `device-v1`. The listener
   validates its own policy even if a client omits the requirement.
2. Enter `Authorizing` after the bound HELLO. Reserve capacity but permit no
   TCP socket, stream, heartbeat lease or application payload. Generate a
   fresh random 128-bit challenge ID. Bind it server-side to the authenticated
   peer key, service instance, session, policy generation and one WebRTC
   connection. Set a 60 s absolute monotonic deadline for the entire
   authorization phase, separate from the default 30 s handshake timer. A
   retry never resets this deadline.
3. `AUTH_CHALLENGE` carries session ID, challenge ID, method and remaining
   milliseconds. `AUTH_RESPONSE` echoes both IDs with the six-digit string.
   Use the existing authenticated control encoding and a strict 1 KiB frame
   cap. Reject duplicates, out-of-order frames, unknown fields and
   cross-session replies. Never hash a six-digit code as a substitute for
   secure transport.
4. Only the attached job owner can answer a prompt. Carry secret bytes through
   a dedicated private IPC request scoped to the job and nonce. Keep them out
   of replayable event streams, status, traces, exceptions and debug derives.
   Use a single-use Android callback with the same contract. The client never
   stores the seed.
5. On rejection consume that challenge ID. Interactive clients may receive a
   fresh challenge within the same overall deadline and attempt limits. After
   the final failure send generic `AUTH_DENIED`, invalidate the pending grant
   and release capacity exactly once. On cancellation, timeout, revocation,
   IPC loss or policy change cancel the verifier and discard stale
   completions.
6. On success atomically record consumption, then recheck session ownership,
   peer trust and current policy generation before issuing the private session
   permit and READY. If delivery fails, the code remains consumed. Starting
   another TCP stream under a live permit needs no prompt. Closing or replacing
   that WebRTC session destroys the permit.

The challenge ID prevents protocol mix-ups. A conventional TOTP code is not
cryptographically bound to a session and can be phished or relayed. A
compromised listener or compromised phone holding both credentials is outside
the protection offered by this feature. Keep OpenCode's own login enabled.

### Verification, replay and rate algorithm

- Use wall-clock Unix time only to calculate TOTP steps. Use a suspend-aware
  monotonic clock for interactive deadlines. Reject invalid system time (zero
  or beyond year 9999). Allow a maximum of one past or future step, checking
  current time first. Warn on locally detected clock jumps. Never
  automatically widen the window.
- Before verifying, consult durable rate limits per requester and per factor.
  Start with three attempts per session, five failures per peer and factor in
  five minutes and ten failures across the factor in five minutes. Apply a
  five-minute cooldown on reaching a threshold. Bound state size and test
  denial of service against shared profiles.
- Compare all candidate codes using a vetted constant-time operation. Never
  expose the matched step, reason for mismatch or remaining secret material to
  the peer.
- Serialize validation and updates across all services using the same secret
  generation. Accept only a matching step strictly newer than the highest
  consumed step. A compare-and-update transaction must succeed durably before
  any READY. Include local verify and enrollment confirmation in the same
  replay policy. Commit failed-attempt accounting durably. A failed commit
  means no admission.
- Keep monotonic high-water steps on backward clock changes. A previously
  accepted future step can delay the next usable code. On daemon restart
  preserve counters. On secret rotation use a new generation and invalidate all
  grants for the old generation.

The core/protocol contract and `mxcat-totp` pure policy implement these
constants, state shapes and pure helpers. The feature-gated runtime wires
durable transactional persistence, cross-process serialization, monotonic
rate windows with clock-jump warnings, an external rollback anchor and
WebRTC challenge/deadline/attempt enforcement; deterministic runtime tests
cover timeout/late approval, attempt exhaustion, delivery-failure
consumption, rotation/revoke/lock invalidation and forged READY rejection.

## Storage, vault and keyring headless fallback

| Material | Location and access |
|---|---|
| Nonsecret configuration | `$XDG_CONFIG_HOME/mxcat/config.toml`, conventionally `~/.config/mxcat/config.toml` |
| Installation state | `$XDG_STATE_HOME/mxcat/<profile>/`, conventionally `~/.local/state/mxcat/<profile>/`, directory `0700`, files `0600` |
| Matrix access and refresh tokens, SDK store key | Existing protected session storage. Keep SDK crypto data in its encrypted persistent store |
| TOTP seeds, key generations and replay counters | Listener-only encrypted transactional storage under the profile. No plaintext fields in TOML or world-readable SQLite |
| Rate counters and policy bindings | Transactionally protected local state. Bind to the profile, factor identity and service. No secrets in filenames |
| Rollback anchor and binding marker | Nonsecret generation metadata plus vault-key authenticated proof and service marker under `$XDG_CONFIG_HOME/mxcat/totp-anchors/<profile>.{anchor,bindings}` (`0600`), outside the state profile tree |
| Vault wrapping key | Linux Secret Service when available. Headless systems use an authenticated encrypted vault protected by a passphrase-derived key |
| Authenticator copy | User's authenticator application. Never place the seed in the connecting mxcat installation or Matrix |
| Future Android client | Android Keystore protects local Matrix credentials. Hold entered codes transiently and exclude sensitive UI state from backups |

Store a random vault key separately from encrypted data. Use a maintained
authenticated-encryption and key-management implementation with distinct keys
for Matrix credentials and TOTP storage. For passphrases use Argon2id with a
fresh salt and versioned, benchmarked parameters. Protect journal files and
backups to the same level. Fail closed if secure storage is unavailable. No
default password. Avoid plaintext temporary files, core dumps, command history
and raw crypto error dumps. Minimize copies and zeroize secret buffers where
possible. Do not claim perfect memory erasure.

Implemented `mxcat-totp` vault details:

- Versioned XChaCha20-Poly1305 envelopes with distinct HKDF-SHA256 `matrix`
  and `totp` key namespaces, a random 32-byte vault key, and per-envelope
  fresh nonces.
- Argon2id v19 passphrase wrapping with a fresh 16-byte salt and OWASP baseline
  parameters (`m_cost = 19456 KiB`, `t_cost = 2`, `p_cost = 1`), validated and
  bound into wrapping associated data so envelopes cannot silently downgrade
  parameters.
- Owner-only atomic file storage (`0700` directories, `0600` files), previous
  encrypted envelope backups at the same protection level, and fail-closed
  rollback/inconsistency markers.
- The rollback anchor lives under the config directory, contains plaintext
  generation metadata for locked-vault consistency checks plus a vault-key
  authenticated `anchor` proof envelope, and is verified on unlock. Any
  missing, forged, stale, mismatched or key-mismatched anchor fails closed;
  there is no automatic one-generation rollback. The nonsecret binding marker
  is written fail-closed before a binding transaction and synchronized from
  committed vault data. Restoring a full state-profile/state-root backup is
  detected because the anchor stays in the config path; restoring the whole
  user tree together can also restore an old anchor, which remains an
  unavoidable backup-restore limitation.
- Optional Linux Secret Service keyring behind the `keyring` Cargo feature,
  fail-closed to the passphrase vault when unavailable. The keyring backend is
  not permitted for bind, unbind or loss-of-authenticator recovery
  administrative mutations; those require the passphrase vault. Keyring
  dependencies are target-gated to Linux; Android metadata must not include
  `keyring`, `zbus` or `secret-service` packages.
- The existing Matrix profile credential store remains its own self-contained
  PBKDF2-HMAC-SHA256/HMAC-SHA256 construction with no OS keyring backend;
  runtime/CLI integration of the TOTP vault and keyring adapter is compiled
  only with the non-default `totp-v1` feature and fails closed when disabled.

Lock cancels all jobs for the installation and closes stores before dropping
key handles. Document when manual unlock is required after reboot. Restore from
an old backup can roll replay state backward. Keep protected services disabled
until re-enrolled after such restoration.

## Local signaling rejection of required TOTP

Local `direct` and `mdns` modes use `local-mtls-v1`, not Matrix `device-v1`
and not TOTP. Local modes do not authenticate a Matrix user and do not create
Matrix device identifiers.

- Stronger or future policy such as required TOTP is rejected rather than
  weakened. Core/protocol validation preserves or rejects stronger policy;
  runtime local validation rejects a `totp-v1` request with
  `AUTH_UNSUPPORTED`/`LOCAL_POLICY_UNSUPPORTED`.
- Never fall back from a required TOTP service to local mTLS, and never
  downgrade a Matrix `totp-v1` policy to `device-v1`.
- `--2fa` remains outside the local-signaling implementation. `--2fa` or
  `--2fa-stdin` combined with local `direct`/`mdns` signaling fails before
  daemon IPC, and local modes reject required TOTP instead of accepting it as
  a no-op.

Evidence: `crates/mxcat-core/tests/totp_authorization.rs` local refusal cases,
`crates/mxcat-core/tests/local_signaling.rs::policy_method_substitution_is_rejected_without_weakening_matrix`,
`crates/mxcat-protocol/tests/local_signal.rs::local_grant_accepts_only_local_method_and_matrix_rejects_it`,
and `crates/mxcat-runtime/src/local_signaling.rs` local validation rejection
tests. See [Local signaling](local-signaling.md).

## Matrix default and feature gates

- Matrix remains the default signaling backend and `device-v1` remains the
  default authorization method. Unprotected device-only services are
  unaffected.
- The `local-signaling` Cargo feature remains default-off on `mxcat-cli` and
  `mxcat-runtime`; enabling it does not enable TOTP.
- The `totp-v1` Cargo feature exists on `mxcat-runtime` and `mxcat-cli`, is
  default-off, and keeps the device-only default when disabled. Feature-off
  builds reject TOTP requests, stored TOTP policy and TOTP CLI commands/flags
  fail-closed. `tests/2fa/features.py` parses the Cargo manifests and verifies
  that `totp-v1` is not enabled by any default feature set and that
  `device-v1` remains the core default.
- CI `totp-v1-off` runs the default feature-off core/protocol/TOTP/CLI/runtime
  checks and matrix; CI `totp-v1-on` detects `totp-v1` and, when present, runs
  feature-on runtime/CLI tests and matrix evidence including `totp-v1` and
  `totp-v1` plus `local-signaling` combinations, otherwise it records an
  explicit SKIP notice and summary instead of claiming feature-on coverage.
- Feature-off builds must reject TOTP policy/flags fail closed; a security
  option is never accepted as a no-op. Feature-on builds must preserve local
  signaling rejection of required TOTP.
- `mxcat-totp` is a workspace crate with empty default features; its optional
  `keyring` feature is Linux-only and must stay off by default and absent from
  Android dependency metadata. The existing `android-arm64` CI job remains the
  NDK compile probe; `totp-v1-off` also checks filtered Android dependency
  metadata for absent Linux keyring packages.

## Compatibility, upgrade and downgrade table

| Combination | Expected behavior | Current evidence/state |
|---|---|---|
| `device-v1` listener and `device-v1` connector, Matrix | Accept; unprotected default unchanged | Contract/core tests; runtime existing device-only path |
| `totp-v1` listener and `device-v1` connector, Matrix | Reject with unsupported-method error; never retry under `device-v1` | Core/protocol contract and runtime challenge/feature-off tests |
| `device-v1` listener and TOTP-capable connector, Matrix | Accept device-only without prompting; listener policy is authoritative | Core/protocol contract, runtime/CLI job mapping and feature-off tests |
| `totp-v1` listener and `totp-v1` connector, Matrix | `AUTH_CHALLENGE`/`AUTH_RESPONSE` on authenticated WebRTC control; no Matrix OTP data | Core/protocol/crypto and runtime E2E challenge/response tests; CLI stdin/terminal flows |
| Required TOTP in local `direct`/`mdns` mode | Reject; never weaken to `local-mtls-v1` | Core/protocol/runtime local validation and CLI local-rejection tests |
| Previous release with unknown mandatory policy data | Reject rather than ignore or strip policy | Policy schema version contract and runtime unsupported-policy fail-closed tests; real previous-release test pending |
| Downgrade a protected profile to older software | Fail closed; do not delete policy files to regain access | Recovery/compatibility fixtures and feature-off stored-policy fail-closed tests; previous-release execution pending |
| Upgrade listener and connector | Upgrade both before enabling a protected service; unprotected services retain device-only compatibility | Documented procedure; runtime/CLI capability and sticky-policy tests |
| Full installation reset or old binary with separate state | Treat as a new deployment requiring explicit local administrative checks | Sticky policy contract and runtime/CLI restart tests |
| Restore old backup or roll replay state backward | Fail closed on rollback/inconsistency; keep protected services disabled until re-enrolled | `mxcat-totp` vault tests and runtime external-anchor/rollback tests |
| Android client | Screens and lifecycle pending; no APK or Keystore implementation exists | F14 pending |

## Backup rollback and recovery runbook

These procedures describe required behavior and the available crypto,
contract, runtime and CLI safeguards; local administrative operations run
through the feature-gated CLI commands and runtime IPC.

1. **Restored backup or rollback marker.** If encrypted state or a backup from
   an older generation is restored, the vault detects rollback or
   inconsistency and fails closed. Do not re-enable protected services. Keep
   them disabled and re-enroll a new confirmed credential on the listener
   after local administrative authorization. Restoring state can roll replay
   state backward; treat old replay counters as invalid.
2. **Lost authenticator.** There is no remote recovery path. On the listener
   machine, local owner OS/vault reauthentication plus a clear warning starts
   local recovery with a new confirmed credential. Rotation creates a new
   generation and invalidates old sessions, grants and challenges. Update the
   authenticator before reconnecting.
3. **Lost vault passphrase.** There is no plaintext fallback and no keyring
   bypass for a headless passphrase vault. Discard the TOTP vault/profile state
   on that listener installation, re-enroll a fresh credential locally and
   re-approve peers. Never delete only a marker file.
4. **Rotation failure or interruption.** Preserve the old working secret; do
   not overwrite it partially. Retry with a fresh pending seed. Pending seeds
   expire after five minutes and are discarded after cancellation or three
   failed confirmations. Runtime tests cover wrong/nonce-rejected, exhausted,
   expired and persistence-failed `rotate_confirm`, proving the old generation
   and bindings remain active while the staged new seed is not accepted.
5. **Locked vault, missing secret, unreadable policy or stale daemon.** Do not
   advertise the protected service. Unlock locally or repair/re-enroll; an
   unreadable policy, missing bound secret or incompatible daemon prevents
   advertisement and fails closed.
6. **Clock rollback or power loss near commit.** Previously accepted steps
   remain consumed; a failed durable commit means no admission. Correct the
   system clock or re-enroll after a rollback marker. Never widen the skew
   window automatically. A stale/forged anchor or marker/anchor mismatch after
   an interrupted commit is fail-closed and requires explicit local recovery;
   there is no automatic rollback.
7. **Keyring-backed vault administration.** Bind, unbind and recovery are
   disabled for the OS-keyring backend. Use a passphrase-backed vault for
   local TOTP administration; normal rotation with a current code remains
   available with the unlocked keyring vault.
7. **Lost or revoked Matrix device.** Existing Matrix account recovery and
   device verification still apply; signing in does not verify a new Matrix
   device, and an own-profile `verified=true` line is a local self-view. New
   logins default to `mxcat on <hostname>` unless
   `--device-name`, `MXCAT_DEVICE_NAME`, or `[login] device_name` overrides it;
   rename existing devices in Element or the homeserver device manager. Verify
   one current Element session first when no verified device remains, verify
   the new device in Element or with outgoing `mxcat verify --device` (Chrome
   Element worked live; Android Element X stalled after request acceptance),
   approve it on the peer and revoke the obsolete device; see
   [Authentication](authentication.md). TOTP is an additional factor and does
   not recover a Matrix account.

Fixtures and expectation checks:
`tests/2fa/runbook-fixtures.json` and
`tests/2fa/runbook_fixture_selftest.py`.

## Security, privacy and leak guarantees

- Never place seeds, codes, passphrases, QR payloads or `otpauth` URIs in
  command arguments, environment variables, logs, shell history, status,
  replayable events, traces, exceptions, panic output, Matrix events or
  version control.
- `mxcat-totp` secret types redact `Debug`, errors use static messages and do
  not echo inputs, and secret buffers are zeroized on drop where practical.
  Perfect memory erasure is not claimed.
- Enrollment QR rendering is in-memory and terminal-only. No export command,
  image file, JSON field or web service may expose the URI/QR.
- `tests/2fa/leak-scan.py` scans supplied log/status/history/Matrix-fixture
  directories for seed, code, passphrase, URI, secret-assignment, QR and
  private-key markers, and its self-test proves both clean and leaky cases.
  Findings report paths and categories only, never matched values; failure
  output prints only sanitized finding category counts. CI keeps compiled
  binaries outside the scanned artifact directory so only sanitized JSON
  artifacts are scanned.
- `--repo-check` rejects tracked generated secret/key/QR artifacts under the
  2FA test/example/doc paths and any literal synthetic secret URI or
  secret-assignment from the fixture. Git history scanning remains covered by
  the existing `secret-scan` gitleaks job.
- Passphrases and TOTP codes never travel in generic JSON IPC. Secret-bearing
  client requests use the private binary frame (`MXCATCV1`, request-ID bound),
  `SecretText` has no general serializer, generic JSON secret-bearing frames
  are rejected, strict JSON duplicate-key rejection applies to control and IPC
  decoders, and buffers are zeroized where practical. Enrollment QR delivery is
  bound to the connection, request ID, enrollment ID and nonce and rendered
  only on a trusted CLI terminal. The daemon cannot attest that a same-UID
  process owns a controlling TTY, so same-UID isolation of QR display or
  passphrase-authenticated administration relies on OS permissions; use
  separate OS users where that boundary matters.
- The listener reserves capacity and performs no TCP socket, stream, heartbeat
  lease or application payload activity before READY. The challenge ID binds
  the response to peer key, service instance, session, policy generation and
  connection; a successful code is consumed durably before admission and stays
  consumed if READY delivery fails.
- A compromised listener or compromised phone holding both factors, or a user
  entering a code on a malicious prompt, is outside the protection offered by
  TOTP. Keep application login enabled and verify prompts only on expected
  devices.

## F01-F14 acceptance matrix

This table distinguishes implemented contract/crypto/fixture evidence from
runtime/CLI execution evidence and external/Android work. The machine-readable
map is `tests/2fa/f01-f14-matrix.json`; run
`scripts/2fa-matrix.sh --suite all --crate-tests-passed --runtime-cli-tests-passed --require-cli --bin target/debug/mxcat --binary-revision "$(git rev-parse HEAD)" --binary-sha256 "$(sha256sum target/debug/mxcat | awk '{print $1}')"`
for sanitized PASS/FAIL/SKIP output after the documented cargo tests pass. Runtime/CLI layers require separate
cargo test execution; the runner itself runs fixture self-checks and binary
surface probes. `--bin` requires explicit `--binary-revision` and
`--binary-sha256` (and an optional `--binary-tree` checked against the
revision); the runner verifies the binary SHA-256, rejects any binary
revision/tree that differs from the workspace revision/tree, and records the
binary revision/tree separately from the workspace revision/tree, failing and
writing a `MISMATCH` artifact instead of stamping the workspace HEAD onto an
arbitrary binary. A layer that was implemented but not executed, or that has a
headless/manual/external/Android limitation, reports SKIP with its explicit
reason; SKIP is not a pass.

| ID | Scenario | Contract/crypto and fixture evidence | Overall status and SKIP rule |
|---|---|---|---|
| F01 | RFC 6238 vectors, six-digit truncation, leading zero, time boundaries | `mxcat-totp` `tests/rfc6238.rs`; `tests/2fa/totp-vectors.json` and `totp_fixture_selftest.py` | PASS at contract/crypto+fixture when crate tests are executed; runner reports SKIP if crate tests are not executed by that invocation. |
| F02 | Decode generated synthetic QR locally; disposable Google Authenticator entry | `mxcat-totp` `tests/qr_enrollment.rs`; runtime `totp_ipc`/`totp_runtime_e2e` private QR tests; CLI private-frame validation; URI template fixture | Overall SKIP: runtime/CLI private-QR enrollment is implemented and tested, but manual external Google Authenticator enrollment is not executed in this offline environment. |
| F03 | Invalid confirmation, interrupted enrollment, rotation failure | `mxcat-totp` policy/vault tests including `rollback_data_generation_restores_previous_or_removes_first`; runtime `invalid_confirmations_discard_pending...`, `rotation_switches_generation...`, `wrong_and_failed_rotate_confirm_preserve_old_generation`, `expired_rotate_confirm_preserves_old_generation`, `persistence_failed_rotate_confirm_preserves_old_generation`, `anchor_write_failed_rotate_confirm_rolls_back_and_preserves_old_generation`, `stale_or_forged_anchor_fails_closed_without_auto_rollback`, `totp_pending_seed_timer...`; runbook rotation fixture | PASS when crate and runtime/CLI tests are executed; runtime tests cover rejected begin/success, wrong-code/nonce/exhausted confirmations, expired pending seed, permission-injected vault-root commit failure (non-root), anchor/marker write failure injection (non-root, rollback preserves old generation, binding and old/new code semantics), and fail-closed stale/forged/missing/key-mismatched anchor handling without automatic rollback. |
| F04 | Device-only and TOTP-capable clients against both policies | Core `totp_authorization.rs`, `machine_admission.rs`; protocol auth/messages tests; runtime `totp_handshake`, `totp_off`, `totp_runtime_e2e`; CLI job mapping/feature-off tests | PASS when crate and runtime/CLI tests are executed. |
| F05 | Terminal, stdin LF/CRLF/EOF, malformed and oversized input | `mxcat-totp` strict parsing; protocol auth tests; `private_input_harness.py`; CLI stdin flow tests, parser/no-read/no-TTY tests | Overall SKIP: stdin LF/CRLF/EOF, malformed/overlong/leading-zero, no-read-before-challenge and missing-TTY tests execute, but the positive interactive controlling-terminal echo-off path is not executed by the headless matrix run; `--require-cli` fails if the CLI surface is demanded and absent. |
| F06 | OPEN before READY, timeout, late approval | Core deadline/retry/machine admission tests; runtime `totp_timeout_late_approval_denied_without_tcp`, `totp_forged_ready_before_challenge_rejected`; runbook fixture | PASS when crate and runtime/CLI tests are executed. |
| F07 | Two services sharing one profile submit the same code | `mxcat-totp` policy replay/CAS/restart tests; core recheck test; runtime `concurrent_shared_profile_service_instances_accept_one_replay`, `replay_rate_cooldown_shared_profile_restart...`; shared-profile fixtures | PASS when crate and runtime/CLI tests are executed. |
| F08 | Clock drift plus/minus one/two steps, rollback, power loss near commit | `mxcat-totp` skew/invalid-time/replay/vault rollback tests; runtime `rate_clock_uses_injected_monotonic...`, `totp_ipc_clock_jump_warns...`, external-anchor rollback tests; shared-profile clock fixtures | PASS when crate and runtime/CLI tests are executed; power-loss/rollback markers are covered by vault/runtime tests. |
| F09 | Rapid failures across reconnects and devices | `mxcat-totp` rate/cooldown/window tests; runtime `replay_rate_cooldown_shared_profile_restart...`, `rate_threshold_failures_deny_immediately_at_fifth_and_tenth`, `fifth_and_tenth_rate_thresholds_deny_without_new_challenge`, `totp_ipc_clock_jump_warns...`; shared-profile rate fixtures | PASS when crate and runtime/CLI tests are executed; the 5th peer/factor and 10th factor failure return immediate denial/cooldown with no extra challenge. |
| F10 | Restart without flag, locked vault, missing secret, stale daemon, unsupported policy | Core sticky helpers; runtime `sticky_binding_device_default_and_admin_bind_unbind`, `locked_vault_and_policy_mismatch_fail_closed_never_device_v1`, `keyring_admin_paths_fail_closed_and_passphrase_backend_requires_it`, `totp_handshake`, `totp_off`, `totp_ipc_enrollment_cancel_and_lock_state`, `backup_rollback_and_corruption_fail_closed`; CLI `keyring_backend_admin_paths_fail_closed_without_user_presence`, `passphrase_backend_admin_path_requires_nonempty_passphrase`; runbook fixtures | PASS when crate and runtime/CLI tests are executed; keyring bind/unbind/recovery fails closed with `AUTH_UNSUPPORTED` (no user presence), the passphrase vault rejects missing/empty reauthentication, and locked-vault/policy mismatch never advertises `device-v1`. |
| F11 | Logs, shell history, status, panic output, Matrix events, synthetic stores | `mxcat-totp` secret-hygiene/debug-redaction tests; runtime `encrypted_store_permissions_and_secret_hygiene` and profile secret scans; CLI output/no-leak tests; `leak-scan.py` self-test and repository check | Overall SKIP: synthetic stores, CLI output/no-leak and leak-scan checks execute, but live Matrix event capture, shell-history inspection and panic-output capture are not generated by the offline matrix run. |
| F12 | Many browser connections, lost session, new client takeover after timeout | Core approval/recheck/multi-client admission tests | Overall SKIP: runtime TOTP browser/multi-client session-takeover harness is not implemented; only core contract multi-client admission tests exist. |
| F13 | Rotate, revoke, lock or cancel during pending verification | Core rotation/revocation test; policy rotation tests; runtime `normal_rotation_requires_and_consumes_current_code`, `totp_active_session_invalidated_by_rotation_and_revoke`, `totp_lock_closes_active_session_and_locks_vault`, enrollment cancel; shared-profile/runbook fixtures | PASS when crate and runtime/CLI tests are executed. |
| F14 | Android foreground/background, rotation, prompt dismissal, process termination | Core challenge-binding contract only; runbook Android-lifecycle fixture expectations | Overall SKIP: no Android app, UI, Keystore or lifecycle handler exists. |

### CI jobs and skip rules

| Job | Behavior |
|---|---|
| `totp-v1-off` | Runs `mxcat-core`, `mxcat-protocol`, `mxcat-totp`, default `mxcat-runtime` and default `mxcat-cli` tests with feature-off defaults, verifies `totp-v1` is default-off and `device-v1` remains default, checks Android filtered dependency metadata for absent Linux keyring packages, also runs local-signaling CLI tests/builds, and runs the 2FA fixture matrix with crate evidence (runtime/CLI feature-on cases stay SKIP because feature-on tests are not executed here). Compiled binaries stay outside the sanitized artifact directory; the leak scan covers only JSON artifacts. |
| `totp-v1-on` | Detects the `totp-v1` Cargo feature. When present, runs feature-on core/protocol/totp/runtime/CLI tests and builds for default, `totp-v1`, `totp-v1` plus `local-signaling`, and all-features combinations, builds the feature-on binary, and runs the 2FA matrix with `--require-cli --crate-tests-passed --runtime-cli-tests-passed`. When absent, emits an explicit SKIP notice and summary; no feature-on pass is claimed. |
| `totp-v1-gates` | TOTP-specific MSRV (Rust 1.96) checks/tests for core/protocol, `mxcat-totp --all-features`, feature-on CLI/runtime and workspace gates, plus REUSE lint and cargo-deny check, complementing the existing workspace-wide `minimum-rust`, `reuse` and `deny` jobs. |
| `totp-v1-leak-scan` | Runs the leak-scan self-test, repository generated-secret check, fixture self-checks and matrix leak suite; no Matrix credentials or network secrets are used. |

Existing `stable`, `minimum-rust`, `all-features`, `protocol`, `fuzz`, `docs`,
`secret-scan`, `android-arm64`, `linux-arm64`, `reuse`, `deny` and
`local-signaling-*` jobs are preserved. No job requests live Matrix
credentials or contacts public infrastructure.

## Android lifecycle (pending)

No Android app, UniFFI/FFI crate, Gradle project, Keystore integration or APK
exists. F14 requires that a future Android client:

- Prompt only for the attached job owner; hold entered codes transiently and
  exclude sensitive UI state from backups and saved-state snapshots.
- On backgrounding, rotation, prompt dismissal, screen lock or process
  termination, persist no code or seed and submit no duplicate response; a
  cancelled/consumed challenge requires a fresh challenge within the original
  deadline/attempt limits.
- Use a single-use callback for the challenge response; duplicate invocation
  must be rejected.
- Recover explicitly: the user must reconnect and complete verification again;
  never transfer an old session or partial code.
- Protect local Matrix credentials with Android Keystore and keep keyring
  Linux-only metadata absent from Android builds.

These requirements are recorded in `tests/2fa/runbook-fixtures.json` and
checked by `runbook_fixture_selftest.py`; Android runtime execution remains
pending. See [Android milestone](android.md).

## References

- [RFC 6238 — TOTP](https://www.rfc-editor.org/rfc/rfc6238.html) and
  [RFC 4226 — HOTP](https://www.rfc-editor.org/rfc/rfc4226.html)
- [Google Authenticator key URI format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format)
- [NIST SP 800-63B — OTP limitations, replay and rate limiting](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [RFC 8831 — WebRTC Data Channels](https://www.rfc-editor.org/rfc/rfc8831.html)
- [clap optional values and require_equals](https://docs.rs/clap/latest/clap/struct.Arg.html#method.require_equals)
- [Authentication and approval](authentication.md),
  [Security](security.md), [CLI reference](cli.md),
  [Protocol v1](protocol-v1.md), [Local signaling](local-signaling.md),
  [Testing and verification](testing.md), [Dependencies](dependencies.md)
- [2FA test infrastructure](../tests/2fa/README.md) and
  [2FA synthetic examples](../examples/2fa/README.md)
