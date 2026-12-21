<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# Optional TOTP authentication

This page documents the optional TOTP authentication feature. The `mxcat 2fa` commands and `--2fa` flags work only when built with the non-default `totp-v1` Cargo feature; default builds reject TOTP requests, stored TOTP policy, and reserved identifiers/flags fail-closed. Android lifecycle work and manual external authenticator enrollment remain pending.

## Feature gate and defaults

- Matrix remains the default signaling backend and `device-v1` remains the default authorization method. Unprotected device-only services are unaffected.
- The `local-signaling` Cargo feature remains default-off on `mxcat-cli` and `mxcat-runtime`; enabling it does not enable TOTP.
- The `totp-v1` Cargo feature exists on `mxcat-runtime` and `mxcat-cli`, is default-off, and keeps the device-only default when disabled. Feature-off builds reject TOTP requests, stored TOTP policy, and TOTP CLI commands/flags fail-closed.
- `mxcat-totp` is a workspace crate with empty default features; its optional `keyring` feature is Linux-only and stays off by default and absent from Android dependency metadata. `mxcat-runtime` requests `mxcat-totp/keyring` only through a Linux target-scoped dependency entry, so the feature is not forwarded unconditionally.
- Feature-off builds must reject TOTP policy and flags fail-closed; a security option is never accepted as a no-op. Feature-on builds preserve local signaling rejection of required TOTP. Default builds have no `authz.totp-v1` capability; a feature-on CLI requires the daemon to advertise it before sending TOTP management (`2fa`), `lock`, `unlock`, or explicit `--2fa`/`--2fa-stdin` job requests. Plain Matrix `listen`/`connect` without TOTP flags skip the CLI capability probe so unprotected jobs stay compatible with a feature-off daemon; the daemon still rejects a stored TOTP policy fail-closed and never downgrades to `device-v1`.

## Enrollment and QR TTY rules

The listener generates the profile locally. No user-supplied key file, seed export, or import path is part of the design.

- Generate 20 random bytes with the operating-system cryptographic RNG. Use RFC 6238 with HMAC-SHA-1, six digits, Unix epoch, and a 30 s interval. Encode the seed as unpadded uppercase Base32.
- Build the `otpauth` payload in memory. Percent-encode the label components and query parameters separately. The canonical template is:

```text
otpauth://totp/mxcat:WORK-opencode?secret=<seed-base32>&issuer=mxcat&algorithm=SHA1&digits=6&period=30
```

- Render the QR offline to a trusted interactive terminal only. Never pipe it through a web service, save an image, print the URI, expose an export command, or include it in JSON. No external QR service is used; the `mxcat-totp` crate renders Unicode terminal QR text in memory and tests local decoding with synthetic payloads.
- Query the controlling terminal width before displaying anything. If any QR row would exceed the terminal columns (including with maximum-length Unicode labels), fail closed with `INVALID_REQUEST` before the warning/QR is written and cancel the pending enrollment; never emit a wrapped, undecodable matrix.
- Wrap the QR matrix in explicit black-on-white SGR attributes and reset them afterwards so terminal light/dark palettes cannot invert the polarity. Tests assert the SGR prefix/reset and decode the rendered matrix under simulated dark and light terminal palettes while preserving the committed leak-scanner fixture.
- Reject redirected enrollment without a controlling terminal. Warn that scrollback, terminal multiplexers, session recording, and authenticator cloud synchronization may retain the secret. Erasing the visible QR cannot guarantee deletion from those copies.
- Prompt for a current six-digit code with echo disabled after the QR is shown. A successful confirmation activates the named profile and consumes its time step; wait for the next displayed code before the first connection. Rejected, overlong or cancelled TTY input flushes the remaining terminal input queue while restoring termios so pasted tails cannot be read by the shell. A broken/closed stdout during `2fa init` or `2fa rotate` cancels the pending enrollment before QR display or code confirmation.
- Keep a pending seed in memory only, expire it after five minutes, and discard it after cancellation or three invalid confirmations. Preserve the old working secret if rotation fails; never overwrite a working credential on a failed rotation.

QR delivery is implemented through a private non-JSON frame bound to the IPC connection, request ID, enrollment ID, and nonce. The CLI renders the QR payload only to a trusted interactive terminal with the warning above. Missing or mismatched private frames, redirected output, and missing controlling terminals fail closed with no QR or secret in JSON, stdout/stderr, logs, or status. The TTY check is client-side: the daemon can bind the QR to the connection, request ID, enrollment ID, and nonce, but cannot attest that a same-UID process owns a controlling terminal.

## CLI and policy lifecycle

The following commands and options are implemented in the clap model and enforced by the feature-gated runtime and CLI. A build without `totp-v1` parses the model and rejects every `2fa` subcommand, `--2fa`, `--2fa-stdin`, `lock`, and `unlock` with `AUTH_UNSUPPORTED` before configuration, daemon socket, store, or credential access.

| Command | Contract |
|---|---|
| `mxcat 2fa init -n NAME` | Create a fresh random profile, show the offline terminal QR, confirm a current code, and refuse overwrite. |
| `mxcat 2fa list` | Show local profile names, binding names, and state. Never show secrets, URIs, or codes. |
| `mxcat 2fa verify -n NAME` | Perform a local verification test under the same replay and rate controls. Consume a successful step. |
| `mxcat 2fa rotate -n NAME` | Query `totp_list` for the vault backend, prompt for the current authenticator code (normal rotation; keyring or passphrase vault) or require explicit `--recovery` confirmation without a current code and a passphrase-backed vault, stage a new secret, confirm it, atomically switch generations, and invalidate old sessions and outstanding challenges. Recovery returns and displays a distinct local warning. |
| `mxcat 2fa remove -n NAME` | Refuse if bound. Require local confirmation and one current code on the controlling terminal before deletion. |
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

- Use `-n/--name` for management selectors. Apply the base profile and global options. The global `--profile` selects a Matrix installation; a factor name selects one credential inside that installation. Factor names and service names use the same case-sensitive `^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$` grammar. Issuer labels are 1..128 bytes and account labels 1..256 bytes without `:` or control characters.
- Parse `--2fa` with an optional equals-only value using clap `num_args(0..=1)` and `require_equals(true)`. Bare `--2fa` always means the service's own name. In `mxcat listen --2fa foo -p 4096`, `foo` is the positional service. An explicit factor always needs the equals sign.
- Reject empty, repeated, and conflicting flags. There is no `--no-2fa` override and no client-side switch that disables a listener requirement.
- `mxcat connect foo --2fa-stdin` fails without consuming input when the listener requires no code.

### Sticky local policy

- Creating a secret alone does not bind it. A service that has never been protected retains the device-only default.
- Once bound, omitting `--2fa` still requires that factor. Explicit `--2fa=FACTOR` validates the binding marker against the persisted bindings before adding a binding, rejecting missing, altered or target-naming unbacked markers fail-closed. On restart or reuse of that service name on the same listener installation, show the effective policy.
- The name remains reusable without any global registration. No policy follows the name to a different machine; re-enroll before using a replacement listener.
- An unreadable or missing policy record, locked vault with any initialized binding marker, missing bound secret, policy or binding mismatch, marker or anchor mismatch, or incompatible daemon must prevent advertisement. Fail closed; a locked vault with a bound service or missing policy never advertises `device-v1`.
- Bind/unbind use the pending binding marker plus vault and policy rollback; they refuse an active listener or session and are serialized with listener start by a lifecycle lock. `authz.device-v1` authorization rejects a stored TOTP policy record.
- Keep binding metadata through logout. Treat a full installation reset or an older binary with separate state as a new deployment requiring explicit administrative checks.
- Only a local owner authenticated through the vault passphrase can administer protected bindings or run loss-of-authenticator recovery. The optional OS-keyring backend is disabled for bind/unbind/recovery because it cannot prove user presence; normal rotation with a current code may use the unlocked keyring vault. Require a current code for normal replacement or removal.
- For loss of the authenticator, allow explicit local recovery with passphrase-vault reauthentication (the OS-keyring backend is disabled for recovery), a clear warning, and a new confirmed credential. Never authorize recovery by remote approval, Matrix login alone, or an ordinary authenticated forwarding session. Log only the local administrative action and outcome. Fail closed if recovery authority cannot be established.

## Private input (`--2fa-stdin`) contract

The interactive default reads from the controlling terminal and restores the terminal state on every exit path, including SIGINT, SIGTERM, and SIGHUP: a shared signal-aware prompt wrapper installs signal handling before echo is disabled, cancels the blocking prompt, and waits without a fixed timeout for the blocking prompt to drop its RAII termios guard and restore the original flags. The guard also discards unread terminal input (`tcflush(TCIFLUSH)`) before restoring termios on error, timeout, cancel or overlong input. Passphrase prompts reject input longer than 1024 bytes with `INVALID_REQUEST` and drain the overlong line instead of truncating and accepting it. PTY tests assert echo restoration for passphrase and TOTP code prompts under each signal and assert that pasted malformed/overlong line tails leave no readable input. If no terminal is available, fail with `AUTH_INPUT_REQUIRED` and instructions for explicit stdin use.

With `--2fa-stdin`:

- Read exactly one line only after the verified challenge. Never read before the listener has sent `AUTH_CHALLENGE` and the client has verified the authenticated WebRTC control channel.
- Preserve leading zeros. Accept LF, CRLF, or EOF after exactly six ASCII digits.
- Reject spaces, signs, Unicode digits, internal or trailing characters, overlong input, and premature EOF. Bound input length and time.
- Never print the code. If stdin is a terminal, disable echo there too. Apply no retry on stdin failure; a malformed or failed stdin read ends the attempt.
- A script should use a protected pipe from a trusted source. Never pass a code through arguments, environment variables, logs, or shell history. Keep interactive prompts separate from machine-readable output.

CLI tests execute stdin LF/CRLF/EOF, malformed, overlong/leading-zero, and no-read-before-challenge flows with synthetic fixtures without live Matrix credentials; positive interactive terminal echo-off operation is covered by the implementation and RAII termios guard, while the headless matrix runner does not assert it.

## Protocol challenge, deadline, retry, rate, and replay

Use the existing `mxcat.v1.control` reliable ordered DataChannel. WebRTC supplies the authenticated encrypted transport; TOTP is an application-level authorization policy. Require the base Matrix and DTLS checks before requesting user input.

1. The encrypted Matrix grant announces `totp-v1` only. No secret name, seed, code, or OTP challenge appears in Matrix. A device-only client returns an unsupported-method error and never retries under `device-v1`. The listener validates its own policy even if a client omits the requirement.
2. Enter `Authorizing` after the bound HELLO. Reserve capacity but permit no TCP socket, stream, heartbeat lease, or application payload. Generate a fresh random 128-bit challenge ID. Bind it server-side to the authenticated peer key, service instance, session, policy generation, and one WebRTC connection. Set a 60 s absolute monotonic deadline for the entire authorization phase, separate from the default 30 s handshake timer. A retry never resets this deadline.
3. `AUTH_CHALLENGE` carries session ID, challenge ID, method, and remaining milliseconds. `AUTH_RESPONSE` echoes both IDs with the six-digit string. Use the existing authenticated control encoding and a strict 1 KiB frame cap. Reject duplicates, out-of-order frames, unknown fields, and cross-session replies. Never hash a six-digit code as a substitute for secure transport.
4. Only the attached job owner can answer a prompt. Carry secret bytes through a dedicated private IPC request scoped to the job and nonce. Keep codes out of rendered events, status, traces, exceptions, and debug derives; the single-use prompt nonce is issued in the owner-scoped local IPC event frame and returned only in the bound private `totp_respond` request frame, and is never rendered. Use a single-use callback with the same contract on future Android. The client never stores the seed.
5. On rejection consume that challenge ID. Interactive clients may receive a fresh challenge within the same overall deadline and attempt limits. After the final failure send generic `AUTH_DENIED`, invalidate the pending grant, and release capacity exactly once. On cancellation, timeout, revocation, IPC loss, or policy change cancel the verifier and discard stale completions.
6. On success atomically record consumption, then recheck session ownership, peer trust, and current policy generation before issuing the private session permit and READY. If delivery fails, the code remains consumed. Starting another TCP stream under a live permit needs no prompt. Closing or replacing that WebRTC session destroys the permit.

The challenge ID prevents protocol mix-ups. A conventional TOTP code is not cryptographically bound to a session and can be phished or relayed. A compromised listener or compromised phone holding both credentials is outside the protection offered by this feature. Keep application login enabled.

### Verification, replay, and rate algorithm

- Use wall-clock Unix time only to calculate TOTP steps. Use a suspend-aware monotonic clock for interactive deadlines. Reject invalid system time (zero or beyond year 9999). Allow a maximum of one past or future step, checking current time first. Warn on locally detected clock jumps. Never automatically widen the window.
- Before verifying, consult durable rate limits per requester and per factor. Start with three attempts per session, five failures per peer and factor in five minutes, and ten failures across the factor in five minutes. Apply a five-minute cooldown on reaching a threshold. Bound state size and test denial of service against shared profiles.
- Compare all candidate codes using a vetted constant-time operation. Never expose the matched step, reason for mismatch, or remaining secret material to the peer.
- Serialize validation and updates across all services using the same secret generation. Accept only a matching step strictly newer than the highest consumed step. A compare-and-update transaction must succeed durably before any READY. Include local verify and enrollment confirmation in the same replay policy. Commit failed-attempt accounting durably. A failed commit means no admission.
- Keep monotonic high-water steps on backward clock changes. A previously accepted future step can delay the next usable code. On daemon restart preserve counters. On secret rotation use a new generation and invalidate all grants for the old generation.

The core/protocol contract and `mxcat-totp` pure policy implement these constants, state shapes, and pure helpers. The feature-gated runtime wires durable transactional persistence, cross-process serialization, monotonic rate windows with clock-jump warnings, an external rollback anchor, and WebRTC challenge/deadline/attempt enforcement; deterministic runtime tests cover timeout/late approval, attempt exhaustion, delivery-failure consumption, rotation/revoke/lock invalidation, and forged READY rejection.

## Storage, vault, and keyring fallback

| Material | Location and access |
|---|---|
| Nonsecret configuration | `$XDG_CONFIG_HOME/mxcat/config.toml`, conventionally `~/.config/mxcat/config.toml` |
| Installation state | `$XDG_STATE_HOME/mxcat/<profile>/`, conventionally `~/.local/state/mxcat/<profile>/`, directory `0700`, files `0600` |
| Matrix access and refresh tokens, SDK store key | Existing protected session storage. Keep SDK crypto data in its encrypted persistent store |
| TOTP seeds, key generations, and replay counters | Listener-only encrypted transactional storage under the profile. No plaintext fields in TOML or world-readable SQLite |
| Rate counters and policy bindings | Transactionally protected local state. Bind to the profile, factor identity, and service. No secrets in filenames |
| Rollback anchor and binding marker | Nonsecret generation metadata plus vault-key authenticated proof and service marker under `$XDG_CONFIG_HOME/mxcat/totp-anchors/<profile>.{anchor,bindings}` (`0600`), outside the state profile tree |
| Vault wrapping key | Linux Secret Service when available. Headless systems use an authenticated encrypted vault protected by a passphrase-derived key |
| Authenticator copy | User's authenticator application. Never place the seed in the connecting mxcat installation or Matrix |
| Future Android client | Android Keystore protects local Matrix credentials. Hold entered codes transiently and exclude sensitive UI state from backups |

Use a random vault key stored separately from encrypted data. Use maintained authenticated encryption and key management with distinct keys for Matrix credentials and TOTP storage. For passphrases use Argon2id with a fresh salt and versioned, benchmarked parameters. Protect journal files and backups to the same level. Fail closed if secure storage is unavailable. No default password. Avoid plaintext temporary files, core dumps, command history, and raw crypto error dumps. Minimize copies and zeroize secret buffers where possible. Do not claim perfect memory erasure.

Implemented `mxcat-totp` vault details:

- Versioned XChaCha20-Poly1305 envelopes with distinct HKDF-SHA256 `matrix` and `totp` key namespaces, a random 32-byte vault key, and per-envelope fresh nonces.
- Argon2id v19 passphrase wrapping with a fresh 16-byte salt and OWASP baseline parameters (`m_cost = 19456 KiB`, `t_cost = 2`, `p_cost = 1`), validated and bound into wrapping associated data so envelopes cannot silently downgrade parameters.
- Owner-only atomic file storage (`0700` directories, `0600` files), previous encrypted data-envelope backups at the same protection level, fail-closed rollback/inconsistency markers, and no retained wrapped-key backup after a passphrase rewrap.
- The rollback anchor lives under the config directory, contains plaintext generation metadata for locked-vault consistency checks plus a vault-key authenticated `anchor` proof envelope, and is verified on unlock. Any missing, forged, stale, mismatched, or key-mismatched anchor fails closed; there is no automatic one-generation rollback. The nonsecret binding marker is written fail-closed before a binding transaction and synchronized from committed vault data. Restoring a full state-profile or state-root backup is detected because the anchor stays in the config path; restoring the whole user tree together can also restore an old anchor, which remains an unavoidable backup-restore limitation.
- Optional Linux Secret Service keyring behind the `keyring` Cargo feature, fail-closed to the passphrase vault when unavailable. The keyring backend is not permitted for bind, unbind, or loss-of-authenticator recovery administrative mutations; those require the passphrase vault. Keyring dependencies and runtime feature activation are target-gated to Linux, as is `mxcat-local`'s optional `mdns` feature; the Android all-features metadata gate requires resolved `mxcat-runtime`/`mxcat-cli` `totp-v1` features plus the normal `mxcat-runtime`->`mxcat-totp` and `mxcat-cli`->`mxcat-runtime` edges (and the required TOTP packages), and forbids `keyring`, `zbus`, `secret-service`, `zbus-secret-service-keyring-store`, and `mdns-sd` packages plus `mxcat-local`->`mdns-sd` and `mxcat-totp`->`keyring` resolved edges.
- The existing Matrix profile store remains its own self-contained PBKDF2-HMAC-SHA256/HMAC-SHA256 construction with no OS keyring backend; runtime/CLI integration of the TOTP vault and keyring adapter is compiled only with the non-default `totp-v1` feature and fails closed when disabled. Passphrase rewraps remove the superseded `vault-key.vault.bak` envelope and reject any retained wrapped-key backup so the old passphrase cannot open the current or backup key envelope. Concurrent in-process keyring first-open calls are serialized so two openers cannot publish different keys for one service/account slot.

Key backend selection and rollback anchor behavior: the TOTP vault inspects its wrapped-key envelope, data envelope, and rollback anchor metadata under the exclusive `totp.lock` before creating any key material, and locked-vault listener resolution reads the binding marker, anchor and vault metadata from one locked snapshot. `2fa list` derives the reported backend from the unlocked key or persisted backend marker/wrapped-key artifacts and consults the live keyring probe only for an uninitialized vault, so later Secret Service availability changes do not misroute admin reauthentication; list also samples the wall-clock jump monitor. Linux keyring entries are scoped per profile by profile name and a SHA-256 digest of the absolute profile state directory, so first unlock of different profiles stores distinct keys and cannot overwrite another profile's vault key. An existing keyring-backed vault refuses passphrase fallback with `Incompatible` when the OS keyring is unavailable, and an existing passphrase-backed vault refuses keyring takeover with `Incompatible`; neither failure writes or overwrites stored files or keyring entries. A new passphrase-wrapped key is created only for a completely uninitialized vault under the same file lock, and an existing keyring key is opened without creating a replacement. Vault operations fail closed with `STORAGE_FAILURE`/`STORE_LOCKED` when storage is incompatible, corrupt, or locked. Lock cancels all jobs for the installation and closes stores before dropping key handles. Document when manual unlock is required after reboot. Restore from an old backup can roll replay state backward; keep protected services disabled until re-enrolled after such restoration.

## Rotation, recovery, clocks, and pending seeds

Normal rotation (`recovery = false`) requires `current_code`, validates the vault passphrase or unlocked keyring backend, and consumes the current authenticator step under the shared durable replay and rate policy before staging the new secret; verification and pending-seed staging share one locked transaction so concurrent confirmations cannot rebind stale authorization to a newer generation. Local administrative verification uses a typed durable rate key distinct from every printable remote `DeviceId`, so a peer named `local-admin` cannot collide with local rate state. After a successful `rotate_confirm` commit, policy-change notification is queued independently of audit persistence, the approval gate and client-connection lifetime so old-factor sessions are closed even when audit fails/waits or the requesting client disconnects. Loss-of-authenticator recovery (`recovery = true`) requires `confirm_recovery = true`, passphrase-backed vault reauthentication, and must omit `current_code`; it returns a distinct warning in `TotpEnrollmentStarted.warning`, logs a warning, and audits `totp:recovery_begin`. Rotation failure preserves the old working secret: rejected, expired, or failed `rotate_confirm` attempts, including vault-root commit failures and anchor/marker write failures, leave the old generation and bindings active, reject the staged new seed, and preserve old/new challenge semantics. `rotate_confirm` consumes the single-use pending seed inside the transaction closure and binds it to the staged factor generation, so concurrent confirms succeed at most once. Binding marker rollback captures and restores bytes only inside the exclusive profile transaction lock and only when the failed transaction changed the marker, so concurrent bind failures cannot erase another writer's committed marker entry. A stale or forged anchor after an interrupted commit fails closed rather than auto-rolling back. Explicit bind, unbind, and loss-of-authenticator recovery require the passphrase-backed vault: the OS-keyring backend is disabled for those mutating administrative operations with `AUTH_UNSUPPORTED`/`AdminReauthUnsupported` because a bare keyring read does not prove OS user presence. Normal rotation with a current code may still use the unlocked keyring backend; the passphrase-backed vault requires a non-empty passphrase and rejects an omitted or empty value. The 5th peer/factor failure and 10th factor-wide failure return an immediate rate-limited denial and persist the cooldown without issuing another challenge.

TOTP steps use wall-clock Unix seconds only. Rate counters, failure windows, cooldowns, and enrollment/authorization deadlines use the suspend-aware monotonic clock (injected in tests, `CLOCK_BOOTTIME` on Linux/Android), so wall-clock jumps cannot expire rate limits or cooldowns. A local wall-clock-versus-monotonic divergence beyond the jump threshold emits a local warning, is reported as `clock_jump_warning` by TOTP list, and never widens the accepted one-step skew window. Persisted rate state is bound to the boot clock domain; a domain change resets volatile rate windows with a warning instead of trusting a jumped clock.

Pending enrollment seeds live in memory only, expire after five minutes through a background purge timer, and are also purged on connection close, cancellation, lock, and three invalid confirmations. A rotated or removed generation invalidates old pending authorizations and live TOTP sessions through the actor policy-change path.

## Private IPC and secret hygiene

Enrollment QR text never appears in a generic JSON `IpcResult`, event, status, or log. `IpcRequest::TotpEnrollmentQr` is sent with `enrollment_id` and single-flow `nonce`, but the daemon validates the requesting connection and nonce and writes one non-JSON private frame before the JSON acknowledgement. The private frame uses the existing 4-byte big-endian length prefix and a binary body: magic `MXCATPV1` (8 bytes), kind `0x01` (`totp_enrollment_qr`), request ID length and bytes, enrollment ID length and bytes, payload length (u32 big-endian), and raw QR UTF-8 bytes. The frame is bounded by the 64 KiB IPC limit and bound to the call's request ID; the generic response is only `IpcResult::TotpEnrollmentQr { enrollment_id }`.

CLI integration uses `IpcClient::call_with_private(...)`, which returns `(IpcResult, Option<PrivateFrame>)`; `PrivateFrame` exposes `kind()`, `request_id()`, `enrollment_id()`, and redacted `payload()`. The CLI requires the private frame, verifies its kind, enrollment ID, and request-ID binding, rejects missing or unexpected frames, and renders `payload().expose()` only to a trusted interactive terminal with the documented scrollback/multiplexer warning. Redirected output without a controlling terminal fails enrollment; the QR is never printed through `--json`, written to files or export commands, logged, sent over Matrix, or included in events. Generic `IpcClient::call` and `recv_server_frame` reject unexpected private frames fail-closed.

Passphrase- and TOTP-code-bearing requests (`Login`, `Unlock`, `TotpInitConfirm`, `TotpVerify`, `TotpRotateBegin`, `TotpRotateConfirm`, `TotpRemove`, `TotpBind`, `TotpUnbind`, `TotpRespond`) never travel as JSON. The client sends a binary private request frame body under the same 4-byte length prefix with magic `MXCATCV1`, protocol version, kind byte, request ID, and length-prefixed request fields; secret fields are encoded as raw bytes in a zeroizing buffer. `SecretText` has no `Serialize`/`Deserialize` implementation, and serde omits secret fields from generic IPC request serialization. The daemon rejects a generic JSON frame for any secret-bearing request kind (`INVALID_REQUEST`), rejects strict JSON duplicate keys and unknown/non-canonical fields, and decodes private frames only for their strict binary layout. Nonce, job, and connection bindings are validated by the owning flow (enrollment nonce and connection, connector job owner and prompt nonce); the single-use enrollment and challenge nonces are issued in owner-scoped JSON IPC frames (`TotpEnrollmentStarted` and `TotpChallenge`) and returned in bound follow-up request fields (`TotpEnrollmentQr` and `TotpInitCancel` serialize `enrollment_id`/`nonce` in the generic request schema; `TotpInitConfirm`, `TotpRotateConfirm`, and `TotpRespond` carry them in the private request frame and serialize the nonce metadata field). Nonces are owner-scoped IPC request/event metadata and are never rendered in user-visible output. Generic response/event frames never contain codes, passphrases, seeds, or QR payloads. Request, response, and private-frame buffers plus parsed code types are zeroized on drop where practical; perfect memory erasure is not claimed.

The enrollment QR is delivered only through the private non-JSON `totp_enrollment_qr` response frame to the requesting connection and is rendered only by the CLI on a trusted `/dev/tty`. The TTY check is client-side: the daemon can bind the QR to the connection, request ID, enrollment ID, and nonce, but cannot attest that a same-UID peer process has a controlling terminal. A same-UID process that can reach the unlocked daemon socket can invoke private IPC (including QR retrieval or passphrase-authenticated administration) subject to OS same-UID isolation and nonce/reauth checks; run sensitive profiles under separate OS users when isolation from same-UID processes is required.

Policy and binding mutations are serialized with TOTP authorization verify/recheck/grant through a shared policy lock so rotation, revoke, and lock cannot interleave between code consumption and capability minting. Binding and `policies.json` updates use a pending binding marker and rollback on persistence failure; active services refuse bind/unbind, and locked-vault resolution fails closed for bound services, missing policies, and marker/anchor mismatches instead of advertising `device-v1`. `AuthState::listener_policy` rejects stored TOTP records so `device-v1` authorization cannot be granted for a TOTP-protected service. Control-channel decoding rejects duplicate JSON object keys at every nesting level.

Related runtime IPC additions: `TotpRotateBegin` adds optional `current_code` (required unless `recovery = true`), `confirm_recovery` (required `true` for recovery and omitted/false otherwise), and optional `reauth`; `TotpBind`/`TotpUnbind` carry optional `reauth` (admin bind/unbind/recovery require the passphrase vault; the keyring backend fails closed with `AUTH_UNSUPPORTED` (`AdminReauthUnsupported` in the runtime error enum) and the passphrase vault rejects an omitted or empty value); `TotpEnrollmentStarted` adds optional `warning`; `TotpList` adds optional `clock_jump_warning` and reports the selected `backend` (`passphrase` or `keyring`). These are schema-compatible optional fields with canonical JSON omission when unset.

## Local signaling rejection of required TOTP

Local `direct` and `mdns` modes use `local-mtls-v1`, not Matrix `device-v1` and not TOTP. Local modes do not authenticate a Matrix user and do not create Matrix device identifiers.

- Stronger or future policy such as required TOTP is rejected rather than weakened. Core/protocol validation preserves or rejects stronger policy; runtime local validation rejects a `totp-v1` request with `AUTH_UNSUPPORTED`/`LOCAL_POLICY_UNSUPPORTED`.
- Never fall back from a required TOTP service to local mTLS, and never downgrade a Matrix `totp-v1` policy to `device-v1`.
- `--2fa` remains outside the local-signaling implementation. `--2fa` or `--2fa-stdin` combined with local `direct`/`mdns` signaling fails before daemon IPC, and local modes reject required TOTP instead of accepting it as a no-op. See [Local signaling](local-signaling.md).

## Compatibility, upgrade, and downgrade table

| Combination | Expected behavior | Evidence/state |
|---|---|---|
| `device-v1` listener and `device-v1` connector, Matrix | Accept; unprotected default unchanged | Contract/core tests; runtime existing device-only path |
| `totp-v1` listener and `device-v1` connector, Matrix | Reject with unsupported-method error; never retry under `device-v1` | Core/protocol contract and runtime challenge/feature-off tests |
| `device-v1` listener and TOTP-capable connector, Matrix | Accept device-only without prompting; listener policy is authoritative | Core/protocol contract, runtime/CLI job mapping, and feature-off tests |
| `totp-v1` listener and `totp-v1` connector, Matrix | `AUTH_CHALLENGE`/`AUTH_RESPONSE` on authenticated WebRTC control; no Matrix OTP data | Core/protocol/crypto and runtime E2E challenge/response tests; CLI stdin/terminal flows |
| Required TOTP in local `direct`/`mdns` mode | Reject; never weaken to `local-mtls-v1` | Core/protocol/runtime local validation and CLI local-rejection tests |
| Previous release with unknown mandatory policy data | Reject rather than ignore or strip policy | Policy schema version contract and runtime unsupported-policy fail-closed tests; real previous-release test pending |
| Downgrade a protected profile to older software | Fail closed; do not delete policy files to regain access | Recovery/compatibility fixtures and feature-off stored-policy fail-closed tests; previous-release execution pending |
| Upgrade listener and connector | Upgrade both before enabling a protected service; unprotected services retain device-only compatibility | Documented procedure; runtime/CLI capability and sticky-policy tests |
| Full installation reset or old binary with separate state | Treat as a new deployment requiring explicit local administrative checks | Sticky policy contract and runtime/CLI restart tests |
| Restore old backup or roll replay state backward | Fail closed on rollback/inconsistency; keep protected services disabled until re-enrolled | `mxcat-totp` vault tests and runtime external-anchor/rollback tests |
| Android client | Screens and lifecycle pending; no APK or Keystore implementation exists | Android lifecycle pending |

## Backup rollback and recovery runbook

These procedures describe required behavior and the available crypto, contract, runtime, and CLI safeguards; local administrative operations run through the feature-gated CLI commands and runtime IPC.

1. **Restored backup or rollback marker.** If encrypted state or a backup from an older generation is restored, the vault detects rollback or inconsistency and fails closed. Do not re-enable protected services. Keep them disabled and re-enroll a new confirmed credential on the listener after local administrative authorization. Restoring state can roll replay state backward; treat old replay counters as invalid.
2. **Lost authenticator.** There is no remote recovery path. On the listener machine, local owner reauthentication through the passphrase-backed vault plus a clear warning starts local recovery with a new confirmed credential. Rotation creates a new generation and invalidates old sessions, grants, and challenges. Update the authenticator before reconnecting.
3. **Lost vault passphrase.** There is no plaintext fallback and no keyring bypass for a headless passphrase vault. Discard the TOTP vault/profile state on that listener installation, re-enroll a fresh credential locally, and re-approve peers. Never delete only a marker file.
4. **Rotation failure or interruption.** Preserve the old working secret; do not overwrite it partially. Retry with a fresh pending seed. Pending seeds expire after five minutes and are discarded after cancellation or three failed confirmations. Runtime tests cover wrong/nonce-rejected, exhausted, expired, and persistence-failed `rotate_confirm`, proving the old generation and bindings remain active while the staged new seed is not accepted.
5. **Locked vault, missing secret, unreadable policy, or stale daemon.** Do not advertise the protected service. Unlock locally or repair/re-enroll; an unreadable policy, missing bound secret, or incompatible daemon prevents advertisement and fails closed.
6. **Clock rollback or power loss near commit.** Previously accepted steps remain consumed; a failed durable commit means no admission. Correct the system clock or re-enroll after a rollback marker. Never widen the skew window automatically. A stale or forged anchor or marker/anchor mismatch after an interrupted commit is fail-closed and requires explicit local recovery; there is no automatic rollback.
7. **Keyring-backed vault administration.** Bind, unbind, and recovery are disabled for the OS-keyring backend. Use a passphrase-backed vault for local TOTP administration; normal rotation with a current code remains available with the unlocked keyring vault.
8. **Lost or revoked Matrix device.** Existing Matrix account recovery and device verification still apply; signing in does not verify a new Matrix device, and the own device must complete cross-signing verification before `mxcat devices` reports it `verified=true` (local SDK self-trust is not treated as verified; `mxcat trust` and `mxcat verify` reject the current device). New logins default to `mxcat on <hostname>` unless `--device-name`, `MXCAT_DEVICE_NAME`, or `[login] device_name` overrides it; rename existing devices in Element or the homeserver device manager. Verify one current Element session first when no verified device remains, verify the new device in Element or with outgoing `mxcat verify --device` (Chrome Element worked live; Android Element X stalled after request acceptance), approve it on the peer, and revoke the obsolete device; see [Authentication](authentication.md). TOTP is an additional factor and does not recover a Matrix account.

## Security, privacy, and leak guarantees

- Never place seeds, codes, passphrases, real-account QR payloads, or `otpauth` URIs in command arguments, environment variables, logs, shell history, status, replayable events, traces, exceptions, panic output, Matrix events, or version control. The only committed QR render is a synthetic terminal-text fixture derived from the public test seed for the leak-scanner regression test.
- `mxcat-totp` secret types redact `Debug`, errors use static messages and do not echo inputs, and secret buffers are zeroized on drop where practical. Perfect memory erasure is not claimed.
- Enrollment QR rendering is in-memory and terminal-only. No export command, image file, JSON field, or web service may expose the URI or QR.
- `tests/2fa/leak-scan.py` scans supplied log, status, history, and Matrix-fixture directories for seed, code, passphrase, URI, secret-assignment, QR, and private-key markers. QR detection matches rectangular terminal block structure with light-module spaces and block density, covering the actual Dense1x2 renderer output; its self-test uses the committed synthetic renderer fixture, checks leaky and clean/normal-doc negative cases, and reports paths and categories only, never matched values; failure output prints only sanitized finding category counts.
- `--repo-check` rejects tracked generated secret, key, or QR artifacts under the TOTP test, example, or documentation paths and any literal synthetic secret URI or secret assignment from the fixture. Static project logo assets under `docs/logo/` are limited to `.png` and `.svg`; other image formats and key or secret files there remain rejected. Git history scanning remains covered by the existing secret-scan gate.
- Passphrases and TOTP codes never travel in generic JSON IPC. Secret-bearing client requests use the private binary frame (`MXCATCV1`, request-ID bound), `SecretText` has no general serializer, generic JSON secret-bearing frames are rejected, strict JSON duplicate-key rejection applies to control and IPC decoders, and buffers are zeroized where practical. Enrollment QR delivery is bound to the connection, request ID, enrollment ID, and nonce and rendered only on a trusted CLI terminal. The daemon cannot attest that a same-UID process owns a controlling TTY, so same-UID isolation of QR display or passphrase-authenticated administration relies on OS permissions; use separate OS users where that boundary matters.
- The listener reserves capacity and performs no TCP socket, stream, heartbeat lease, or application payload activity before READY. The challenge ID binds the response to peer key, service instance, session, policy generation, and connection; a successful code is consumed durably before admission and stays consumed if READY delivery fails.
- A compromised listener or compromised phone holding both factors, or a user entering a code on a malicious prompt, is outside the protection offered by TOTP. Keep application login enabled and verify prompts only on expected devices.

## Android lifecycle (pending)

No Android app, UniFFI/FFI crate, Gradle project, Keystore integration, or APK exists. A future Android client must:

- Prompt only for the attached job owner; hold entered codes transiently and exclude sensitive UI state from backups and saved-state snapshots.
- On backgrounding, rotation, prompt dismissal, screen lock, or process termination, persist no code or seed and submit no duplicate response; a cancelled or consumed challenge requires a fresh challenge within the original deadline and attempt limits.
- Use a single-use callback for the challenge response; duplicate invocation must be rejected.
- Recover explicitly: the user must reconnect and complete verification again; never transfer an old session or partial code.
- Protect local Matrix credentials with Android Keystore and keep keyring Linux-only metadata absent from Android builds.

These requirements are recorded in `tests/2fa/runbook-fixtures.json` and checked by its self-test; Android runtime execution remains pending. See [Android milestone](android.md).

## References

- [RFC 6238 — TOTP](https://www.rfc-editor.org/rfc/rfc6238.html) and [RFC 4226 — HOTP](https://www.rfc-editor.org/rfc/rfc4226.html)
- [Google Authenticator key URI format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format)
- [NIST SP 800-63B — OTP limitations, replay and rate limiting](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [RFC 8831 — WebRTC Data Channels](https://www.rfc-editor.org/rfc/rfc8831.html)
- [clap optional values and require_equals](https://docs.rs/clap/latest/clap/struct.Arg.html#method.require_equals)
- [Authentication and approval](authentication.md), [Security](security.md), [CLI reference](cli.md), [Protocol v1](protocol-v1.md), [Local signaling](local-signaling.md), [Verification and tests](testing.md), [Dependencies](dependencies.md)
- [TOTP test infrastructure](../tests/2fa/README.md) and [TOTP synthetic examples](../examples/2fa/README.md)
