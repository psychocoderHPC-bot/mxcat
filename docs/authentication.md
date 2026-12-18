<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Authentication and approval

mxcat uses a Matrix account to identify installations and to deliver encrypted control messages. Authentication is deliberately split into three decisions that succeed independently: signing in to Matrix, verifying the new Matrix device, and approving that verified device for mxcat access. A successful login never grants service access by itself, and a service name never carries authority.

The Linux v1 login IPC flow (`auth_metadata` method selection with OAuth device-code preferred and browser PKCE loopback fallback), explicit HTTPS homeserver override, encrypted credential store schema v2, passphrase unlock/restore, trust/revocation, single filtered sync owner, delegated enrollment state machine with encrypted enrollment transport and remote approver flow, bounded `audit.json` log, and single-owner refresh primitive are implemented and covered by mock/loopback tests. Live Matrix account login, Element cross-signing verification, filtered `/sync` HTTP request shape and server enforcement, device-directory refresh, and live encrypted signaling/enrollment with a disposable homeserver are not verified end to end in this environment; no live compatibility result is claimed here. See the [CLI reference](cli.md) for command and exit-code details.

## Three separate decisions

| Decision | Where the user acts | What succeeds |
|---|---|---|
| Sign in to Matrix | Existing phone or laptop browser on the provider's approval page | An independent, revocable Matrix device session for this installation |
| Confirm device identity | Existing verified Matrix client such as Element using supported emoji/decimal SAS or QR verification | The new device becomes verifiable through account cross-signing |
| Permit mxcat access | Existing trusted mxcat installation or the listener itself, using `mxcat trust` or delegated approver commands (transport wired and loopback-tested; live homeserver delivery unverified) | Approval bound to exact verified peer keys and the selected listener installation |

The three operations use different mechanisms:

- OAuth device authorization establishes the device session and credentials.
- Matrix cross-signing verification establishes that the new device belongs to the account and is trusted by the existing verified client.
- mxcat approval records a local, explicit pin of the peer's verified device key for service access. It is stored separately from Matrix session credentials and is not synchronized as unsigned account data.

## Matrix sign-in with auth-metadata method selection

`mxcat login --user @you:example.org` queries `GET /_matrix/client/v1/auth_metadata` and selects the headless login path from the advertised methods:

1. The CLI prompts `Matrix profile store passphrase:` on `/dev/tty` with echo disabled and sends the passphrase only over peer-verified local IPC. An empty entry or unavailable controlling terminal sends no passphrase, and a fresh production login without one fails because the SDK store requires the passphrase. Passphrases, tokens, and device codes are never accepted on the command line or from environment variables.
2. By default the homeserver is resolved through `https://<server-name>/.well-known/matrix/client`, whose `m.homeserver.base_url` must be HTTPS. If `--homeserver https://matrix.example.org` is supplied, it is validated as HTTPS without credentials, query, or fragment, normalized, and must have a host equal to the Matrix server-name host or a subdomain beneath it. A valid explicit override skips the well-known lookup, the SDK is built with well-known lookup disabled, and the effective client homeserver is checked against the approved base URL. Login reports the resolved homeserver URL in its result; live override behavior remains untested. Credentials are sent only to the resolved homeserver or its authenticated authorization service.
3. The daemon selects the login method from validated auth metadata: OAuth device authorization (RFC 8628) is preferred when the endpoint and grant are advertised; otherwise OAuth browser PKCE is selected when authorization/token endpoints and `S256` are advertised; otherwise login returns `LOGIN_UNSUPPORTED`. Legacy Matrix SSO is unavailable in this SDK build and produces a clear diagnostic instead of a silent fallback. Password scraping and Element token/session copying are not implemented. For managed installations, a secure import is allowed only for an independent, complete mxcat session together with its matching crypto store. A bearer token alone cannot reconstruct lost encryption keys and is not accepted as an mxcat enrollment shortcut.
4. For device authorization, the daemon exposes only user-safe prompt fields: verification URL, optional complete verification URL, user code, display poll interval, expiry, expected device ID, safe method label, and resolved homeserver. The internal device code and tokens stay inside the SDK. The production backend reports a fixed 5-second daemon/IPC display poll interval; the SDK `finish` task owns the actual token polling and slow-down handling. The transport-neutral scheduler enforces wait/slow-down/expiry transitions and is covered by mock-clock tests. Open the URL and enter the code in a browser; approval may require SSO.
5. For browser PKCE, the daemon binds a loopback callback listener on `127.0.0.1` with an ephemeral port, starts the SDK browser login with `http://127.0.0.1:<port>/callback`, and exposes only a safe HTTPS authorization URL (no user code); CSRF state stays internal. The display poll cadence is 1 second and expiry is 600 seconds. Complete the flow in the browser on the same machine and the daemon finishes the callback and session installation; a loopback bind failure or unsafe URL returns `LOGIN_UNSUPPORTED`. Live auth-metadata selection and browser callback behavior remain untested.
6. The returned account and device ID are checked against the requested account, expected device ID when known, non-guest status, and resolved homeserver. A guest account, mismatch, denial, expiry, or cancellation cancels the attempt and leaves no stored session; browser PKCE has no expected device ID before authorization and checks the returned account/device/non-guest/homeserver result. Refreshed credentials are stored atomically after validation; terminal revocation deletes stored credentials and requires fresh login.
7. On success the credentials, including serialized SDK OAuth session material, are persisted in encrypted credential schema version 2 and the live backend session is installed. The new device is still unverified for Matrix cross-signing; device verification is a separate step from sign-in and from mxcat approval.

### Scope warning

The portable Matrix OAuth scope `urn:matrix:client:api:*` grants broad Client-Server access; the device scope identifies the device. Standard Matrix login provides no reliable to-device-only token. The existing privacy-module warning text is rendered by the user-facing CLI before authorization: `mxcat login` prints the warning before the passphrase prompt and before starting device-code or browser-PKCE authorization, and `mxcat trust` prints the same warning before pinning the selected device. In JSON mode it is a schema-1 `result` event with `action: "warning"` and the warning in `message`; human mode prints `warning: ...` on stdout. It is a non-interactive disclosure, not an echo-off prompt: it is shown even when output is redirected or `--quiet` is used, and it requires no terminal answer. The `login_started` IPC result also carries the warning text for other IPC clients.

`mxcat doctor` checks profile, state directory, credentials/locked store, approvals, authorization policy, explicit config, and an offline/network probe line, and reports the effective account, privacy mode, isolation mode and token mode in both check lines and structured IPC fields (`effective_account`, `privacy_mode`, `isolation_mode`, `token_mode`). The standard mode remains `filtered_sync_only` with `server_enforced_isolation=false` and a broad OAuth token (`urn:matrix:client:api:*`); when the daemon loaded `[privacy] strict_isolation = true`, isolation mode reports `strict_isolation_refused`.

Requesting strict server-enforced isolation is explicit and fail-closed: `mxcat login --strict-isolation` or `[privacy] strict_isolation = true` in the selected TOML profile refuses the general broad-scope Matrix token before store unlock or backend authorization with `STRICT_ISOLATION_REFUSED` (exit 10) and explains the dedicated-account option. The daemon loads the selected profile's privacy setting at startup as authoritative policy, so a legacy/raw Login IPC frame that omits the field cannot bypass a configured `strict_isolation = true`; an explicit CLI request is still refused when the configured value is false. mxcat cannot obtain or verify a server-specific narrower grant and does not claim that filtered sync makes the credential least-privileged. Use a dedicated Matrix account without personal rooms for account-level isolation; a server-specific narrower grant may be preferred only after its full workflow has been tested, and mxcat never silently broadens requested privileges. See [Strict privacy limitations](#strict-privacy-limitations).

## Device verification with an existing Matrix client

Logging in creates an unverified Matrix device session. Use an existing verified Matrix client, such as Element, signed in to the same account, to verify the new mxcat device:

- Compare the emoji or decimal SAS symbols on both clients. Do not approve a request you did not initiate.
- Use the QR flow only when the homeserver, SDK, and approving client support it.
- A mismatched code, cancellation, expiry, or unexpected request must leave the device unauthorized.
- `mxcat trust` never overrides failed verification. It requires a known Matrix-verified device key and pins its short fingerprint.

Run `mxcat devices` to see own device IDs, labels, verification status, mxcat approval state, and short fingerprints. Display names such as `mxcat@laptop` are labels only. Select peers by device ID, never by display name. If the profile store is locked after a daemon restart, these commands prompt for the passphrase on `/dev/tty` and unlock/restore the session first.

## mxcat peer approval

Mutual approval is required before discovery or forwarding between two installations. After Matrix verification on both machines, run on each machine:

```bash
# Machine A approves Machine B's verified device ID
mxcat trust --device HOME_ID

# Machine B approves Machine A's verified device ID
mxcat trust --device WORK_ID
```

The approval records the verified device key's short fingerprint once per installation. `trust` refreshes the device directory, rejects unknown or unverified devices or key mismatches, persists `approvals.json` privately, and syncs local approval into the Matrix adapter. The first installation authority must be configured locally on the work machine before it is left unattended; no remote grants are accepted by default. A first installation with only Element available can use Element to verify identity, then perform the local trust step on the machine you control.

Credential storage and approval records live in the profile state directory; credentials are in the encrypted file store and approval/policy/audit metadata are separate private files (`approvals.json`, `policies.json`, `audit.json`). A daemon owns the Matrix session and single filtered sync loop for the profile; the CLI attaches over a private local socket and cannot supply a different account or store. See [Credential storage and passphrase unlock](#credential-storage-and-passphrase-unlock).

## Element compatibility

An ordinary Matrix client such as Element can verify a new device through standard Matrix cross-signing SAS or QR flows. Matrix sign-in approval happens on the provider's browser approval page, which may require SSO and is separate from cross-signing verification. An ordinary Matrix client cannot interpret a custom mxcat authorization prompt.

Therefore:

- Do not expect Element to show a push notification or in-app prompt asking to approve an mxcat service access request. OAuth browser approval may require SSO; that is separate from Matrix device verification.
- Native cross-device QR login is enabled only when the server, SDK, and approving client support it. The current CLI prefers device authorization (verification URL and user code) and falls back to browser PKCE (verification URL with a loopback callback) when advertised; legacy SSO is unavailable in this build and password login is not implemented.
- After verification, mxcat approval uses `mxcat trust` or the delegated approver commands over encrypted enrollment events; live homeserver delivery is unverified. Existing mxcat installations are the approvers; Element is not.
- Exact homeserver and Element compatibility has not yet been recorded in this repository. Live login, verification, and device-directory behavior must be tested on a disposable account and server/client versions recorded with the result.

## Delegated approver workflow

Delegated approval lets you add a new machine later without touching the work machine. It is separate from ordinary service access and is granted only by explicit local configuration.

The enrollment state machine, production encrypted transport, and commands are implemented and tested with loopback/mock backends:

- `mxcat approver add --device ADMIN_ID` requires the approver to be Matrix-verified and already trusted locally, then persists an approver record and audits the change.
- `mxcat approver list` lists configured approver IDs.
- `mxcat request-access --device DEVICE_ID` requires login, an attached live Matrix session, a locally trusted target device, and a local device key; it builds and sends a validated enrollment request over encrypted to-device enrollment events.
- `mxcat approvals`, `mxcat approve --request REQUEST_ID`, and `mxcat deny --request REQUEST_ID` manage bounded pending requests on the approver/listener side and send challenge/decision events over the same encrypted enrollment family.
- Approval rechecks fresh requester listing, verification, and recorded key fingerprint before persisting a non-delegable peer grant and sending confirmation. Requests expire after 120 seconds, are capped at 16 pending, allow 5 requests per 60 seconds per requester, are consumed once, and are recorded in bounded private `audit.json` (schema-versioned, at most 512 records, timestamps/decisions/device and request identifiers only; secrets, tokens, keys, SDP, and payloads are excluded).
- Sender authentication checks the authenticated Matrix user, verified device key and fingerprint, recipient binding, deduplication, and message schema before delivery; a verified same-account device may send an enrollment request without prior mxcat approval (the documented exception), while the engine enforces approver authority, challenge binding, expiry, single-use semantics, and approval decisions before granting access. Rejected inbound enrollment events are dropped without logging content.
- `mxcat approver remove --device ADMIN_ID` invalidates the approver's pending requests, revokes derived grants by default, and audits the change.

**Live verification pending:** the protocol `EnrollmentMessage` is unified with the Matrix enrollment envelope, and the production backend sends and receives the encrypted enrollment event family over single-recipient encrypted to-device messages. Requester/listener/approver challenge, confirmation phrase, approve/deny, revocation, and audit paths are covered by loopback/mock tests. Delivery between real homeserver devices, SDK recipient-failure behavior, and live-gated tests remain unverified, and the production backend fails closed without an attached live session. Keep local `mxcat trust --device ID` on both peers until live behavior is validated.

The enrollment design requires a separate encrypted enrollment event family. The sole exception to ordinary preapproval is a rate-limited enrollment request from an already Matrix-verified, same-account device; that exception never permits discovery, service names, candidate data, or forwarding. A short confirmation phrase is computed from the challenge and bindings for comparison on requester and approver displays. Approval requires explicit human acceptance and never triggers from an ordinary chat message or room activity. Approver privileges are not transitive. Grant provenance excludes secrets. Losing every approver means you must approve new devices locally on a machine you control; a newly logged-in account session alone cannot silently recover administrative access to an unattended listener.

## Revocation and logout

- `mxcat revoke --device HOME_ID` revokes local mxcat approval for that device, persists approvals, cancels pending attempts, and closes active sessions immediately. It is distinct from deleting a Matrix device session.
- `mxcat logout` cancels profile jobs, attempts server logout, erases local Matrix credentials for the profile, and reports incomplete remote invalidation. It does not erase independent service secrets, policies, or the SDK crypto store; a poisoned SDK store requires discarding the profile state and logging in with a fresh store.
- A Matrix verification reset or changed peer key removes approvals for that peer and requires fresh verification and approval.
- On a homeserver, revoke the Matrix device session separately when a machine is lost or retired. If remote invalidation cannot be confirmed, mxcat reports that limitation rather than claiming the server revoked it.
- Removing an approver revokes derived access by default and leaves the service's configured policies and local approval intact.
- The single-owner refresh helper is implemented and tested: concurrent callers perform one backend refresh; refreshed credentials must keep the same user, device, and non-guest identity or local credentials are deleted; terminal revocation deletes credentials and requires login. Automatic scheduling of refresh before token expiry is not yet wired into the daemon.

## Strict privacy limitations

The default privacy behavior minimizes what mxcat reads while retaining required encryption and verification functions. Every account shows these limits:

- **Dedicated account recommended.** Use one Matrix account for all mxcat devices with no personal chat rooms, where the provider allows it, and verify it from a separate session of that same account. Do not invite it to private rooms. The user's ordinary Matrix account remains separate. A separate account per computer or service is not required. If a dedicated account is unavailable, account filtering remains supported with the limitations below.
- **Broad token scope.** The portable OAuth scope `urn:matrix:client:api:*` grants broad Client-Server access, and standard login provides no reliable to-device-only token. An ordinary login cannot guarantee that a modified client or stolen bearer token cannot request room data. Encrypted history also depends on possessing room keys. A sync filter is data minimization, never a permission boundary. Never claim filtered sync makes the underlying credential least-privileged.
- **Filtered classic sync.** The runtime starts one filtered classic sync owner after login, restore/unlock, and live start, subscribing to protocol/enrollment to-device events and device-list updates before the first sync. Every request revalidates the canonical plan with at least:

  ```json
  {"room":{"rooms":[],"include_leave":false},"presence":{"types":[]}}
  ```

  The SDK settings also request no account-data types, disable event cache, automatic backup pagination, backup download, automatic backup enablement, and share-history-on-invite, disable the SDK's own well-known lookup, and use `.well-known` only through explicit homeserver resolution unless `--homeserver` overrides it. The sync loop uses the classic `sync_once` request with the persisted token across restart and reconnect; tests assert the first and repeated requests carry the canonical plan, backoff, trust refresh on restore/device updates, single-owner execution, and privacy poisoning. Live homeserver request shape and enforcement are not verified.
- **Minimum event processing.** mxcat keeps to-device processing, identity checks, and required device-list and key updates. It does not enumerate rooms, change membership, fetch timelines, search, send receipts, restore backups, request history, or request room keys. It does not mark messages read, create rooms, publish state, send chat messages, or use the wildcard recipient.
- **SDK automatic behavior.** The Matrix SDK is built without `automatic-room-key-forwarding`; automatic historical backup recovery, backup download, and auto-enable backups are disabled. Verified sessions may still be offered secrets or room keys by other clients; encrypted room-key sharing offered by other clients cannot be fully rejected without breaking SDK crypto. The privacy guard checks after the sync response, and `restore_oauth_session`/login check for room content in the store; a hostile homeserver that ignores the filter could still have content processed by SDK storage before the response guard rejects it. No test currently establishes that SDK storage never persists content before application callbacks; treat that design check as unmet and use a dedicated account without rooms for strict isolation.
- **Fail closed on room content.** If room content is returned contrary to policy, the guard rejects the response and never displays, logs, indexes, or stores it at the application layer; tests check the guard and sanitized summaries. The guard poisons the session and the sync loop stops permanently: new admissions stop, live backend operations fail with a backend-unavailable error, and recovery requires discarding the SDK store/profile state and logging in with a fresh store. Login and restore also refuse a stored session that already contains room content and log out that session. This is not a server permission boundary.
- **No server-enforced isolation claim.** Filtered sync is a client-side request and data-minimization control. mxcat does not implement a server-enforced to-device-only token; requesting strict isolation via `--strict-isolation` or `[privacy] strict_isolation = true` refuses the broad-scope login token with `STRICT_ISOLATION_REFUSED` (exit 10) and explains the dedicated-account option. Strict isolation therefore requires a dedicated Matrix account without rooms (account-level isolation), and `mxcat doctor` reports `server_enforced_isolation=false`.

## Credential storage and passphrase unlock

- The profile credential record is stored in an encrypted file (`credentials.enc`) by a fail-closed passphrase-backed file store. It is currently a self-contained construction: PBKDF2-HMAC-SHA256 (at least 100,000 production iterations) derives keys from a per-entry salt, an HMAC-SHA256 counter-mode keystream provides confidentiality, and HMAC-SHA256 provides encrypt-then-MAC integrity. It is not a reviewed AEAD/keyring backend, and no Linux Secret Service/keyring backend is implemented in this workspace.
- Credential schema version 2 adds serialized SDK OAuth session material (`oauth_session_json`) so unlock/restart can restore the live session without manual token copying. Version 1 records without that field remain readable and are normalized to version 2 on save. Validation requires HTTPS homeserver URLs and bounded fields; `Debug` output redacts all tokens and session material.
- There is no plaintext fallback when the passphrase is absent or wrong. The daemon opens the profile store locked; a command that needs the store receives `STORE_LOCKED` (exit 3), prompts on `/dev/tty` with echo disabled, sends the passphrase over peer-verified local IPC, verifies existing encrypted credentials, and restores the session. A wrong passphrase returns `STORE_UNLOCK_FAILED` (exit 3) and keeps the store locked. Empty input, a missing controlling terminal, or a non-interactive invocation fails closed. The daemon holds the derived key material in memory until it exits.
- Private state directories use mode `0700`, files use `0600`, and writes are atomic. Approvals, service policies, and the enrollment audit log are separate private metadata files (`approvals.json`, `policies.json`, `audit.json`) that contain no secrets; `audit.json` is schema-versioned, atomically written, retains at most 512 records (oldest dropped), and stores only timestamps, decision labels, and device/request/challenge identifiers. Tokens, device codes, OTPs, passphrases, and keys are kept out of arguments, logs, crash reports, fixture recordings, environment dumps, and version control.
- The per-user daemon is the single owner of the Matrix session and the one filtered sync loop per live profile; tests assert one subscription, one in-flight sync, and cancellation without leaked tasks. The runtime directory is `0700`, the IPC socket is `0600`, and peer UID is checked with `SO_PEERCRED`. There is no unauthenticated localhost management API.
- On sync failure the runtime emits control-plane events that stop new admissions and allow a healthy session at most a bounded 120-second trust-refresh grace period; restoration requires trust refresh before readmission, and device key/verification/revocation changes remove affected approvals and close sessions. A privacy violation poisons the session and stops sync until a fresh store is used.
- Identity grants, OTPs, secrets, device pins, and access tokens are never read from environment variables. Any secret-like `MXCAT_*` environment name is rejected (`ENV_FORBIDDEN`); `MXCAT_` environment overrides cover non-secret settings only.
- `mxcat logout` reports incomplete remote invalidation; verify device session removal at the homeserver when it cannot confirm server-side logout. `mxcat doctor` checks profile, private state directory, credentials (a locked store is reported as failed until unlocked), approvals, authorization policy, explicit config, and a skipped/network probe line, and reports the effective account plus privacy, isolation and token mode (including `filtered_sync_only`, `server_enforced_isolation=false`, `standard` or `strict_isolation_refused`, and `broad_oauth_client_scope`). The privacy-scope warning is printed before `mxcat login` and `mxcat trust`; strict-isolation requests and loaded daemon config policy are refused with `STRICT_ISOLATION_REFUSED` before store unlock or authorization.

## Account recovery

- Losing a device session or reinstalling creates a new Matrix device ID and keys. Verify it in Element, approve it on the peer, and revoke the obsolete device.
- A service name can be reused after the obsolete device is revoked; there is no separate service secret to recover.
- If every verified Matrix session and recovery material are lost, recovery depends on the account provider's Matrix recovery procedure. mxcat cannot recover keys or sessions from a bearer token alone.
- Losing every mxcat approver does not lock out local control permanently: you can still approve locally on the listener machine after reverifying, but no new account login silently recovers administrative access to an unattended listener.
- Revoke a lost device's Matrix session and mxcat approval. Until revocation reaches a listener, the session lease and bounded sync grace period limit how long stale access can continue; live revocation propagation on a real homeserver remains unverified.
- Losing the profile store passphrase cannot be bypassed with a keyring or plaintext fallback; the encrypted credentials and SDK store cannot be recovered without the passphrase and matching state, so reverify and log in again on that machine, then clean up obsolete approvals.
- If the privacy guard poisons the live session because a response contained room, presence, or account-data content, `mxcat logout` alone does not delete the SDK store; discard the profile state (including the SDK store) and log in with a fresh store, preferably on a dedicated account without rooms.

## Security boundaries

- No password scraping. Password-based web scraping is not implemented as a fallback for homeservers that lack device authorization or browser PKCE; legacy SSO returns an explicit unsupported diagnostic.
- No Element push promise. Matrix clients do not deliver mxcat approval prompts; only mxcat approvers handle mxcat approvals.
- No reliance on an embedded JSON sender field, cleartext events, display names, room messages, or service names for authorization. The authenticated Matrix user, encryption provenance, verified device key, and explicit local approval are checked.
- No service access from a Matrix grant alone. The listener reserves capacity on grant, then evaluates the local authorization policy after authenticating the encrypted WebRTC control channel and HELLO, before sending READY or opening any target socket. In v1 the only policy is `device-v1`; TOTP flags and `totp-v1` are reserved and rejected until implemented.
- The live Matrix signaling adapter sends encrypted custom protocol and enrollment events to one explicit recipient, verifies authenticated incoming sender/key/verification state, deduplicates them, and applies family-specific approval rules (protocol requires approved sender; enrollment permits a verified same-account request while the engine enforces approver authority and challenge/expiry/single-use checks); loopback tests cover the flow, but real-account delivery, SDK recipient failures, and live enrollment remain unverified.
- No broader retry. Failed or unknown required methods end the attempt; a weaker method is never selected on retry.
- The broad-scope warning is displayed by `mxcat login` before authorization and by `mxcat trust`; `--strict-isolation` or `[privacy] strict_isolation = true` refuses a broad-scope token with `STRICT_ISOLATION_REFUSED` and dedicated-account guidance before store unlock or authorization. The daemon enforces the loaded profile setting on raw/legacy IPC Login frames that omit the field, and `mxcat doctor` reports the effective account, privacy, isolation and token mode including `strict_isolation_refused` when configured. No server-enforced isolation is claimed.

See [Security](security.md) for the threat model, residual risks, and examples of compromised accounts or devices. See [Getting started](getting-started.md) for the full first-use walkthrough and troubleshooting table.
