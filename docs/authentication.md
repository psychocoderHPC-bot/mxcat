<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# Authentication and approval

mxcat uses a Matrix account to identify installations and to deliver encrypted control messages. Authentication in mxcat is deliberately split into three decisions that succeed independently: signing in to Matrix, verifying the new Matrix device, and approving that verified device for mxcat access. A successful login never grants service access by itself, and a service name never carries authority.

The Linux v1 protocol and authorization boundary are specified here and in the design; live Matrix and Element compatibility results are pending verification with a disposable account. No production credentials are required for development.

## Three separate decisions

| Decision | Where the user acts | What succeeds |
|---|---|---|
| Sign in to Matrix | Existing phone or laptop browser on the provider's approval page | An independent, revocable Matrix device session for this installation |
| Confirm device identity | Existing verified Matrix client such as Element using supported emoji/decimal SAS or QR verification | The new device becomes verifiable through account cross-signing |
| Permit mxcat access | Existing trusted mxcat installation or the listener itself, using `mxcat trust` or delegated approval | Approval bound to exact verified peer keys and the selected listener installation |

The three operations use different mechanisms:

- OAuth or Matrix login establishes the device session and credentials.
- Matrix cross-signing verification establishes that the new device belongs to the account and is trusted by the existing verified client.
- mxcat approval records a local, explicit pin of the peer's verified device key for service access. It is stored separately from Matrix session credentials and is not synchronized as unsigned account data.

## Matrix sign-in with OAuth device authorization

`mxcat login --user @you:example.org` performs the sign-in flow:

1. The homeserver is discovered through `https://<server-name>/.well-known/matrix/client` unless `--homeserver https://matrix.example.org` is supplied. The resolved `m.homeserver.base_url` is validated over HTTPS and its authority is displayed. Credentials are sent only to the approved homeserver or its authenticated authorization service.
2. mxcat checks `GET /_matrix/client/v1/auth_metadata` and prefers OAuth device authorization when the grant, endpoint, and usable client registration are available. It follows RFC 8628 polling intervals, slow-down, cancellation, and expiry.
3. The verification URL and user code are displayed. A QR code may encode the provider's complete verification URL. The internal device code and tokens are never printed. Browser approval may require SSO.
4. If device authorization is unavailable, mxcat uses supported SDK browser login with PKCE or legacy Matrix SSO where available and shows a diagnostic if no supported method exists. It does not copy Element's session token into another process and does not scrape passwords.
5. The returned account and device ID are checked against the requested account, for example with `GET /_matrix/client/v3/account/whoami`. A mismatched account is cancelled. Refreshed credentials are stored atomically with a single refresh owner; terminal revocation requires a fresh login.
6. The new device is verified through Matrix cross-signing using another verified client or the supported recovery flow. Device verification is a separate step from sign-in and from mxcat approval.

For managed installations, a secure import is allowed only for an independent, complete mxcat session together with its matching crypto store. A bearer token alone cannot reconstruct lost encryption keys and is not accepted as an mxcat enrollment shortcut.

### Scope warning

The portable Matrix OAuth scope `urn:matrix:client:api:*` grants broad Client-Server access; the device scope identifies the device. Standard Matrix login provides no reliable to-device-only token. Show the scope warning before authorization and report the effective account and privacy mode in `mxcat doctor`. A server-specific narrower grant may be preferred only after its full workflow has been tested; mxcat never silently broadens requested privileges. See [Strict privacy limitations](#strict-privacy-limitations).

## Device verification with an existing Matrix client

Logging in creates an unverified Matrix device session. Use an existing verified Matrix client, such as Element, signed in to the same account, to verify the new mxcat device:

- Compare the emoji or decimal SAS symbols on both clients. Do not approve a request you did not initiate.
- Use the QR flow only when the homeserver, SDK, and approving client support it.
- A mismatched code, cancellation, expiry, or unexpected request must leave the device unauthorized.
- `mxcat trust` never overrides failed verification. It selects an already verified device and asks you to confirm its short fingerprint before pinning it.

Run `mxcat devices` to see own device IDs, labels, verification status, mxcat approval state, and short fingerprints. Display names such as `mxcat@laptop` are labels only. Select peers by device ID, never by display name.

## mxcat peer approval

Mutual approval is required before discovery or forwarding between two installations. After Matrix verification on both machines, run on each machine:

```bash
# Machine A approves Machine B's verified device ID
mxcat trust --device HOME_ID

# Machine B approves Machine A's verified device ID
mxcat trust --device WORK_ID
```

The fingerprint confirmation pins the verified device key once per installation. The first installation authority must be configured locally on the work machine before it is left unattended; no remote grants are accepted by default. A first installation with only Element available can use Element to verify identity, then perform the local trust step on the machine you control.

Credential storage and approval records live in the profile state directory and an encrypted store. A daemon owns the Matrix session for the profile; the CLI attaches over a private local socket and cannot supply a different account or store. See [Credential storage and keyring](#credential-storage-and-keyring).

## Element compatibility

An ordinary Matrix client such as Element can verify a new device through standard Matrix cross-signing SAS or QR flows. Matrix sign-in approval happens on the provider's browser approval page, which may require SSO and is separate from cross-signing verification. An ordinary Matrix client cannot interpret a custom mxcat authorization prompt.

Therefore:

- Do not expect Element to show a push notification or in-app prompt asking to approve an mxcat service access request. OAuth browser approval may require SSO; that is separate from Matrix device verification.
- Native cross-device QR login is enabled only when the server, SDK, and approving client support it. Otherwise mxcat displays a short-lived URL and code, waits for approval, and then starts Matrix SAS verification.
- After verification, mxcat approval uses `mxcat trust` or the delegated approver commands. Existing mxcat installations are the approvers; Element is not.
- Exact homeserver and Element compatibility has not yet been recorded in this repository. Treat live compatibility as pending until tested on a disposable account and record server and client versions with the result.

## Delegated approver workflow

Delegated approval lets you add a new machine later without touching the work machine. It is separate from ordinary service access and is granted only by explicit local configuration.

```bash
# Once on WORK, entrust an existing trusted mxcat installation
mxcat approver add --device ADMIN_ID
mxcat approver list

# Later on the new machine, after Matrix login and verification
mxcat devices
mxcat trust --device WORK_ID
mxcat request-access --device WORK_ID

# Existing trusted ADMIN device
mxcat approvals
mxcat approve --request REQUEST_ID
# Or decline the request
mxcat deny --request REQUEST_ID

# On the new machine after approval
mxcat connect foo -p 8080
```

The approver must be running mxcat for the Linux milestone; a future Android app exposes the same approve/deny operation. The enrollment exchange uses a separate encrypted enrollment event family. The sole exception to ordinary preapproval is a rate-limited enrollment request from an already Matrix-verified, same-account device; that exception never permits discovery, service names, candidate data, or forwarding.

The listener creates a random 128-bit challenge bound to its boot generation, the requesting Matrix device and key, and the named authorized approver. A short confirmation phrase is sent to the requester and approver over separate encrypted device messages; compare both displays locally. Requests expire after 120 seconds, have a bounded pending cap, and are consumed exactly once. The listener verifies fresh key state, the approver's pinned identity and authority, and the challenge and requester binding before persisting a non-delegable peer grant, then returns confirmation to the requester. Approval requires explicit human acceptance and never triggers from an ordinary chat message or room activity.

Approver privileges are not transitive. The requester cannot become an approver. `mxcat approver remove --device ADMIN_ID` removes the approver, invalidates its outstanding requests, and revokes derived access by default. Local approval on the listener remains possible. Losing every approver means you must approve new devices locally on a machine you control; a newly logged-in account session alone cannot silently recover administrative access to an unattended listener.

## Revocation and logout

- `mxcat revoke --device HOME_ID` revokes local mxcat approval for that device, cancels pending attempts, and closes active sessions immediately. It is distinct from deleting a Matrix device session.
- `mxcat logout` cancels profile jobs, attempts server logout, erases local Matrix credentials for the profile, and reports incomplete remote invalidation. It does not erase independent service secrets or policies.
- A Matrix verification reset or changed peer key removes approvals for that peer and requires fresh verification and approval.
- On a homeserver, revoke the Matrix device session separately when a machine is lost or retired. If remote invalidation cannot be confirmed, mxcat reports that limitation rather than claiming the server revoked it.
- Removing an approver revokes derived access by default and leaves the service's configured policies and local approval intact.

## Strict privacy limitations

The default privacy behavior minimizes what mxcat reads while retaining required encryption and verification functions. Every account shows these limits:

- **Dedicated account recommended.** Use one Matrix account for all mxcat devices with no personal chat rooms, where the provider allows it, and verify it from a separate session of that same account. Do not invite it to private rooms. The user's ordinary Matrix account remains separate. A separate account per computer or service is not required. If a dedicated account is unavailable, account filtering remains supported with the limitations below.
- **Broad token scope.** The portable OAuth scope `urn:matrix:client:api:*` grants broad Client-Server access, and standard login provides no reliable to-device-only token. An ordinary login cannot guarantee that a modified client or stolen bearer token cannot request room data. Encrypted history also depends on possessing room keys. A sync filter is data minimization, never a permission boundary. Never claim filtered sync makes the underlying credential least-privileged.
- **Filtered classic sync.** mxcat uses a classic filtered sync from the very first request, including restart and reconnect, with at least:

  ```json
  {"room":{"rooms":[],"include_leave":false},"presence":{"types":[]}}
  ```

  Other sync implementations use equivalent room exclusion and test the actual network responses. If SDK initialization performs unfiltered sync, release is blocked or the initialization path is replaced.
- **Minimum event processing.** mxcat keeps to-device processing, identity checks, and required device-list and key updates, plus the minimum global account metadata needed for verification. It does not enumerate rooms, change membership, fetch timelines, search, send receipts, restore backups, request history, or request room keys. It does not mark messages read, create rooms, publish state, send chat messages, or use the wildcard recipient.
- **SDK automatic behavior.** Verified sessions may be offered secrets or room keys by other clients. Automatic historical backup recovery, room key forwarding, and unnecessary secret imports are disabled where the SDK permits. Unrelated key material is not persisted where exclusion is possible. Olm session handling and verification are never disabled to achieve filtering. If the SDK cannot enforce isolation, mxcat discloses the limitation and requires a dedicated account for strict isolation.
- **Fail closed on room content.** If room content is returned contrary to policy, mxcat never displays, logs, indexes, or stores it. Tests check automatic SDK persistence before application callbacks; a callback that drops data after storage is insufficient.
- **No server-enforced isolation claim.** Filtered sync is a client-side request and data-minimization control. Requesting strict server-enforced isolation refuses a general personal-account token and explains the dedicated-account option.

## Credential storage and keyring

- The Matrix SDK store is protected by a random key in Linux Secret Service or by a passphrase-backed encrypted store for headless use.
- There is no plaintext fallback when a keyring is unavailable. If the keyring is locked or missing, unlock it or configure the passphrase-backed store; see `mxcat doctor`.
- Private state directories use mode `0700`, files use `0600`, and writes are atomic. Tokens are kept out of arguments, logs, crash reports, fixture recordings, environment dumps, and version control.
- The per-user daemon is the single owner of the Matrix session and sync loop. The runtime directory is `0700`, the IPC socket is `0600`, and peer UID is checked with `SO_PEERCRED`. There is no unauthenticated localhost management API.
- Identity grants, OTPs, secrets, device pins, and access tokens are never read from environment variables. `MXCAT_` environment overrides cover non-secret settings only.
- `mxcat logout` reports incomplete remote invalidation; verify device session removal at the homeserver when it cannot confirm server-side logout.

## Account recovery

- Losing a device session or reinstalling creates a new Matrix device ID and keys. Verify it in Element, approve it on the peer, and revoke the obsolete device.
- A service name can be reused after the obsolete device is revoked; there is no separate service secret to recover.
- If every verified Matrix session and recovery material are lost, recovery depends on the account provider's Matrix recovery procedure. mxcat cannot recover keys or sessions from a bearer token alone.
- Losing every mxcat approver does not lock out local control permanently: you can still approve locally on the listener machine after reverifying, but no new account login silently recovers administrative access to an unattended listener.
- Revoke a lost device's Matrix session and mxcat approval. Until revocation reaches a listener, the session lease and bounded sync grace period limit how long stale access can continue.

## Security boundaries

- No password scraping. Password-based web scraping is not implemented as a fallback for homeservers that lack device authorization or supported SSO.
- No Element push promise. Matrix clients do not deliver mxcat approval prompts; only mxcat approvers handle mxcat approvals.
- No reliance on an embedded JSON sender field, cleartext events, display names, room messages, or service names for authorization. The authenticated Matrix user, encryption provenance, verified device key, and explicit local approval are checked.
- No service access from a Matrix grant alone. The listener reserves capacity on grant, then evaluates the local authorization policy after authenticating the encrypted WebRTC control channel and HELLO, before sending READY or opening any target socket. In v1 the only policy is `device-v1`; TOTP flags and `totp-v1` are reserved and rejected until implemented.
- No broader retry. Failed or unknown required methods end the attempt; a weaker method is never selected on retry.

See [Security](security.md) for the threat model, examples of compromised accounts or devices, and residual risks. See [Getting started](getting-started.md) for the full first-use walkthrough and troubleshooting table.
