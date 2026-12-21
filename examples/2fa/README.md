<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# TOTP synthetic examples

This directory holds non-secret TOTP examples and pointers. It must not contain real seeds, codes, passphrases, QR payloads, or `otpauth` URIs.

- Use [`tests/2fa/generate-fixtures.sh`](../../tests/2fa/generate-fixtures.sh) to create a disposable synthetic vault/enrollment fixture layout in a private temporary directory outside the repository. Generated values are test-only and never printed.
- Use [`tests/2fa/totp-vectors.json`](../../tests/2fa/totp-vectors.json) for public RFC 6238 synthetic vectors and private-input cases.
- See [Optional TOTP](../../docs/2fa.md) for the CLI lifecycle, sticky policy, challenge/retry/rate/replay rules, vault/keyring fallback, compatibility/downgrade table, recovery runbook, and security limits.
- See [TOTP test infrastructure](../../tests/2fa/README.md) for fixture self-checks and the leak scanner.

Runtime and CLI TOTP support (`mxcat 2fa init/list/verify/rotate/remove/bind/unbind`, `--2fa`, `--2fa-stdin`, `lock`, and `unlock`) is compiled only with the non-default `totp-v1` Cargo feature. Default builds reject TOTP commands and flags fail-closed. The `mxcat-totp` crate, core/protocol contracts, synthetic fixtures, and feature-gated runtime/CLI integration are present; Android lifecycle remains pending.
