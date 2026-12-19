<!--
SPDX-FileCopyrightText: 2026 mxcat contributors
SPDX-License-Identifier: MPL-2.0
-->

# 2FA synthetic examples

This directory holds non-secret 2FA examples and pointers. It must not contain
real seeds, codes, passphrases, QR payloads or `otpauth` URIs.

- Use [`tests/2fa/generate-fixtures.sh`](../../tests/2fa/generate-fixtures.sh)
  to create a disposable synthetic vault/enrollment fixture layout in a
  private temporary directory outside the repository. Generated values are
  test-only and never printed.
- Use [`tests/2fa/totp-vectors.json`](../../tests/2fa/totp-vectors.json) for
  public RFC 6238 synthetic vectors and private-input cases.
- See [2FA authentication](../../docs/2fa.md) for the proposed CLI lifecycle,
  sticky policy, challenge/retry/rate/replay rules, vault/keyring fallback,
  compatibility/downgrade table, recovery runbook and F01-F14 acceptance
  matrix.
- See [2FA test infrastructure](../../tests/2fa/README.md) for fixture
  self-checks and the leak scanner.

Runtime and CLI enrollment (`mxcat 2fa init/verify/rotate/remove/bind/unbind`,
`--2fa`, `--2fa-stdin`) remain pending in this revision. The `mxcat-totp`
crate, core/protocol contracts and synthetic fixtures are implemented; the
runtime/CLI layers fail closed until wired.
