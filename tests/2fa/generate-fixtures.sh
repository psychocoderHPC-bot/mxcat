#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Generate a disposable, synthetic 2FA vault/enrollment fixture layout in a
# private temporary directory outside the repository. Generated material is
# test-only and must not be committed. No passphrase, seed, code or URI value
# is printed. See tests/2fa/README.md and docs/2fa.md.

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/../.." && pwd)"
vectors="$script_dir/totp-vectors.json"

usage() {
  cat <<'EOF'
Usage: tests/2fa/generate-fixtures.sh [--out DIR] [--dry-run] [--help]

Create directories (0700) and files (0600) for synthetic vault and enrollment
fixtures. Requires an output path outside the repository; refuses a non-empty
existing target. Output is sanitized JSON without secret values.
EOF
}

out=""
dry_run=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out)
      [ "$#" -ge 2 ] || { echo "generate-fixtures: --out requires a path" >&2; exit 2; }
      out="$2"
      shift 2
      ;;
    --dry-run)
      dry_run=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "generate-fixtures: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ -z "$out" ]; then
  if [ "$dry_run" -eq 1 ]; then
    out="/tmp/mxcat-2fa-fixtures-dry-run"
  else
    out="$(mktemp -d /tmp/mxcat-2fa-fixtures-XXXXXX)"
    chmod 0700 "$out"
  fi
fi

python3 - "$repo_root" "$vectors" "$out" "$dry_run" <<'PY'
import base64
import json
import os
import secrets
import stat
import sys
from pathlib import Path

repo_root = Path(sys.argv[1]).resolve()
vectors_path = Path(sys.argv[2])
out = Path(sys.argv[3]).expanduser()
dry_run = sys.argv[4] == "1"

resolved_out = out.resolve()
if resolved_out == repo_root or repo_root in resolved_out.parents:
    print("generate-fixtures: output path must be outside the repository", file=sys.stderr)
    sys.exit(2)
if out.is_symlink():
    print("generate-fixtures: output path must not be a symlink", file=sys.stderr)
    sys.exit(2)
if out.exists():
    if not out.is_dir():
        print("generate-fixtures: output path exists and is not a directory", file=sys.stderr)
        sys.exit(2)
    if any(out.iterdir()):
        print("generate-fixtures: refusing non-empty output directory", file=sys.stderr)
        sys.exit(2)

vectors = json.loads(vectors_path.read_text(encoding="utf-8"))
profile = vectors["profile"]
seed_ascii = profile["seed_ascii"]
seed_b32 = base64.b32encode(seed_ascii.encode("ascii")).decode("ascii").rstrip("=")
uri = vectors["otpauth"]["uri_template"].replace("${SEED_BASE32}", seed_b32)
sample = vectors["rfc6238_vectors"][0]

def sanitized_plan() -> dict:
    return {
        "schema": 1,
        "synthetic_test_only": True,
        "dry_run": dry_run,
        "output_root": str(out),
        "directories": [
            "home", "run", "state", "config", "tmp", "vault", "vault/store",
            "enrollment", "logs",
        ],
        "files": [
            {"path": "passphrase", "mode": "0600", "purpose": "synthetic vault passphrase"},
            {"path": "vault/passphrase", "mode": "0600", "purpose": "synthetic vault passphrase copy"},
            {"path": "vault/layout.json", "mode": "0600", "purpose": "expected vault artifact names"},
            {"path": "enrollment/seed.txt", "mode": "0600", "purpose": "public RFC synthetic seed"},
            {"path": "enrollment/expected-code.txt", "mode": "0600", "purpose": "synthetic code"},
            {"path": "enrollment/otpauth-uri.txt", "mode": "0600", "purpose": "synthetic URI"},
            {"path": "enrollment/meta.json", "mode": "0600", "purpose": "issuer/label/profile metadata"},
            {"path": "fixture-manifest.json", "mode": "0600", "purpose": "sanitized path and mode manifest"},
            {"path": ".mxcat-2fa-disposable-fixture", "mode": "0600", "purpose": "cleanup marker"},
        ],
        "runtime_cli_pending": True,
        "note": "No passphrase, seed, code or URI value is printed. Generated files are synthetic and must not be committed.",
    }

if dry_run:
    print(json.dumps(sanitized_plan(), indent=2, sort_keys=True))
    sys.exit(0)

out.mkdir(mode=0o700, parents=True, exist_ok=True)
os.chmod(out, 0o700)
for name in ("home", "run", "state", "config", "tmp", "vault", "vault/store", "enrollment", "logs"):
    path = out / name
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)

def write_private(path: Path, text: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)

passphrase = secrets.token_urlsafe(24)
write_private(out / "passphrase", passphrase + "\n")
write_private(out / "vault" / "passphrase", passphrase + "\n")
write_private(
    out / "vault" / "layout.json",
    json.dumps(
        {
            "schema": 1,
            "synthetic_test_only": True,
            "note": "mxcat-totp produces authenticated XChaCha20-Poly1305 envelope files at runtime; this fixture only seeds the owner-only layout.",
            "expected_runtime_artifacts": {
                "wrapped_key": "0600 regular file",
                "data_matrix": "0600 regular file",
                "data_totp": "0600 regular file",
                "marker": "0600 regular file",
                "directory": "0700",
            },
            "runtime_cli_pending": True,
        },
        indent=2,
        sort_keys=True,
    ) + "\n",
)
write_private(out / "enrollment" / "seed.txt", seed_ascii + "\n")
write_private(out / "enrollment" / "expected-code.txt", sample["code"] + "\n")
write_private(out / "enrollment" / "otpauth-uri.txt", uri + "\n")
write_private(
    out / "enrollment" / "meta.json",
    json.dumps(
        {
            "synthetic_test_only": True,
            "issuer": profile["issuer"],
            "account": profile["account"],
            "label": profile["label"],
            "algorithm": profile["algorithm"],
            "digits": profile["digits"],
            "period_secs": profile["period_secs"],
            "sample_time_unix_secs": sample["time_unix_secs"],
        },
        indent=2,
        sort_keys=True,
    ) + "\n",
)
manifest = {
    "schema": 1,
    "synthetic_test_only": True,
    "output_root": str(out),
    "runtime_cli_pending": True,
    "files": [
        "passphrase",
        "vault/passphrase",
        "vault/layout.json",
        "enrollment/seed.txt",
        "enrollment/expected-code.txt",
        "enrollment/otpauth-uri.txt",
        "enrollment/meta.json",
    ],
    "note": "Generated values are test-only and intentionally omitted from this manifest.",
}
write_private(out / "fixture-manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
write_private(out / ".mxcat-2fa-disposable-fixture", "mxcat 2fa disposable synthetic fixture\n")
print(json.dumps(manifest, indent=2, sort_keys=True))
PY
