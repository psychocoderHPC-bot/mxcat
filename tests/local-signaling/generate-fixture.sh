#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Create disposable mTLS identities for local mxcat signaling tests.
# All material is generated at runtime under a private temporary directory.
# Never commit the generated directory or reuse it outside a disposable lab.
#
# Usage:
#   tests/local-signaling/generate-fixture.sh [--out DIR] [--clients N] [--dry-run]
#
# The output contains:
#   listener/                    serverAuth identity, peer-name lists connectors
#   connector/                   clientAuth identity, peer-name is listener
#   connector2/ ...              optional additional clientAuth identities
#   negative/wrong-ca/connector/ signed by a separate disposable CA
#   negative/wrong-role/...      serverAuth-as-client and clientAuth-as-server
#   negative/wrong-san/connector signed by the fixture CA with a rogue DNS SAN
#   negative/expired/connector   signed by the fixture CA with past validity
#   negative/missing-cert/...    ca.pem, key.pem and peer-name without cert.pem
#
# Certificate lifetimes are one day. The CA private key is removed after
# issuance. Identity directories are 0700 and private keys are 0600.

set -Eeuo pipefail
umask 077

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/../.." && pwd)"

usage() {
  sed -n '3,24p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

out=""
clients=1
dry_run=0
while (($# > 0)); do
  case "$1" in
    --out)
      (($# >= 2)) || { printf 'error: --out needs a directory\n' >&2; exit 2; }
      out="$2"
      shift 2
      ;;
    --out=*)
      out="${1#--out=}"
      shift
      ;;
    --clients)
      (($# >= 2)) || { printf 'error: --clients needs a count\n' >&2; exit 2; }
      clients="$2"
      shift 2
      ;;
    --clients=*)
      clients="${1#--clients=}"
      shift
      ;;
    --dry-run)
      dry_run=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'error: unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

if ! [[ "$clients" =~ ^[0-9]+$ ]] || ((clients < 1 || clients > 8)); then
  printf 'error: --clients must be an integer from 1 to 8\n' >&2
  exit 2
fi
if ! command -v openssl >/dev/null 2>&1; then
  printf 'error: OpenSSL is required\n' >&2
  exit 1
fi
openssl_version="$(openssl version)"
if ! [[ "$openssl_version" == OpenSSL\ 3.* ]]; then
  printf 'error: OpenSSL 3 is required, found: %s\n' "$openssl_version" >&2
  exit 1
fi

if [[ -z "$out" ]]; then
  if ((dry_run)); then
    out_display="<temporary directory>"
  else
    out="$(mktemp -d "${TMPDIR:-/tmp}/mxcat-local-fixture-XXXXXX")"
    chmod 0700 "$out"
  fi
else
  out_abs="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$out")"
  repo_abs="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$repo_root")"
  case "$out_abs/" in
    "$repo_abs"/*)
      printf 'error: fixture output must stay outside the repository: %s\n' "$out_abs" >&2
      exit 2
      ;;
  esac
  out_display="$out_abs"
fi

listener_san="listener.mxcat.test"
connector_names=()
for ((i = 1; i <= clients; i++)); do
  if ((i == 1)); then
    connector_names+=("connector.mxcat.test")
  else
    connector_names+=("connector${i}.mxcat.test")
  fi
done

if ((dry_run)); then
  printf 'dry-run: fixture output: %s\n' "$out_display"
  printf 'dry-run: CA CN: mxcat disposable test CA (validity 1 day, private key removed after issuance)\n'
  printf 'dry-run: listener: %s (serverAuth), peer-name: %s\n' \
    "$listener_san" "${connector_names[*]}"
  for name in "${connector_names[@]}"; do
    printf 'dry-run: client: %s (clientAuth), peer-name: %s\n' "$name" "$listener_san"
  done
  printf 'dry-run: negative cases: wrong-ca, wrong-role, wrong-san, expired, missing-cert\n'
  printf 'dry-run: modes: directories 0700, private keys 0600\n'
  exit 0
fi

if [[ -e "$out" ]]; then
  if [[ -L "$out" || ! -d "$out" ]]; then
    printf 'error: existing output path is not a plain directory: %s\n' "$out" >&2
    exit 2
  fi
  if [[ -n "$(ls -A -- "$out")" ]]; then
    printf 'error: output directory is not empty: %s\n' "$out" >&2
    exit 2
  fi
else
  mkdir -p -- "$out"
fi
chmod 0700 "$out"
printf 'mxcat disposable fixture v1\n' >"$out/.mxcat-disposable-fixture"
chmod 0600 "$out/.mxcat-disposable-fixture"

ca_cert="$out/ca.pem"
ca_key="$out/ca.key"
ca_serial="$out/.ca.srl"

# On failure or interruption after the CA key exists, remove every CA private
# key, serial/CSR artifact and temporary signing directory before exiting.
cleanup_partial() {
  trap - ERR INT TERM
  set +e
  if [[ -n "${out:-}" && -d "$out" ]]; then
    rm -rf -- "$out/.wrong-ca" "$out/.expired-ca"
    find "$out" -type f \( -name 'ca.key' -o -name '*.srl' -o -name '*.csr' -o -name extensions \) -delete 2>/dev/null
  fi
}
on_error() {
  local rc=$?
  cleanup_partial
  exit "$rc"
}
trap on_error ERR
trap 'cleanup_partial; exit 130' INT
trap 'cleanup_partial; exit 143' TERM

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -noenc -sha256 -days 1 -subj '/CN=mxcat disposable test CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$ca_key" -out "$ca_cert" >/dev/null 2>&1
chmod 0600 "$ca_key" "$ca_cert"

# issue_leaf <ca-cert> <ca-key> <dir> <san> <usage> <peer>...
issue_leaf() {
  local cert_ca="$1"
  local key_ca="$2"
  local dir="$3"
  local san="$4"
  local usage="$5"
  shift 5
  local peers=("$@")
  local serial_for_ca="${cert_ca}.srl"
  local serial_args=()

  mkdir -p -- "$dir"
  chmod 0700 "$dir"
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -noenc -subj "/CN=$san" \
    -keyout "$dir/key.pem" -out "$dir/request.csr" >/dev/null 2>&1
  {
    printf '%s\n' 'basicConstraints=critical,CA:FALSE'
    printf '%s\n' 'keyUsage=critical,digitalSignature'
    printf 'extendedKeyUsage=%s\n' "$usage"
    printf 'subjectAltName=DNS:%s\n' "$san"
  } >"$dir/extensions"
  chmod 0600 "$dir/key.pem" "$dir/request.csr" "$dir/extensions"
  if [[ -f "$serial_for_ca" ]]; then
    serial_args=(-CAserial "$serial_for_ca")
  else
    serial_args=(-CAcreateserial -CAserial "$serial_for_ca")
  fi
  openssl x509 -req -in "$dir/request.csr" \
    -CA "$cert_ca" -CAkey "$key_ca" "${serial_args[@]}" \
    -days 1 -sha256 -extfile "$dir/extensions" -out "$dir/cert.pem" >/dev/null 2>&1
  cp -- "$cert_ca" "$dir/ca.pem"
  : >"$dir/peer-name"
  local peer
  for peer in "${peers[@]}"; do
    printf '%s\n' "$peer" >>"$dir/peer-name"
  done
  rm -f -- "$dir/request.csr" "$dir/extensions"
  chmod 0600 "$dir/cert.pem" "$dir/key.pem" "$dir/ca.pem" "$dir/peer-name"
}

issue_leaf "$ca_cert" "$ca_key" "$out/listener" \
  "$listener_san" serverAuth "${connector_names[@]}"
for name in "${connector_names[@]}"; do
  if [[ "$name" == "connector.mxcat.test" ]]; then
    role_dir="$out/connector"
  else
    role_dir="$out/connector${name#connector}"
    role_dir="${role_dir%.mxcat.test}"
  fi
  issue_leaf "$ca_cert" "$ca_key" "$role_dir" "$name" clientAuth "$listener_san"
done

# Negative fixture: a second disposable CA that the main listener does not trust.
wrong_ca_tmp="$out/.wrong-ca"
mkdir -p -- "$wrong_ca_tmp"
chmod 0700 "$wrong_ca_tmp"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -noenc -sha256 -days 1 -subj '/CN=mxcat rogue test CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$wrong_ca_tmp/ca.key" -out "$wrong_ca_tmp/ca.pem" >/dev/null 2>&1
issue_leaf "$wrong_ca_tmp/ca.pem" "$wrong_ca_tmp/ca.key" \
  "$out/negative/wrong-ca/connector" "connector.mxcat.test" clientAuth "$listener_san"
rm -rf -- "$wrong_ca_tmp"

# Negative fixture: valid CA and SAN but the wrong extended key usage role.
issue_leaf "$ca_cert" "$ca_key" "$out/negative/wrong-role/server-as-client/connector" \
  "connector.mxcat.test" serverAuth "$listener_san"
issue_leaf "$ca_cert" "$ca_key" "$out/negative/wrong-role/client-as-server/listener" \
  "$listener_san" clientAuth "connector.mxcat.test"

# Negative fixture: same CA, same role, but the connector SAN is not allowed.
issue_leaf "$ca_cert" "$ca_key" "$out/negative/wrong-san/connector" \
  "rogue.mxcat.test" clientAuth "$listener_san"

# Negative fixture: same CA and SAN but expired validity, issued through a
# temporary openssl ca configuration so no CA key survives in the fixture.
expired_tmp="$out/.expired-ca"
expired_dir="$out/negative/expired/connector"
mkdir -p -- "$expired_tmp/newcerts" "$expired_dir"
chmod 0700 "$expired_tmp" "$expired_tmp/newcerts" "$expired_dir"
: >"$expired_tmp/index.txt"
printf '1000\n' >"$expired_tmp/serial"
chmod 0600 "$expired_tmp/index.txt" "$expired_tmp/serial"
cat >"$expired_tmp/ca.cnf" <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = $expired_tmp
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
serial = \$dir/serial
certificate = $ca_cert
private_key = $ca_key
default_md = sha256
policy = policy_any
x509_extensions = usr_cert
[ policy_any ]
commonName = supplied
[ usr_cert ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:connector.mxcat.test
EOF
chmod 0600 "$expired_tmp/ca.cnf"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -noenc -subj '/CN=connector.mxcat.test' \
  -keyout "$expired_dir/key.pem" -out "$expired_tmp/request.csr" >/dev/null 2>&1
openssl ca -batch -notext -config "$expired_tmp/ca.cnf" \
  -startdate 20240101000000Z -enddate 20240102000000Z \
  -in "$expired_tmp/request.csr" -out "$expired_dir/cert.pem" >/dev/null 2>&1
cp -- "$ca_cert" "$expired_dir/ca.pem"
printf '%s\n' "$listener_san" >"$expired_dir/peer-name"
chmod 0600 "$expired_dir/cert.pem" "$expired_dir/key.pem" \
  "$expired_dir/ca.pem" "$expired_dir/peer-name"
rm -rf -- "$expired_tmp"

# Negative fixture: missing cert.pem in an otherwise valid identity directory.
missing_dir="$out/negative/missing-cert/connector"
issue_leaf "$ca_cert" "$ca_key" "$missing_dir" \
  "connector.mxcat.test" clientAuth "$listener_san"
rm -f -- "$missing_dir/cert.pem"

# Verify the positive identities before removing the CA key.
openssl verify -CAfile "$out/ca.pem" -purpose sslserver \
  -verify_hostname "$listener_san" "$out/listener/cert.pem" >/dev/null
openssl verify -CAfile "$out/ca.pem" -purpose sslclient \
  -verify_hostname "connector.mxcat.test" "$out/connector/cert.pem" >/dev/null
for name in "${connector_names[@]}"; do
  if [[ "$name" == "connector.mxcat.test" ]]; then
    role_dir="$out/connector"
  else
    role_dir="$out/connector${name#connector}"
    role_dir="${role_dir%.mxcat.test}"
  fi
  if [[ "$role_dir" != "$out/connector" ]]; then
    openssl verify -CAfile "$out/ca.pem" -purpose sslclient \
      -verify_hostname "$name" "$role_dir/cert.pem" >/dev/null
  fi
done

# Remove every CA private key, serial file and temporary signing directory.
rm -f -- "$ca_key" "$ca_serial" "$out/ca.pem.srl" "$out/listener/ca.pem.srl" \
  "$out/connector/ca.pem.srl"
find "$out" -type f \( -name '*.srl' -o -name '*.csr' -o -name extensions \) -delete
if find "$out" -type f -name 'ca.key' -print -quit | grep -q .; then
  cleanup_partial
  printf 'error: CA private key remained in fixture\n' >&2
  exit 1
fi
trap - ERR INT TERM

printf 'Lab directory for all terminals: %s\n' "$out"
printf 'Roles: listener (%s), %s\n' \
  "$listener_san" "$(printf '%s ' "${connector_names[@]}" | sed 's/ $//')"
