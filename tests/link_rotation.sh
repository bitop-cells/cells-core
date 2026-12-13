#!/usr/bin/env bash
# Generate a disposable CA and independent P-256 key pairs outside the Rust crate.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
(
  cd "$fixture"
  cat > ca.cnf <<'EOF'
[req]
distinguished_name = dn
x509_extensions = ca
[dn]
[ca]
basicConstraints = critical,CA:true
keyUsage = critical,keyCertSign
EOF
  openssl ecparam -name prime256v1 -genkey -noout -out ca.key
  openssl req -new -sha256 -x509 -key ca.key -subj /CN=fixture -days 1 -config ca.cnf -out ca.pem
  openssl x509 -in ca.pem -outform DER -out ca.der
  printf 'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:controller.cells.internal\n' > controller.ext
  printf 'extendedKeyUsage=clientAuth\n' > worker.ext
  serial=1
  for name in controller old new unrelated; do
    usage=worker
    if [[ $name == controller ]]; then usage=controller; fi
    openssl ecparam -name prime256v1 -genkey -noout -out "$name.key"
    openssl req -new -sha256 -key "$name.key" -subj "/CN=$name" -out leaf.csr
    openssl x509 -req -sha256 -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial "$serial" \
      -days 1 -extfile "$usage.ext" -outform DER -out "$name.der"
    openssl pkcs8 -topk8 -nocrypt -in "$name.key" -outform DER -out "$name.key.der"
    serial=$((serial + 1))
  done
)
CELLS_LINK_FIXTURE="$fixture" cargo test --locked --all-features --test link_rotation -- \
  --ignored --exact worker_key_rotation_across_fresh_handshakes | tee "$fixture/result"
grep -q '^test result: ok. 1 passed; 0 failed;' "$fixture/result"
CELLS_LINK_FIXTURE="$fixture" cargo test --locked --all-features --test services -- \
  --ignored --exact loopback::dns_and_get_with_reauthorization_at_destination | tee "$fixture/service"
grep -q '^test result: ok. 1 passed; 0 failed;' "$fixture/service"
