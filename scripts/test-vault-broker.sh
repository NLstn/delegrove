#!/usr/bin/env bash
# Disposable local OpenBao dev TLS fixture; never points at an existing vault.
set -euo pipefail
tmp="$(mktemp -d)"
pid=""
cleanup(){
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
umask 077
version=2.7.4
archive="openbao_${version}_linux_amd64.tar.gz"
if [[ -z "${DELEGROVE_TEST_BAO_BINARY:-}" ]]; then
  curl -fsSL "https://github.com/openbao/openbao/releases/download/v${version}/${archive}" -o "$tmp/$archive"
  # Digest from the published release metadata.
  echo "07da74902ea02b35acf06dd5e446e02fd8dd982f82ca06a0ae6c4e27a38d0cd4  $tmp/$archive" | sha256sum -c
  tar xzf "$tmp/$archive" -C "$tmp" bao
  bao="$tmp/bao"
else
  bao="$DELEGROVE_TEST_BAO_BINARY"
fi
mkdir "$tmp/tls"
root_token="delegrove-disposable-fixture-root"
port="$(python3 - <<'PY'
import socket
s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()
PY
)"
export BAO_ADDR="https://127.0.0.1:$port"
# Do not store root token in a real user's home or emit its server output.
env -i HOME="$tmp" PATH="$PATH" "$bao" server -dev -dev-tls -dev-tls-cert-dir="$tmp/tls" -dev-listen-address="127.0.0.1:$port" -dev-root-token-id="$root_token" -dev-no-store-token >"$tmp/bao.log" 2>&1 &
pid=$!
export BAO_TOKEN="$root_token"
fixture_bao(){ env -i HOME="$tmp" PATH="$PATH" BAO_ADDR="$BAO_ADDR" BAO_TOKEN="$root_token" BAO_CACERT="${BAO_CACERT:-}" "$bao" "$@"; }
for _ in $(seq 1 80); do
  ca="$(find "$tmp/tls" -maxdepth 1 -name '*ca*.pem' -print -quit)"
  if [[ -n "$ca" ]] && BAO_CACERT="$ca" fixture_bao status >/dev/null 2>&1; then break; fi
  kill -0 "$pid"
  sleep .25
done
test -n "$ca"
export BAO_CACERT="$ca"
fixture_bao status >/dev/null
cat > "$tmp/policy.hcl" <<'HCL'
path "secret/data/delegrove/connections/*" {
  capabilities = ["create", "update", "read"]
}
path "secret/metadata/delegrove/connections/*" {
  capabilities = ["delete"]
}
HCL
fixture_bao policy write delegrove-fixture "$tmp/policy.hcl" >/dev/null
fixture_bao token create -policy=delegrove-fixture -no-default-policy -ttl=10m -format=json | python3 -c 'import json,sys; print(json.load(sys.stdin)["auth"]["client_token"])' > "$tmp/token"
export DELEGROVE_TEST_VAULT_ADDR="$BAO_ADDR"
export DELEGROVE_TEST_VAULT_CA="$BAO_CACERT"
export DELEGROVE_TEST_VAULT_TOKEN_FILE="$tmp/token"
cd "$(dirname "$0")/../backend"
go test ./internal/broker -run '^Test(KV2Live|BrokerLiveKVGrant)$' -v -count=1
go test ./internal/auth -run '^TestConnectionHTTPScopes$' -v -count=1
if fixture_bao kv metadata get -mount=secret delegrove/connections/1a98a021-244f-488f-999a-95699e3572f2 >/dev/null 2>&1; then
  echo "Generation metadata unexpectedly survived permanent deletion" >&2
  exit 1
fi
echo "Verified permanent removal of all versions in disposable TLS OpenBao."
