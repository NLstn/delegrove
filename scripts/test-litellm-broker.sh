#!/usr/bin/env bash
# Real LiteLLM + pinned OpenCode test, loopback and synthetic only.
# Requires a disposable loopback PostgreSQL instance; creates a unique DB.
set -euo pipefail
: "${DELEGROVE_TEST_POSTGRES:?provide a disposable loopback PostgreSQL test DSN}"
repo="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
export DG_FIXTURE_DIR="$tmp"
umask 077
provider="" gateway="" python=""
cleanup(){
 if [[ -n "$gateway" ]]; then kill "$gateway" 2>/dev/null || true; wait "$gateway" 2>/dev/null || true; fi
 if [[ -n "$provider" ]]; then kill "$provider" 2>/dev/null || true; wait "$provider" 2>/dev/null || true; fi
 if [[ -n "$python" ]]; then "$python" "$repo/scripts/litellm-fixture.py" drop-db >/dev/null 2>&1 || true; fi
 rm -rf "$tmp"
}
trap cleanup EXIT
mkdir "$tmp/home"
export HOME="$tmp/home" XDG_CACHE_HOME="$tmp/home/cache" PIP_CACHE_DIR="$tmp/pip-cache" npm_config_cache="$tmp/npm-cache"
# Optional prebuilt disposable fixture toolchain for local development.
if [[ -n "${DELEGROVE_TEST_LITELLM_PYTHON:-}" ]]; then
 python="$DELEGROVE_TEST_LITELLM_PYTHON"
else
 python3 -m venv "$tmp/venv"
 python="$tmp/venv/bin/python"
 "$python" -m pip install --quiet --disable-pip-version-check 'litellm[proxy]==1.115.1' 'litellm-proxy-extras==0.4.128' 'prisma==0.15.0'
fi
bin="$(dirname "$python")"
export PATH="$bin:$PATH"
"$python" -c 'import importlib.metadata as m; assert m.version("litellm") == "1.115.1"'
schema="$("$python" -c 'import pathlib,importlib.util; print(pathlib.Path(importlib.util.find_spec("litellm").origin).parent / "proxy/schema.prisma")')"
# Isolated fixture schema; never mutate the supplied database itself.
"$python" "$repo/scripts/litellm-fixture.py" create-db
export DATABASE_URL="$(cat "$tmp/db.url")"
prisma generate --schema "$schema" >"$tmp/prisma.log" 2>&1 || { echo "Disposable Prisma client generation failed." >&2; tail -30 "$tmp/prisma.log" | sed -E 's/sk-[A-Za-z0-9._-]+/[redacted]/g' >&2; exit 1; }
prisma db push --schema "$schema" --skip-generate >"$tmp/db.log" 2>&1 || { echo "Disposable Prisma schema setup failed." >&2; tail -30 "$tmp/db.log" | sed -E 's/sk-[A-Za-z0-9._-]+/[redacted]/g' >&2; exit 1; }
if [[ -n "${DELEGROVE_TEST_OPENCODE_BINARY:-}" ]]; then
 binary="$DELEGROVE_TEST_OPENCODE_BINARY"
else
 mkdir "$tmp/cli"
 (
   cd "$tmp/cli"
   archive="$(npm pack @opencode/cli-linux-x64@2.2.0 --silent)"
   test "$(openssl dgst -sha512 -binary "$archive" | openssl base64 -A)" = 'XTGFTiZTgugps6rgTXp4mPjOM8klsa5uHn/Shcms2o3k1bjSA3Sgl6O4yJ48y18WWxn9My5Pxt7JKcLID7LOHg=='
   tar xzf "$archive"
 )
 binary="$tmp/cli/package/bin/opencode"
fi
# Runtime only talks to its own loopback mock; no ambient proxy or provider keys.
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy OPENAI_API_KEY ANTHROPIC_API_KEY AZURE_API_KEY
export NO_PROXY=127.0.0.1,localhost LITELLM_TELEMETRY=False LITELLM_LOCAL_MODEL_COST_MAP=True
read -r DG_FIXTURE_PROVIDER_PORT gateway_port < <("$python" - <<'PY'
import socket
s=[socket.socket(),socket.socket()]
for x in s:x.bind(("127.0.0.1",0))
print(*(x.getsockname()[1] for x in s))
for x in s:x.close()
PY
)
export DG_FIXTURE_PROVIDER_PORT
export DELEGROVE_TEST_OPENCODE_WORK="$tmp/opencode-work" DELEGROVE_TEST_OPENCODE_BINARY="$binary"
export DELEGROVE_TEST_LITELLM_ADDR="https://127.0.0.1:$gateway_port" DELEGROVE_TEST_LITELLM_CA="$tmp/tls.crt"
export DELEGROVE_TEST_LITELLM_KEYS="$tmp/keys.json" DELEGROVE_TEST_LITELLM_RECEIPTS="$tmp/receipts.json"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Disposable LiteLLM fixture' -addext subjectAltName=IP:127.0.0.1 -keyout "$tmp/tls.key" -out "$tmp/tls.crt" >/dev/null 2>&1
export LITELLM_MASTER_KEY="sk-$(openssl rand -hex 32)"
printf '%s' "$LITELLM_MASTER_KEY" > "$tmp/master.tmp"
cat > "$tmp/config.yaml" <<YAML
model_list:
  - model_name: gateway-small
    litellm_params:
      model: openai/gpt-4o-mini
      api_base: http://127.0.0.1:$DG_FIXTURE_PROVIDER_PORT/v1
      api_key: sk-synthetic-upstream-only
  - model_name: gateway-forbidden
    litellm_params:
      model: openai/gpt-4o-mini
      api_base: http://127.0.0.1:$DG_FIXTURE_PROVIDER_PORT/v1
      api_key: sk-synthetic-upstream-only
general_settings:
  master_key: os.environ/LITELLM_MASTER_KEY
  database_url: os.environ/DATABASE_URL
litellm_settings:
  drop_params: false
  turn_off_message_logging: true
  num_retries: 0
YAML
"$python" "$repo/scripts/litellm-fixture.py" provider >"$tmp/provider.log" 2>&1 & provider=$!
litellm --config "$tmp/config.yaml" --host 127.0.0.1 --port "$gateway_port" --ssl_certfile_path "$tmp/tls.crt" --ssl_keyfile_path "$tmp/tls.key" >"$tmp/gateway.log" 2>&1 & gateway=$!
ready=false
# First startup includes the real Prisma toolchain and migration baseline.
# A cold CI runner may take several minutes; still require the actual TLS
# health endpoint, fail if the process exits, and retain a bounded deadline.
for _ in $(seq 1 420); do
 if curl --silent --fail --cacert "$tmp/tls.crt" "$DELEGROVE_TEST_LITELLM_ADDR/health/liveliness" >/dev/null; then ready=true; break; fi
 kill -0 "$gateway" || break
 sleep 1
done
if [[ "$ready" != true ]]; then echo "Disposable LiteLLM failed to start within the bounded readiness window." >&2; tail -30 "$tmp/gateway.log" | sed -E 's/sk-[A-Za-z0-9._-]+/[redacted]/g' >&2; exit 1; fi
"$python" "$repo/scripts/litellm-fixture.py" provision
# Only fixture administrator above receives a master key; Delegrove gets
# the per-user test virtual keys, no master key or gateway database access.
rm "$tmp/master.tmp"
(
 cd "$repo/backend"
 env -u LITELLM_MASTER_KEY -u DATABASE_URL -u DELEGROVE_TEST_POSTGRES go test ./internal/broker -run '^TestLiteLLMLiveGateway$' -v -count=1
)
"$python" "$repo/scripts/litellm-fixture.py" verify
