#!/usr/bin/env bash
# Real LiteLLM + pinned OpenCode test, loopback and synthetic only.
# Requires a disposable loopback PostgreSQL instance; creates a unique DB.
set -euo pipefail
: "${DELEGROVE_TEST_POSTGRES:?provide a disposable loopback PostgreSQL test DSN}"
repo="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
export DG_FIXTURE_DIR="$tmp"
umask 077
provider="" gateway="" gateway_container="" python=""
docker_fixture="${DELEGROVE_TEST_LITELLM_DOCKER:-0}"
cleanup(){
 if [[ -n "$gateway_container" ]]; then docker rm -f "$gateway_container" >/dev/null 2>&1 || true; fi
 if [[ -n "$gateway" ]]; then kill "$gateway" 2>/dev/null || true; wait "$gateway" 2>/dev/null || true; fi
 if [[ -n "$provider" ]]; then kill "$provider" 2>/dev/null || true; wait "$provider" 2>/dev/null || true; fi
 if [[ -n "$python" ]]; then "$python" "$repo/scripts/litellm-fixture.py" drop-db >/dev/null 2>&1 || true; fi
 rm -rf "$tmp"
}
trap cleanup EXIT
mkdir "$tmp/home"
export HOME="$tmp/home" XDG_CACHE_HOME="$tmp/home/cache" PIP_CACHE_DIR="$tmp/pip-cache" npm_config_cache="$tmp/npm-cache"
# CI uses the exact official LiteLLM OCI artifact with its native Prisma
# toolchain and a fresh database. Python is only the fixture controller.
# Preserve a local package-mode fixture for development without Docker.
if [[ "$docker_fixture" == 1 ]]; then
 python3 -m venv "$tmp/venv"
 python="$tmp/venv/bin/python"
 "$python" -m pip install --quiet --disable-pip-version-check 'psycopg[binary]==3.2.6'
 docker pull ghcr.io/berriai/litellm@sha256:be859705e1b49f799f86802aa8a0408cbe1c559b9d6c91dc2ddcf48a93ba0cc9 >/dev/null
elif [[ -n "${DELEGROVE_TEST_LITELLM_PYTHON:-}" ]]; then
 python="$DELEGROVE_TEST_LITELLM_PYTHON"
else
 python3 -m venv "$tmp/venv"
 python="$tmp/venv/bin/python"
 "$python" -m pip install --quiet --disable-pip-version-check 'litellm[proxy]==1.115.1' 'litellm-proxy-extras==0.4.128' 'prisma==0.15.0'
fi
bin="$(dirname "$python")"
export PATH="$bin:$PATH"
# Isolated fixture schema; never mutate the supplied database itself.
"$python" "$repo/scripts/litellm-fixture.py" create-db
export DATABASE_URL="$(cat "$tmp/db.url")"
if [[ "$docker_fixture" != 1 ]]; then
 "$python" -c 'import importlib.metadata as m; assert m.version("litellm") == "1.115.1"'
 schema="$("$python" -c 'import pathlib,importlib.util; print(pathlib.Path(importlib.util.find_spec("litellm").origin).parent / "proxy/schema.prisma")')"
 prisma generate --schema "$schema" >"$tmp/prisma.log" 2>&1 || { echo "Disposable Prisma client generation failed." >&2; tail -30 "$tmp/prisma.log" | sed -E 's/sk-[A-Za-z0-9._-]+/[redacted]/g' >&2; exit 1; }
 prisma db push --schema "$schema" --skip-generate >"$tmp/db.log" 2>&1 || { echo "Disposable Prisma schema setup failed." >&2; tail -30 "$tmp/db.log" | sed -E 's/sk-[A-Za-z0-9._-]+/[redacted]/g' >&2; exit 1; }
fi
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
if [[ "$docker_fixture" == 1 ]]; then
 # Published image is digest-pinned; explicit host-network loopback is
 # only for this disposable fixture's local DB and deterministic model.
 # No real model credentials, Docker socket, or workspace mount.
 # The container has no DAC override capability. These three synthetic
 # fixture files are individually bind-mounted; the host directory stays
 # private (0700), so no other host user can traverse to them.
 test "$(stat -c %a "$tmp")" = 700
 chmod 0444 "$tmp/config.yaml" "$tmp/tls.crt" "$tmp/tls.key"
 gateway_container="delegrove-litellm-fixture-$(openssl rand -hex 8)"
 docker run -d --name "$gateway_container" --network host --user 0:0 \
  --cap-drop=ALL --security-opt=no-new-privileges \
  -e DATABASE_URL -e LITELLM_MASTER_KEY -e LITELLM_TELEMETRY -e LITELLM_LOCAL_MODEL_COST_MAP \
  -e NO_PROXY=127.0.0.1,localhost \
  --mount "type=bind,source=$tmp/config.yaml,target=/fixture/config.yaml,readonly" \
  --mount "type=bind,source=$tmp/tls.crt,target=/fixture/tls.crt,readonly" \
  --mount "type=bind,source=$tmp/tls.key,target=/fixture/tls.key,readonly" \
  ghcr.io/berriai/litellm@sha256:be859705e1b49f799f86802aa8a0408cbe1c559b9d6c91dc2ddcf48a93ba0cc9 \
  --config /fixture/config.yaml --host 127.0.0.1 --port "$gateway_port" --ssl_certfile_path /fixture/tls.crt --ssl_keyfile_path /fixture/tls.key >/dev/null
else
 litellm --config "$tmp/config.yaml" --host 127.0.0.1 --port "$gateway_port" --ssl_certfile_path "$tmp/tls.crt" --ssl_keyfile_path "$tmp/tls.key" >"$tmp/gateway.log" 2>&1 & gateway=$!
fi
ready=false
# Actual TLS health endpoint is mandatory; fresh official migrations can
# take time, but the readiness window is bounded and exit fails immediately.
for _ in $(seq 1 420); do
 if curl --silent --fail --cacert "$tmp/tls.crt" "$DELEGROVE_TEST_LITELLM_ADDR/health/liveliness" >/dev/null; then ready=true; break; fi
 if [[ "$docker_fixture" == 1 ]]; then
   [[ "$(docker inspect --format '{{.State.Running}}' "$gateway_container" 2>/dev/null || true)" == true ]] || break
 else
   kill -0 "$gateway" || break
 fi
 sleep 1
done
if [[ "$ready" != true ]]; then
 echo "Disposable LiteLLM failed to start within the bounded readiness window." >&2
 if [[ "$docker_fixture" == 1 ]]; then docker logs --tail 40 "$gateway_container" 2>&1 | sed -E 's/sk-[A-Za-z0-9._-]+/[redacted]/g' >&2 || true
 else tail -40 "$tmp/gateway.log" | sed -E 's/sk-[A-Za-z0-9._-]+/[redacted]/g' >&2; fi
 exit 1
fi
"$python" "$repo/scripts/litellm-fixture.py" provision
# Only fixture administrator above receives a master key; Delegrove gets
# the per-user test virtual keys, no master key or gateway database access.
rm "$tmp/master.tmp"
(
 cd "$repo/backend"
 env -u LITELLM_MASTER_KEY -u DATABASE_URL -u DELEGROVE_TEST_POSTGRES go test -modcacherw ./internal/broker -run '^(TestLiteLLMLiveGateway|TestOpenCodeJiraFixtureCLI|TestOpenCodeFixtureCLI)$' -v -count=1
)
"$python" "$repo/scripts/litellm-fixture.py" verify
