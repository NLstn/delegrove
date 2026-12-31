#!/usr/bin/env bash
# Disposable hosted chart smoke. No real OIDC, repository, provider or vault
# credential. The only cluster and database used are created for this CI job.
set -euo pipefail
if [[ ${GITHUB_ACTIONS:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted ||
      ! ${GITHUB_RUN_ID:-} =~ ^[0-9]+$ || ! ${GITHUB_RUN_ATTEMPT:-} =~ ^[0-9]+$ ||
      ! ${DELEGROVE_PREVIEW_PG_CONTAINER_ID:-} =~ ^[0-9a-f]{64}$ ]]; then
  echo 'Only the disposable GitHub-hosted preview fixture is supported' >&2; exit 1
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
cluster="delegrove-preview-ci-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
registry="$cluster-registry"
node="$cluster-control-plane"
pgid="$DELEGROVE_PREVIEW_PG_CONTAINER_ID"
export KUBECONFIG="$tmp/kubeconfig" KIND_EXPERIMENTAL_PROVIDER=docker
export PATH="$tmp:$PATH"
created=false; registry_created=false; connected=false
cleanup() {
  local result=$?; trap - EXIT
  if [[ -n ${forward_pid:-} ]]; then kill "$forward_pid" 2>/dev/null || true; wait "$forward_pid" 2>/dev/null || true; fi
  if [[ -n ${issuer_pid:-} ]]; then kill "$issuer_pid" 2>/dev/null || true; wait "$issuer_pid" 2>/dev/null || true; fi
  if [[ $created == true && -f $KUBECONFIG && $result != 0 ]]; then
    k -n preview get pods,jobs -o wide || true
    k -n preview get events --sort-by=.lastTimestamp | tail -50 || true
    # Do not dump Secret values, database URLs, request bodies or OIDC login cookies.
  fi
  if [[ $connected == true ]]; then docker network disconnect kind "$pgid" >/dev/null 2>&1 || true; fi
  if [[ $created == true ]]; then kind delete cluster --name "$cluster" || true; fi
  if [[ $registry_created == true ]]; then docker rm -f "$registry" >/dev/null 2>&1 || true; fi
  rm -rf "$tmp"; exit "$result"
}
trap cleanup EXIT
download(){ curl --fail --silent --show-error --location --retry 4 --retry-all-errors --connect-timeout 10 --max-time 120 "$1" -o "$3"; printf '%s  %s\n' "$2" "$3" | sha256sum --check; }
download https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64 aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d "$tmp/kind"
download https://dl.k8s.io/release/v1.35.8/bin/linux/amd64/kubectl 874d5e72dbb819f43cff16bcd1e4f8bac5b7f2361fe1e55049b0a6c676fb0cbf "$tmp/kubectl"
download https://get.helm.sh/helm-v3.19.2-linux-amd64.tar.gz 2114c9dea2844dce6d0ee2d792a9aae846be8cf53d5b19dc2988b5a0e8fec26e "$tmp/helm.tgz"
tar -xzf "$tmp/helm.tgz" -C "$tmp" linux-amd64/helm; mv "$tmp/linux-amd64/helm" "$tmp/helm"; chmod +x "$tmp/kind" "$tmp/kubectl" "$tmp/helm"
download https://raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests/calico.yaml 3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495 "$tmp/calico.yaml"
sed -i -e 's|quay.io/calico/calico:v3.33.1|quay.io/calico/calico:v3.33.1@sha256:fc7c26a079896ada2bea3b0bd7732430e0b095a9af726ed2150fe0894d748d4b|g' \
  -e 's|quay.io/calico/third-party-cni-plugins:v3.33.1|quay.io/calico/third-party-cni-plugins:v3.33.1@sha256:3e1f07559df83c36cc3ff6db7d288e8893893ea9517434d5d9cf1e326737b6f3|g' \
  -e 's|quay.io/calico/node:v3.33.1|quay.io/calico/node:v3.33.1@sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337|g' "$tmp/calico.yaml"
if ! /usr/bin/python3 -c 'import yaml'; then sudo apt-get -q update; sudo apt-get -q install -y python3-yaml; fi
HELM="$tmp/helm" /usr/bin/python3 "$root/scripts/test-helm-preview.py"
HELM="$tmp/helm" /usr/bin/python3 "$root/scripts/test-helm-private.py"
HELM="$tmp/helm" /usr/bin/python3 "$root/scripts/test-helm-publication.py"
if kind get clusters | grep -Fxq "$cluster"; then echo 'Refusing to reuse a cluster' >&2; exit 1; fi
cat > "$tmp/kind.yaml" <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: 192.168.0.0/16
nodes:
- role: control-plane
YAML
created=true
kind create cluster --name "$cluster" --kubeconfig "$KUBECONFIG" --config "$tmp/kind.yaml" --image kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0 --wait 0s
k(){ kubectl --kubeconfig "$KUBECONFIG" --context "kind-$cluster" "$@"; }
k apply --server-side -f "$tmp/calico.yaml"
k -n kube-system rollout status daemonset/calico-node --timeout=300s
k -n kube-system rollout status deployment/calico-kube-controllers --timeout=300s
k wait --for=condition=Ready node --all --timeout=180s
# Import and push an actual image to a private fixture registry, not GitHub or a production registry.
docker run -d --name "$registry" --network bridge registry:3@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586 >/dev/null
registry_created=true; docker network connect kind "$registry"
dir="/etc/containerd/certs.d/$registry:5000"; docker exec "$node" mkdir -p "$dir"
printf '[host."http://%s:5000"]\n' "$registry" | docker exec -i "$node" cp /dev/stdin "$dir/hosts.toml"
ref="$registry:5000/delegrove:fixture"
docker buildx build --platform linux/amd64 --provenance=false --sbom=false --output "type=docker,dest=$tmp/preview.tar" -f "$root/deploy/Dockerfile" -t "$ref" "$root"
docker exec -i "$node" ctr -n k8s.io images import --no-unpack - < "$tmp/preview.tar"
docker exec "$node" ctr -n k8s.io images push --plain-http "$ref"
digest="$(docker exec "$node" ctr -n k8s.io images list | awk -v ref="$ref" '$1==ref {print $3}')"
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
image="$registry:5000/delegrove@$digest"
# Attach only the workflow's external PostgreSQL service, not a local user's database.
docker network connect kind "$pgid"; connected=true
pgip="$(docker inspect --format '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "$pgid")"
hostbridge="$(docker inspect --format '{{(index .NetworkSettings.Networks "kind").Gateway}}' "$node")"
[[ "$pgip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && "$hostbridge" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
psql_fixture(){ docker exec -i "$pgid" psql -v ON_ERROR_STOP=1 -U delegrove_test -d delegrove_test "$@"; }
psql_fixture <<'SQL'
CREATE ROLE delegrove_preview_migrate LOGIN PASSWORD 'ephemeral-migrate-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE delegrove_preview_api LOGIN PASSWORD 'ephemeral-api-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE delegrove_preview_worker LOGIN PASSWORD 'ephemeral-worker-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE SCHEMA preview AUTHORIZATION delegrove_preview_migrate;
SQL
# A bounded discovery-only synthetic OIDC endpoint and a separate denied port.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Disposable preview issuer' -addext "subjectAltName=IP:$hostbridge" -addext 'basicConstraints=critical,CA:TRUE' -keyout "$tmp/issuer.key" -out "$tmp/issuer.crt" >/dev/null 2>&1
python3 - "$hostbridge" "$tmp" <<'PY' &
import http.server, json, pathlib, ssl, sys, threading
host, directory = sys.argv[1:]; root=pathlib.Path(directory)
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def do_GET(self):
        if self.path != '/.well-known/openid-configuration': self.send_error(404); return
        payload=json.dumps({'issuer': self.server.origin, 'authorization_endpoint': self.server.origin+'/authorize','token_endpoint':self.server.origin+'/token','jwks_uri':self.server.origin+'/jwks','response_types_supported':['code'],'subject_types_supported':['public'],'id_token_signing_alg_values_supported':['RS256']}).encode()
        self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length', str(len(payload)));self.end_headers();self.wfile.write(payload)
a=http.server.ThreadingHTTPServer((host,0),Handler);a.origin=f'https://{host}:{a.server_port}'
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(root/'issuer.crt',root/'issuer.key');a.socket=ctx.wrap_socket(a.socket,server_side=True)
b=http.server.ThreadingHTTPServer((host,0),Handler);b.origin=f'http://{host}:{b.server_port}'
(root/'ports').write_text(f'{a.server_port} {b.server_port}\n');threading.Thread(target=b.serve_forever,daemon=True).start();a.serve_forever()
PY
issuer_pid=$!; for _ in $(seq 1 50); do [[ -s $tmp/ports ]] && break; sleep .2; done; read -r issuer_port denied_port < "$tmp/ports"
curl --fail --silent --cacert "$tmp/issuer.crt" "https://$hostbridge:$issuer_port/.well-known/openid-configuration" >/dev/null
curl --fail --silent "http://$hostbridge:$denied_port/.well-known/openid-configuration" >/dev/null
k create namespace preview
k label namespace preview pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=latest
k -n preview create secret generic preview-migrate --from-literal="database-url=postgres://delegrove_preview_migrate:ephemeral-migrate-only@$pgip:5432/delegrove_test?sslmode=disable&search_path=preview"
k -n preview create secret generic preview-api --from-literal="database-url=postgres://delegrove_preview_api:ephemeral-api-only@$pgip:5432/delegrove_test?sslmode=disable&search_path=preview"
k -n preview create secret generic preview-worker --from-literal="database-url=postgres://delegrove_preview_worker:ephemeral-worker-only@$pgip:5432/delegrove_test?sslmode=disable&search_path=preview"
k -n preview create secret generic preview-oidc --from-literal=client-secret=synthetic-client-only
k -n preview create configmap preview-trust --from-file=ca-bundle.pem="$tmp/issuer.crt"
k -n preview create configmap preview-empty-broker --from-literal='policy.json={"bindings":[]}'
k -n preview create secret generic preview-vault-fixture --from-literal=token=synthetic-fixture-token-not-a-real-credential
# The broker has no approved bindings and the fixture TLS endpoint cannot
# access a real vault. Generate the isolated reader key without logging it.
( umask 077; python3 -c 'import json,secrets,base64; print(json.dumps({"Active":"fixture","Keys":{"fixture":base64.b64encode(secrets.token_bytes(32)).decode()}}))' > "$tmp/result-keyring.json" )
k -n preview create secret generic preview-results --from-file=keyring.json="$tmp/result-keyring.json"
k -n preview create secret generic preview-invalid-results --from-literal='keyring.json={"Active":"invalid","Keys":{}}'
python3 - "$image" "$pgip" "$hostbridge" "$issuer_port" > "$tmp/values.json" <<'PY'
import json,sys
image, pg, host, port=sys.argv[1:]
json.dump({'image':image,'publicOrigin':'https://delegrove.example.test','oidc':{'issuer':f'https://{host}:{port}','clientID':'synthetic-preview','clientSecretRef':'preview-oidc','allowedEmails':'alice@example.test'},'database':{'migrationSecretRef':'preview-migrate','apiSecretRef':'preview-api','workerSecretRef':'preview-worker','egress':[{'cidr':pg+'/32','port':5432}]},'apiEgress':[{'cidr':host+'/32','port':int(port)}],'trustBundleConfigMap':'preview-trust'},sys.stdout)
PY
chart="$root/deploy/helm/delegrove"
# First run only the migration job; existing policy remains entirely fail-closed.
helm upgrade --install preview "$chart" -n preview -f "$tmp/values.json" --set api.enabled=false --wait --wait-for-jobs --timeout 5m
k -n preview wait job/preview-delegrove-migration-1 --for=condition=Complete --timeout=30s
psql_fixture <<'SQL'
SET search_path=preview;
GRANT USAGE ON SCHEMA preview TO delegrove_preview_api,delegrove_preview_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA preview TO delegrove_preview_api;
REVOKE INSERT,UPDATE,DELETE ON schema_revisions, operator_operations FROM delegrove_preview_api;
REVOKE ALL ON operator_audit_events, publication_approvals, publication_operations, publication_plan_pins, publication_step_intents, publication_step_receipts, management_login_sessions, interactive_cursors, interactive_segment_cursors, interactive_events, interactive_commands, interactive_permissions, interactive_runtime_grants, interactive_native_sessions, interactive_native_checkpoints, interactive_suspend_intents, interactive_resume_intents, interactive_resume_deliveries, interactive_resume_delivery_sents, interactive_resume_import_proofs, interactive_resume_activation_proofs, workspace_resume_plan_pins, workspace_resume_admissions, interactive_workspace_checkpoints, interactive_workspace_checkpoint_proofs, interactive_suspend_stop_proofs, interactive_finishes, interactive_finish_proofs FROM delegrove_preview_api;
SQL
{ echo 'SET search_path=preview;'; cat "$root/scripts/preview-worker-grants.sql"; } | psql_fixture
result_flags=(--set "broker.enabled=true,broker.policyConfigMap=preview-empty-broker,broker.vaultOrigin=https://$hostbridge:$issuer_port,broker.vaultTokenSecretRef=preview-vault-fixture,results.enabled=true,results.keyringSecretRef=preview-results,worker.enabled=true")
helm upgrade preview "$chart" -n preview -f "$tmp/values.json" "${result_flags[@]}" --wait --wait-for-jobs --timeout 5m
k -n preview rollout status deployment/preview-delegrove-api --timeout=90s
k -n preview rollout status deployment/preview-delegrove-worker --timeout=90s
# Observe the mounted owner-only key in the actual API container without
# reading its contents. No original secret volume or demo-worker copy.
k -n preview exec deployment/preview-delegrove-api -- sh -ec 'test "$ARTIFACT_RESULT_KEYRING_FILE" = /run/results/keyring.json; test "$(stat -c "%a:%u" /run/results/keyring.json)" = 600:65532; test ! -e /bootstrap/keyring.json'
k -n preview exec deployment/preview-delegrove-worker -- sh -ec 'test -z "${ARTIFACT_RESULT_KEYRING_FILE:-}"; test ! -e /run/results/keyring.json'
k -n preview logs deployment/preview-delegrove-worker | grep -F 'Shared simulation worker started; no source or model provider will be contacted'
k -n preview port-forward service/preview-delegrove-api 18080:8080 > "$tmp/forward.log" 2>&1 & forward_pid=$!
for _ in $(seq 1 40); do if curl -fsS --max-time 3 http://127.0.0.1:18080/readyz >/dev/null; then break; fi; sleep .5; done
[[ $(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/readyz) == 204 ]]
[[ $(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/healthz) == 204 ]]
[[ $(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/odata/Sessions) == 401 ]]
[[ $(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/artifacts/00000000-0000-4000-8000-000000000001/patch) == 401 ]]
curl -fsS http://127.0.0.1:18080/ | grep -q '<script'
[[ $(curl -sS -o /dev/null -w '%{http_code}' -X POST -H 'Origin: https://delegrove.example.test' http://127.0.0.1:18080/auth/login) == 303 ]]
# Direct external network denials on the actual CNI. First prove the same
# exec tooling and TCP protocol succeed from both pods to their allowed DB.
for component in api worker; do
  k -n preview exec "deployment/preview-delegrove-$component" -- timeout 3 bash -ec 'exec 3<>/dev/tcp/"$1"/"$2"' _ "$pgip" 5432
done
k -n preview exec deployment/preview-delegrove-api -- timeout 3 bash -ec 'exec 3<>/dev/tcp/"$1"/"$2"' _ "$hostbridge" "$issuer_port"
expect_denied() {
  local component="$1" host="$2" port="$3" rc=0
  k -n preview exec "deployment/preview-delegrove-$component" -- timeout 3 bash -ec 'exec 3<>/dev/tcp/"$1"/"$2"' _ "$host" "$port" || rc=$?
  # Calico drops traffic: require actual bounded timeout, not a missing tool,
  # a failed kubectl exec, or an accidental positive connection.
  [[ $rc == 124 ]] || { echo "expected denied TCP timeout for $component, got $rc" >&2; exit 1; }
}
expect_denied api "$hostbridge" "$denied_port"
expect_denied worker "$hostbridge" "$issuer_port"
# Runtime role cannot migrate or overwrite the managed revision (rollback).
if k -n preview exec deployment/preview-delegrove-api -- /usr/local/bin/delegrove-server migrate; then echo 'API runtime migrated schema' >&2; exit 1; fi
[[ $(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/readyz) == 204 ]]
# Prove the actual server rejects the malformed keyring, then roll back to
# the prior validated Secret reference (same managed schema revision).
good_revision="$(helm history preview -n preview -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)[-1]["revision"])')"
[[ "$good_revision" =~ ^[0-9]+$ ]]
if helm upgrade preview "$chart" -n preview -f "$tmp/values.json" "${result_flags[@]}" --set results.keyringSecretRef=preview-invalid-results --wait --timeout 90s; then
  echo 'Invalid result keyring unexpectedly passed readiness' >&2; exit 1
fi
[[ $(k -n preview get deployment preview-delegrove-api -o jsonpath='{.spec.template.spec.volumes[?(@.name=="result-bootstrap")].secret.secretName}') == preview-invalid-results ]]
if ! k -n preview logs deployment/preview-delegrove-api -c api 2>/dev/null | grep -Fq 'retained artifact access requires'; then
  k -n preview logs deployment/preview-delegrove-api -c api --previous 2>/dev/null | grep -Fq 'retained artifact access requires'
fi
helm rollback preview "$good_revision" -n preview --wait --wait-for-jobs --timeout 3m
k -n preview rollout status deployment/preview-delegrove-api --timeout=90s
[[ $(k -n preview get deployment preview-delegrove-api -o jsonpath='{.spec.template.spec.volumes[?(@.name=="result-bootstrap")].secret.secretName}') == preview-results ]]
# Port-forward connects to an old pod on a Recreate rollout. Check the
# restored actual Pod directly instead of trusting the old forwarded socket.
k -n preview exec deployment/preview-delegrove-api -- sh -ec 'test "$(stat -c "%a:%u" /run/results/keyring.json)" = 600:65532'
echo 'Actual clean kind/Calico preview installed: migration, separate DB roles, OIDC discovery, UI, owner-only keyring mount, failed keyring rollback, readiness and network denials verified'

# Separate, synthetic private process package mount qualification.
bash "$root/scripts/test-kubernetes-private-package.sh" "$root" "$tmp" "$cluster" "$image"
bash "$root/scripts/test-kubernetes-publication-package.sh" "$root" "$tmp" "$cluster" "$image"
