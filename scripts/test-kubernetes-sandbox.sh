#!/usr/bin/env bash
# Real runtime smoke on a disposable GitHub-hosted CI VM only. No user cluster,
# existing kubeconfig, provider credentials, external model, or repository clone.
set -euo pipefail

if [[ ${GITHUB_ACTIONS:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted ]]; then
  echo "This fixture must run on a disposable GitHub-hosted runner" >&2
  exit 1
fi

# Dedicated sandbox nodes use NoSwap. Otherwise a 128 MiB resident RAM
# budget can be satisfied by paging a larger dirty guest working set to swap,
# which does not demonstrate a hard allocation failure. This VM is disposable.
echo "Fixture host swap before configuration:"
cat /proc/swaps
if [[ "$(wc -l < /proc/swaps)" -gt 1 ]]; then sudo swapoff -a; fi
test "$(wc -l < /proc/swaps)" -eq 1

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
cluster="delegrove-sandbox-ci-${GITHUB_RUN_ID:?}-${GITHUB_RUN_ATTEMPT:?}"
registry="${cluster}-registry"
export KUBECONFIG="$tmp/kubeconfig"
export KIND_EXPERIMENTAL_PROVIDER=docker
kind="$tmp/kind"
# Never use a default cluster. Cleanup only the unique fixture resources.
cleanup() {
  local result=$?
  trap - EXIT
  if [[ -n ${observer:-} ]]; then kill "$observer" 2>/dev/null || true; wait "$observer" 2>/dev/null || true; fi
  if [[ -n ${pid_observer:-} ]]; then kill "$pid_observer" 2>/dev/null || true; wait "$pid_observer" 2>/dev/null || true; fi
  if [[ -n ${usage_observer:-} ]]; then kill "$usage_observer" 2>/dev/null || true; wait "$usage_observer" 2>/dev/null || true; fi
  if [[ -s "$tmp/host-evidence/observations.jsonl" ]]; then
    echo "Trusted node cgroup observations (exact Pod UID, node, limit and event):"
    tail -100 "$tmp/host-evidence/observations.jsonl"
  fi
  if [[ -s "$tmp/host-observer.stderr" ]]; then
    echo "Trusted node observer diagnostics:"
    tail -30 "$tmp/host-observer.stderr"
  fi
  if [[ $result != 0 && -x "$kind" && -f "$KUBECONFIG" ]]; then
    kubectl --kubeconfig "$KUBECONFIG" get pods -A -o wide || true
    kubectl --kubeconfig "$KUBECONFIG" get events -A --sort-by=.lastTimestamp | tail -60 || true
  fi
  if [[ -x "$kind" ]]; then "$kind" delete cluster --name "$cluster" || true; fi
  docker rm -f "$registry" >/dev/null 2>&1 || true
  rm -rf "$tmp"
  exit "$result"
}
trap cleanup EXIT

download() {
  local url="$1" sha="$2" dest="$3"
  curl --fail --silent --show-error --location --retry 5 --retry-all-errors --retry-delay 2 --connect-timeout 10 --max-time 120 "$url" -o "$dest"
  printf '%s  %s\n' "$sha" "$dest" | sha256sum --check
}

# Upstream release assets checked against their published GitHub SHA256 digests.
download https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64 \
  aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d "$kind"
chmod +x "$kind"
download https://dl.k8s.io/release/v1.35.8/bin/linux/amd64/kubectl \
  874d5e72dbb819f43cff16bcd1e4f8bac5b7f2361fe1e55049b0a6c676fb0cbf "$tmp/kubectl"
chmod +x "$tmp/kubectl"
export PATH="$tmp:$PATH"
download https://github.com/gvisor/gvisor/releases/download/release-20261226.0/gvisor-x86_64.tar.bz2 \
  6b8ecf65d857759fb55a8dbf265d902873a4156de016e6c7185813b7985209a2 "$tmp/gvisor.tar.bz2"
mkdir "$tmp/gvisor"
tar -xjf "$tmp/gvisor.tar.bz2" -C "$tmp/gvisor"
download https://raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests/calico.yaml \
  3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495 "$tmp/calico.yaml"
# Resolve the test CNI images to pinned upstream manifest digests, too.
sed -i \
  -e 's|quay.io/calico/calico:v3.33.1|quay.io/calico/calico:v3.33.1@sha256:fc7c26a079896ada2bea3b0bd7732430e0b095a9af726ed2150fe0894d748d4b|g' \
  -e 's|quay.io/calico/third-party-cni-plugins:v3.33.1|quay.io/calico/third-party-cni-plugins:v3.33.1@sha256:3e1f07559df83c36cc3ff6db7d288e8893893ea9517434d5d9cf1e326737b6f3|g' \
  -e 's|quay.io/calico/node:v3.33.1|quay.io/calico/node:v3.33.1@sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337|g' "$tmp/calico.yaml"

# No published registry port: push from the disposable control-plane
# container over the kind network. Docker daemon localhost mappings can
# disappear after network changes on hosted runners.
docker run -d --name "$registry" --network bridge \
  registry:3@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586 >/dev/null
image="$registry:5000/delegrove-probe:fixture"

# The actual runsc binary and shim are mounted read-only into the worker node.
# They are not mounted into workloads. No fallback to the default runtime.
mkdir -m 700 "$tmp/host-evidence"
(umask 077; : > "$tmp/host-evidence/observations.jsonl"; : > "$tmp/host-evidence/usage.jsonl")
cat > "$tmp/kind.yaml" <<YAML
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: 192.168.0.0/16
nodes:
- role: control-plane
  extraMounts:
  - hostPath: $tmp/host-evidence
    containerPath: /var/lib/delegrove-host-evidence
    readOnly: true
- role: worker
  extraMounts:
  - hostPath: $tmp/gvisor/runsc
    containerPath: /usr/local/bin/runsc
    readOnly: true
  - hostPath: $tmp/gvisor/containerd-shim-runsc-v1
    containerPath: /usr/local/bin/containerd-shim-runsc-v1
    readOnly: true
  - hostPath: $tmp/gvisor/gvisor-bin
    containerPath: /usr/local/bin/gvisor-bin
    readOnly: true
containerdConfigPatches:
- |-
  [plugins."io.containerd.cri.v1.runtime".containerd.runtimes.runsc]
    runtime_type = "io.containerd.runsc.v1"
YAML
"$kind" create cluster --name "$cluster" --config "$tmp/kind.yaml" \
  --image kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0 \
  --wait 0s
worker="$cluster-worker"
control="$cluster-control-plane"
k() { kubectl --kubeconfig "$KUBECONFIG" "$@"; }
docker network connect kind "$registry"
for node in $("$kind" get nodes --name "$cluster"); do
  dir="/etc/containerd/certs.d/$registry:5000"
  docker exec "$node" mkdir -p "$dir"
  printf '[host."http://%s:5000"]\n' "$registry" | docker exec -i "$node" cp /dev/stdin "$dir/hosts.toml"
done

# Verify actual configured pool-wide cap. Workload process ceilings must be
# no wider than this; Kubernetes has no stable per-pod PID API here.
docker exec "$worker" sh -ec '
  file=/var/lib/kubelet/config.yaml
  if grep -q "^podPidsLimit:" "$file"; then
    sed -i "s/^podPidsLimit:.*/podPidsLimit: 128/" "$file"
  else
    printf "\npodPidsLimit: 128\n" >> "$file"
  fi
  if grep -q "^failSwapOn:" "$file"; then
    sed -i "s/^failSwapOn:.*/failSwapOn: true/" "$file"
  else
    printf "\nfailSwapOn: true\n" >> "$file"
  fi
  systemctl restart kubelet
'
k apply --server-side -f "$tmp/calico.yaml"
k -n kube-system rollout status daemonset/calico-node --timeout=300s
k -n kube-system rollout status deployment/calico-kube-controllers --timeout=300s
k wait --for=condition=Ready node --all --timeout=180s
test "$(k get --raw "/api/v1/nodes/$worker/proxy/configz" | jq -r '.kubeletconfig.podPidsLimit')" = 128
test "$(k get --raw "/api/v1/nodes/$worker/proxy/configz" | jq -r '.kubeletconfig.failSwapOn')" = true
docker exec "$worker" sh -ec 'test "$(wc -l < /proc/swaps)" -eq 1'

k label node "$worker" delegrove.node-restriction.kubernetes.io/pool=sandbox-ci
k apply -f - <<'YAML'
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: delegrove-gvisor
handler: runsc
scheduling:
  nodeSelector:
    delegrove.node-restriction.kubernetes.io/pool: sandbox-ci
YAML

cd "$root/backend"
mkdir "$tmp/image-context"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$tmp/image-context/sandbox-probe" ./cmd/sandbox-probe
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$tmp/sandbox-check" ./cmd/sandbox-check
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$tmp/sandbox-host-observer" ./cmd/sandbox-host-observer
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$tmp/sandbox-worker" ./cmd/worker
cp "$root/runner/Dockerfile.sandbox-probe" "$root/runner/root-write-probe" "$tmp/image-context/"
# Produce one Docker-format platform image, not a multi-platform OCI
# index with auxiliary attestations that ctr cannot resolve after import.
docker buildx build --platform linux/amd64 --provenance=false --sbom=false \
  --output "type=docker,dest=$tmp/probe.tar" \
  -f "$tmp/image-context/Dockerfile.sandbox-probe" -t "$image" "$tmp/image-context"
# kind mounts /tmp as tmpfs; docker cp can target the underlying layer
# instead of the visible mount. Stream into the live node namespace.
docker exec -i "$control" ctr -n k8s.io images import --no-unpack - < "$tmp/probe.tar"
docker exec "$control" ctr -n k8s.io images push --plain-http "$image"
manifest="$(docker exec "$control" ctr -n k8s.io images list | awk -v ref="$image" '$1 == ref { print $3 }')"
[[ "$manifest" =~ ^sha256:[0-9a-f]{64}$ ]]
digest="$registry:5000/delegrove-probe@$manifest"

k create namespace delegrove-control
k -n delegrove-control create serviceaccount sandbox-check
k create namespace delegrove-fixtures
k create namespace delegrove-other
cat > "$tmp/policy.json" <<JSON
{"namespace":"delegrove-sandbox-ci","runtimeClass":"delegrove-gvisor","handler":"runsc","pool":"sandbox-ci","probeImage":"$digest","pidLimit":128,"routes":[{"name":"broker","namespace":"delegrove-fixtures","port":8443},{"name":"artifact","namespace":"delegrove-fixtures","port":9443}]}
JSON
"$tmp/sandbox-check" render --policy "$tmp/policy.json" --controller-namespace delegrove-control --controller-account sandbox-check | k apply -f -

# Real TCP listeners. Same namespace wrong label, and correct label in wrong
# namespace must both be denied. All fixtures contain only synthetic data.
fixture() {
  local ns="$1" name="$2" label="$3" listen="$4"
  k apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata:
  namespace: $ns
  name: $name
  labels:
    delegrove.io/sandbox-route: $label
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  containers:
  - name: canary
    image: $digest
    imagePullPolicy: Always
    args: ["serve", "$listen"]
    securityContext:
      runAsNonRoot: true
      runAsUser: 10001
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
    resources:
      requests: {cpu: "50m", memory: "32Mi"}
      limits: {cpu: "100m", memory: "64Mi"}
    readinessProbe:
      tcpSocket: {port: $listen}
YAML
  k -n "$ns" wait --for=condition=Ready "pod/$name" --timeout=120s
}
fixture delegrove-fixtures broker broker 8443
fixture delegrove-fixtures artifact artifact 9443
fixture delegrove-fixtures wrong-label denied 8443
fixture delegrove-other wrong-namespace broker 8443
podip() { k -n "$1" get pod "$2" -o jsonpath='{.status.podIP}'; }

# Trusted controller in the ephemeral cluster network can independently reach
# canaries. Copy only the generated disposable admin kubeconfig, never a
# personal/default kubeconfig. Real role isolation is tested by envtest.
"$kind" get kubeconfig --internal --name "$cluster" > "$tmp/internal-kubeconfig"
docker exec -i "$control" sh -ec 'umask 077; cat >/tmp/delegrove-fixture-kubeconfig' < "$tmp/internal-kubeconfig"
docker exec -i "$control" sh -ec 'umask 077; cat >/usr/local/bin/delegrove-fixture-check; chmod 700 /usr/local/bin/delegrove-fixture-check' < "$tmp/sandbox-check"
docker exec -i "$control" sh -ec 'umask 077; cat >/tmp/delegrove-fixture-policy.json' < "$tmp/policy.json"

# Observe the actual CRI runtime on the worker during the smoke, rather than
# accepting a runtime label or an in-workload claim as proof.
(
  for _ in $(seq 1 800); do
    if docker exec "$worker" ctr -n k8s.io containers list | awk '/delegrove-probe/ && /io.containerd.runsc.v1/ {found=1} END{exit !found}'; then
      touch "$tmp/runsc-observed"
      exit 0
    fi
    sleep 0.5
  done
  exit 1
) &
observer=$!
# Independently observe real host cgroup events on the trusted worker
# infrastructure node, never inside a workload. The verifier has a read-only
# mount of the protected observation channel. Exact Pod UID and limits must
# match; a generic sandbox failure is not accepted.
docker exec -i "$worker" sh -ec 'umask 077; cat >/usr/local/bin/delegrove-host-observer; chmod 700 /usr/local/bin/delegrove-host-observer' < "$tmp/sandbox-host-observer"
docker exec "$worker" /usr/local/bin/delegrove-host-observer --node "$worker" \
  >> "$tmp/host-evidence/observations.jsonl" 2>"$tmp/host-observer.stderr" &
pid_observer=$!
docker exec "$worker" /usr/local/bin/delegrove-host-observer --node "$worker" --usage-samples >> "$tmp/host-evidence/usage.jsonl" 2>"$tmp/usage-observer.stderr" &
usage_observer=$!
sleep 0.3
kill -0 "$usage_observer"
kill -0 "$pid_observer"
docker exec "$control" /usr/local/bin/delegrove-fixture-check verify \
  --policy /tmp/delegrove-fixture-policy.json --kubeconfig /tmp/delegrove-fixture-kubeconfig \
  --context "kind-$cluster" --confirm-disposable \
  --host-limit-observations /var/lib/delegrove-host-evidence/observations.jsonl \
  --allow-canary "$(podip delegrove-fixtures broker):8443" \
  --allow-canary "$(podip delegrove-fixtures artifact):9443" \
  --deny-canary "$(podip delegrove-fixtures wrong-label):8443" \
  --deny-canary "$(podip delegrove-other wrong-namespace):8443" | tee "$tmp/sandbox-verification.log"
binding="$(awk '$1 == "installation" && $2 == "binding:" { print $3 }' "$tmp/sandbox-verification.log")"
[[ "$binding" =~ ^sha256:[0-9a-f]{64}$ ]]
kill -0 "$pid_observer"
kill "$observer" 2>/dev/null || true
wait "$observer" 2>/dev/null || true
test -f "$tmp/runsc-observed"
test "$(k -n delegrove-sandbox-ci get pods -o json | jq '.items | length')" = 0
# Only after real runtime verification, exercise the native session -> durable
# receipt -> Kubernetes provider lifecycle using the CI PostgreSQL service.
# The unique generated API kubeconfig is reachable from the hosted runner.
test -n "${DELEGROVE_TEST_POSTGRES:-}"
# Exercise the actual separately provisioned worker binary inside the
# trusted controller network. Connect only this hosted job's disposable
# PostgreSQL service to the kind network. The workload has no DB credentials.
pgid="${DELEGROVE_TEST_PG_CONTAINER_ID:?}"
[[ "$pgid" =~ ^[0-9a-f]{64}$ ]]
pgalias="$cluster-postgres"
docker network connect --alias "$pgalias" kind "$pgid"
# On hosted runners a published localhost port can disappear when the job
# service joins the kind bridge. Use the exact private address of this same
# disposable service, not a new database or an external endpoint.
pgip="$(docker inspect --format '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "$pgid")"
[[ "$pgip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
timeout 5 bash -c 'exec 3<>/dev/tcp/"$1"/5432' _ "$pgip"
export DELEGROVE_TEST_POSTGRES="postgres://delegrove_test:ephemeral-ci-only@$pgip:5432/delegrove_test?sslmode=disable"
export DELEGROVE_TEST_LIVE_PG_IP="$pgip"
# Use the narrow rendered controller role, not the administrative kubeconfig,
# for the worker process. The short-lived fixture token never enters a Pod.
(umask 077; k -n delegrove-control create token sandbox-check --duration=15m > "$tmp/worker-token")
(umask 077; kubectl --kubeconfig "$tmp/internal-kubeconfig" config view --raw -o json |
 jq --rawfile fixtureToken "$tmp/worker-token" '
   .users = [{"name":"fixture-controller","user":{"token":($fixtureToken | rtrimstr("\n"))}}] |
   .contexts |= map(.context.user = "fixture-controller")
 ' > "$tmp/worker-kubeconfig")
docker exec -i "$control" sh -ec 'umask 077; cat >/tmp/delegrove-worker-kubeconfig' < "$tmp/worker-kubeconfig"
docker exec -i "$control" sh -ec 'umask 077; cat >/usr/local/bin/delegrove-fixture-worker; chmod 700 /usr/local/bin/delegrove-fixture-worker' < "$tmp/sandbox-worker"
DELEGROVE_TEST_LIVE_WORKER_NODE="$control" \
  DELEGROVE_TEST_LIVE_WORKER_PG_HOST="$pgalias" \
  DELEGROVE_TEST_LIVE_WORKER_ALLOW="$(podip delegrove-fixtures broker):8443,$(podip delegrove-fixtures artifact):9443" \
  DELEGROVE_TEST_LIVE_WORKER_DENY="$(podip delegrove-fixtures wrong-label):8443,$(podip delegrove-other wrong-namespace):8443" \
  DELEGROVE_TEST_LIVE_SANDBOX_KUBECONFIG="$KUBECONFIG" \
  DELEGROVE_TEST_LIVE_SANDBOX_POLICY="$tmp/policy.json" \
  DELEGROVE_TEST_LIVE_SANDBOX_BINDING="$binding" \
  DELEGROVE_TEST_LIVE_USAGE_OBSERVATIONS="$tmp/host-evidence/usage.jsonl" \
  go test ./internal/leaseworker -run '^TestExternalCoordinatorLiveSandbox$' -count=1 -v -timeout=5m
test "$(k -n delegrove-sandbox-ci get pods -o json | jq '.items | length')" = 0
kill -0 "$usage_observer"
test -s "$tmp/host-evidence/usage.jsonl"
echo "Actual gVisor + Calico synthetic fixture and durable coordinator passed; no production installation was touched."

# Second, separate fixed synthetic OpenCode installation. No production
# runner mode is enabled. Build a verified CLI on a pinned platform image
# and two minimal static binaries, then pin the actual imported manifests.
mkdir "$tmp/opencode-images"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$tmp/opencode-images/opencode-fixture" ./cmd/opencode-fixture
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$tmp/opencode-images/inference-bridge" ./cmd/inference-bridge
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$tmp/opencode-images/opencode-relay-fixture" ./cmd/opencode-relay-fixture
(
  cd "$tmp/opencode-images"
  archive="$(npm pack @opencode/cli-linux-x64@2.2.0 --silent)"
  test "$(openssl dgst -sha512 -binary "$archive" | openssl base64 -A)" = 'XTGFTiZTgugps6rgTXp4mPjOM8klsa5uHn/Shcms2o3k1bjSA3Sgl6O4yJ48y18WWxn9My5Pxt7JKcLID7LOHg=='
  tar xzf "$archive" package/bin/opencode
  mv package/bin/opencode opencode
  chmod 0755 opencode
  rm -rf package "$archive"
)
fixture_image() {
  local name="$1" dockerfile="$2" ref="$registry:5000/$1:fixture" manifest
  docker buildx build --platform linux/amd64 --provenance=false --sbom=false \
    --output "type=docker,dest=$tmp/$name.tar" -f "$root/runner/$dockerfile" -t "$ref" "$tmp/opencode-images" >&2
  docker exec -i "$control" ctr -n k8s.io images import --no-unpack - < "$tmp/$name.tar" >&2
  docker exec "$control" ctr -n k8s.io images push --plain-http "$ref" >&2
  manifest="$(docker exec "$control" ctr -n k8s.io images list | awk -v ref="$ref" '$1 == ref { print $3 }')"
  [[ "$manifest" =~ ^sha256:[0-9a-f]{64}$ ]]
  printf '%s:5000/%s@%s' "$registry" "$name" "$manifest"
}
runner_digest="$(fixture_image delegrove-opencode-runner Dockerfile.opencode-fixture)"
bridge_digest="$(fixture_image delegrove-opencode-bridge Dockerfile.inference-fixture-bridge)"
relay_digest="$(fixture_image delegrove-opencode-relay Dockerfile.opencode-fixture-relay)"
# A TCP relay in the approved fixture namespace forwards TLS unchanged to the
# disposable test process bound only to the private kind bridge interface.
# The kind network can list IPv6 IPAM before IPv4. Read the actual
# controller container's IPv4 gateway, not an arbitrary IPAM array entry.
hostbridge="$(docker inspect --format '{{(index .NetworkSettings.Networks "kind").Gateway}}' "$control")"
if [[ ! "$hostbridge" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Disposable kind controller has no IPv4 gateway: $hostbridge" >&2
  exit 1
fi
echo "Disposable fixture relay interface: $hostbridge"
relay_port="$(python3 - "$hostbridge" <<'PY'
import socket, sys
with socket.socket() as sock:
    sock.bind((sys.argv[1], 0))
    print(sock.getsockname()[1])
PY
)"
export DELEGROVE_TEST_OPENCODE_RELAY_TARGET="$hostbridge:$relay_port"
k create namespace delegrove-inference-fixtures
k apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata:
  namespace: delegrove-inference-fixtures
  name: relay
  labels:
    delegrove.io/sandbox-route: broker
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  containers:
  - name: relay
    image: $relay_digest
    imagePullPolicy: Always
    args: ["--target", "$DELEGROVE_TEST_OPENCODE_RELAY_TARGET"]
    securityContext:
      runAsNonRoot: true
      runAsUser: 10001
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
    resources:
      requests: {cpu: "50m", memory: "32Mi"}
      limits: {cpu: "100m", memory: "64Mi"}
    readinessProbe:
      tcpSocket: {port: 8443}
YAML
k -n delegrove-inference-fixtures wait --for=condition=Ready pod/relay --timeout=120s
fixture delegrove-inference-fixtures wrong-label denied 8443
relay_ip="$(podip delegrove-inference-fixtures relay)"
k -n delegrove-control create serviceaccount opencode-fixture-check
cat > "$tmp/opencode-sandbox-policy.json" <<JSON
{"namespace":"delegrove-sandbox-opencode-ci","runtimeClass":"delegrove-gvisor","handler":"runsc","pool":"sandbox-ci","probeImage":"$digest","pidLimit":128,"routes":[{"name":"broker","namespace":"delegrove-inference-fixtures","port":8443}]}
JSON
"$tmp/sandbox-check" render --policy "$tmp/opencode-sandbox-policy.json" --controller-namespace delegrove-control --controller-account opencode-fixture-check | k apply -f -
# Only this separately scoped, disposable coordinator may create per-attempt
# secrets. The existing probe worker and workload account remain unprivileged.
k apply -f - <<'YAML'
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  namespace: delegrove-sandbox-opencode-ci
  name: opencode-fixture-secrets
rules:
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["create", "get", "update", "delete"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  namespace: delegrove-sandbox-opencode-ci
  name: opencode-fixture-secrets
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: opencode-fixture-secrets
subjects:
- kind: ServiceAccount
  namespace: delegrove-control
  name: opencode-fixture-check
YAML
test "$(k auth can-i get secrets -n delegrove-sandbox-opencode-ci --as=system:serviceaccount:delegrove-sandbox-opencode-ci:delegrove-workload || true)" = no
test "$(k auth can-i get secrets -n delegrove-sandbox-opencode-ci --as=system:serviceaccount:delegrove-control:sandbox-check || true)" = no
test "$(k auth can-i list secrets -n delegrove-sandbox-opencode-ci --as=system:serviceaccount:delegrove-control:opencode-fixture-check || true)" = no
(umask 077; k -n delegrove-control create token opencode-fixture-check --duration=15m > "$tmp/opencode-token")
(umask 077; kubectl --kubeconfig "$KUBECONFIG" config view --raw -o json | jq --rawfile fixtureToken "$tmp/opencode-token" '
   .users = [{"name":"opencode-fixture-controller","user":{"token":($fixtureToken | rtrimstr("\n"))}}] |
   .contexts |= map(.context.user = "opencode-fixture-controller")
 ' > "$tmp/opencode-kubeconfig")
export DELEGROVE_TEST_OPENCODE_KUBECONFIG="$tmp/opencode-kubeconfig"
export DELEGROVE_TEST_OPENCODE_POLICY="$tmp/opencode-policy.json"
jq -n --slurpfile sandbox "$tmp/opencode-sandbox-policy.json" \
  --arg runner "$runner_digest" --arg bridge "$bridge_digest" --arg origin "https://$relay_ip:8443" \
  --arg wronglabel "$(podip delegrove-inference-fixtures wrong-label):8443" --arg wrongns "$(podip delegrove-other wrong-namespace):8443" --arg database "$pgip:5432" \
  '{sandbox:$sandbox[0],runnerImage:$runner,bridgeImage:$bridge,brokerOrigin:$origin,modelAlias:"small",jiraFixture:true,deniedCanaries:[$wronglabel,$wrongns,$database]}' > "$DELEGROVE_TEST_OPENCODE_POLICY"
(
  for _ in $(seq 1 800); do
    if docker exec "$worker" ctr -n k8s.io containers list | awk '/delegrove-opencode-runner/ && /io.containerd.runsc.v1/ {found=1} END{exit !found}'; then
      touch "$tmp/opencode-runsc-observed"
      exit 0
    fi
    sleep 0.5
  done
  exit 1
) &
observer=$!
go test ./internal/broker -run '^TestOpenCodeFixtureLiveSandbox$' -count=1 -v -timeout=5m
kill "$observer" 2>/dev/null || true
wait "$observer" 2>/dev/null || true
test -f "$tmp/opencode-runsc-observed"
test "$(k -n delegrove-sandbox-opencode-ci get pods -o json | jq '.items | length')" = 0
test "$(k -n delegrove-sandbox-opencode-ci get secrets -o json | jq '.items | length')" = 0
echo "Actual pinned OpenCode gVisor runtime, mTLS inference path and Secret cleanup passed. No deployment enabled."
