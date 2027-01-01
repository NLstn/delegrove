#!/usr/bin/env bash
# Disposable single-node CSI/scheduler integration fixture. The upstream
# hostpath CSI plugin is privileged and explicitly NOT for production. It is
# installed only into this unique GitHub-hosted kind cluster, never a user
# cluster. No user source code, actual secrets, or cloud disks participate.
set -euo pipefail

if [[ ${GITHUB_ACTIONS:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted ||
      ! ${GITHUB_RUN_ID:-} =~ ^[0-9]+$ || ! ${GITHUB_RUN_ATTEMPT:-} =~ ^[0-9]+$ ]]; then
  echo "This fixture must run on a disposable GitHub-hosted runner" >&2
  exit 1
fi

# Each disposable hosted job uses its own ephemeral runner VM.
# Interactive and parallel modes never replace the original one-shot qualification.
fixture_mode="${DELEGROVE_WORKSPACE_FIXTURE_MODE:-one-shot}"
if [[ "$fixture_mode" != one-shot && "$fixture_mode" != interactive && "$fixture_mode" != multi ]]; then
  echo "Unknown disposable workspace fixture mode" >&2
  exit 1
fi

# The worker now runs the same actual memory and PID verification as
# the dedicated sandbox smoke. A resident cap with host swap enabled
# can page a larger dirty guest working set instead of returning OOM.
# This is the explicitly guarded disposable GitHub-hosted CI VM only.
echo "Fixture host swap before configuration:"
cat /proc/swaps
if [[ "$(wc -l < /proc/swaps)" -gt 1 ]]; then sudo swapoff -a; fi
test "$(wc -l < /proc/swaps)" -eq 1

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
cluster="delegrove-workspace-ci-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
export KUBECONFIG="$tmp/kubeconfig"
export KIND_EXPERIMENTAL_PROVIDER=docker
kind="$tmp/kind"
created=false
registry="${cluster}-registry"
registry_created=false
control="$cluster-control-plane"
cleanup() {
  local result=$?
  trap - EXIT
  if [[ -n ${envoy_fixture:-} ]]; then docker rm -f "$envoy_fixture" >/dev/null 2>&1 || true; fi
  if [[ -n ${observer:-} ]]; then kill "$observer" 2>/dev/null || true; wait "$observer" 2>/dev/null || true; fi
  if [[ -n ${usage_observer:-} ]]; then kill "$usage_observer" 2>/dev/null || true; wait "$usage_observer" 2>/dev/null || true; fi
  if [[ -n ${usage_retainer:-} ]]; then kill "$usage_retainer" 2>/dev/null || true; wait "$usage_retainer" 2>/dev/null || true; fi
  if [[ -n ${pid_observer:-} ]]; then kill "$pid_observer" 2>/dev/null || true; wait "$pid_observer" 2>/dev/null || true; fi
  if [[ -n ${connected_pg:-} ]]; then docker network disconnect kind "$connected_pg" >/dev/null 2>&1 || true; fi
  if [[ $created == true && -f "$KUBECONFIG" ]]; then
    if [[ $result != 0 ]]; then
      echo "Trusted node cgroup observations for disposable fixture:"
      tail -60 "$tmp/host-evidence/observations.jsonl" 2>/dev/null || true
      tail -20 "$tmp/host-observer.stderr" 2>/dev/null || true
      kubectl --kubeconfig "$KUBECONFIG" get pods,pvc -A -o wide || true
      kubectl --kubeconfig "$KUBECONFIG" get pv || true
      kubectl --kubeconfig "$KUBECONFIG" get events -A --sort-by=.lastTimestamp | tail -80 || true
      kubectl --kubeconfig "$KUBECONFIG" logs statefulset/csi-hostpathplugin -c csi-provisioner --tail=80 || true
    fi
  fi
  if [[ $created == true && -x "$kind" ]]; then
    "$kind" delete cluster --name "$cluster" || true
  fi
  if [[ $registry_created == true ]]; then docker rm -f "$registry" >/dev/null 2>&1 || true; fi
  rm -rf "$tmp"
  exit "$result"
}
trap cleanup EXIT

download() {
  local url="$1" sha="$2" dest="$3"
  curl --fail --silent --show-error --location --retry 4 --retry-all-errors --retry-delay 2 --connect-timeout 10 --max-time 120 "$url" -o "$dest"
  printf '%s  %s\n' "$sha" "$dest" | sha256sum --check
}
download https://get.helm.sh/helm-v3.19.2-linux-amd64.tar.gz \
  2114c9dea2844dce6d0ee2d792a9aae846be8cf53d5b19dc2988b5a0e8fec26e "$tmp/helm.tgz"
tar -xzf "$tmp/helm.tgz" -C "$tmp" linux-amd64/helm
mv "$tmp/linux-amd64/helm" "$tmp/helm"
chmod +x "$tmp/helm"
# Run the exact chart value generator before spending time on the cluster.
(cd "$root/backend" && DELEGROVE_WORKSPACE_LIVE_HELM="$tmp/helm" go test -v ./internal/broker -run '^(TestInstalledAPIChartValues|TestInstalledManagementAPIChartValues|TestInstalledDesktopTransport|TestInstalledDesktopReplicaIdentity|TestInstalledPrivateGatewayIdentity|TestPrivateGatewayConfig)$' -count=1 -timeout=2m)
download https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64 \
  aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d "$kind"
download https://dl.k8s.io/release/v1.35.8/bin/linux/amd64/kubectl \
  874d5e72dbb819f43cff16bcd1e4f8bac5b7f2361fe1e55049b0a6c676fb0cbf "$tmp/kubectl"
chmod +x "$kind" "$tmp/kubectl"
export PATH="$tmp:$PATH"
download https://github.com/gvisor/gvisor/releases/download/release-20261226.0/gvisor-x86_64.tar.bz2 \
  6b8ecf65d857759fb55a8dbf265d902873a4156de016e6c7185813b7985209a2 "$tmp/gvisor.tar.bz2"
mkdir "$tmp/gvisor"
tar -xjf "$tmp/gvisor.tar.bz2" -C "$tmp/gvisor"
chmod +x "$tmp/gvisor/runsc" "$tmp/gvisor/containerd-shim-runsc-v1"

download https://raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests/calico.yaml \
  3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495 "$tmp/calico.yaml"
# Resolve the test CNI images to pinned upstream manifest digests, too.
sed -i \
  -e 's|quay.io/calico/calico:v3.33.1|quay.io/calico/calico:v3.33.1@sha256:fc7c26a079896ada2bea3b0bd7732430e0b095a9af726ed2150fe0894d748d4b|g' \
  -e 's|quay.io/calico/third-party-cni-plugins:v3.33.1|quay.io/calico/third-party-cni-plugins:v3.33.1@sha256:3e1f07559df83c36cc3ff6db7d288e8893893ea9517434d5d9cf1e326737b6f3|g' \
  -e 's|quay.io/calico/node:v3.33.1|quay.io/calico/node:v3.33.1@sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337|g' "$tmp/calico.yaml"

# Inspect and pin the upstream release's deployment manifests and matching
# controller RBAC; do not execute its deployment scripts or pull floating
# images. Snapshot CRDs are needed by the provisioner's informer, but no
# snapshotter/resizer service is installed in this fixture.
download https://codeload.github.com/kubernetes-csi/csi-driver-host-path/tar.gz/refs/tags/v1.19.0 \
  9adca1f9271018798bd925b8cb96d5c2da7f5f5e3699a08f944765c40b956370 "$tmp/csi.tgz"
mkdir "$tmp/driver"
tar -xzf "$tmp/csi.tgz" -C "$tmp/driver" --strip-components=1
download https://raw.githubusercontent.com/kubernetes-csi/external-provisioner/v6.4.0/deploy/kubernetes/rbac.yaml \
  0ee8427b746a1d3b695705b74c2d7fb165121110b1a10c0b6e204918d93e814f "$tmp/provisioner.yaml"
download https://raw.githubusercontent.com/kubernetes-csi/external-attacher/v4.13.0/deploy/kubernetes/rbac.yaml \
  3a38b5198b0496927c0ce26c63e71d43e2263e2dbbb93a83acdec71d7c90a766 "$tmp/attacher.yaml"
download https://raw.githubusercontent.com/kubernetes-csi/external-snapshotter/v8.7.0/client/config/crd/snapshot.storage.k8s.io_volumesnapshotclasses.yaml \
  75e6565aac2c0f2949ed13ea884bbaa388cb7be576b558b709cf1168e011828d "$tmp/volumesnapshotclasses.yaml"
download https://raw.githubusercontent.com/kubernetes-csi/external-snapshotter/v8.7.0/client/config/crd/snapshot.storage.k8s.io_volumesnapshotcontents.yaml \
  895a3c1e73b60f06a0deb566dd123d01bdf1b2efc5d5ff5231ff8bbcf42dafc7 "$tmp/volumesnapshotcontents.yaml"
download https://raw.githubusercontent.com/kubernetes-csi/external-snapshotter/v8.7.0/client/config/crd/snapshot.storage.k8s.io_volumesnapshots.yaml \
  b032116e987fb1d7d93cec7d942833adeb9d95c9bdc7e00c10b280c2fe4a6c33 "$tmp/volumesnapshots.yaml"

# Use the distribution's YAML parser, not an unpinned pip install.
if ! /usr/bin/python3 -c 'import yaml'; then
  sudo apt-get -q update
  sudo apt-get -q install -y python3-yaml
fi
/usr/bin/python3 - "$tmp" <<'PY'
import pathlib
import sys
import yaml

root = pathlib.Path(sys.argv[1])
plugin = root / "driver/deploy/kubernetes-1.35/hostpath/csi-hostpath-plugin.yaml"
pins = {
    "registry.k8s.io/sig-storage/hostpathplugin:v1.18.0": "44e2cb773c42f31ea2b6c1d736b53e96805ab03aec743d2ceea445b17b75b85c",
    "registry.k8s.io/sig-storage/csi-node-driver-registrar:v2.18.0": "b7fefd08651f00ac4df1a196ed4c621c2451fbb899297fe9fad9e36c667af0c0",
    "registry.k8s.io/sig-storage/livenessprobe:v2.20.0": "19f2cf2f40e1987c7943945deca5f65cd4e4bf5cc0657fc78a5df131861578e8",
    "registry.k8s.io/sig-storage/csi-attacher:v4.13.0": "d1a26170efed45491074ca4545c81844eee2b9043fb885ac01fb4aed6f8b72d2",
    "registry.k8s.io/sig-storage/csi-provisioner:v6.4.0": "6ebe60fd8ed67a7f8a90d34402e9e706b274e53612d6fa5fbb8285728db622e2",
}
keep = {"csi-hostpathplugin-sa", "csi-hostpathplugin-attacher-cluster-role",
        "csi-hostpathplugin-provisioner-cluster-role", "csi-hostpathplugin-attacher-role",
        "csi-hostpathplugin-provisioner-role", "csi-hostpathplugin"}
docs = []
for m in yaml.safe_load_all(plugin.read_text()):
    if m["metadata"]["name"] not in keep:
        continue
    if m["kind"] == "StatefulSet":
        pod = m["spec"]["template"]["spec"]
        containers = [c for c in pod["containers"] if c["name"] not in {"csi-resizer", "csi-snapshotter"}]
        assert len(containers) == len(pins)
        assert {c["image"] for c in containers} == set(pins)
        for c in containers:
            c["image"] += "@sha256:" + pins[c["image"]]
        pod["containers"] = containers
    docs.append(m)
assert {m["metadata"]["name"] for m in docs} == keep
for rbac in ("attacher.yaml", "provisioner.yaml"):
    roles = [m for m in yaml.safe_load_all((root / rbac).read_text()) if m and m["kind"] in {"Role", "ClusterRole"}]
    assert len(roles) == 2, rbac
    docs = roles + docs
(root / "pinned.yaml").write_text(yaml.safe_dump_all(docs, sort_keys=False))
PY

# Never use the default kubeconfig or a pre-existing named cluster.
if "$kind" get clusters | grep -Fxq "$cluster"; then
  echo "Refusing to reuse an existing cluster" >&2
  exit 1
fi
created=true
# The CSI daemon itself uses the standard privileged infrastructure runtime;
# only synthetic stage/agent/collector Pods use runsc. The pinned runsc and
# shim are mounted into the disposable node read-only, not into workloads.
mkdir -m 0700 "$tmp/host-evidence"
touch "$tmp/host-evidence/observations.jsonl"
chmod 0600 "$tmp/host-evidence/observations.jsonl"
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
"$kind" create cluster --name "$cluster" --kubeconfig "$KUBECONFIG" --config "$tmp/kind.yaml" \
  --image kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0 \
  --wait 0s
k() { kubectl --kubeconfig "$KUBECONFIG" --context "kind-$cluster" "$@"; }
# Real Calico enforcement and gVisor share this disposable single node.
docker exec "$control" sh -ec '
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
test "$(k get --raw "/api/v1/nodes/$control/proxy/configz" | jq -r '.kubeletconfig.podPidsLimit')" = 128
test "$(k get --raw "/api/v1/nodes/$control/proxy/configz" | jq -r '.kubeletconfig.failSwapOn')" = true
docker exec "$control" sh -ec 'test "$(wc -l < /proc/swaps)" -eq 1'

k label node "$cluster-control-plane" delegrove.io/workspace-ci=true delegrove.node-restriction.kubernetes.io/pool=workspace-ci
k apply -f - <<'YAML'
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: delegrove-workspace-gvisor
handler: runsc
scheduling:
  nodeSelector:
    delegrove.node-restriction.kubernetes.io/pool: workspace-ci
YAML
docker exec "$cluster-control-plane" runsc --version
k apply -f "$tmp/volumesnapshotclasses.yaml" -f "$tmp/volumesnapshotcontents.yaml" -f "$tmp/volumesnapshots.yaml"
k wait --for=condition=Established --timeout=90s crd/volumesnapshots.snapshot.storage.k8s.io
k apply -f "$tmp/driver/deploy/kubernetes-1.35/hostpath/csi-hostpath-driverinfo.yaml"
k apply -f "$tmp/pinned.yaml"
k rollout status statefulset/csi-hostpathplugin --timeout=240s
registered=false
for _ in $(seq 1 60); do
  if k get csinode "$cluster-control-plane" -o jsonpath='{.spec.drivers[*].name}' | grep -Fqw hostpath.csi.k8s.io; then
    registered=true
    break
  fi
  sleep 2
done
test "$registered" = true
cd "$root/backend"
export DELEGROVE_WORKSPACE_FIXTURE_KUBECONFIG="$KUBECONFIG"
# Observe actual containerd runtime on the trusted node while the stage
# holds the volume; no fallback to runc passes this assertion.
(
  while true; do
    if docker exec "$cluster-control-plane" ctr -n k8s.io containers list | awk '/e2e-test-images\/busybox/ && /io.containerd.runsc.v1/ {found=1} END{exit !found}'; then
      touch "$tmp/runsc-observed"
      exit 0
    fi
    sleep 1
  done
) &
observer=$!
go test -v ./internal/sandbox/kubernetes -run '^TestWorkspaceLiveCSI$' -count=1 -timeout=10m
test -f "$tmp/runsc-observed"
echo "Trusted node observed actual runsc runtime for the CSI workspace fixture"
# Independently qualify fail-closed CEL against actual Kubernetes and
# scoped service-account tokens; created Pods stay gated and no payload runs.
go test -v ./internal/sandbox/kubernetes -run '^TestWorkspaceRuntimeAdmissionAPIServer$' -count=1 -timeout=7m


# Full private stage -> actual pinned OpenCode edit -> collector test.
# Use an unpublished registry reachable only on the disposable kind network.
docker run -d --name "$registry" --network bridge \
  registry:3@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586 >/dev/null
registry_created=true
docker network connect kind "$registry"
dir="/etc/containerd/certs.d/$registry:5000"
docker exec "$control" mkdir -p "$dir"
printf '[host."http://%s:5000"]\n' "$registry" | docker exec -i "$control" cp /dev/stdin "$dir/hosts.toml"
mkdir "$tmp/workspace-images"
commands=(workspace-transfer opencode-relay-fixture)
if [[ "$fixture_mode" == interactive ]]; then
  commands+=(interactive-agent interactive-bridge restored-interactive-agent restored-interactive-bridge)
else
  commands+=(workspace-agent inference-bridge)
fi
for command in "${commands[@]}"; do
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$tmp/workspace-images/$command" "./cmd/$command"
done
(
  cd "$tmp/workspace-images"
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
    --output "type=docker,dest=$tmp/$name.tar" -f "$root/runner/$dockerfile" -t "$ref" "$tmp/workspace-images" >&2
  docker exec -i "$control" ctr -n k8s.io images import --no-unpack - < "$tmp/$name.tar" >&2
  docker exec "$control" ctr -n k8s.io images push --plain-http "$ref" >&2
  manifest="$(docker exec "$control" ctr -n k8s.io images list | awk -v ref="$ref" '$1 == ref { print $3 }')"
  [[ "$manifest" =~ ^sha256:[0-9a-f]{64}$ ]]
  printf '%s:5000/%s@%s' "$registry" "$name" "$manifest"
}
export DELEGROVE_WORKSPACE_LIVE_TRANSFER_IMAGE="$(fixture_image delegrove-workspace-transfer Dockerfile.workspace-transfer)"
if [[ "$fixture_mode" == interactive ]]; then
  export DELEGROVE_WORKSPACE_LIVE_AGENT_IMAGE="$(fixture_image delegrove-workspace-agent Dockerfile.workspace-interactive-agent)"
  export DELEGROVE_WORKSPACE_LIVE_BRIDGE_IMAGE="$(fixture_image delegrove-workspace-bridge Dockerfile.workspace-interactive-bridge)"
else
  export DELEGROVE_WORKSPACE_LIVE_AGENT_IMAGE="$(fixture_image delegrove-workspace-agent Dockerfile.workspace-agent)"
  export DELEGROVE_WORKSPACE_LIVE_BRIDGE_IMAGE="$(fixture_image delegrove-workspace-bridge Dockerfile.inference-fixture-bridge)"
fi
relay_digest="$(fixture_image delegrove-workspace-relay Dockerfile.opencode-fixture-relay)"
hostbridge="$(docker inspect --format '{{(index .NetworkSettings.Networks "kind").Gateway}}' "$control")"
[[ "$hostbridge" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
# Reserve two distinct private endpoints; TLS is never terminated by a relay.
read -r phase_port inference_port < <(python3 - "$hostbridge" <<'PYPORTS'
import socket, sys
with socket.socket() as a, socket.socket() as b:
    a.bind((sys.argv[1], 0))
    b.bind((sys.argv[1], 0))
    print(a.getsockname()[1], b.getsockname()[1])
PYPORTS
)
export DELEGROVE_WORKSPACE_LIVE_PHASE_TARGET="$hostbridge:$phase_port"
export DELEGROVE_WORKSPACE_LIVE_INFERENCE_TARGET="$hostbridge:$inference_port"
k create namespace delegrove-workspace-gateways
for route in artifact broker; do
  if [[ "$route" == artifact ]]; then target="$DELEGROVE_WORKSPACE_LIVE_PHASE_TARGET"; else target="$DELEGROVE_WORKSPACE_LIVE_INFERENCE_TARGET"; fi
  k apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata:
  namespace: delegrove-workspace-gateways
  name: $route-relay
  labels:
    delegrove.io/sandbox-route: $route
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  containers:
  - name: relay
    image: $relay_digest
    imagePullPolicy: Always
    args: ["--target", "$target"]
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
  k -n delegrove-workspace-gateways wait --for=condition=Ready "pod/$route-relay" --timeout=120s
done
export DELEGROVE_WORKSPACE_LIVE_PHASE_IP="$(k -n delegrove-workspace-gateways get pod artifact-relay -o jsonpath='{.status.podIP}')"
export DELEGROVE_WORKSPACE_LIVE_INFERENCE_IP="$(k -n delegrove-workspace-gateways get pod broker-relay -o jsonpath='{.status.podIP}')"
export DELEGROVE_WORKSPACE_LIVE_RECEIPTS="$tmp/combined-receipts"
if [[ "$fixture_mode" == one-shot ]]; then
# The controller test independently records each actual terminated container ID.
# Observe exact IDs under runsc on the trusted node, including the native bridge.
: > "$tmp/runtime-observed"
(
  while true; do
    docker exec "$control" ctr -n k8s.io containers list | awk '/delegrove-workspace-(transfer|agent|bridge)/ && /io.containerd.runsc.v1/ {print $1}' >> "$tmp/runtime-observed"
    sleep 0.5
  done
) &
observer=$!
DELEGROVE_TEST_OPENCODE="$tmp/workspace-images/opencode" go test -v ./internal/broker -run '^(TestWorkspaceCombinedInferenceCLI|TestWorkspaceLiveCombinedSession|TestBrokerWorkspaceInferenceAgentBoundary)$' -count=1 -timeout=10m
kill "$observer" 2>/dev/null || true
wait "$observer" 2>/dev/null || true
observer=
test "$(sort -u "$DELEGROVE_WORKSPACE_LIVE_RECEIPTS" | wc -l)" = 4
while read -r container; do
  [[ "$container" =~ ^[0-9a-f]{64}$ ]]
  grep -Fxq "$container" "$tmp/runtime-observed"
done < "$DELEGROVE_WORKSPACE_LIVE_RECEIPTS"
echo "Verified exact stage, agent, bridge and collector container IDs using actual runsc"

elif [[ "$fixture_mode" == interactive ]]; then
  # The exact native local process edit/approval/finish test also runs
  # in this mode before trusting the real installed worker.
  DELEGROVE_TEST_OPENCODE="$tmp/workspace-images/opencode" go test -v ./internal/broker -run '^TestPrivateInteractiveSourceAuthorization$/^native-process-loop$' -count=1 -timeout=4m
  DELEGROVE_TEST_OPENCODE="$tmp/workspace-images/opencode" go test -v ./internal/broker -run '^TestPrivateInteractiveNativeToolCancellation$' -count=1 -timeout=4m
fi

# Exercise the compiled private workspace-worker in the trusted kind node.
# Keep the manual combined test above as an independent provider check.
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$tmp/workspace-images/sandbox-probe" ./cmd/sandbox-probe
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$tmp/workspace-worker" ./cmd/workspace-worker
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$tmp/sandbox-host-observer" ./cmd/sandbox-host-observer
cp "$root/runner/root-write-probe" "$tmp/workspace-images/"
export DELEGROVE_WORKSPACE_LIVE_PROBE_IMAGE="$(fixture_image delegrove-workspace-probe Dockerfile.sandbox-probe)"
# Same approved labels and ports, plus an intentionally denied label.
# The probe canaries serve TCP independently of the synthetic TLS services.
canary() {
  local name="$1" label="$2"
  k apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata:
  namespace: delegrove-workspace-gateways
  name: $name
  labels:
    delegrove.io/sandbox-route: $label
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  containers:
  - name: canary
    image: $DELEGROVE_WORKSPACE_LIVE_PROBE_IMAGE
    imagePullPolicy: Always
    args: ["serve", "8443"]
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
  k -n delegrove-workspace-gateways wait --for=condition=Ready "pod/$name" --timeout=120s
}
canary probe-broker broker
canary probe-artifact artifact
canary probe-denied denied
podip() { k -n delegrove-workspace-gateways get pod "$1" -o jsonpath='{.status.podIP}'; }
export DELEGROVE_WORKSPACE_LIVE_PROBE_ALLOW="$(podip probe-broker):8443,$(podip probe-artifact):8443"
export DELEGROVE_WORKSPACE_LIVE_PROBE_DENY="$(podip probe-denied):8443"
"$kind" get kubeconfig --internal --name "$cluster" > "$tmp/internal-kubeconfig"
export DELEGROVE_WORKSPACE_LIVE_INTERNAL_KUBECONFIG="$tmp/internal-kubeconfig"
export DELEGROVE_WORKSPACE_LIVE_PROCESS_NODE="$control"
docker exec -i "$control" sh -ec 'umask 077; cat >/usr/local/bin/delegrove-fixture-workspace-worker; chmod 700 /usr/local/bin/delegrove-fixture-workspace-worker' < "$tmp/workspace-worker"
docker exec -i "$control" sh -ec 'umask 077; cat >/usr/local/bin/delegrove-fixture-host-observer; chmod 700 /usr/local/bin/delegrove-fixture-host-observer' < "$tmp/sandbox-host-observer"
docker exec "$control" /usr/local/bin/delegrove-fixture-host-observer --node "$control" >> "$tmp/host-evidence/observations.jsonl" 2>"$tmp/host-observer.stderr" &
pid_observer=$!
sleep 0.3
kill -0 "$pid_observer"
# Attach only this job's disposable PostgreSQL service, never arbitrary DBs.
pgid="${DELEGROVE_WORKSPACE_TEST_PG_CONTAINER_ID:?}"
[[ "$pgid" =~ ^[0-9a-f]{64}$ ]]
docker network connect --alias "$cluster-postgres" kind "$pgid"
connected_pg="$pgid"
pgip="$(docker inspect --format '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "$pgid")"
[[ "$pgip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
timeout 5 bash -c 'exec 3<>/dev/tcp/"$1"/5432' _ "$pgip"
export DELEGROVE_WORKSPACE_LIVE_PG_IP="$pgip"
export DELEGROVE_TEST_POSTGRES="postgres://delegrove_test:ephemeral-ci-only@$pgip:5432/delegrove_test?sslmode=disable"
if [[ "$fixture_mode" == one-shot ]]; then
export DELEGROVE_WORKSPACE_LIVE_RECEIPTS="$tmp/process-receipts"
: > "$tmp/process-runtime-observed"
(
  while true; do
    docker exec "$control" ctr -n k8s.io containers list | awk '/delegrove-workspace-(transfer|agent|bridge)/ && /io.containerd.runsc.v1/ {print $1}' >> "$tmp/process-runtime-observed"
    sleep 0.5
  done
) &
observer=$!
go test -v ./internal/broker -run '^TestWorkspaceLiveWorkerProcess$' -count=1 -timeout=29m
kill "$observer" 2>/dev/null || true
wait "$observer" 2>/dev/null || true
observer=
test "$(sort -u "$DELEGROVE_WORKSPACE_LIVE_RECEIPTS" | wc -l)" = 14
while read -r container; do
  [[ "$container" =~ ^[0-9a-f]{64}$ ]]
  grep -Fxq "$container" "$tmp/process-runtime-observed"
done < "$DELEGROVE_WORKSPACE_LIVE_RECEIPTS"
kill -0 "$pid_observer"
echo "Verified actual two-team private worker process and fourteen exact runsc container IDs including active revocation and worker-loss recovery"

fi

# Qualify the separately compiled private controller, including failed startup
# with stale installation pins and independent actual management/probe/inspection
# credentials. The process never admits a shared task or calls an upstream.
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$tmp/workspace-control" ./cmd/workspace-control
docker exec -i "$control" sh -ec 'umask 077; cat >/usr/local/bin/delegrove-fixture-workspace-control; chmod 700 /usr/local/bin/delegrove-fixture-workspace-control' < "$tmp/workspace-control"
# Completely synthetic real Helm startup on the same unique kind CI node.
# Build the actual platform Dockerfile, not a fixture-only substitute image.
platform_ref="$registry:5000/delegrove-platform:fixture"
docker buildx build --platform linux/amd64 --provenance=false --sbom=false \
  --output "type=docker,dest=$tmp/platform.tar" -f "$root/deploy/Dockerfile" -t "$platform_ref" "$root"
docker exec -i "$control" ctr -n k8s.io images import --no-unpack - < "$tmp/platform.tar"
docker exec "$control" ctr -n k8s.io images push --plain-http "$platform_ref"
platform_digest="$(docker exec "$control" ctr -n k8s.io images list | awk -v ref="$platform_ref" '$1 == ref { print $3 }')"
[[ "$platform_digest" =~ ^sha256:[0-9a-f]{64}$ ]]
export DELEGROVE_WORKSPACE_LIVE_CHART_IMAGE="$registry:5000/delegrove-platform@$platform_digest"
export DELEGROVE_WORKSPACE_LIVE_RELAY_IMAGE="$relay_digest"
export DELEGROVE_WORKSPACE_LIVE_HELM="$tmp/helm" DELEGROVE_WORKSPACE_LIVE_KUBECTL="$tmp/kubectl"
# The chart's trusted reader mounts a read-only local PV. The sole writer
# remains the pre-existing CI host observer; the synthetic evidence is not
# credential material. No untrusted workload gets this mount or write access.
# The standalone fixtures use observations.jsonl; the packaged config expects
# host-observations.jsonl. Both names must refer to the SAME live protected
# regular file. A copy would become stale, and a symlink is rejected by the
# evidence reader. The sole existing observer remains the writer.
ln "$tmp/host-evidence/observations.jsonl" "$tmp/host-evidence/host-observations.jsonl"
[[ "$tmp/host-evidence/observations.jsonl" -ef "$tmp/host-evidence/host-observations.jsonl" && ! -L "$tmp/host-evidence/host-observations.jsonl" ]]
chmod 0755 "$tmp/host-evidence"
chmod 0644 "$tmp/host-evidence/observations.jsonl"
if [[ "$fixture_mode" == one-shot ]]; then
  go test -v ./cmd/workspace-control -run '^TestControlLiveStandaloneProcess$' -count=1 -timeout=25m
fi
kill -0 "$pid_observer"

# Qualify actual chart-installed full synthetic sessions, including separately
# scoped TLS OpenBao and fixed-host local GitHub, model and Jira fixtures.
download https://github.com/openbao/openbao/releases/download/v2.7.4/openbao_2.7.4_linux_amd64.tar.gz \
  07da74902ea02b35acf06dd5e446e02fd8dd982f82ca06a0ae6c4e27a38d0cd4 "$tmp/bao.tgz"
tar -xzf "$tmp/bao.tgz" -C "$tmp" bao
chmod 0700 "$tmp/bao"
export DELEGROVE_WORKSPACE_LIVE_BAO="$tmp/bao"
export DELEGROVE_WORKSPACE_LIVE_INSTALLED=1
export DELEGROVE_WORKSPACE_LIVE_RECEIPTS="$tmp/installed-receipts"
# Independent, optional host resource observations for the installed
# synthetic case only. The runner never receives the file or its writer.
export DELEGROVE_WORKSPACE_LIVE_USAGE_OBSERVATIONS="$tmp/host-evidence/usage.jsonl"
mkfifo -m 0600 "$tmp/usage-observation-pipe"
python3 "$root/scripts/retain-pilot-usage.py" "$DELEGROVE_WORKSPACE_LIVE_USAGE_OBSERVATIONS" < "$tmp/usage-observation-pipe" &
usage_retainer=$!
docker exec "$control" /usr/local/bin/delegrove-fixture-host-observer --node "$control" --usage-samples > "$tmp/usage-observation-pipe" 2>"$tmp/usage-observer.stderr" &
usage_observer=$!

: > "$tmp/installed-runtime-observed"
(
  while true; do
    docker exec "$control" ctr -n k8s.io containers list | awk '/delegrove-workspace-(transfer|agent|bridge)/ && /io.containerd.runsc.v1/ {print $1}' >> "$tmp/installed-runtime-observed"
    sleep 0.5
  done
) &
observer=$!
if [[ "$fixture_mode" == interactive ]]; then
  # Use only the independently verified immutable public Envoy data-plane
  # image. Copy its executable from an unstarted disposable container for
  # the loopback transport preflight; never pass it any provider credential.
  envoy_image='docker.io/envoyproxy/envoy:distroless-v1.40.2@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded'
  docker pull --platform linux/amd64 "$envoy_image"
  envoy_fixture="$(docker create --network none "$envoy_image")"
  docker cp "$envoy_fixture:/usr/local/bin/envoy" "$tmp/envoy"
  docker rm "$envoy_fixture" >/dev/null
  envoy_fixture=""
  printf '%s  %s\n' 1d64506e25c1844f146162ddb2ece7010fa4e784faddb40a079021491f1f03cc "$tmp/envoy" | sha256sum --check
  DELEGROVE_TEST_ENVOY="$tmp/envoy" go test -v ./internal/broker -run '^TestPrivateGatewayEnvoyProcess$' -count=1 -timeout=2m
  # Pin the official test browser archive and use a fully disposable profile;
  # the Go fixture provides only a synthetic OIDC cookie over a loopback TLS
  # gateway. No browser binary or browser capability enters the runner Pods.
  download https://storage.googleapis.com/chrome-for-testing-public/159.0.8154.112/linux64/chrome-headless-shell-linux64.zip \
    698e182d4e1144476a76e1453057a7cd8b4a5532270ff8813942df620b02a802 "$tmp/chrome.zip"
  unzip -q "$tmp/chrome.zip" -d "$tmp"
  export DELEGROVE_WORKSPACE_LIVE_CHROME="$tmp/chrome-headless-shell-linux64/chrome-headless-shell"
  "$DELEGROVE_WORKSPACE_LIVE_CHROME" --version
  node --version
  export DELEGROVE_WORKSPACE_LIVE_INTERACTIVE=1
  export DELEGROVE_WORKSPACE_LIVE_RESTORABLE=1
  go test -v ./internal/broker -run '^TestWorkspaceLiveInstalledInteractive$' -count=1 -timeout=29m
  expected_receipts=19
elif [[ "$fixture_mode" == multi ]]; then
  export DELEGROVE_WORKSPACE_LIVE_MULTI=1
  go test -v ./internal/broker -run '^TestWorkspaceLiveMultiWorkerPilot$' -count=1 -timeout=29m
  expected_receipts=8
else
  go test -v ./internal/broker -run '^TestWorkspaceLiveInstalledPilot$' -count=1 -timeout=29m
  expected_receipts=14
fi
kill "$observer" 2>/dev/null || true
wait "$observer" 2>/dev/null || true
observer=
test "$(sort -u "$DELEGROVE_WORKSPACE_LIVE_RECEIPTS" | wc -l)" = "$expected_receipts"
while read -r container; do
  [[ "$container" =~ ^[0-9a-f]{64}$ ]]
  grep -Fxq "$container" "$tmp/installed-runtime-observed"
done < "$DELEGROVE_WORKSPACE_LIVE_RECEIPTS"
kill -0 "$pid_observer"
if ! kill -0 "$usage_observer" 2>/dev/null || ! kill -0 "$usage_retainer" 2>/dev/null; then
  echo "Optional host usage sampling ended; missing exact samples remain unknown"
fi
if [[ "$fixture_mode" == interactive ]]; then
  echo "Verified actual chart-installed interactive two-team sessions, native suspend/resume and nineteen exact runsc IDs, including active revocation"
elif [[ "$fixture_mode" == multi ]]; then
  echo "Verified independent chart-installed two-worker concurrent execution and eight exact runsc IDs"
else
  echo "Verified actual chart-installed two-team sessions and fourteen exact runsc IDs including active revocation and installed worker loss"
fi
