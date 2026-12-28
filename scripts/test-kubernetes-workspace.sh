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

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
cluster="delegrove-workspace-ci-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
export KUBECONFIG="$tmp/kubeconfig"
export KIND_EXPERIMENTAL_PROVIDER=docker
kind="$tmp/kind"
created=false
cleanup() {
  local result=$?
  trap - EXIT
  if [[ -n ${observer:-} ]]; then kill "$observer" 2>/dev/null || true; wait "$observer" 2>/dev/null || true; fi
  if [[ $created == true && -f "$KUBECONFIG" ]]; then
    if [[ $result != 0 ]]; then
      kubectl --kubeconfig "$KUBECONFIG" get pods,pvc -A -o wide || true
      kubectl --kubeconfig "$KUBECONFIG" get pv || true
      kubectl --kubeconfig "$KUBECONFIG" get events -A --sort-by=.lastTimestamp | tail -80 || true
      kubectl --kubeconfig "$KUBECONFIG" logs statefulset/csi-hostpathplugin -c csi-provisioner --tail=80 || true
    fi
  fi
  if [[ $created == true && -x "$kind" ]]; then
    "$kind" delete cluster --name "$cluster" || true
  fi
  rm -rf "$tmp"
  exit "$result"
}
trap cleanup EXIT

download() {
  local url="$1" sha="$2" dest="$3"
  curl --fail --silent --show-error --location --retry 4 --retry-all-errors --retry-delay 2 --connect-timeout 10 --max-time 120 "$url" -o "$dest"
  printf '%s  %s\n' "$sha" "$dest" | sha256sum --check
}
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
cat > "$tmp/kind.yaml" <<YAML
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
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
"$kind" create cluster --name "$cluster" --kubeconfig "$KUBECONFIG" --config "$tmp/kind.yaml" \
  --image kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0 \
  --wait 120s
k() { kubectl --kubeconfig "$KUBECONFIG" --context "kind-$cluster" "$@"; }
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
