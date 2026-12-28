# Per-execution workspace storage (preparation, not enabled)

Source staging and result collection need a workspace that outlives the agent
Pod. An `emptyDir` or generic ephemeral PVC disappears with that Pod, so
neither can be used to collect reliably after positively observing the writer
stop. The initial storage adapter uses an explicit, per-execution CSI-backed
filesystem PVC. It requires the standalone
[`ReadWriteOncePod` access mode](https://kubernetes.io/docs/concepts/storage/persistent-volumes/#access-modes),
not `ReadWriteOnce`, which can admit multiple Pods on the same node.

A trusted operator reviews one dedicated CSI StorageClass and CSIDriver per
sandbox namespace. The exact API UIDs and config digests are frozen, with
an explicit filesystem and maximum reserved size. Initially only
[`Immediate` binding](https://kubernetes.io/docs/concepts/storage/storage-classes/#volume-binding-mode)
is accepted: the controller must verify the PV before a Pod is scheduled.
Use a dedicated class with suitable topology for the runner node pool.
`WaitForFirstConsumer` needs a separately reviewed scheduling/provisioning
phase; it is not silently downgraded. Expansion, alternate volume modes,
mount options, CSI Pod token requests or periodic republish, snapshots/clones,
mutable volume-attribute classes, multiple access modes, and generic ephemeral
or in-tree host mounts are not supported. An actual production driver must
be independently verified to enforce capacity, RWOP, encrypted storage,
isolation, and deletion. An API object's claims do not prove any of those
physical properties; a provider can round capacity, in which case the
initial exact-size contract refuses the bound volume.

## Trusted interface

- Freeze the execution, launch fence, namespace UID, approved storage pin
  and reserved size **before** the external create intent. The deterministic
  claim name is per execution, not per retry. A takeover cannot allocate a
  second name. Its finalizer is not owned by a Pod.
- Provision with the optional `WorkspaceAccessObjects` role for a separate
  trusted controller identity, not the agent or shared queue worker. It can
  create/get claims only in its exclusive namespace and get the pinned class,
  driver and namespace. Dynamic PV names require cluster-wide **GET** (not
  list, watch, mutate or delete); this deserves review and favors a dedicated
  runner cluster. No Secret, Pod/exec or deletion permissions are granted.
- On an ambiguous create, use the original durable intent and read-only
  recovery. Do not retry create, invent a new name or consider NotFound proof
  of failure. Save the exact claim UID and plan digest. Wait for a bound PV
  with the exact claim reference UID, single RWOP filesystem mode, capacity,
  CSI driver and reclaim Delete policy. Pin its UID and a hash of the
  complete observed volume spec without storing raw provider handles.
  Recheck the namespace/class/driver incarnations and receipt before mount.
- Stage and agent mount the claim writable in their **separate** Pods, and
  the collector mounts it read-only at both PVC-source and container-mount
  layers. No subpaths or extra volume sources. This mount construction is
  not a scheduling authorization: the coordinator must validate the full
  admitted Pod and gate activation, enforce the frozen lease and storage
  receipts, and exclude other writers. Agents have no Kubernetes API access.

## Remaining production work

No dispatch or production storage allocation path is connected to this
primitive. The durable coordinator still needs to record the original
intent and allocation, verified receiver acknowledgment of the source tree,
and exact UID, positive kubelet terminal evidence and graceful absence for
each sequential stage/agent/collector. A missing or force-deleted Pod is not
proof that a writer stopped; unknown node state requires fencing. A read-only
collector must only start after the previous writer stops and is absent.
Persist the authenticated result and encrypt it before releasing capacity.
The finalizer can only be removed by a future, exact-UID, fenced cleanup
flow after every writer is positively stopped; wait for claim and PV
reclamation, and hold resources on ambiguous cleanup. Provider-level
secure erasure is also a separate operator requirement. Never mount this
workspace in the control-plane API process or give the runner vault,
database, or storage-controller credentials.

## Disposable verification

`scripts/test-kubernetes-workspace.sh` creates a unique single-node kind
cluster on a GitHub-hosted CI VM. It uses a pinned version of the upstream
[CSI hostpath demo driver](https://github.com/kubernetes-csi/csi-driver-host-path)
**only in that fixture** (privileged local storage, not a production driver).
The fixture uses the pinned gVisor runtime for the workload Pods (CSI
infrastructure itself uses its standard runtime) and verifies actual runsc
through trusted node containerd observations.
The live test provisions through the restricted service account, checks
access denial, attempts a second mount on the same node while the first
writer lives, then exercises separate staging, agent and read-only collection
Pods and a fresh independent claim. It observes positive termination before
deletion and checks PV reclamation. It never uses an actual repository or
user credential. This is complementary to the separate gVisor/Calico
sandbox test; it does not demonstrate production CSI/encryption/physical
quota enforcement or compatibility with a specific enterprise storage driver.
