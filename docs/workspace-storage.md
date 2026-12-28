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

## Durable workspace journal

The internal `workspace.Journal` is the next coordinator prerequisite.
It is intentionally **not connected to public dispatch**. A separate
reserved `kubernetes-workspace` adapter cannot be selected by the current
API or claimed by the demo/probe worker. Both `execution_workspaces` and
`workspace_phases` are private records denied to existing worker roles.
The journal locks access policy, session, current lease, execution, allocation
and phases in that order. It retains the original launch holder and fence
through recovery, checks the current holder and DB-clock lease expiry,
and revalidates the frozen environment and current access before every
new create/activation or authorized transfer.

Storage create and each phase create/activate request are one-shot durable
intents, never retried after ambiguous responses; observe the original
admitted UID or hold the allocation. Each phase has a separate exact
immutable plan/name and UID, bound to the workspace claim/PV proof, with
positive terminal evidence and graceful absence before the next phase.
A stage sender's completed transfer alone cannot authorize the agent:
the independently authenticated receiver must confirm the same transfer ID,
Git tree, wire digest, file count and byte count. Both receipts can arrive
in either order; mismatched proofs, stale holders and unverified receipts
cannot advance. Collector starts only after successful agent termination
and absence; it must send a separate verified result proof and the
trusted encrypted artifact store must verify the persisted result in the
same transaction as the journal acknowledgement. Mandatory trusted
verifier callbacks are deliberate integration points, not authentication
implementations.

Cancellation, revoked access, deadline or worker takeover prevent new
activation/transfer but allow observation and cleanup of the original
identities. A missing or force-deleted Pod is not proof that a writer
stopped; unknown node state requires fencing. One safe exception is an
aborted Pod positively observed still admission-gated, unassigned and
with no container evidence, **with no durable activation intent ever
issued**. Persist that exact-UID proof, request graceful deletion without
removing the gate, then confirm absence. An indeterminate activation
request makes the exception unavailable.

Reclaim intent requires positive stopped/absent evidence for all possible
writers (or a durable never-requested phase). Confirm exact claim/PV
reclamation before committing terminal session/execution status, usage,
event and reservation release atomically. An aborted allocation with no
external create intent may finish without storage; an ambiguous claim
create or a pending binding cannot be assumed absent. Tests cover usage
rollback, concurrent one-shot create and exactly-once finalization,
cancellation and recovery, revoked access, mismatched proofs and namespace/
claim/volume/Pod identity.

## Remaining production integration

A private PostgreSQL workspace scheduler now uses the shared fair-capacity
reservation transaction and the per-execution advisory guard. Claim and
frozen allocation commit together; an invalid frozen environment is not
claimed. The PVC allocation uses at most half the reserved scratch, leaving
the rest for ephemeral runner data. Only a trusted, installation-bound
coordinator can select this partition; the public assignment and existing
demo/probe workers still cannot select it. Heartbeat moves revoked or
cancelled attempts into cleanup. Recovery takes the original advisory
guard and increments the fence atomically with the journal transition;
missing or ambiguous evidence holds the allocation. It cannot start a
second attempt or create a new provider resource.

The internal coordinator can advance one guarded step at a time: renew the
lease, inspect the durable allocation/phase records, provision or recover
the exact storage intent, start/observe the stage, agent and collector in
sequence, then verify the result and reclaim before terminal commit.
A cancelled or recovered attempt performs cleanup only; an allocation with
a prior lost create response may be observed but never recreated. A lost
credential/activation boundary before Secret intent aborts instead of
issuing another credential. Each new Pod, gate activation and credential/Secret requires a current
installation check, derived from the exact policy and namespace/runtime
incarnations that passed real verification. A drifted installation aborts
the active attempt without preventing independently guarded cleanup.
The deployed capability factory and worker loop are still required; no
production coordinator or publicly assignable shared execution is enabled. The private stage, agent and collector phase
provider now records
positive admission, immutable Secret and Pod identities, positive terminal
status and absence. The agent's external workload receipt consumed by
the inference broker is atomically mirrored with its phase journal, and
its pinned OpenCode process runs without reusable provider credentials.
Stage and collector use separate authenticated phase-mTLS routes, fixed
helper images and short-lived certificates scoped to the exact original
lease and Pod. A private pinned-controller mTLS endpoint derives the
exact admitted phase identity from the journal, signs the coordinator's
locally generated CSR once and returns only the leaf certificate. The
coordinator independently checks the direct public phase CA, key,
identity and expiry before activation; it never receives the CA signing
key. Lost issuance is held for cleanup rather than reissued. The stage sender and receiver commit matching source proof. The helper
decodes the complete bounded snapshot, exclusively reserves the fixed
source directory, creates all files with no replacement, syncs and
recaptures the exact final bytes. An interrupted reservation remains
poisoned and is reclaimed, not reused. This avoids relying on
renameat2(RENAME_NOREPLACE), which the hosted gVisor/CSI combination
rejects. The durable matching receipt and confirmed stage stop/absence
are the publication boundary; an agent cannot observe a partial source.
The agent wrapper captures bounded sanitized tool/test output into a fixed
private PVC sibling, outside the source tree; no raw output is emitted to
Pod logs by the wrapper. Treat this file as untrusted, not as evidence of
what commands really ran. The collector independently rejects links,
missing/oversize output, and invalid frames, and binds its output digest
alongside the snapshot proof. The result service re-sanitizes output
against its own canaries before encrypted retention.
The collector accepts only bounded framed snapshots from an authorized
collector after the stage and agent stopped and their Pods and Secrets
were removed. It independently reloads the authorized pinned GitHub base,
compares it to the durable source receipt, constructs a patch and commits
an encrypted private candidate atomically with the collector transfer
proof, before returning HTTP 204. Replayed identical uploads cannot
replace ciphertext. The candidate is not publicly visible until collector
termination, absence, artifact verification, storage reclamation and a
final successful journal commit, which rechecks the exact artifact.
Cancellation removes the candidate; current repository authorization is
required for retrieval. The trusted result service owns this private
database access; a restricted worker must not be granted direct access.
A private controller-mTLS input endpoint prepares the canonical agent
input only after verified stage completion and absence, while the
original holder and frozen authorization are current and no activation
or Secret intent exists. It persists only the exact input digest, model
alias and pinned image metadata. The coordinator gets the bounded input
through this endpoint instead of selecting the prompt or raw frozen
environment directly. Identical authorized preactivation retries are
permitted; changed bytes, a stale holder, revocation or activation deny
access. Cleanup reconstructs the exact Pod plan using the non-secret
pin, without requesting the input again. This is a private integration
boundary; it does not yet provision the production coordinator role.
The separate controller-mTLS result endpoint pins its dedicated issuer,
derives the holder and installation from the certificate, and receives only
the execution/session/fence. The worker's completion path checks stopped
phase evidence, requests exact artifact verification, then reclaims the
workspace and asks the service to finalize. A lost final acknowledgement
is reconciled from the matching terminal lease, session and execution
transaction. No candidate bytes or patch cross this controller boundary.
The public assignment and production dispatcher remain disabled. The
hosted combined fixture below tests the private lifecycle without exposing
a real user session or installing a production worker.

The private guarded reclaimer records a durable witness of the exact bound
PV's CSI external-provisioner deletion finalizer before requesting normal
PVC deletion with UID and resourceVersion preconditions. During recovery
it rechecks the installation pin, stopped-phase journal, advisory guard,
current fence, exact PVC/PV identities and a supplementary namespace Pod
list. It removes only Delegrove's named PVC finalizer using a tested JSON
patch after deletion is observed. No force deletion, PV mutation or
removal of Kubernetes/CSI protection is allowed. Reclamation is confirmed
only after both the exact PVC and PV are absent, relying on the observed
provider finalizer and trusted functioning CSI controller. A missing
witness, replacement or uncertain operation retains capacity. A separate
per-execution RBAC identity may get/delete/patch only the named claim,
get only the named PV and list Pods in the designated namespace; it cannot
provision, read secrets or mutate Pods/PVs. Provider-level secure erasure,
driver trust and installation isolation remain separate operator
requirements. Never mount this workspace in the control-plane API process
or give the runner vault, database, or storage-controller credentials.

## Scoped controller capabilities

A trusted capability factory will use the reviewed per-holder manifests
in `WorkspaceCapabilityPlan`. They bind one execution/holder/fence/actor
to a distinct ServiceAccount in a dedicated labeled controller-identity
namespace; launch and cleanup capabilities have distinct names. Exact
bound storage, namespace incarnations, plan digest and each actual object
UID are pinned without retaining a token. Cleanup capabilities remove
Pod and Secret create, while retaining only the named read/delete/patch
operations needed for guarded stop. The reclaimer has exact PVC/PV
permissions, and only its supplementary Pod list. The provisioner remains
a separate installation actor. The runner account never gets these tokens.

The disposable fixture requests actual short-lived API tokens for these
accounts, checks denied cross-actor/foreign Secret, Pod/exec, token and
RBAC operations, and removes the exact bindings before deleting accounts.
Revocation is observed through the token's actual API access reviews; it
is not assumed instantaneous. This is not a production token issuer.
RBAC is additive and top-level create cannot be name-restricted; an
installation must exclude unrelated grants and retain actual sandbox
admission and journal guards. The private capability journal now freezes each generation and ordered
per-object create intent, checks exact observed UIDs and current
lease authorization, records only one-shot token request/expiry metadata,
then reverses the object order during revocation. A lost create cannot be
reissued by a successor; a missing unobserved object retains capacity.
Rotation uses a distinct generation (or new holder/fence) only after
the previous grant is revoked. Finalization rejects any remaining grant;
a trusted verifier must attest negative authorization after exact
object absence, and no token bytes are stored. The private capability manager advances these guarded transactions against
the trusted management client, issues only an explicit-audience short-lived
token after exact admission, and does not return the token before committing
its expiry. It removes exact objects with UID/RV preconditions, then
independently checks every retired RBAC rule through authorization reviews.
The production listener, actor credential wiring and installation remain
disabled; this is not yet a production issuer or automated deployment.

## Disposable verification

`scripts/test-kubernetes-workspace.sh` creates a unique single-node kind
cluster on a GitHub-hosted CI VM. It uses a pinned version of the upstream
[CSI hostpath demo driver](https://github.com/kubernetes-csi/csi-driver-host-path)
**only in that fixture** (privileged local storage, not a production driver).
The fixture installs pinned Calico and uses the pinned gVisor runtime for
workload Pods (CSI infrastructure uses its standard runtime). Trusted node
containerd observations verify actual runsc, not merely a runtime class.
The live test provisions through the restricted service account, checks
access denial, observes and gracefully removes a never-activated exact
gated Pod without removing its scheduling gate, attempts a second mount on the same node while the first
writer lives, then exercises separate staging, agent and read-only collection
Pods and a fresh independent claim. It observes positive termination before
deletion and checks PV reclamation. It never uses an actual repository or
user credential.

The same disposable cluster also runs a combined stage → actual pinned
OpenCode 2.2.0 read/write tool loop → collector using synthetic GitHub and
model providers. This checks the exact durable journal and Kubernetes
provider operations, separate phase/workload/controller TLS issuers, a
read-only collector, the encrypted owner-only browser patch download,
applicability to the pinned base, inference attribution and positive
Secret/Pod/PVC/PV absence before finalization. The trusted node observer
matches all four exact container IDs (stage, agent, bridge, collector)
against runsc. The test creates a synthetic reservation; it does not run
a production worker or prove public dispatch/clean installation.

This complements the independent gVisor/Calico network-isolation checks.
It does not demonstrate production CSI/encryption/physical quota
enforcement or compatibility with a specific enterprise storage driver.
