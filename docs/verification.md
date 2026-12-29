# Verification

Executed successfully in the scaffold workspace:

- Go 1.26.12: `go mod tidy`, `go test ./...`, `go vet ./...`.
- Integration test: OData metadata, entity-set reads, filter requests, rejection of unauthorized fields, deep writes and batch requests, invalid input and missing profile, native session creation, transaction rollback on event failure, navigation expansion, PATCH title, bound queued cancellation, repeat cancellation conflict, demo execution to completion.
- Node 24 / npm: dependency installation (lockfile included), `npm run build` (TypeScript check and Vite production build).
- OpenCode CLI package version @opencode/cli@2.2.0 confirmed in npm. The experimental Docker image and live OpenCode/model execution have not been tested; Docker is unavailable in this workspace.
- PostgreSQL runtime and browser end-to-end testing were not performed. The integration test uses SQLite in memory.

These checks validate the starter's local simulated workflow, not production isolation, authentication, real agent execution, or third-party integrations.

### Shared session ownership

`go test ./internal/auth -run '^TestSharedTaskOwnership$'` exercises the native OData handlers through synthetic TLS OIDC sign-in and team grants on SQLite. It verifies private root collections and direct navigations, counts, filters, expansions and aggregation, profile selection, owner and team spoofing, title updates and cancellation, atomic creation, account membership removal, and unsupported paths. It also checks that local development cannot access a shared session. For PostgreSQL, supply `DELEGROVE_TEST_POSTGRES` as a URL for a **disposable test database** whose test account can create and drop a uniquely named schema. CI runs both database variants. Real shared agent execution is not yet enabled.

### Shared browser administration

`go test ./internal/auth -run '^TestAdminDirectoryAndSuspension$'` verifies scoped search, effective grants, denial of forged role/suspension operations, last-admin protection, audit records, and browser-cookie revocation with SQLite or the disposable PostgreSQL test database described above. The shared dashboard was exercised in Chromium against the real HTTP handlers and synthetic OIDC identities: team switching, queue/rename/cancel, private session isolation, team-admin-only visibility, member grant/removal, account suspension and restore with the old session invalidated. Shared queues can run the optional resource-free simulation worker; actual agent execution remains disabled.

### Shared worker leases

The PostgreSQL worker tests use a disposable schema in `DELEGROVE_TEST_POSTGRES` (the fixture account must also be able to create and remove a temporary role for the privilege boundary test). Run `go test ./internal/leaseworker -count=1`. They exercise competing claims, mismatched and expired fencing, cancellation, timeout, membership revocation, expired but still guarded execution, killed worker subprocesses in startup, execution after persisted output, and cleanup, then one terminal outcome and no retry. The role-boundary test runs with only the documented grants and verifies that the worker cannot read task prompts, browser sessions or credential references. For a manual command smoke, build `go build -o /tmp/delegrove-worker ./cmd/worker` and additionally set `DELEGROVE_WORKER_BINARY=/tmp/delegrove-worker` while running `TestWorkerRoleBoundary`. It runs the worker command separately and verifies the native OData session and event response. No external workload or provider is involved.

### Quota policy preview

`go test ./internal/access -run '^TestQuotaResolution$'` table-tests resolution, expiry, independent cross-team and member scopes, zero/empty/invalid limits, platform tightening and disabled sizes. `go test ./internal/auth -run '^TestQuotaAdministration$'` exercises authenticated configuration, scoped administrators, persisted defaults and exceptions, cross-team effective resolution and audit in SQLite and PostgreSQL. Admission and capacity enforcement are covered separately by the scheduling tests below.

The quota editor and effective-policy view were also exercised in Chromium against the real HTTP handlers and three synthetic sign-ins. A team admin changed the default and an expiring exception; a platform administrator tightened the hard user ceiling. The ordinary member saw the changed binding source and value across both teams.

### Atomic admission and fair scheduling

The PostgreSQL worker suite additionally tests concurrent public OData submissions (queue/rate 429 and Retry-After), accepted cancellation accounting, cross-team user/member/team limits, named size snapshot and blocked changed size, competing workers for a last slot, CPU/RAM limits, runtime deadline, fair team/member rotation, aged larger work draining conflicting capacity while unrelated teams proceed, stale/expired guarded reservations, legacy unknown allocations and exactly-once terminal cleanup. The implementation uses one AccessPolicy row lock for demo admissions and fair claims; scalability under sustained load is a later milestone. Running reservations survive policy tightening until guarded cleanup; no silent capacity release or real external execution.

Chromium was also exercised against the shared dashboard, real HTTP handlers and a disposable PostgreSQL database using synthetic OIDC sign-in: select a named size, claim one task, show a second waiting for capacity, reject a third with the queue limit and retry hint, cancel the waiting task, submit again, release the first reservation, and complete the remaining task with the demo worker.

### Kubernetes sandbox contract

`go test ./internal/sandbox/kubernetes ./cmd/sandbox-check ./cmd/sandbox-probe` exercises digest pinning, resource/namespace configuration, restricted Pod and exact network-policy generation, API admission mutation rejection, UID/resourceVersion-gated activation, cancellation and conservative terminal cleanup. The optional `TestDisposableAPIServer` targets a freshly constructed loopback-only TLS envtest API server with no nodes; set `DELEGROVE_TEST_KUBECONFIG` to an explicit temporary kubeconfig containing the context `delegrove-local-envtest` (never use an existing cluster). This tests real API admission and Pod lifecycle object behavior, not a kubelet, CNI or sandbox runtime. See [Kubernetes sandbox preview](kubernetes-sandbox.md) for the separate synthetic installation verifier and actual runtime prerequisites. Shared real execution remains disabled.

The API-server test passed three consecutive runs on Kubernetes v1.35.0 using a disposable envtest TLS loopback control plane (etcd and API server, no nodes). It verified actual restricted Pod Security Admission, controller/workload RBAC via synthetic impersonation, real admitted Pod defaults including non-preempting priority, gated activation, refusal to treat an unscheduled deletion as termination, and UID/finalizer cleanup after **injected synthetic** terminal status. It also rejected an extra allow-all NetworkPolicy in real API state. No runtime, kubelet or CNI was available; live isolation and limits remain unverified.

### Durable external workload receipts

The PostgreSQL tests exercise the external probe lifecycle under actual atomic reservations, original launch identity versus takeover fences, ambiguous create/activation/cleanup responses, no-create cancellation/revocation, positive terminal digest, receipt round trip, lost cleanup reply, wrong namespace or Pod UID, and exactly-once terminal event transaction rollback. Fake provider observations are intentionally synthetic; no production external worker is enabled. The ordinary demo role cannot read the external receipt table, and it remains absent from OData metadata. The optional `TestExternalProviderAPIServer` combines disposable PostgreSQL with the same node-free TLS loopback envtest API server used above, including the actual scheduling gate, namespace identity, provider plan adoption, injected terminal status, finalizer removal, lost cleanup acknowledgment and durable takeover.

The combined actual API/PostgreSQL test passed three consecutive runs, including static policy drift rejection before launch and cleanup under subsequent policy drift, exact namespace UID validation, and recovery after the real API Pod disappeared with a previously persisted synthetic terminal receipt. The full Go race suite against disposable PostgreSQL 17.12, vet and separately executed restricted demo-worker command also passed. No node, kubelet or real workload was involved in the combined API fixture.

The separate disposable gVisor/Calico runtime fixture checks actual approved/denied TCP routes, fresh workspaces and exact cleanup, host PID and memory limits, deadline and cancellation. The trusted node observer reads Pod-level cgroup v2 counters and supplies protected JSONL to the verifier, which requires exact UID/node, configured numeric ceiling and a positive relevant event. A generic failed container, memory pressure counter or unrelated/stale Pod observation is not accepted. The proof does not claim an exact gVisor guest process count or all production network paths.

### Environment manifest compiler

`go test ./internal/environment -count=1` checks deterministic four-layer
resolution, independent platform/team approval, revocation, strict imports,
content and provenance digests, non-executing preview, and checkout discovery
preflight. A separate pinned CLI fixture tests the same preview using the actual
OpenCode 2.2.0 Linux x64 package with a disposable HOME and unapproved synthetic
repository configuration. The test only runs `--version` and
`debug config --standalone`; it makes no provider request or executes an agent.
Run it from the backend using
`DELEGROVE_TEST_OPENCODE=/absolute/path/to/verified/opencode go test ./internal/environment -run '^TestPinnedOpenCodePreview$' -count=1`.
No broker binding, asset execution or real workload is
enabled by these tests.

### Immutable environment submission

`go test ./internal/auth -run '^TestEnvironmentSubmission$' -count=1` uses the
actual OData endpoints with disposable OIDC identities, private profiles,
platform/team policies and commit-specific repository preferences. It verifies
native creation, exact source and manifest persistence, legacy demo behavior,
cross-team policy denial, rejected owner/digest/commit spoofing, new revision
selection, unchanged old receipts, exact replay, conflicting provisioning
updates, historical source corruption, revocation and rollback on injected
receipt or event creation failure. The PostgreSQL variant also races two
conflicting operator revisions. The restricted PostgreSQL demo role cannot
read environment revision or snapshot payloads. These fixtures do not enable
provider access, live OpenCode execution or production configuration changes.

The actual server administration binary imported a disposable policy bundle,
accepted exact replay and rejected a same-version conflict. Actual old/new
server binaries preserved pre-existing session rows across the schema upgrade
on both SQLite and PostgreSQL 17.12. Chromium exercised the production frontend
against loopback TLS and synthetic OIDC identities: select a personal profile
and exact commit, submit, inspect the frozen environment digest, switch to a
team whose current policy denies the profile, and verify another team admin
cannot see the personal profile or session. The controlled browser contacted
only the local test service.

### Live durable coordinator fixture

The disposable gVisor/Calico workflow also runs
`TestExternalCoordinatorLiveSandbox` after the actual runtime verification
passes. The test uses a newly created schema on the CI PostgreSQL service, the
unique generated loopback TLS kubeconfig, native OData session submissions and
the real Kubernetes provider. It checks success, a deliberately lost response
after real Pod cleanup (capacity must remain reserved until fenced recovery),
and cancellation of a fixed synthetic hold after actual Running status.
It requires real container terminal status and exact UID/receipt/absence; no
Kubernetes status is injected. Only GitHub-hosted CI with the matching disposable context and isolated CI service database is accepted. It also checks the actual separately provisioned fixed-synthetic worker command. Real OpenCode execution remains disabled.

### Adapter-specific queue selection

`TestAdapterPartition` creates demo and Kubernetes-probe submissions through
the native OData handlers configured by a trusted server adapter factory. It
asserts cross-adapter claims and lease operations are refused, the adapter is
read-only to clients, and each adapter uses the shared quota/reservation
ledger while reconciling only its own attempts. The full PostgreSQL role
fixture passed with the additional metadata-column grant. Actual previous/new
server binaries preserved preexisting session rows with the default demo
adapter on SQLite and PostgreSQL 17.12. The default shared server and worker commands remain the demo. The explicit disposable synthetic adapter requires an installation binding and actual verification.

### Verified installation binding and command

`TestInstallationBinding` checks the canonical CA certificate set, namespace
incarnation and exact policy identity. `TestInstallationPartition` tests
claims, fenced recovery and immutable plan assignments for two different
bindings under PostgreSQL. `sandbox-check verify` and the explicitly
configured synthetic worker use the same live verifier. The worker does not
accept configuration alone, a previous verification log or the binding string
as proof. A binding mismatch is rejected before the installation probes.
The hosted live fixture checks its internal/external TLS kubeconfigs compute
the same binding.

After the direct live coordinator tests, the workflow provisions a separate
restricted PostgreSQL login and narrow Kubernetes controller credential on
the disposable installation. It launches the actual compiled worker command
inside the trusted control network, verifies that the role cannot read prompt,
credential, browser or environment payloads or rewrite installation bindings
or erase receipts, and requires positive actual terminal and cleanup evidence
for a native OData probe submission. The worker re-runs actual network and
resource verification using its own process and the protected host observation
channel before claiming anything. No real OpenCode execution, private code,
provider credentials or production cluster is involved.

### Personal profile editor

`TestProfileEditor` exercises two synthetic OIDC users and two team policies:
eligible catalog and source-labelled preview, personal-profile publication
and clone, rejected unknown/duplicate/credential fields, owner isolation
including team administrators, CSRF/Origin rejection, stale-version conflict,
rollback as a new immutable revision, rejected rollback after revocation and
native OData session snapshot after publication. The PostgreSQL variant races
two publication requests at the same expected version. Chromium also
exercises selective local import of synthetic settings containing a pretend
credential, verifies the credential/provider/command fields never appear in
preview/publication requests, publishes/clones, previews and submits through
native OData, and verifies the other account cannot see the editor profile.
No actual credential or agent is used.

The browser fixture also verified refusal to import an authentication-named
file, exact local Markdown skill digest matching without transmitting its
contents, rollback as a new revision, and a repo/commit-specific preview
followed by native OData submission. Team switches correctly show policy
conflict for an owned profile whose assets are not permitted in that team.


### Durable compute usage

`TestUsageExactWeightedMinutes` verifies exact integer allocation accounting
(ten allocated minutes at factor 2 = twenty weighted minutes), optional
measured values, duplicate refusal and a legacy zero-allocation cancellation.
`TestUsageLedgerLifecycle` exercises native OData admission, a later changed
weight, queue vs reservation time, failed event rollback, exactly-once
finalization, a pre-claim cancellation, failed start, expired worker
reconciliation, and owner/team aggregate authorization in disposable
PostgreSQL. `TestExternalUsageReceiptMeasurement` checks a trusted synthetic
measurement is persisted once and not overwritten by later terminal status
polling. The host usage sample tests reject stale/foreign/writable journals and
preserve missing metrics as unknown. The real hosted sandbox/worker fixture
also reads allocation receipts and reports actual CPU/memory availability;
a missing post-terminal host sample is intentionally not claimed as a
measurement.

### Vault-backed personal connections

The broker tests native OData environment snapshots plus synthetic activated
workload/worker fencing, exactly one concurrent grant use, cross-execution and
cross-user denial, cancellation, suspension, worker loss, vault outage, rotation,
abandoned generation cleanup and no credential/grant canaries in persisted
session/environment/OData projections. The signed-in HTTP tests exercise
team selection, owner isolation, Origin, write-only fields, revision conflicts
and safe errors, including captured SQL logs and raw environment payloads. The isolated `scripts/test-vault-broker.sh` test starts real TLS
OpenBao KV-v2 with restricted policy, verifies CAS, no system enumeration,
exact-version reading and permanent deletion, and runs connection HTTP tests
against the actual vault. No real provider credentials or untrusted task
execution are involved.

The broker does not create agent traces, artifacts or live workspaces; those later features must add their own canary-separation tests before a real provider is enabled. Worker-role tests deny reads and mutations of all private connection/grant tables.

### LiteLLM and pinned CLI

The synthetic model proxy tests use a real workload client CA and mTLS
certificates bound to exact active Pod/execution identities. They check
cross-workload ticket replay, expiry/rotation/suspension/fencing, typed
model restrictions, header stripping, split-secret stream rejection,
gateway throttling/budget errors and cancellation. The isolated
`scripts/test-litellm-broker.sh` starts actual LiteLLM 1.115.1 with separate
throwaway PostgreSQL and a local deterministic provider; the broker receives
only owner/team virtual keys, never the gateway master key. It checks the
actual OpenCode 2.2.0 CLI with generated configuration and runner bridge,
streamed read-tool execution of a disposable marker, no raw gateway key in
output/config or isolated CLI files, and exact call IDs joined against
gateway spend rows via metadata.litellm_call_id. Actual owner/team and
execution attribution are asserted, not inferred from HTTP success. The
mock provider does not charge or contact any live model. Worker-role tests
deny reads and mutations of the private inference ticket/attempt tables.

### Two-team isolated workspace qualification

The hosted private workspace worker fixture queues a first synthetic task for
Alice, then an older additional Alice session and a Bob session while the
first task's collector is active. Each owner has a separate personal profile,
repository, Jira project and LiteLLM identity/model alias. The fixture
requires the same actual worker to complete both owners' source-to-patch
lifecycles and give Bob his fair scheduling turn ahead of the older
already-served team's queued task before aging can override the fair order.
Bob cannot cancel Alice's remaining queued session; Alice cancels it through
the OData action while his execution is reserved. That cancellation must
retain exactly one zero-compute receipt and no lease or artifact.

The fixture verifies separate pinned input and upstream identities/targets,
owner-only patch access and native OData ownership, exact patch application
to each pinned repository, distinct Jira read/audit and inference receipts,
no cross-team ticket/source content, exactly-once compute usage, no overlapping
single-worker reservations, durable scheduling cursors, and eight distinct
actual runsc container identities with positive grant revocation and storage
reclamation. Local disposable PostgreSQL and native pinned OpenCode tests
also exercise the distinct Bob model and project path. These are synthetic
qualification tests, not an authorization to enable public shared workspace
assignment or use real providers. The worker fixture then holds a fresh
Alice inference stream, removes her actual team membership via the trusted
administration store, and requires positive cancellation, grant revocation,
cleanup and exactly-once usage for that execution, with no collected patch.
It checks that Alice's previous patch is inaccessible and Bob's is still
accessible, and adds three distinct runsc identities for the aborted task.
A separate local TLS regression tests cancellation of the held stream.
Access changes are serialized by the global policy lock, but credential
and workspace authorization compare the durable maximum of global,
account and membership epochs. An unrelated role or quota change and
a continuously valid OIDC renewal must not interrupt another session.
The live fixture requires an actual heartbeat and held gateway request
to survive an unrelated team role change before revoking the active
owner. Local TLS tests also prove that another team's prior ticket
remains authorized and a removed/re-added membership cannot revive an
old ticket. Tests cover no-op mapped login, expiry/renewal, suspension,
global mapping transitions, migration fencing and read-only epoch grants.
A separate fixture phase kills the exact compiled private worker inside
the disposable kind node during a fresh authorized Bob inference stream.
It starts a separately certified successor with refreshed installation
tokens, observes the original reservation through its actual lease expiry,
and requires a distinct incremented fence, cleanup-only capability grants,
positive stop/reclaim evidence, one worker-lost usage receipt, no collected
patch and three additional unique runsc identities. It never advances the
clock, edits the abandoned lease or runs on a real deployment.

The actual Kubernetes admission API test uses short-lived fixture service
account tokens, not impersonation or production identities. It checks warning-free
typing of the namespaced Pod/Secret guards, exact named authorization, positive
dry-run phase shapes, foreign volumes and credentials, runtime, service account,
namespace incarnation and scheduling gate refusal, alternate agent/bridge image
refusal, and image mutation and token
Secret refusal. A real synthetic Pod remains gated throughout; gate removal is
dry-run only. The local node-free API fixture validates CEL and RBAC, not runtime
isolation. The hosted CSI fixture additionally installs these guards before
launching the actual isolated workload.

The operator procedure in [pilot operations](pilot-operations.md) is
covered by `TestPilotPauseAdmissions` (OIDC-authenticated platform quota
change, cross-team submissions denied without partial rows, existing read/
cancel, scoped epochs unchanged and resume),
`TestPilotDrainRetainsActiveAndAdmitsQueuedWork` (actual PostgreSQL
reservations and pre-pause queue drain with exactly-once terminal usage),
and `TestPilotTerminalEventRetention` (actual PostgreSQL schema revision 2,
wrong target and dry-run safe, explicit 500-row batches, terminal evidence
retained, active/recent/unproven/mismatched events untouched). These tests
use only disposable fixtures; they never run maintenance against a live
deployment.

The actual compiled private control and worker command tests additionally verify
file-only preflight and the existing narrow static storage-provisioner RBAC
render, rejecting missing or ambiguous options, unsafe credential file modes,
trusted-identity reuse and local-development mode. Rendering never applies a
role. The live hosted worker test independently verifies the installed storage
identity and actual runtime prerequisites.

`TestWorkspaceTextCatalogSelectedImmutableContent`,
`TestWorkspaceTextCatalogBoundsAndOwnerModes` and
`TestWorkspaceTextInputAndMaterialization` verify selected digest/ownership
boundaries, exact ordered text, missing/tampered/linked content, limits and
new scratch-only paths. `TestWorkspaceTextAssetsPinnedCLI` exercises the
actual checksum-pinned OpenCode 2.2.0 CLI against an isolated synthetic SSE
gateway: exact managed instruction and skill body, denied other skill and
an unapproved repository same-ID skill/AGENTS canary excluded. The private
controller TLS and actual hosted two-team worker fixtures exercise distinct
team catalogs, missing/tampered/revoked content, authorized replay and actual
scoped model messages with the selected assets. No real dispatch is enabled.

The [disposable private process package](../deploy/helm/delegrove-private/README.md)
has separate tests for exact projected Secret generation pinning, owner-only
files, catalog digests, path/route/bind rejection, and current-process worker
readiness. `test-helm-private.py` asserts the exact rendered Pod identities,
init-only raw Secret access, network peers, probes and fail-closed values.
The clean Kubernetes/Calico preview workflow validates chart objects via the
real Kubernetes API and executes both chart init/check containers with
disposable operator bundles; a fixed test command verifies their actual
mounts/modes and no writable config/token, while invalid config must fail
before it runs. This does not claim a fully installed live worker/control
pilot, external provider access, or production readiness. That separate
installed scenario remains a release gate.

The hosted workspace CSI job also extends the standalone private-controller
qualification to an **actual installed private Helm release** using the same
pinned platform Dockerfile and separately protected operator fixture bundles.
The control and worker must independently verify real kind/Calico/gVisor
canaries, read-only live host evidence, exact CSI/namespace pins and restricted
PostgreSQL roles before readiness. Their explicit verification egress includes
both positive and negative canaries (validated against the typed config during
init); only control has additional upstream egress. Fixed synthetic relays
prove the live transfer/inference mTLS paths without terminating TLS, and
separate gateway probes prove the matching TCP route works while the foreign
and control ports time out. The control listener binds only its private Pod
IP: a temporary, trusted worker-labelled TCP relay provides the test's mTLS
probe path, not a localhost bind exception or a production route. It is
removed before the actual private worker starts. The worker's current-process
readiness marker must appear after its actual preflight.

The fixture checks the fresh schema remains empty of sessions, executions,
workload grants, leases and usage, stops the worker and confirms its Pod is
absent before replacing the control bundle with a wrong namespace-UID pin.
Readiness must fail in the actual control preflight, with no ready Service
endpoint. A same-schema Helm rollback restores a distinct verified Pod and
actual mTLS paths, and the final sandbox contains no probe Pods. The live
observation PVC and one-node topology are explicitly disposable fixture
prerequisites, not a production worker deployment or a claim that ordinary
Pod scheduling provides an isolation boundary. The actual generated worker
bundle is also checked with the compiled executable, and its independent DB
role is verified on PostgreSQL.

The independent startup/rollback qualification does not itself execute a
task. The subsequent `TestWorkspaceLiveInstalledPilot` extends the hosted
workspace CSI workflow: install the actual chart and compiled controller
and worker, then execute two distinct synthetic teams' source/model/Jira
tasks with approved text, a queued cancellation and a live membership
revocation. The fixture uses checksum-pinned OpenBao dev TLS, a scoped KV-v2
token, private model/Jira fixtures and the fixed official GitHub hostname
mapped only inside the disposable cluster to a synthetic TLS endpoint.
It requires eleven distinct runsc container identities, owner-only patch
access, fair scheduling, actual upstream cancellation, exactly-once usage
and positive grant and storage cleanup. The earlier standalone process
test independently covers actual worker loss and recovery; installed worker
loss remains a separate qualification. The new installed scenario must pass
hosted CI and the exact installation's go/no-go review before real dispatch.

The private chart's optional control-only system trust ConfigMap is separate
from provider-specific broker trust and never mounts in an agent or worker.
`TestOfficialGitHubOperatorSystemTrust` starts a fresh Go test subprocess for
each synthetic root/hostname case (system roots are cached), using the actual
fixed-origin GitHub materializer with only a test dialer restricted to the
explicit loopback TLS fixture. Its official DNS hostname and certificate
verification stay intact: the approved root and hostname succeed, an
unapproved root or wrong hostname fails. No public GitHub request or actual
credential is used. The separate installed fixture uses explicit private fixture DNS and operator
trust without a production provider URL override.
