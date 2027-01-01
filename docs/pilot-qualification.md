# Disposable pilot qualification evidence

This is a technical evidence index for operators and the maintainer's security
review. It is **not a release, security sign-off or approval for production
dispatch**. Use the independent [go/no-go checklist](pilot-operations.md)
for the intended installation. This report records a frozen, synthetic
candidate; later changes require fresh checks.

## Frozen installed qualification

- PR [#116](https://github.com/NLstn/delegrove/pull/116), reviewed head
  `3d3bd8a4c58172431bbbfae920abf6a61fea8c54`, rebased main
  `ce875af879c87f3461a46d41b5590f361d3e6078`. Both have the same tree
  `6f33b70b3af5337dff4940a52cbe48b44cacefdb`.
- Hosted [CSI and installed two-team/OIDC qualification](https://github.com/NLstn/delegrove/actions/runs/52532191655/job/162528227537)
  completed on 29 December 2026. `TestWorkspaceLiveInstalledPilot` passed
  in 1045.76 seconds at 14:29:57 UTC, including the actual installed API,
  controller and worker. All eleven PR checks were green, as were all ten
  push checks from the preceding main candidate. The earlier installed
  worker-loss test in [#115](https://github.com/NLstn/delegrove/pull/115)
  independently passed the [same core lifecycle](https://github.com/NLstn/delegrove/actions/runs/52512411557/job/162461202042)
  before the API integration was added.
- The [backend PostgreSQL qualification](https://github.com/NLstn/delegrove/actions/runs/52532191750/job/162528228569),
  [clean management-preview install](https://github.com/NLstn/delegrove/actions/runs/52532191628/job/162528227220),
  [gVisor/Calico isolation](https://github.com/NLstn/delegrove/actions/runs/52532191714/job/162528228614)
  and [pinned LiteLLM gateway](https://github.com/NLstn/delegrove/actions/runs/52532191750/job/162528228855)
  passed on that exact PR head.
- Reproduce with the guarded hosted fixture `scripts/test-kubernetes-workspace.sh`
  and the operator documentation. It creates a unique disposable Kubernetes
  cluster, real PostgreSQL, gVisor, Calico and CSI. No live organization account,
  private organization repository, real user credential or charged model endpoint
  is used. Do not run that CI-only fixture against an actual deployment.

## Acceptance evidence

### Installation ([#27](https://github.com/NLstn/delegrove/issues/27))

| Acceptance area | Evidence |
| --- | --- |
| Packaging | Versioned [management preview chart](../deploy/helm/delegrove) and [private worker/control chart](../deploy/helm/delegrove-private), immutable image/config pins, managed migrations, distinct DB and service identities, referenced secrets, TLS/private trust, health probes and resource requests. |
| Preflight and operator setup | [Deployment preview](deployment-preview.md) covers external PostgreSQL, issuer, vault, approved gateway, initial admin, groups, quotas and preview setup; [private chart](../deploy/helm/delegrove-private/README.md) covers exact isolation, storage, CNI and runtime preflight. |
| Clean installation and rollback | Linked clean-preview and CSI jobs exercised actual installed services, independent roles and restricted egress, rejected stale/bad pins and a failed upgrade, same-schema rollback and clean drain. The exact generated installed API values were rendered by Helm before the expensive fixture. Shared admission remains demo-only; development bypass and local Docker are not supported shared-runner choices. |

The supported packaged path here is a **synthetic preview**, not a
production real-user runner installation. The deployment instructions
intentionally prohibit enabling an unreviewed shared workspace assignment.

### Two-team qualification ([#28](https://github.com/NLstn/delegrove/issues/28))

| Acceptance area | Evidence in the frozen jobs |
| --- | --- |
| Installed identity | Actual frontend served by the installed management chart; two independent RS256 OIDC browser sessions, one-time code with state/nonce/PKCE, secure cookie flags, independent migration/API/control/worker DB roles. The installed API rejects anonymous session and artifact reads. |
| Admission | The installed native OData POST admits demo work only. The test harness assigns only its own known synthetic queued records to the private workspace partition; the first of the two success cases was queued through the original in-process OData fixture and the second through the installed API. Queued cancellation and later revoke/loss tasks use the installed API. No public private-workspace assignment is enabled. |
| Source and result | Actual pinned OpenCode read/write against two different synthetic sources, Jira projects, models and approved text assets; sequential stage, agent, read-only collector and exact owner-scoped encrypted patches; zero upstream writes. The installed HTTP download matched the actual collected patch bytes, with private/no-store and attachment headers. |
| Scope and usage | Alice and Bob could retrieve only their own completed sessions, patch and attributed compute/model usage. Foreign session or artifact in the caller's team returned 404; foreign team returned 403. The linked PostgreSQL backend test `TestSharedTaskOwnership` separately covers scoped SessionEvents, navigation, counts and expansions; retained output/artifact scope is tested by the encrypted-result suite. No claim of an interactive live event stream. |
| Scheduling | Bob received the next fair turn ahead of Alice's older extra queued task; Alice cancelled her own unclaimed task through the installed API, with zero allocated compute. |
| Revocation | Actual held inference survived an unrelated team change, then stopped on membership removal. The previous browser cookie could no longer read the prior owner's patch, session or usage, while Bob retained access. Logout revoked the remaining browser's session. |
| Worker loss | Exact installed worker was stopped and killed while a synthetic provider request was in flight. Its original Pod and runtime task disappeared. A separately minted successor identity waited for genuine DB lease expiry and obtained cleanup-only fencing, not another launch. |
| Resource/accounting | Exactly 14 distinct actual runsc identities across the installed scenario, exact Pod/Secret/grant/storage reclamation and five terminal usage receipts. A failure remains allocated until required stop and cleanup evidence is committed. |
| Retention and operating controls | [Operator checklist](pilot-operations.md) specifies seven-day encrypted output expiry and bounded sweep, owner caps, 30-day terminal UI-event maintenance, log rotation, audit/usage/metadata policy prerequisites, admission pause/drain and same-schema rollback. The linked backend suites verify expired-result denial, result deletion, admission pause and terminal-event retention. |

The fixture directly verifies provider requests against fixed-host synthetic
endpoints, actual TLS OpenBao KV-v2 and independent scope. The separate pinned
LiteLLM gateway workflow tests real gateway usage attribution against its
disposable provider and database. These are complementary tests, not evidence
of contact with a live enterprise gateway or private GitHub organization.

### Measured installed qualification

Measurements below are the emitted `schema:1` report from the **installed**
scenario in the frozen #116 CSI job (14:29:56 UTC), not the preceding
standalone worker scenario. Rounded to two decimal seconds except agent
runtime. Allocation is reserved runner-capacity consumption, including
setup, execution and cleanup, not just model-compute time. Queue wait is
separate. Missing actual CPU and peak memory are **unknown**, never zero.

| Case | Outcome / reason | Queue (s) | Allocated (s) | Agent (s) | Stop observed to release (s) | Storage reclaimed to release (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Alpha success | succeeded / completed | 105.20 | 236.40 | 6 | 101.27 | 7.76 |
| Beta success | succeeded / completed | 47.58 | 237.66 | 6 | 101.49 | 7.74 |
| Preclaim cancel | cancelled / cancelled before claim | 47.83 | 0 | — | — | — |
| Active revoke | cancelled / access revoked | 0.27 | 165.14 | 9 | 29.35 | 7.65 |
| Worker lost | failed / worker lost | 0.66 | 290.40 | 135 | 29.55 | 7.83 |

Each of the five cases reported null actual CPU and peak memory. Enforced
memory and process caps were verified by the separate sandbox probes; actual
consumption telemetry for these installed cases is not yet demonstrated.
The hosted fixture includes deliberately guarded sequential phases and
verification work; these durations are not production service-level objectives,
billing estimates or typical user-facing latency. Short successful agent work
reserved runner capacity for roughly four minutes, including collection and
cleanup. Track measured, isolation-preserving improvements and missing actual
resource telemetry under [#114](https://github.com/NLstn/delegrove/issues/114).
Do not relax positive termination, storage reclaim or revocation requirements
to improve the numbers.

### Subsequent timing instrumentation (schema 2)

The frozen numbers above remain schema 1. Later installed synthetic
qualification logs emit schema 2 with the accepted receipt weight,
weighted nanoseconds, observed allocation outside agent runtime, and
optional per-phase setup/activation/stop/absence/secret-retirement
durations. They also report the reservation-to-storage request, bind,
stage-to-agent and agent-to-collector handoffs, reclaim request-to-reclaim,
release, and count of known/unknown capability revocation intervals.
Raw private IDs, provider/credential content, prompts, output and absolute
timestamps are never emitted. Provider elapsed time uses the two timestamps
from its positively observed immutable stop receipt; other lifecycle
intervals use the database clock. Missing or absent phases are NULL.
Reversed optional intervals are unknown with an anomaly count, never zero.
The preclaim installation-verification interval is measured by the trusted
worker using its monotonic clock around the successful fresh guard, then
recorded as an optional bounded diagnostic on the lease and terminal receipt.
It precedes reservation, is not added to allocated time, survives a cleanup
takeover, and remains NULL for old, unclaimed or unmeasured attempts.

These metrics help distinguish setup, collection and credential/storage
reclamation overhead. Intervals overlap; do not sum them indiscriminately
or describe the allocation outside agent runtime as CPU idle time.
Compare different revisions only on identical workload and the same
positive isolation and cleanup witnesses. The actual hosted schema-2
measurement is pending the matching integrated CI run.

### Independent host resource samples (schema 3)

The installed synthetic qualification also starts the existing trusted
host-cgroup observer in usage-sample mode. A bounded fixture-only retainer
keeps the most recent 32 samples for at most 512 exact Pod/node identities
in a protected atomically written journal; the workload never receives
the file or the writer. Each emitted per-phase CPU/memory number comes
only from a matching positively terminated Pod, its actual node and a
sample between the exact terminal observation and absence, no earlier
than the provider's recorded finish. The fixture shares the same disposable
host clock; this is not yet a production cross-node clock/storage contract.

CPU is cumulative Pod-level host cgroup time, including the bridge if
present, not model CPU or provider spend. Report a workspace total only
if every recorded phase has a matching valid sample for that metric:
sum CPU, take maximum per-phase memory peak (not a simultaneous combined
peak). Partial or missing observations remain NULL and carry sample
coverage. The existing immutable usage ledger fields are not changed by
this independent test-only evidence. The collector adds a small measurement
load; use the **same** observer setup for any before/after performance
comparison. Do not compare it as if earlier schema-1 fixtures ran identical
instrumentation.

### Independent installation read latency

The runtime installation check still reads the namespace first, then
freshly fetches the same service account, network-policy list, runtime
class and priority class before the same complete static validation.
The four independent read-only requests now overlap (maximum four
in flight). No result is cached, skipped, or reused across guards. Any
read failure cancels the group and rejects the launch; the namespace UID,
runtime UID, CNI policy, service-account and priority-class checks remain
unchanged. This is not a reduction in the number of API requests.

A local Go benchmark against an actual loopback HTTP fixture with a
fixed 20 ms delay per API object, five iterations in three runs, measured
serial reads at 103.1–107.4 ms/op and overlapping reads at 42.0–45.5
ms/op, exactly five requests/op for both. The race-tested fixture observes
four concurrent reads, denies added network policies, changed admission
labels/service-account/runtime/priority and API/cancellation failure, and
returns the newly read namespace UID after replacement for the existing
pinned-UID check. The test delay is artificial, not measured Kubernetes
latency. Keep the change only after the actual hosted gVisor/Calico/CSI
qualification is green; quantify installed workload latency separately
using schema-2 evidence before claiming any production performance gain.

### Grant acquisition measurements (schema 4)

The installed synthetic pilot at PR #150 allocated approximately 232.5 s
for a short 4–5 s agent task, of which about 95.5 s was spent between the
stage, agent and collector requests. Storage binding was below 50 ms.
The two independently installed workers in PR #152 ran simultaneously
but each allocated about 321–329 s for a 5–7 s agent task; the inter-phase
intervals were about 174–183 s. The parallel fixture is not a production
throughput benchmark. No complete CPU totals were measured.

An experimental bounded immediate reconciliation after confirmed grant
progress was tested against the same hosted fixtures in PR #153.
It reduced the single installed allocations from 236–238 s to 228–230 s
and the post-agent stop-to-release intervals from about 101 s to 94–95 s,
but the inter-phase intervals remained around 95 s. Two-worker allocation
remained around 324–327 s compared with 321–325 s on the preceding main
run. These single observations do not establish a meaningful speedup
under contention, so the scheduling change was dropped. Normal polling,
fresh authorization and every cleanup gate remain unchanged.

Schema 4 adds cumulative grant acquisition durations and inter-step time
from the first durable object-create request to the durable token receipt.
Inter-step time is the time between one observed object's receipt and the
next object/token request; it includes journal and controller overhead
and is not necessarily idle wait. These use only the same DB clock, not
ORM CreatedAt or provider-node times. Totals remain unknown unless all
grant acquisitions have complete ordered evidence. Compare the same
short, interactive, cancellation, recovery and parallel fixture against
the earlier schema-3 timing intervals. The experiment measured about
84 s of cumulative acquisition in the single installed fixture and
164–168 s in the two-worker fixture. This identifies a candidate for
further controlled API-orchestration measurements, not a CPU or cost
estimate.

### Disposable control API budget comparison

The installed fixture previously uses a bounded 20 QPS / 40 burst for
each trusted process. Compare schema-4 timing with a fixture-only
40 QPS / 80 burst control-process budget. Each independently installed
worker remains at 20 QPS / 40 burst, management concurrency remains four,
and the same provider workloads, authorization, fencing, positive
revocation, cancellation, recovery and storage-reclamation assertions
are required. The experiment changes no deployed chart or executable
default; it does not demonstrate a production-cluster budget or SLO.
Evaluate cumulative grant acquisition, inter-phase elapsed time, total
allocation and cleanup separately for one and two installed workers.
If the evidence does not justify the increased request budget, retain
the original fixture setting and report the observed result.

## Human review starting points

Read the intended [architecture](architecture.md), then review the following
boundaries together rather than assuming an individual green test proves
the entire system.

| Boundary | Code / configuration | Main question |
| --- | --- | --- |
| Browser identity and task ownership | `backend/internal/auth`, `backend/internal/access`, `backend/internal/api`, `backend/internal/model` | Can a user select only their current team and access only their scoped data/actions, including after revocation? |
| Immutable environment and quota | `backend/internal/environment`, `backend/internal/model`, `backend/internal/capacity`, `backend/internal/leaseworker` | Can unapproved assets, changed snapshots, concurrent requests or expired attempts bypass their ceilings or scope? |
| Credential and upstream boundaries | `backend/internal/broker`, `backend/cmd/inference-bridge`, `backend/cmd/workspace-control` | Are reusable secrets confined to trusted services and are current upstream entitlement, workload identity, operation and destination checked? |
| Privileges and workload lifecycle | `backend/internal/workspace`, `backend/internal/sandbox`, `backend/cmd/workspace-worker`, `backend/cmd/workspace-transfer`, `backend/cmd/workspace-agent` | Are create/activate/stop/reclaim and credential retirement bound to exact installation, original launch identity and current fence; what happens after ambiguous replies or death? |
| Retained results and data handling | `backend/internal/artifact`, `backend/internal/auth/artifacts.go`, `scripts/pilot-expire-events.sql` | Can a result, log or metadata leak secrets or another owner's content; do expiry and revocation apply to downloads and retained copies? |
| Trusted installation and recovery | `deploy/helm/delegrove`, `deploy/helm/delegrove-private`, `backend/internal/pilotpackage`, `scripts/workspace-control-grants.sql`, `scripts/workspace-worker-grants.sql` | Are operator pins, signing material, DB roles, config mounts, egress and artifact keys independently scoped; can backups/rollback preserve fences without replay? |

## Later qualification evidence

The frozen #116 report above remains a record of that candidate. It
does not describe all subsequent capabilities. For actual installed
interactive pause/resume and owner-scoped events, see
[interactive qualification](interactive-qualification.md). For reviewed
synthetic multi-worker and two-API direct-TLS results, see
[pilot scale evaluation](pilot-scale-evaluation.md); for current
instrumented startup and cleanup experiments, see
[operator timings](pilot-operations.md#observed-result-and-deployment-decision).
For separately qualified actual Linux Desktop and installed native
wire protocol, see [Desktop authentication](opencode-desktop-authentication.md).
All later evidence remains synthetic; none authorizes a production route.

## Remaining limits

- No actual real-user workspace admission, production dispatch, provider
  credentials, production cluster, private organization source or writes.
- No conclusion about a specific intended deployment's network paths,
  credential issuer, operator permissions, backup/restore or approved
  retention. The generated fixture is single-node and disposable.
- Normal shared admission remains demo-only. Interactive streaming,
  follow-ups/permission decisions and checkpoint/resume have been qualified
  in disposable scenarios. Draft PR publication has synthetic package
  qualification only; real provider write scope, organizational approval,
  and live reconciliation remain separate gates. Arbitrary plugin execution
  is unsupported.
- The organization must independently review the code and threat boundaries,
  qualify its actual installation, validate applicable key/credential and
  data-retention policies, test incident response and approve an explicit
  rollout decision. A synthetic CI pass is not approval.

