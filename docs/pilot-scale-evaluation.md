# Synthetic multi-replica and capacity qualification

This is progress on [#34](https://github.com/NLstn/delegrove/issues/34),
**not a supported production envelope or a release sign-off**.

## Actual local PostgreSQL contention case

`TestMultiReplicaSyntheticAdmissionAndWorkerScale` creates a unique
disposable PostgreSQL 17 schema, two separate loopback HTTP replicas of
the existing scoped OData API, and four independent worker identities
with independent database connection pools. A fixture-only authenticated
scope adapter selects one of three synthetic members in two teams;
it is not a production authentication option. OIDC and actual installed
workspace isolation are separately qualified in
[pilot-qualification.md](pilot-qualification.md).

The simultaneous burst is 18 mixed small/medium requests: ten from a
noisy member, four from that member's teammate and four from another
team. The test sets an eight-item team queue, six-item member/user queue,
one active per member/user and up to two active per team, with an
explicit 3,000 milli-CPU / 6,144 MiB team reservation ceiling.

The race-tested local run accepted 12 requests and rejected six with
429 rather than creating duplicate or out-of-quota sessions. The
unrelated team received its fair first-round turn despite the noisy
team, and three simultaneous reservations were observed across the
four worker identities. The queue drained over five claim batches;
admission wall time was about 327 ms and the combined database claim
batches took about 346 ms on the disposable test machine. Three further race-tested repetitions all accepted 12/denied six, peak active three, drained in six batches, admission wall 273–289 ms and claim batches 383–398 ms. The batch variation reflects actual concurrent scheduling, not a loss of fairness or capacity. These short
database timings are **not** task startup latency, sustained throughput,
a load SLA, real model throughput or a sizing recommendation.

The test checks:

- The same quota transactions across two HTTP replicas and four workers,
  including team/member limits and CPU/memory reservation sums.
- Owner isolation on both replica connections with cross-team reads denied.
- Closing one API's database pool produces an error on that replica, not
  fabricated success; the other replica still serves the correct owner.
- A demo worker disappears after a start. Its reservation remains until
  a distinct worker reconciles the expired local-demo attempt. Exactly
  one worker-loss usage receipt is recorded; later stale completion and
  duplicate recovery attempts fail.
- All 12 accepted attempts have exactly one correctly scoped terminal
  receipt and no active lease remains. Rejected requests create no task.

This exercises actual PostgreSQL fencing and native public HTTP actions,
not four concurrent gVisor workspace Pods. The independent installed
single-worker two-team tests cover actual pods, credential revocation,
CSI reclaim, provider isolation and actual worker loss. Neither proves
the other's boundary.

## Installed multi-worker qualification case

The separate `multi-rwop-csi` hosted case is designed to run the same
synthetic two-team one-shot workload using **two distinct installed private
worker processes** on an isolated kind/gVisor/Calico/CSI fixture. It is not
a second deployment model or public dispatch. Each worker receives its own
controller keypair and independently pinned holder, distinct bundle and
database-login Secret, and independently issued probe/storage tokens. The
private chart renders one replica per explicit worker identity; it must
not scale a single credential bundle.

The two exact synthetic assignments are released atomically only after
both workers pass actual startup. The case requires distinct live lease
holders, overlapping durable reservation intervals and overlapping
positively observed provider-container intervals on the same disposable
host clock. Each team's collected patch, Jira/model attribution and
eight independent runsc container IDs must pass the existing exact scope,
artifact, grant retirement and volume-reclamation checks. The case
also rejects any remaining workspace Pod, Secret, claim, live lease or
duplicate usage receipt. It emits only fixed labels and aggregate durations,
not user or provider identifiers. The separate one-shot and interactive
jobs retain their existing cancellation, worker-loss and resume tests.

The Helm manifests, typed worker-holder pins and atomic fixture
assignment checks are locally testable. **Actual hosted parallel-runtime
results are pending** until this exact change reaches the reviewed CI
train. This minimal two-worker case does not determine sustained
throughput, higher concurrency, cloud limits or a production SLO.

## Remaining production envelope work

- Repeat with independently provisioned control/worker identities and
  multiple worker Pods on the intended **disposable** gVisor/CNI/CSI
  installation. Compare short/long, build-heavy/model-heavy and suspended
  successor cases. Evaluate host observations with exact scope and
  measurement coverage, without substituting zero for missing metrics.
- Measure queue delay, start/finish latency, allocation time, peak active
  reservations, cleanup tail latency, errors and recovery. Vary worker
  counts under the same team quota and verify actual provider evidence
  for every lease, grant and cleanup. Document benchmark topology and
  version/digest pins.
- Inject actual separately scoped database connection loss, worker kill,
  broker/gateway disruption and authorization changes during live
  concurrent work; confirm no cross-team result, duplicate usage,
  orphaned workload, leaked credential or repeated publication.
- Keep production dispatch disabled until operator-approved isolation,
  retention, tested key rotation, recovery/reconciliation, release
  checklist and security sign-off are recorded. The local replica test
  does not establish a production SLO or acceptable concurrency.
- Consider a cluster-level queue such as Kueue only after measured
  evidence shows many competing workloads require coordinated
  cluster admission, resource sharing or standardized scheduling across
  tenants/namespaces. Do not introduce a second competing queue merely
  because four worker identities can contend for the existing fair,
  transactional Delegrove queue. Re-evaluate integration against the
  actual intended environment and operator constraints.

Initial alert candidates are persistent queue age, expired nonterminal
leases, possible orphan evidence, infrastructure/failed-start ratios,
gateway error and throttling rates, and stop-to-release p95. Select window,
threshold and response severity from representative pilot observations
and the actual operational incident process. A suspected orphan or expired
lease is a reconciliation signal, never proof that deleting a resource
or releasing quota is safe.
