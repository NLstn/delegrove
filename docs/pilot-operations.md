# Self-hosted pilot operations and review gates

This is an operator procedure for the **synthetic preview and disposable
private runner qualification**. It does not enable public workspace task
assignment, approve a production deployment, or authorize connecting real
provider credentials. The preview Helm chart and the privately started
control/worker processes have different trust boundaries. The separate
[private process package](../deploy/helm/delegrove-private/README.md) is
synthetic-only and still requires operator-provisioned prerequisites and
actual installed end-to-end qualification and operator approval. See
[deployment preview](deployment-preview.md), [workspace isolation](kubernetes-sandbox.md)
and [verification](verification.md).

## Stop new admissions and drain

The existing platform quota is a durable stop-admissions switch. It takes
effect through the shared PostgreSQL authorization transaction; it is not a
per-replica toggle and requires no new database permission.

1. In the authenticated platform administrator dashboard, open **Compute
   quota policies → Platform hard limits and runner sizes**. Record the
   current **Cross-team user ceiling → Queued jobs** value and the rest of
   the policy in the approved operator change record. Set only **Queued
   jobs** to **0**, then save. Do not set active slots, allowed sizes or
   runtime to zero: that can prevent already accepted jobs from finishing.
   The change is audited. Team admins cannot pause or resume the platform.
2. Submit against two authorized synthetic teams: new `POST /odata/Sessions`
   requests must return 403 with `SubmissionDisabled`, or a stricter
   pre-existing policy denial. Verify the denied submissions create no
   session, execution or event rows. Existing reads and owner cancellations
   remain available. On managed schema revision 35, the quota change does
   not invalidate otherwise authorized active execution credentials.
3. Keep the matching worker and private control process running while the
   existing queue drains. If a team requests cancellation, use the normal
   Cancel action; do not directly update status or delete lease records.
   Cancelled queued work needs no sandbox; started work retains capacity
   until the terminal and cleanup evidence has committed.
4. Verify no queued or active work remains. Against the dedicated database
   and schema, a trusted operator can obtain **counts only**:

   ```sql
   BEGIN READ ONLY;
   SELECT count(*) AS pending_sessions FROM sessions
     WHERE runner_mode = 'shared'
       AND status IN ('queued', 'running', 'cancel_requested');
   SELECT count(*) AS retained_reservations FROM worker_leases
     WHERE phase <> 'terminal';
   SELECT count(*) AS unfinished_workspaces FROM execution_workspaces
     WHERE finalized_at IS NULL
        OR (claim_create_requested_at IS NOT NULL AND
            (reclaimed_at IS NULL OR reclaim_proof_digest = ''))
        OR (claim_create_requested_at IS NULL AND
            (aborted_at IS NULL OR claim_uid <> '' OR claim_observed_at IS NOT NULL
             OR pv_uid <> '' OR bound_at IS NOT NULL
             OR reclaim_requested_at IS NOT NULL OR reclaimed_at IS NOT NULL));
   SELECT count(*) AS unreclaimed_external_workloads FROM external_workloads
     WHERE cleanup_confirmed_at IS NULL;
   SELECT count(*) AS unrevoked_workspace_capabilities FROM workspace_capability_grants
     WHERE revoked_at IS NULL OR revocation_digest = '';
   COMMIT;
   ```

   All five counts must be zero. A finalized pre-creation abort (no storage
   creation intent) does not need a volume-reclaim receipt. Confirm the exact dedicated runner namespace
   has no leftover workload Pods, execution PVCs or phase Secrets, that the
   journaled PV/volume handles were reclaimed, and that no execution-scoped
   RBAC objects remain. Inspect names/metadata, not Secret data. An absent
   Pod or an expired lease alone is not adequate stop evidence. If an
   observation is uncertain, keep the controller/cleanup path available and
   investigate rather than forcing status or releasing quota.
5. Stop the trusted worker/API/control services according to the upgrade
   procedure, take and test the backup, and recheck versions, migrations and
   installation pins before restart. The pause remains in PostgreSQL across
   API restarts. On same-schema rollback, restart the verified previous
   image and re-run synthetic smoke checks. Do not run older binaries
   against a newer schema; restore a tested backup or use the reviewed
   forward migration instead.
6. Restore just the recorded queued limit while keeping any other approved
   policy changes, save, and verify a synthetic submission succeeds.
   Confirm that the queue drains again and the usage receipt is recorded.

This is a graceful admissions pause, not an emergency stop of external
execution. For an incident retain the control and cleanup services, revoke
the affected authorization using the trusted access flow, and reconcile
positive stop evidence before releasing reservations.

## Retention and deletion

The pilot separates three data classes:

| Data | Current behavior and pilot policy |
| --- | --- |
| Encrypted patches, retained agent/tool/test output | Default expiry is seven days from the agent's positive terminal observation, with at most 100 results and 128 MiB of ciphertext per owner. The result service refuses expired reads even before deletion. The private control process sweeps up to 100 expired rows per minute. Cancellation/failure removes a candidate. The owner may download an authorized patch; those external copies are outside Delegrove's expiry guarantee. |
| Session status and UI events | Stored in PostgreSQL and readable only through authorized scope. They are **not automatically expired** by the runtime. In a pilot, use the optional, bounded operator maintenance below for UI events of terminal, fully accounted executions older than 30 days. |
| Security audit, usage, durable lease and cleanup evidence, session metadata | Separate from UI events. Do not delete them with event maintenance. The operator must agree on and enforce organization-specific retention, audit/legal-hold and account-deletion policies before any real-user deployment. Session rows can contain prompts, titles and repository information. |

The wrapper does not stream raw OpenCode output to Pod logs; its bounded
sanitized output is independently rechecked before encrypted retention.
Treat arbitrary agent-controlled content as sensitive even after redaction.
For the synthetic pilot, keep platform/container diagnostic logs in a
restricted sink for at most seven days unless an authorized incident
requires longer retention. IT configures and verifies log rotation and
sink TTL, including kubelet/node logs; Delegrove does not control every
external logger. Do not capture HTTP bodies, provider credentials, raw
workspace sources, Secret values or browser session cookies in diagnostics.
Database/WAL/backup copies and downloaded results have their own protected
retention/deletion requirements. Application expiry is not a claim of
physical secure erase of storage or backups.

### Optional bounded event maintenance (schema revision 35)

Use [pilot-expire-events.sql](../scripts/pilot-expire-events.sql) from the exact
installed version. It processes no more than 500 old events per transaction.
It ignores local development sessions, recent/active/queued tasks, mismatched
owner/team rows and unproven workspace, external workload, grant or lease
cleanup. It requires matching terminal status, owner/team and usage evidence,
including zero allocation for a cancellation before claim or an exact
terminal lease. A finalized workspace must have positive storage reclamation
or a recorded abort before any creation intent. It never removes prompts,
session/execution rows, artifacts, authorization, security audit, usage
or cleanup evidence. More conservative exclusions are intentional: investigate
unknown evidence, do not broaden the deletion predicate.

Run on the intended **dedicated, drained preview database** using a trusted
operator connection configured through an approved libpq service and protected
password file, not a password passed in a shell argument. Do not grant the
worker or private control runtime extra DELETE permissions. For example, for
a database and schema both named `delegrove`:

```sh
# Replace these illustrative database/schema names with the reviewed target.
PGSERVICE=delegrove-maintenance PGOPTIONS='-c search_path=delegrove,pg_catalog' \
  psql -X -v ON_ERROR_STOP=1 --single-transaction \
    -c "SET LOCAL delegrove.retention_database='delegrove'; SET LOCAL delegrove.retention_schema='delegrove'; SET LOCAL delegrove.retention_apply='';" \
    -c 'SELECT id FROM access_policies WHERE id=1 FOR UPDATE' \
    -f scripts/pilot-expire-events.sql
```

This checks the actual database, schema, policy row and schema revision.
Expect `correct_target=true`, `apply_requested=false`, an eligible batch
count and `removed_in_batch=0`. It returns only counts (and the singleton
policy row from the lock), never event contents or affected user identities.
If the target guard fails, stop and check the connection, search path and
installed revision. Do not weaken the guard to get a nonzero result.

After confirming the target, retention policy, backup and dry-run count,
an authorized operator may repeat the command changing only
`delegrove.retention_apply=''` to `delegrove.retention_apply='apply-30d'`.
That explicit marker allows the transaction to commit the bounded deletion.
Re-run the dry-run then apply in batches until no eligible rows remain.
The script serializes against the access policy lock and skips locked
events. Run after draining, and investigate unexpected residual or
skipped rows rather than modifying tables directly.

## Key rotation and retained-data inventory

The result-keyring also protects interactive history, owner commands,
permission records, native checkpoints, workspace checkpoints and authenticated
resume lineage. The separate runtime-capability keyring has independent roots.
Do not rotate either by replacing material under an existing key ID. Mount
new, independent key material under a fresh ID via the trusted operator
secrets facility, keep the old IDs readable, and make the new ID active.
Restart the intended trusted actors in a drained preview; do not hot-reload
or restart a still-active control actor with unknown workload evidence.
Recheck the sealed result, native-history replay and suspended-workspace
restore using disposable synthetic tasks before reopening normal admission.
Publication in progress, uncertain cleanup and retained resume evidence must
be reconciled before changing keys. Never retry an external write from a
restored backup.

The [count-only key inventory](../scripts/pilot-key-inventory.sql) identifies
remaining explicit references by a **key ID** (not key material) in the exact
schema revision 35. Run as an authorized trusted operator in a drained preview
using a read-only PostgreSQL transaction:

```sh
PGSERVICE=delegrove-maintenance PGOPTIONS='-c search_path=delegrove,pg_catalog -c statement_timeout=20s' \
  psql -X -v ON_ERROR_STOP=1 --single-transaction \
    -c 'SET TRANSACTION READ ONLY' \
    -c "SET LOCAL delegrove.retention_database='delegrove'; SET LOCAL delegrove.retention_schema='delegrove'; SET LOCAL delegrove.retention_key_id='old-key-id';" \
    -f scripts/pilot-key-inventory.sql
```

Replace the example target and identifier with the reviewed values. Expect
`correct_target=true` and 16 fixed data-class rows with counts. A mismatched
schema, revision, invalid key ID or unclassified key-ID table returns a
negative target result without counts (a missing referenced table may instead
raise an SQL error). Investigate rather than bypass the gate. The query
returns neither keys, user identifiers, ciphertext, nor content. Counts are
conservative across identical key IDs in both keyrings. For payload-bearing
rows, `past_payload_retention` measures expiration of the stored deadline,
**not** permission to delete or retire a key. Other proof/grant references
have no such count. The inventory intentionally counts expired evidence too.

A zero count is not destruction authorization. It excludes backups/WAL,
cached worker or control configurations, implicit tag dependencies and
external secret stores, and is only a point-in-time database observation.
Track each encrypted backup's key versions, retention and legal holds
separately. The disposable backup/restore test deliberately removes
three opaque fixture rows (result, native checkpoint and workspace checkpoint)
from its generated source after taking a backup. Restoring that pre-deletion
backup recovers all three expired rows, including after quarantine. This
demonstrates the backup boundary only; it is not an authenticated checkpoint
or a production deletion procedure. Restore only into an isolated clone and
quarantine it; test deletion and failed historical key access with synthetic
keys there. Do not
discard a key necessary to read retained data or verify recovery evidence.
There is currently no automated encrypted interactive-checkpoint sweep or
whole-account erasure workflow; the earlier bounded UI-event maintenance and
result sweep must not be extended to these private tables by ad hoc DELETE.
An organization-approved retention policy and a tested lineage-aware deletion
procedure are still prerequisites for real-user operation.

## Platform operational snapshot

Managed PostgreSQL schema revision 35 includes the security-barrier
`operator_operations` view. It is intentionally not an OData entity or a raw
metrics endpoint. The schema owner creates it, revokes PUBLIC privileges, and
may grant only SELECT to the existing dedicated browser API runtime role on
the intended managed schema:

```sql
-- Run as the intended schema owner, replace the example role/schema names.
GRANT SELECT ON delegrove.operator_operations TO delegrove_api;
```

This does not require new underlying private table permissions. A separate
read-only reporting login can be granted schema USAGE and SELECT on just the
same view. Do not assign the schema owner or worker role. Without the view or
grant, the UI shows reporting unavailable; it does not fall back to raw
queries. The authenticated `GET /access/operations` route permits only current
platform administrators (not team administrators), accepts no parameters,
and returns one no-store snapshot. Refresh it explicitly from the Admin page.
The view contains no user, team, execution, repository, credential, policy or
model identifiers, no prompt or artifact content, and no arbitrary labels.

The first group reflects database observations at snapshot time: queued
attempts and oldest queue age; active reservations, including expired leases;
known capacity; and possible orphan records (requested resources not positively
reclaimed/cleaned with no nonterminal lease). An expired lease is still reserved.
A possible orphan is not proof of a running workload. Investigate with the
trusted coordinator and exact provider stop/reclamation evidence: never free
capacity, delete a resource or revoke a grant merely because a metric is high.

The remaining groups cover the preceding 24 hours of terminal receipts and
recorded gateway attempt outcomes. Queue-to-reservation is computed from the
exact attempt submission/reservation timestamps, not the age of a resumed
session; only claimed attempts with known valid timestamps count. Preclaim verification is a separate optional monotonic diagnostic before
reservation (unknown on older receipts). Start delay is reservation to durable work start. Workspace stop observed to release
includes collection, credential retirement and storage reclamation;
storage-reclaimed-to-release is separate. Both require matching positive
durable cleanup evidence. Each percentile is p95 of the observed subset, with
sample count. Unknown timing/capacity is NULL and partial reservation capacity
is not reported as a complete sum. Gateway errors cover recorded unavailable
or invalid-response attempts; denial, throttling, budget stop and cancellation
are separate, not estimates of all HTTP failures. No latency or availability
SLO is implied by these observations yet.

### Separate operator audit export

The security audit projection is intentionally separate from the browser
operations dashboard. On managed schema revision 35, provision a dedicated
non-DDL PostgreSQL login with no inherited roles, no provider credentials,
schema USAGE and SELECT only on `schema_revisions` and
`operator_audit_events`. Never grant this view to the API, worker, broker
or publication actors. Their startup checks deny broad audit-view access.

The view contains internal UUIDs for incident correlation, timestamps,
allowlisted role changes, quota before/after digests (not policy payloads),
recorded grant issue/revoke evidence, permission decisions and separately
recorded publication approval, claim, mutable-write intent and positive
observations. Operator and IdP labels are typed but not copied verbatim.
It excludes names, emails, prompts, output, encrypted payloads, reusable
credentials, capability digests and raw provider data. An intended draft is
not an observed draft. Missing events do not prove an action did not occur.

Use the trusted standalone `delegrove-operator-audit` command, with the
dedicated reader DSN injected through `OPERATOR_AUDIT_DATABASE_URL`.
Explicitly select the exact database, schema, reader login and a UTC time
interval within the previous 30 days. It refuses broad roles, mismatching
targets, out-of-window intervals and more than 5,000 rows; it does not
emit a truncated export. Run on a trusted host with an owner-only output
directory, for example (replace all example timestamps and names):

```sh
umask 077
delegrove-operator-audit --confirm-export \
  --database delegrove --schema delegrove --login delegrove_audit \
  --from 2026-12-29T10:00:00Z --through 2026-12-29T11:00:00Z \
  > audit-interval.json
```

The 30-day projection horizon bounds this export, not the underlying
retention policy. The export does not purge evidence or assign access to
any person. Treat even internal UUIDs as personal data, restrict the
destination and preserve legal holds. Agree on the actual export schedule,
retention duration, deletion obligations, backup handling and incident
access with the operator before a real-user pilot.

### Offline backup/restore quarantine drill

Do not start a restored database as if it were the original installation.
A database backup cannot prove that a later provider write, credential
revocation, or workload cleanup occurred. Stop and isolate the intended
restore target: no API, worker, controller, publisher, provider or runner
connection, no restored runtime keys. Restore into a newly created database
whose name starts with `delegrove_restore_clone_`, never the original database.
While offline, migrate to the matching managed schema if necessary.

The trusted `delegrove-operator-quarantine` command imposes a **one-way**
startup fence on that exact clone. It requires its managed schema owner,
the exact database/schema, no other connected client, an explicit flag and
a separate DSN injected through `RESTORE_QUARANTINE_DATABASE_URL`:

```sh
delegrove-operator-quarantine --confirm-quarantine \
  --database delegrove_restore_clone_example --schema delegrove
```

It retires saved browser sessions, login attempts and ephemeral native
desktop pairing attempts, advances account and
global authorization epochs, records a quarantine audit event, and writes
the fail-closed managed revision marker in one transaction. Normal managed
startup, legacy PostgreSQL migration, worker startup and schema migration
reject the quarantined marker; the command never fabricates positive
workload cleanup, frees capacity, replays a draft write, removes durable
grant/publication/usage evidence, or offers a command to reopen the clone.
Never start an older image on the quarantined database.

A disposable matching PostgreSQL 17 backup/restore drill copies only a
synthetic schema into such a clone, verifies the restored live-looking
authorization/lease/publication records, rejects the other-connected-client
case, applies the fence and checks old login generations are unusable,
startup/migration denied and recovery evidence preserved, with the original
source unchanged. The test records backup, restore and quarantine durations
for its small fixture; those are not production recovery-time objectives.

Keep the clone isolated for recovery analysis. The old database can be
behind the actual provider state, so the fence is not a substitute for
revocation, independently verified cleanup, credential/key rotation, a new
installation identity and operator sign-off. Reopening or reassigning
restored sessions remains unsupported and must not be done by editing the
schema marker.

## Go/no-go and human security review

The frozen [disposable pilot qualification report](pilot-qualification.md)
indexes exact #116 hosted evidence, measurements, acceptance boundaries and
review starting points. It does not check these boxes for another installation.

Do not enable real-user or private-repository workspace assignment until
all of the following are satisfied on the exact candidate build and
installation:

- [ ] The actual cluster and selected nodes pass gVisor runtime, CNI egress,
  resource enforcement, CSI bind/reclaim and installation/policy drift
  preflight. Control/worker, inspection and management identities, service
  TLS and Vault namespaces are independent. Verify no workload receives a
  reusable provider credential or Kubernetes token.
- [ ] From a clean cluster, install the matching managed schema, restricted
  roles, Helm API, and separately attested private control and worker
  configuration; test invalid pins, failed preflight and same-schema
  rollback. Protect the artifact keyring and independent signing keys. The hosted workspace CSI fixture
  exercises actual private chart startup, route isolation and fail-closed
  same-schema rollback; the subsequent installed two-team test must also
  pass on the same candidate, with scoped real TLS OpenBao and synthetic
  provider endpoints, including exact installed worker interruption, distinct
  successor and cleanup-only recovery after genuine lease expiry. The actual
  separate preview API must also complete synthetic signed OIDC login,
  demo-only native admission/cancellation, owner-only patch and usage reads,
  cross-team denials, membership revocation and logout. No real workload
  admission is enabled by this test.
- [ ] Reproduce the synthetic two-team scenario: distinct source repositories,
  approved profiles/models, Jira project rights and owner/team usage; fair
  scheduling, owner-only patches, cancellation before claim and no upstream
  writes. The frozen [#116](https://github.com/NLstn/delegrove/pull/116) qualification exercised the installed API and private worker for both teams,
  including fourteen exact runsc container identities across the full scenario.
  Qualification uses synthetic eligible fixture assignment, not a public real
  task route.
- [ ] Reproduce live authorization revocation and worker-loss recovery with
  actual positive stop, revoked grants, workspace reclamation and exactly
  one terminal usage receipt. Demonstrate another authorized team's task and
  artifacts remain authorized. Verify retention, ingress and browser access
  under the same operator configuration.
- [ ] Record queue delay, work duration, total allocation duration, CPU and
  peak memory where actually measured, plus cleanup lag. Missing measures
  remain unknown; do not treat them as zero. The actual workspace worker
  fixture emits a versioned JSON measurement record for its five synthetic
  cases after exact success/revocation/recovery verification: queue delay,
  allocated time, verified agent runtime, observed agent-stop-to-release
  (including collection/reclaim), storage-reclaim-to-release, measured CPU
  and peak memory where available. No identity, timestamps or content.
  Keep the exact CI run, image
  digests and evidence receipts for review, excluding real user data.
- [ ] Review the access ownership and epoch logic, broker provider allowlists,
  scoped ephemeral grants and Kubernetes RBAC/admission policy, CSI storage
  boundaries, encrypted result ownership/expiry, recovery fences, DB role
  grants, maintenance procedure and backup/restore. Verify these against
  the intended production trust model rather than only the fixture.
- [ ] Operational sign-off: approved credential/identity policy, data
  retention and incident procedure, monitored capacity and cleanup, tested
  pause/drain/restore, and an explicit decision before enabling any real
  shared execution. No public dispatch, real provider credentials, upstream
  writes or charges are implied by green synthetic CI.

### Controlled acquisition round-trip experiment (not retained)

[Experiment #162](https://github.com/NLstn/delegrove/pull/162) compared
one versus at most two independently committed acquisition steps per
controller operation in the actual disposable installed pilot. Both used
controller 40 QPS/80 burst, each worker 20 QPS/40 burst, management
concurrency four, the same provider fixtures and all retirement/cleanup
witnesses. The experiment re-resolved the fenced journal between steps,
kept full installation checks, deferred a second intent near the deadline
and never repeated token issuance. No production setting was changed.

The baseline is the green main run after
[#160](https://github.com/NLstn/delegrove/pull/160), and the comparison is
the initial #162 head `bf6077ad08d867cb03a473fd96c0800e069acf4f`.
Values below are means of the two successful synthetic cases per topology,
in seconds, rounded to one decimal. Allocated time excludes queue wait;
agent runtime is reported separately. These are not production benchmarks.

| Topology | Allocated before → after | Agent before → after | Acquisition before → after | Inter-step before → after |
| --- | ---: | ---: | ---: | ---: |
| Installed short | 191.3 → 192.3 | 5.5 → 7.0 | 51.8 → 42.9 | 28.3 → 17.3 |
| Installed interactive | 245.3 → 231.1 | 55.0 → 45.5 | 52.5 → 42.2 | 28.8 → 17.0 |
| Two installed workers | 231.2 → 239.5 | 5.0 → 9.0 | 88.8 → 82.0 | 42.0 → 29.1 |

The shorter interval between durable acquisition steps did not translate
into a practically useful or consistent reduction in end-to-end reserved
capacity. The apparent interactive improvement partly reflects shorter
agent work. Short-case time outside agent work stayed about 185 seconds;
parallel time outside agent work increased. Short-case storage-to-stage,
stage-to-agent and agent-to-collector intervals were essentially unchanged.
Observed stop-to-release improved by roughly three seconds in the short
cases, not enough to justify the extra controller complexity.

All 14 experiment PR checks passed, including the actual installed short
and interactive suites, concurrent workers, active revocation, worker loss,
all seven grant-retirement witnesses in each successful case, and the
installed Desktop pairing regression. There were no reported timing-order
anomalies or host observation errors in these cases. No real user data,
provider credentials or production dispatch were used.

**Decision:** retain the simpler single-step implementation and existing
fixture configuration. Do not retain the experimental setting or change
authorization/cleanup requirements. Future latency work should measure
the critical path's full phase gaps and API round trips, not use the
inter-step metric alone as evidence of improvement.


### Controlled worker API budget comparison

The previous controller-only increase left each disposable worker at
20 QPS/40 burst. The next comparison changes only that worker budget to
40 QPS/80 burst in the installed qualification; the controller remains
40/80 with management concurrency four and single-step acquisition.
The worker configuration already validates these bounds. No production
default or guard is changed. Compare end-to-end reservation, phase
activation/teardown, grant acquisition, active revocation, worker loss,
parallel overlap and all exact cleanup witnesses; a local phase speed-up
alone is insufficient. Raising the per-worker budget can increase cluster
API contention as workers scale, so representative cluster load and
operator policy remain necessary before recommending any deployment value.


The actual [#164](https://github.com/NLstn/delegrove/pull/164) comparison
passed all 13 PR checks. Mean allocated time moved from 191.3 to 177.6 s
(short), 245.3 to 233.6 s (interactive), and 231.2 to 222.2 s (two workers).
Mean short-case observed stop-to-release moved from 86.5 to 76.5 s.
Observed stop-to-positive-absence consistently fell from about 8.1 to
3.0 s per phase while bound-to-activation stayed about 10.8–11.2 s; the
existing authorization and cleanup witnesses continued to pass. Retain
only the qualified disposable fixture setting, not a production default.

### Phase startup diagnostics (schema 5)

To isolate the remaining critical path, the synthetic report now splits
bound-to-activation into time to durable activation intent and time to
confirmed activation. Separately report credential issue, Secret request
and observation, and cleanup subintervals using only existing durable
DB-clock evidence. Transfer credentials precede activation; agent
credential requests follow it. The intervals overlap, so they must not
be added together. Missing or reversed observations are unknown, with
timing anomalies reported rather than silently clamped. Provider runtime
remains a separate provider-clock duration; no credentials, identifiers,
raw timestamps or user content are emitted. This changes neither the
admission/authorization logic nor any provider API calls or deadlines.

### Shared verification API budget experiment

The schema 5 parallel qualification locates about 10.4 s per phase after
activation intent and before confirmation (only 0.4–0.8 s from binding to
intent); Secret request to observation is another 4.8 s. The repeated
full launch guard uses the verified installation reader. That reader was
created separately from the already configured worker/controller budget,
so its typed core client used client-go's default five QPS. Each fresh
installation recheck issues two core reads. The stable increments are
consistent with this throttle, but the installed experiment must establish
the actual improvement.

Pass the existing single process budget into that verified reader as well
as the other trusted clients. Do not create a second budget, raise the
configured limits, cache any response, remove any fresh check, or change
credentials, deadlines or authorization. The standalone sandbox checker
retains client-go defaults. Compare the same installed 40/80 worker and
controller fixture with the schema 5 report, including both parallel and
interactive cases and all existing retirement/revocation proof. Retain the
change only if the evidence supports it without regressing isolation,
cleanup or progress under competing requests.

### Observed result and deployment decision

The [#166 main short and recovery job](https://github.com/NLstn/delegrove/actions/runs/53085818035/job/164385797376)
confirmed that the same shared API budget cut activation-intent to
confirmation to about 6.35 s and Secret request to observation to about
2.93 s. Its installed successful cases reserved about 163.6 and 163.4 s,
with observed stop-to-release 73.1 and 73.2 s, and all seven retirement
witnesses. The [parallel job](https://github.com/NLstn/delegrove/actions/runs/53085818035/job/164385797353)
reserved about 225.9 and 223.6 s with two workers. There was no consistent
parallel speedup, and acquisition time grew under competition. The separate
lower-budget, noninstalled worker-process case was slower (about 288 s
versus 272 s in the preceding main). These are measured tradeoffs, not a
reason to increase production API request limits.

The later exact [#169 reviewed short job](https://github.com/NLstn/delegrove/actions/runs/53110485220/job/164463079940)
again reserved about 163.6 and 161.4 s for 6 s of agent work, and observed
stop-to-release 73.0 and 72.8 s. The successful cases had all seven
retirement witnesses and zero timing anomalies or host-observation errors;
active revocation and worker-loss recovery also passed. All reported
complete CPU/peak-memory totals remained unknown. Its separate
[parallel and two-API evidence](pilot-scale-evaluation.md) is not a
representative production load benchmark.

Retain the shared limiter so the configured process budget governs the
verified installation reader as intended. No production budget was raised.
A short synthetic task still occupies a slot for much longer than its
agent runs. Before choosing limits or introducing additional batching,
measure the intended installation, including mixed work and competing
workers. Do not equate reserved slot time to CPU utilization or model
spend, and do not trade away authorization and cleanup witnesses.
