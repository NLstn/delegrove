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
   remain available. On managed schema revision 30, the quota change does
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

### Optional bounded event maintenance (schema revision 30)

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
