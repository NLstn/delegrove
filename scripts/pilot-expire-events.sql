-- Optional operator maintenance for a DRAINED managed-schema-v27 preview.
-- Default is count-only. Explicit target database, schema and apply marker
-- are required for deletion. Run as a trusted maintenance/schema owner, never
-- as a worker or browser user. See docs/pilot-operations.md.
-- Only old, terminal shared-session UI events are eligible. No prompts,
-- messages, identifiers or other artifacts are returned; no audit, usage,
-- reservation, grant or cleanup evidence is deleted.
WITH gate AS MATERIALIZED (
    SELECT COALESCE(
        current_database() = current_setting('delegrove.retention_database', true)
        AND current_schema() = current_setting('delegrove.retention_schema', true)
        AND EXISTS (SELECT 1 FROM schema_revisions WHERE id = 1 AND revision = 27)
        AND EXISTS (SELECT 1 FROM access_policies WHERE id = 1)
        , false) AS correct_target,
        COALESCE(current_setting('delegrove.retention_apply', true) = 'apply-30d', false) AS apply_requested
), policy_lock AS MATERIALIZED (
    SELECT p.id FROM access_policies p, gate g
    WHERE p.id = 1 AND g.correct_target FOR UPDATE OF p
), candidates AS MATERIALIZED (
    SELECT ev.id
    FROM session_events ev
    JOIN executions x ON x.id = ev.execution_id
      AND x.session_id = ev.session_id
      AND x.owner_id = ev.owner_id AND x.team_id = ev.team_id
    JOIN sessions s ON s.id = x.session_id
      AND s.owner_id = x.owner_id AND s.team_id = x.team_id
    JOIN execution_usage u ON u.execution_id = x.id AND u.session_id = x.session_id
      AND u.owner_id = x.owner_id AND u.team_id = x.team_id
      AND u.adapter = s.execution_adapter AND u.outcome = x.status
    CROSS JOIN policy_lock
    WHERE s.runner_mode = 'shared'
      AND s.execution_adapter IN ('demo', 'kubernetes-probe', 'kubernetes-workspace')
      AND s.status IN ('succeeded', 'failed', 'cancelled')
      AND x.status = s.status
      AND x.finished_at < CURRENT_TIMESTAMP - INTERVAL '30 days'
      AND u.released_at < CURRENT_TIMESTAMP - INTERVAL '30 days'
      AND ev.created_at < CURRENT_TIMESTAMP - INTERVAL '30 days'
      -- Pre-claim cancellation/revocation has a zero-allocation receipt
      -- and no reservation. Otherwise require matching terminal evidence.
      AND (
          (x.status = 'cancelled' AND x.started_at IS NULL
           AND u.reserved_at IS NULL AND u.allocated_micros = 0
           AND u.end_reason IN ('cancelled_before_claim', 'access_revoked_before_claim')
           AND NOT EXISTS (SELECT 1 FROM worker_leases l WHERE l.execution_id = x.id))
          OR EXISTS (
              SELECT 1 FROM worker_leases l
              WHERE l.execution_id = x.id AND l.session_id = x.session_id
                AND l.owner_id = x.owner_id AND l.team_id = x.team_id
                AND l.adapter = s.execution_adapter AND l.binding = s.execution_binding
                AND l.phase = 'terminal' AND l.result = x.status
          )
      )
      AND NOT EXISTS (SELECT 1 FROM worker_leases l WHERE l.execution_id = x.id AND l.phase <> 'terminal')
      AND NOT EXISTS (
          SELECT 1 FROM external_workloads w
          WHERE w.execution_id = x.id
            AND (w.cleanup_confirmed_at IS NULL OR w.session_id <> x.session_id OR w.binding <> s.execution_binding)
      )
      AND NOT EXISTS (
          SELECT 1 FROM execution_workspaces w
          WHERE w.execution_id = x.id AND (
              w.session_id <> x.session_id OR w.owner_id <> x.owner_id OR w.team_id <> x.team_id
              OR w.binding <> s.execution_binding OR w.finalized_at IS NULL
              OR NOT (
                  (w.claim_create_requested_at IS NULL AND w.aborted_at IS NOT NULL
                   AND x.status IN ('failed', 'cancelled')
                   AND w.claim_uid = '' AND w.claim_observed_at IS NULL AND w.pv_uid = ''
                   AND w.bound_at IS NULL AND w.reclaim_requested_at IS NULL AND w.reclaimed_at IS NULL
                   AND NOT EXISTS (SELECT 1 FROM workspace_phases p WHERE p.execution_id = w.execution_id))
                  OR (w.claim_create_requested_at IS NOT NULL AND w.reclaim_requested_at IS NOT NULL
                      AND w.reclaimed_at IS NOT NULL AND w.reclaim_proof_digest <> '')
              )
          )
      )
      AND NOT EXISTS (
          SELECT 1 FROM workspace_capability_grants g
          WHERE g.execution_id = x.id AND (g.revoked_at IS NULL OR g.revocation_digest = '')
      )
      -- Never interpret missing workspace or external workload records as
      -- proof that a started Kubernetes execution was cleaned up. The
      -- preceding negative checks verify the identity and final evidence.
      AND (s.execution_adapter <> 'kubernetes-workspace'
          OR (x.status = 'cancelled' AND x.started_at IS NULL AND u.reserved_at IS NULL
              AND NOT EXISTS (SELECT 1 FROM worker_leases l WHERE l.execution_id = x.id))
          OR EXISTS (SELECT 1 FROM execution_workspaces w WHERE w.execution_id = x.id))
      AND (s.execution_adapter <> 'kubernetes-probe'
          OR (x.status = 'cancelled' AND x.started_at IS NULL AND u.reserved_at IS NULL
              AND NOT EXISTS (SELECT 1 FROM worker_leases l WHERE l.execution_id = x.id))
          OR EXISTS (SELECT 1 FROM external_workloads w WHERE w.execution_id = x.id))
    ORDER BY ev.created_at, ev.id
    LIMIT 500
    FOR UPDATE OF ev SKIP LOCKED
), removed AS (
    DELETE FROM session_events ev USING candidates c, gate g
    WHERE ev.id = c.id AND g.correct_target AND g.apply_requested
    RETURNING 1
)
SELECT g.correct_target, g.apply_requested,
       (SELECT count(*) FROM candidates) AS eligible_in_batch,
       (SELECT count(*) FROM removed) AS removed_in_batch
FROM gate g;
