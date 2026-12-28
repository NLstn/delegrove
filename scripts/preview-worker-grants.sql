-- Create a dedicated LOGIN without administrative or inherited privileges first.
-- Run in the migrated preview schema as its owner; never grant a broad data role.
BEGIN;
GRANT SELECT (id, owner_id, team_id, status, runner_mode, execution_adapter, execution_binding, created_at,
 runner_size, runner_size_revision, runner_weight_milli, cpu_milli, memory_mib, scratch_mib, processes, queue_reason),
 UPDATE (status, updated_at, runner_size, runner_size_revision, runner_weight_milli, cpu_milli, memory_mib, scratch_mib, processes, queue_reason) ON sessions TO delegrove_preview_worker;
GRANT SELECT, UPDATE (status, started_at, finished_at, updated_at) ON executions TO delegrove_preview_worker;
GRANT INSERT, SELECT (id) ON session_events TO delegrove_preview_worker;
GRANT INSERT, SELECT (execution_id) ON execution_usage TO delegrove_preview_worker;
GRANT SELECT, INSERT, UPDATE (holder_id, fence, phase, expires_at, result, output_count, work_started_at, end_reason) ON worker_leases TO delegrove_preview_worker;
GRANT SELECT, INSERT, UPDATE ON scheduling_cursors TO delegrove_preview_worker;
GRANT SELECT ON platform_quota, team_quota, user_quota, member_quota TO delegrove_preview_worker;
GRANT SELECT (id, suspended) ON users TO delegrove_preview_worker;
GRANT SELECT ON memberships TO delegrove_preview_worker;
GRANT SELECT (id, revision), UPDATE (revision) ON access_policies TO delegrove_preview_worker;
GRANT SELECT ON schema_revisions TO delegrove_preview_worker;
COMMIT;
