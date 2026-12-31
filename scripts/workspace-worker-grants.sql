-- Dedicated, fresh LOGIN role, run after schema migration as schema owner.
-- Set search_path to the intended Delegrove database schema before running.
-- This trusted coordinator is NOT a workload identity. Never give these
-- privileges to a runner Pod or reuse the demo/probe worker login.
BEGIN;
GRANT SELECT (id, owner_id, team_id, status, runner_mode, execution_adapter, execution_binding, created_at,
              runner_size, runner_size_revision, runner_weight_milli, cpu_milli, memory_mib, scratch_mib, processes, queue_reason,
              profile_id, profile_version, repository, repository_commit, environment_digest, model),
      UPDATE (status, updated_at, runner_size, runner_size_revision, runner_weight_milli, cpu_milli, memory_mib, scratch_mib, processes, queue_reason)
      ON sessions TO delegrove_workspace_worker;
GRANT SELECT, UPDATE (status, started_at, finished_at, updated_at) ON executions TO delegrove_workspace_worker;
GRANT INSERT, SELECT (id) ON session_events TO delegrove_workspace_worker;
GRANT INSERT, SELECT (execution_id) ON execution_usage TO delegrove_workspace_worker;
GRANT SELECT, INSERT, UPDATE (holder_id, fence, phase, expires_at, result, output_count, work_started_at, end_reason)
      ON worker_leases TO delegrove_workspace_worker;
GRANT SELECT, INSERT, UPDATE ON scheduling_cursors TO delegrove_workspace_worker;
GRANT SELECT ON platform_quota, team_quota, user_quota, member_quota TO delegrove_workspace_worker;
GRANT SELECT (id, suspended) ON users TO delegrove_workspace_worker;
GRANT SELECT ON interactive_finish_proofs, interactive_suspend_stop_proofs, interactive_workspace_checkpoint_proofs, workspace_resume_plan_pins, workspace_resume_admissions TO delegrove_workspace_worker;
GRANT SELECT ON schema_revisions, access_epochs, memberships TO delegrove_workspace_worker;
GRANT SELECT (id, revision), UPDATE (revision) ON access_policies TO delegrove_workspace_worker;
GRANT SELECT ON profiles, environment_revisions, session_environments TO delegrove_workspace_worker;
GRANT SELECT, INSERT, UPDATE (create_requested_at, pod_uid, bound_at, activation_requested_at, activated_at,
      terminal_observed_at, terminal_digest, container_id, container_started_at, container_finished_at,
      container_phase, container_reason, container_exit_code, container_node, cleanup_confirmed_at)
      ON external_workloads TO delegrove_workspace_worker;
GRANT SELECT, INSERT, UPDATE (claim_create_requested_at, claim_uid, claim_observed_at,
      pv_name, pv_uid, volume_digest, bound_at, aborted_at, reclaim_requested_at, reclaim_proof_digest, reclaimed_at, updated_at)
      ON execution_workspaces TO delegrove_workspace_worker;
GRANT SELECT, INSERT, UPDATE (create_requested_at, pod_uid, bound_at, agent_credential_requested_at,
      activation_requested_at, activated_at, secret_create_requested_at, secret_observed_at, secret_uid,
      secret_data_digest, secret_delete_requested_at, secret_removed_at, provider_stop_json, never_activated_at,
      never_activated_digest, terminal_observed_at, terminal_digest, terminal_success, terminal_finished_at, absent_at, updated_at)
      ON workspace_phases TO delegrove_workspace_worker;
COMMIT;
