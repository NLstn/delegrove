-- Dedicated trusted control LOGIN (not API, queue worker or migration role).
-- Run after the managed migration, with search_path set to the chosen schema,
-- as its owner. Grant schema USAGE separately. Never give these rights to a Pod
-- workload or queue worker. The private control does not admit new tasks,
-- modify membership or rotate stored connection credentials.
BEGIN;
GRANT SELECT ON schema_revisions, access_epochs, users, memberships, teams, profiles, environment_revisions, session_environments,
 connections, vault_generations, platform_quota, team_quota, user_quota, member_quota TO delegrove_workspace_control;
GRANT SELECT (id, revision), UPDATE (revision) ON access_policies TO delegrove_workspace_control;
GRANT SELECT, UPDATE (status, queue_reason, updated_at) ON sessions TO delegrove_workspace_control;
GRANT SELECT, UPDATE (status, finished_at, updated_at) ON executions TO delegrove_workspace_control;
GRANT SELECT, UPDATE (phase, result, work_started_at, end_reason) ON worker_leases TO delegrove_workspace_control;
-- PostgreSQL row locking requires UPDATE privilege on at least one column.
-- planned_at is never used as authorization or terminal evidence; no launch,
-- Pod, stop or cleanup proof column is writable by the control process.
GRANT SELECT, UPDATE (planned_at) ON external_workloads TO delegrove_workspace_control;
GRANT SELECT, UPDATE (agent_input_digest, agent_image, agent_model_alias, agent_jira_enabled, agent_run_mode,
 stage_sender_digest, stage_receiver_digest, collector_digest, artifact_id, artifact_digest, suspend_verified_at, suspend_receipt_tag, aborted_at, finalized_at, updated_at)
 ON execution_workspaces TO delegrove_workspace_control;
GRANT SELECT, UPDATE (credential_issued_at, credential_expires_at, credential_digest, updated_at) ON workspace_phases TO delegrove_workspace_control;
GRANT SELECT, INSERT, UPDATE ON workspace_capability_grants, source_stage_receipts, connection_grants,
 inference_tickets, inference_attempts, mcp_budgets, mcp_invocations TO delegrove_workspace_control;
GRANT SELECT, INSERT, DELETE ON execution_artifacts TO delegrove_workspace_control;
-- Only the trusted control may retain encrypted interactive events.
-- Event rows are immutable, and the monotonic cursor cannot be deleted.
-- Legacy cursor rows are immutable quarantine/migration witnesses.
REVOKE ALL ON interactive_cursors FROM delegrove_workspace_control;
REVOKE UPDATE (last_sequence, replay_floor, last_command_sequence) ON interactive_cursors FROM delegrove_workspace_control;
GRANT SELECT ON interactive_cursors TO delegrove_workspace_control;
GRANT SELECT, INSERT, UPDATE (last_sequence, replay_floor, last_command_sequence) ON interactive_segment_cursors TO delegrove_workspace_control;
GRANT SELECT, INSERT, DELETE ON interactive_events TO delegrove_workspace_control;
-- Only command transition evidence may be changed after admission.
GRANT SELECT, INSERT, DELETE, UPDATE (state, claimed_millis, acknowledged_millis) ON interactive_commands TO delegrove_workspace_control;
-- Permission rows cannot change source, scope, or encrypted data.
GRANT SELECT, INSERT, DELETE, UPDATE (decision_id) ON interactive_permissions TO delegrove_workspace_control;
-- Never update/delete an issued runtime grant or expose it to API/worker.
GRANT SELECT, INSERT ON interactive_runtime_grants TO delegrove_workspace_control;
-- Native session identity/anchor stay encrypted; only checkpoint fields may change.
GRANT SELECT, INSERT, DELETE, UPDATE (state, revision, last_event_sequence, key_id, payload_tag, advance_tag, cipher_bytes, ciphertext) ON interactive_native_sessions TO delegrove_workspace_control;
-- Finish scope and retention are immutable; only qualified state transitions.
GRANT SELECT, INSERT, DELETE, UPDATE (ready_id, request_id, state, native_revision, event_sequence, command_sequence, checkpoint_tag, ready_millis, expires_millis, requested_millis, accepted_millis, accept_digest) ON interactive_finishes TO delegrove_workspace_control;
-- Immutable nonsecret positive finish proof, never authored by the worker.
GRANT SELECT, INSERT ON interactive_finish_proofs TO delegrove_workspace_control;
GRANT SELECT, INSERT ON interactive_suspend_intents TO delegrove_workspace_control;
GRANT SELECT, INSERT ON interactive_resume_intents, interactive_resume_deliveries, interactive_resume_delivery_sents, interactive_resume_import_proofs, interactive_resume_activation_proofs TO delegrove_workspace_control;
GRANT EXECUTE ON FUNCTION prepare_interactive_resume_execution(uuid,uuid,text), admit_interactive_resume_execution(uuid,uuid,text) TO delegrove_workspace_control;
GRANT SELECT ON workspace_resume_admissions TO delegrove_workspace_control;
GRANT SELECT, INSERT ON workspace_resume_plan_pins TO delegrove_workspace_control;
GRANT SELECT, INSERT ON interactive_suspend_stop_proofs TO delegrove_workspace_control;
GRANT SELECT, INSERT ON interactive_native_checkpoints TO delegrove_workspace_control;
GRANT SELECT, INSERT ON interactive_workspace_checkpoints TO delegrove_workspace_control;
GRANT SELECT, INSERT ON interactive_workspace_checkpoint_proofs TO delegrove_workspace_control;
GRANT INSERT, SELECT (id) ON session_events TO delegrove_workspace_control;
GRANT INSERT, SELECT (execution_id) ON execution_usage TO delegrove_workspace_control;
COMMIT;
