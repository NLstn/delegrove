-- Reserved private publication actors. Neither is currently installed.
-- Provision distinct non-DDL logins and grant schema USAGE separately.
-- Apply only after the managed migration to a dedicated Delegrove schema.
-- These actors require no workspace/runtime, browser login, prompt, event,
-- or approval/operation mutation access. The policy revision UPDATE is the
-- existing serialization lock, not permission to change user policy.
BEGIN;
GRANT SELECT ON schema_revisions, access_epochs, memberships, connections, vault_generations,
 executions, worker_leases, external_workloads, execution_workspaces, workspace_phases,
 source_stage_receipts, execution_artifacts, publication_approvals, publication_operations, management_login_sessions
 TO delegrove_publication_approver, delegrove_publication_publisher;
GRANT SELECT (id, revision), UPDATE (revision) ON access_policies
 TO delegrove_publication_approver, delegrove_publication_publisher;
GRANT SELECT (id, suspended, session_version) ON users TO delegrove_publication_approver, delegrove_publication_publisher;
GRANT SELECT (id,owner_id,team_id,runner_mode,repository_commit,execution_binding,repository,status,execution_adapter) ON sessions
 TO delegrove_publication_approver, delegrove_publication_publisher;
GRANT INSERT ON publication_approvals TO delegrove_publication_approver;
GRANT INSERT ON publication_operations TO delegrove_publication_publisher;
GRANT SELECT, INSERT ON publication_plan_pins, publication_step_intents, publication_step_receipts TO delegrove_publication_publisher;
COMMIT;
