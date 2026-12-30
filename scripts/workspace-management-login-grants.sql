-- Optional additional grant for the explicitly configured private management
-- control service. Run as the migration owner in the qualified schema, with
-- the dedicated workspace-control login substituted as necessary.
-- Do not apply to a queue worker, an agent/transfer workload, or browser API.
BEGIN;
GRANT SELECT ON management_login_sessions TO delegrove_workspace_control;
COMMIT;
