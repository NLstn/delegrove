package leaseworker

import (
	"context"
	"errors"

	"github.com/nlstn/delegrove/backend/internal/model"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// CheckWorkspaceWorkerRole fails closed before live startup if the
// connection has an administrative identity or effective privileges on
// private data and controller-owned evidence. It is an accidental
// misconfiguration guard, not a proof against a malicious DB administrator.
// The operator still provisions the documented narrow role in a dedicated DB.
func CheckWorkspaceWorkerRole(ctx context.Context, db *gorm.DB) error {
	denied := errors.New("dedicated restricted workspace PostgreSQL role required")
	if db == nil || db.Dialector.Name() != "postgres" {
		return denied
	}
	tx := db.WithContext(ctx).Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)})
	var acceptable bool
	if e := tx.Raw(`SELECT current_user = session_user AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
      AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member = pg_roles.oid)
      AND NOT has_database_privilege(current_user, current_database(), 'CREATE')
      AND NOT has_schema_privilege(current_user, current_schema(), 'CREATE')
      FROM pg_roles WHERE rolname = current_user`).Scan(&acceptable).Error; e != nil || !acceptable {
		return denied
	}
	if model.RequireNotQuarantined(tx) != nil || model.CheckPublicationTablesDenied(tx) != nil || model.CheckAuditViewDenied(tx) != nil {
		return denied
	}
	var markerMutation bool
	if e := tx.Raw(`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname=current_schema() AND c.relname='schema_revisions' AND
      (has_any_column_privilege(current_user,c.oid,'INSERT,UPDATE,REFERENCES') OR
       has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER,MAINTAIN')))`).Scan(&markerMutation).Error; e != nil || markerMutation {
		return denied
	}
	var resumeAllowed bool
	if e := tx.Raw("SELECT has_function_privilege(current_user, 'prepare_interactive_resume_execution(uuid,uuid,text)', 'EXECUTE') OR has_function_privilege(current_user, 'admit_interactive_resume_execution(uuid,uuid,text)', 'EXECUTE')").Scan(&resumeAllowed).Error; e != nil || resumeAllowed {
		return denied
	}
	// Require that the new schema actually exists and reject grants even
	// when the private tables happen to be empty.
	private := []string{"credentials", "desktop_pairing_attempts", "owner_stream_leases", "browser_sessions", "management_login_sessions", "login_attempts", "access_events", "connections", "vault_generations", "connection_grants", "inference_tickets", "inference_attempts", "inference_usages", "mcp_budgets", "mcp_invocations", "execution_artifacts", "interactive_cursors", "interactive_segment_cursors", "interactive_events", "interactive_commands", "interactive_permissions", "interactive_runtime_grants", "interactive_native_sessions", "interactive_native_checkpoints", "interactive_suspend_intents", "interactive_resume_intents", "interactive_resume_deliveries", "interactive_resume_delivery_sents", "interactive_resume_import_proofs", "interactive_resume_activation_proofs", "interactive_workspace_checkpoints", "interactive_finishes", "source_stage_receipts", "workspace_capability_grants"}
	for _, table := range private {
		var broad bool
		e := tx.Raw(`SELECT has_any_column_privilege(current_user, ?, 'SELECT, INSERT, UPDATE, REFERENCES') OR
            has_table_privilege(current_user, ?, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')`, table, table).Scan(&broad).Error
		if e != nil || broad {
			return denied
		}
	}
	// Only read the immutable nonsecret, control-authored lifecycle proofs.
	for _, table := range []string{"interactive_finish_proofs", "interactive_suspend_stop_proofs", "interactive_workspace_checkpoint_proofs", "workspace_resume_plan_pins", "workspace_resume_admissions"} {
		var broadProof bool
		if e := tx.Raw(`SELECT has_any_column_privilege(current_user, ?, 'INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,?,'DELETE,TRUNCATE,TRIGGER') OR NOT has_table_privilege(current_user,?,'SELECT')`, table, table, table).Scan(&broadProof).Error; e != nil || broadProof {
			return denied
		}
	}
	// These tables are deliberately partially visible or writable. Check
	// the protected columns separately rather than reject the needed grant.
	for _, p := range []struct{ table, column, privileges string }{
		{"sessions", "prompt", "SELECT, UPDATE, INSERT"}, {"sessions", "title", "SELECT, UPDATE, INSERT"},
		{"users", "email", "SELECT"}, {"users", "issuer", "SELECT"}, {"users", "subject", "SELECT"},
		{"sessions", "execution_binding", "UPDATE"}, {"sessions", "execution_adapter", "UPDATE"},
		{"session_events", "message", "SELECT, UPDATE"}, {"execution_usage", "outcome", "SELECT, UPDATE"},
		{"environment_revisions", "payload", "UPDATE, INSERT"}, {"session_environments", "payload", "UPDATE, INSERT"},
		{"access_policies", "group_policy", "SELECT, UPDATE"},
		{"execution_workspaces", "agent_input_digest", "UPDATE"}, {"execution_workspaces", "agent_run_mode", "UPDATE"}, {"execution_workspaces", "agent_jira_enabled", "UPDATE"}, {"execution_workspaces", "stage_sender_digest", "UPDATE"},
		{"execution_workspaces", "stage_receiver_digest", "UPDATE"}, {"execution_workspaces", "collector_digest", "UPDATE"},
		{"execution_workspaces", "artifact_id", "UPDATE"}, {"execution_workspaces", "artifact_digest", "UPDATE"}, {"execution_workspaces", "suspend_verified_at", "UPDATE"}, {"execution_workspaces", "suspend_receipt_tag", "UPDATE"},
		{"execution_workspaces", "finalized_at", "UPDATE"}, {"execution_workspaces", "plan_digest", "UPDATE"},
		{"workspace_phases", "credential_digest", "UPDATE"}, {"workspace_phases", "credential_issued_at", "UPDATE"},
		{"workspace_phases", "credential_expires_at", "UPDATE"}, {"workspace_phases", "plan_digest", "UPDATE"},
		{"external_workloads", "binding", "UPDATE"}, {"worker_leases", "binding", "UPDATE"}, {"worker_leases", "preclaim_check_micros", "UPDATE"},
	} {
		var broad bool
		if e := tx.Raw("SELECT has_column_privilege(current_user, ?, ?, ?)", p.table, p.column, p.privileges).Scan(&broad).Error; e != nil || broad {
			return denied
		}
	}
	for _, table := range []string{"sessions", "executions", "worker_leases", "execution_usage", "external_workloads", "execution_workspaces", "workspace_phases", "environment_revisions", "session_environments", "session_events"} {
		var broad bool
		if e := tx.Raw("SELECT has_table_privilege(current_user, ?, 'DELETE, TRUNCATE, TRIGGER')", table).Scan(&broad).Error; e != nil || broad {
			return denied
		}
	}
	for _, table := range []string{"users", "memberships", "access_epochs", "profiles", "environment_revisions", "session_environments", "platform_quota", "team_quota", "user_quota", "member_quota"} {
		var broad bool
		if e := tx.Raw(`SELECT has_any_column_privilege(current_user, ?, 'INSERT, UPDATE, REFERENCES') OR
            has_table_privilege(current_user, ?, 'DELETE, TRUNCATE, TRIGGER')`, table, table).Scan(&broad).Error; e != nil || broad {
			return denied
		}
	}
	// Catch a login missing the role's distinguishing grants before it
	// establishes expensive live verification or silently sits idle.
	for _, p := range []struct{ table, column, privilege string }{
		{"access_epochs", "revision", "SELECT"}, {"sessions", "repository_commit", "SELECT"}, {"sessions", "status", "UPDATE"},
		{"environment_revisions", "payload", "SELECT"}, {"session_environments", "payload", "SELECT"},
		{"execution_workspaces", "claim_create_requested_at", "UPDATE"}, {"workspace_phases", "pod_uid", "UPDATE"},
		{"worker_leases", "fence", "UPDATE"}, {"external_workloads", "pod_uid", "UPDATE"},
	} {
		var allowed bool
		if e := tx.Raw("SELECT has_column_privilege(current_user, ?, ?, ?)", p.table, p.column, p.privilege).Scan(&allowed).Error; e != nil || !allowed {
			return denied
		}
	}
	return nil
}
