package leaseworker

import (
	"errors"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// CheckPreviewWorkerRole refuses broader API, migration or workspace roles
// in the packaged synthetic deployment. It does not grant anything or read
// sensitive columns. Provision the precise role in preview-worker-grants.sql.
func CheckPreviewWorkerRole(db *gorm.DB) error {
	denied := errors.New("dedicated restricted synthetic PostgreSQL role required")
	if model.CheckManagedRuntimeRole(db) != nil {
		return denied
	}
	var resumeAllowed bool
	if e := db.Raw("SELECT has_function_privilege(current_user, 'prepare_interactive_resume_execution(uuid,uuid,text)', 'EXECUTE') OR has_function_privilege(current_user, 'admit_interactive_resume_execution(uuid,uuid,text)', 'EXECUTE')").Scan(&resumeAllowed).Error; e != nil || resumeAllowed {
		return denied
	}
	for _, table := range []string{"credentials", "desktop_pairing_attempts", "owner_stream_leases", "browser_sessions", "management_login_sessions", "login_attempts", "access_events", "access_epochs", "connections", "vault_generations", "connection_grants", "inference_tickets", "inference_attempts", "inference_usages", "mcp_budgets", "mcp_invocations", "execution_artifacts", "interactive_cursors", "interactive_segment_cursors", "interactive_events", "interactive_commands", "interactive_permissions", "interactive_runtime_grants", "interactive_native_sessions", "interactive_finishes", "interactive_finish_proofs", "interactive_native_checkpoints", "interactive_suspend_intents", "interactive_resume_intents", "interactive_resume_deliveries", "interactive_resume_delivery_sents", "interactive_resume_import_proofs", "interactive_resume_activation_proofs", "workspace_resume_plan_pins", "workspace_resume_admissions", "interactive_suspend_stop_proofs", "interactive_workspace_checkpoints", "interactive_workspace_checkpoint_proofs", "source_stage_receipts", "workspace_capability_grants", "execution_workspaces", "workspace_phases", "external_workloads", "profiles", "session_environments", "environment_revisions"} {
		var broad bool
		if e := db.Raw(`SELECT has_any_column_privilege(current_user, ?, 'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user, ?, 'DELETE,TRUNCATE,TRIGGER,MAINTAIN')`, table, table).Scan(&broad).Error; e != nil || broad {
			return denied
		}
	}
	for _, p := range []struct{ table, column, privileges string }{
		{"sessions", "prompt", "SELECT,UPDATE,INSERT"}, {"sessions", "title", "SELECT,UPDATE,INSERT"}, {"sessions", "repository", "SELECT,UPDATE,INSERT"}, {"sessions", "repository_commit", "SELECT,UPDATE,INSERT"}, {"sessions", "environment_digest", "SELECT,UPDATE,INSERT"}, {"sessions", "execution_adapter", "UPDATE"}, {"sessions", "execution_binding", "UPDATE"}, {"users", "email", "SELECT"}, {"users", "subject", "SELECT"}, {"users", "issuer", "SELECT"}, {"session_events", "message", "SELECT,UPDATE"}, {"execution_usage", "outcome", "SELECT,UPDATE"}, {"access_policies", "group_policy", "SELECT,UPDATE"}, {"worker_leases", "binding", "UPDATE"},
	} {
		var broad bool
		if e := db.Raw("SELECT has_column_privilege(current_user, ?, ?, ?)", p.table, p.column, p.privileges).Scan(&broad).Error; e != nil || broad {
			return denied
		}
	}
	for _, table := range []string{"sessions", "executions", "worker_leases", "execution_usage", "session_events", "users", "memberships", "access_policies", "platform_quota", "team_quota", "user_quota", "member_quota", "scheduling_cursors"} {
		var broad bool
		if e := db.Raw("SELECT has_table_privilege(current_user, ?, 'DELETE,TRUNCATE,TRIGGER')", table).Scan(&broad).Error; e != nil || broad {
			return denied
		}
	}
	for _, table := range []string{"users", "memberships", "platform_quota", "team_quota", "user_quota", "member_quota"} {
		var broad bool
		if e := db.Raw("SELECT has_any_column_privilege(current_user, ?, 'INSERT,UPDATE,REFERENCES')", table).Scan(&broad).Error; e != nil || broad {
			return denied
		}
	}
	for _, p := range []struct{ table, column, privilege string }{{"sessions", "status", "UPDATE"}, {"executions", "status", "UPDATE"}, {"worker_leases", "fence", "UPDATE"}, {"session_events", "id", "INSERT"}, {"scheduling_cursors", "team_id", "SELECT"}} {
		var allowed bool
		if e := db.Raw("SELECT has_column_privilege(current_user, ?, ?, ?)", p.table, p.column, p.privilege).Scan(&allowed).Error; e != nil || !allowed {
			return denied
		}
	}
	return nil
}
