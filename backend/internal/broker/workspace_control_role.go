package broker

import (
	"errors"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// CheckWorkspaceControlRole catches accidental reuse of the migration,
// browser API or queue-worker login. The control process necessarily reads
// authorized prompts and owns private signing/receipt state, but it does
// not create sessions, assign adapters, change memberships or update PATs.
func CheckWorkspaceControlRole(db *gorm.DB, expectedRole string) error {
	denied := errors.New("dedicated non-administrative workspace control PostgreSQL role required")
	if expectedRole == "" || model.CheckManagedRuntimeRole(db) != nil {
		return denied
	}
	var same bool
	if e := db.Raw("SELECT current_user = ?", expectedRole).Scan(&same).Error; e != nil || !same {
		return denied
	}
	var resumeAllowed bool
	if e := db.Raw("SELECT has_function_privilege(current_user, 'prepare_interactive_resume_execution(uuid,uuid,text)', 'EXECUTE') AND has_function_privilege(current_user, 'admit_interactive_resume_execution(uuid,uuid,text)', 'EXECUTE')").Scan(&resumeAllowed).Error; e != nil || !resumeAllowed {
		return denied
	}
	for _, table := range []string{"credentials", "desktop_pairing_attempts", "owner_stream_leases", "browser_sessions", "login_attempts", "access_events"} {
		var allowed bool
		if e := db.Raw(`SELECT has_any_column_privilege(current_user, ?, 'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user, ?, 'DELETE,TRUNCATE,TRIGGER,MAINTAIN')`, table, table).Scan(&allowed).Error; e != nil || allowed {
			return denied
		}
	}
	for _, table := range []string{"interactive_cursors", "users", "memberships", "access_epochs", "teams", "profiles", "session_environments", "environment_revisions", "connections", "vault_generations", "platform_quota", "team_quota", "user_quota", "member_quota"} {
		var allowed bool
		if e := db.Raw(`SELECT has_any_column_privilege(current_user, ?, 'INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user, ?, 'DELETE,TRUNCATE,TRIGGER')`, table, table).Scan(&allowed).Error; e != nil || allowed {
			return denied
		}
	}
	for _, table := range []string{"sessions", "executions", "worker_leases", "external_workloads", "execution_workspaces", "workspace_phases"} {
		var allowed bool
		if e := db.Raw(`SELECT has_any_column_privilege(current_user, ?, 'INSERT') OR has_table_privilege(current_user, ?, 'DELETE,TRUNCATE,TRIGGER')`, table, table).Scan(&allowed).Error; e != nil || allowed {
			return denied
		}
	}
	for _, p := range []struct{ table, column string }{{"sessions", "execution_adapter"}, {"sessions", "execution_binding"}, {"sessions", "prompt"}, {"sessions", "repository"}, {"sessions", "owner_id"}, {"sessions", "team_id"}, {"worker_leases", "holder_id"}, {"worker_leases", "fence"}, {"worker_leases", "binding"}, {"worker_leases", "preclaim_check_micros"}, {"access_policies", "group_policy"}, {"external_workloads", "pod_uid"}, {"external_workloads", "terminal_digest"}, {"external_workloads", "cleanup_confirmed_at"}, {"execution_workspaces", "plan_digest"}, {"execution_workspaces", "launch_fence"}, {"execution_workspaces", "claim_uid"}, {"execution_workspaces", "reclaimed_at"}, {"workspace_phases", "pod_uid"}, {"workspace_phases", "agent_credential_requested_at"}, {"workspace_phases", "terminal_digest"}, {"workspace_phases", "absent_at"}, {"workspace_phases", "provider_stop_json"}} {
		var allowed bool
		if e := db.Raw("SELECT has_column_privilege(current_user, ?, ?, 'UPDATE')", p.table, p.column).Scan(&allowed).Error; e != nil || allowed {
			return denied
		}
	}
	var loginWrite bool
	if e := db.Raw(`SELECT has_any_column_privilege(current_user, 'management_login_sessions', 'INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user, 'management_login_sessions', 'DELETE,TRUNCATE,TRIGGER')`).Scan(&loginWrite).Error; e != nil || loginWrite {
		return denied
	}
	// Do not permit overwriting encrypted envelopes, deleting cursor rows, or changing their scope.
	for _, p := range []struct{ table, column string }{{"interactive_segment_cursors", "session_id"}, {"interactive_segment_cursors", "owner_id"}, {"interactive_segment_cursors", "team_id"}, {"interactive_segment_cursors", "execution_id"}, {"interactive_segment_cursors", "fence"}, {"interactive_segment_cursors", "ordinal"}, {"interactive_segment_cursors", "predecessor_execution_id"}, {"interactive_segment_cursors", "checkpoint_id"}, {"interactive_segment_cursors", "origin_sequence"}, {"interactive_segment_cursors", "origin_command_sequence"}} {
		var allowed bool
		if e := db.Raw("SELECT has_column_privilege(current_user, ?, ?, 'UPDATE')", p.table, p.column).Scan(&allowed).Error; e != nil || allowed {
			return denied
		}
	}
	// Command identity, expiry, prompt and keyed digest are immutable.
	for _, column := range []string{"session_id", "id", "sequence", "execution_id", "owner_id", "team_id", "fence", "kind", "key_id", "payload_tag", "created_millis", "expires_millis", "retain_until_millis", "cipher_bytes", "ciphertext"} {
		var allowed bool
		if e := db.Raw("SELECT has_column_privilege(current_user, 'interactive_commands', ?, 'UPDATE')", column).Scan(&allowed).Error; e != nil || allowed {
			return denied
		}
	}
	// Only the one-time decision binding is writable.
	for _, column := range []string{"session_id", "id", "execution_id", "owner_id", "team_id", "fence", "key_id", "source_tag", "content_tag", "created_millis", "expires_millis", "retain_until_millis", "cipher_bytes", "ciphertext"} {
		var allowed bool
		if e := db.Raw("SELECT has_column_privilege(current_user, 'interactive_permissions', ?, 'UPDATE')", column).Scan(&allowed).Error; e != nil || allowed {
			return denied
		}
	}
	// Native creation intent, scope, grant generation and retention are immutable.
	for _, column := range []string{"execution_id", "session_id", "owner_id", "team_id", "fence", "grant_generation", "creation_id", "created_millis", "retain_until_millis"} {
		var allowed bool
		if e := db.Raw("SELECT has_column_privilege(current_user, 'interactive_native_sessions', ?, 'UPDATE')", column).Scan(&allowed).Error; e != nil || allowed {
			return denied
		}
	}
	for _, column := range []string{"execution_id", "session_id", "owner_id", "team_id", "fence", "grant_generation", "retain_until_millis"} {
		var allowed bool
		if e := db.Raw("SELECT has_column_privilege(current_user, 'interactive_finishes', ?, 'UPDATE')", column).Scan(&allowed).Error; e != nil || allowed {
			return denied
		}
	}
	var broad bool
	if e := db.Raw(`SELECT has_any_column_privilege(current_user, 'interactive_events', 'UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'interactive_events', 'TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_segment_cursors', 'REFERENCES')
       OR has_table_privilege(current_user, 'interactive_segment_cursors', 'DELETE,TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_commands', 'REFERENCES')
       OR has_table_privilege(current_user, 'interactive_commands', 'TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_permissions', 'REFERENCES')
       OR has_table_privilege(current_user, 'interactive_permissions', 'TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_runtime_grants', 'UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'interactive_runtime_grants', 'DELETE,TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_native_sessions', 'REFERENCES')
       OR has_table_privilege(current_user, 'interactive_native_sessions', 'TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_finishes', 'REFERENCES')
       OR has_table_privilege(current_user, 'interactive_finishes', 'TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_finish_proofs', 'UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'interactive_finish_proofs', 'DELETE,TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_resume_intents', 'UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'interactive_resume_intents', 'DELETE,TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_resume_deliveries', 'UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'interactive_resume_deliveries', 'DELETE,TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_resume_delivery_sents', 'UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'interactive_resume_delivery_sents', 'DELETE,TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_resume_import_proofs', 'UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'interactive_resume_import_proofs', 'DELETE,TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_resume_activation_proofs', 'UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'interactive_resume_activation_proofs', 'DELETE,TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'workspace_resume_admissions', 'INSERT,UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'workspace_resume_admissions', 'DELETE,TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'workspace_resume_plan_pins', 'UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'workspace_resume_plan_pins', 'DELETE,TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_suspend_intents', 'UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'interactive_suspend_intents', 'DELETE,TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_suspend_stop_proofs', 'UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'interactive_suspend_stop_proofs', 'DELETE,TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_workspace_checkpoints', 'UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'interactive_workspace_checkpoints', 'DELETE,TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_workspace_checkpoint_proofs', 'UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'interactive_workspace_checkpoint_proofs', 'DELETE,TRUNCATE,TRIGGER')
       OR has_any_column_privilege(current_user, 'interactive_native_checkpoints', 'UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'interactive_native_checkpoints', 'DELETE,TRUNCATE,TRIGGER')`).Scan(&broad).Error; e != nil || broad {
		return denied
	}
	// Catch obviously incomplete roles before performing expensive runtime probes.
	for _, p := range []struct{ table, column, verb string }{{"access_epochs", "revision", "SELECT"}, {"sessions", "prompt", "SELECT"}, {"sessions", "status", "UPDATE"}, {"access_policies", "revision", "UPDATE"}, {"execution_workspaces", "agent_input_digest", "UPDATE"}, {"execution_workspaces", "agent_run_mode", "UPDATE"}, {"execution_workspaces", "suspend_verified_at", "UPDATE"}, {"execution_workspaces", "suspend_receipt_tag", "UPDATE"}, {"workspace_phases", "credential_digest", "UPDATE"}, {"workspace_capability_grants", "digest", "INSERT"}, {"inference_tickets", "digest", "INSERT"}, {"mcp_invocations", "id", "INSERT"}, {"execution_artifacts", "execution_id", "INSERT"}, {"interactive_cursors", "session_id", "SELECT"}, {"interactive_segment_cursors", "session_id", "INSERT"}, {"interactive_segment_cursors", "execution_id", "INSERT"}, {"interactive_segment_cursors", "fence", "INSERT"}, {"interactive_segment_cursors", "last_sequence", "UPDATE"}, {"interactive_segment_cursors", "replay_floor", "UPDATE"}, {"interactive_segment_cursors", "last_command_sequence", "UPDATE"}, {"interactive_commands", "ciphertext", "INSERT"}, {"interactive_commands", "ciphertext", "SELECT"}, {"interactive_commands", "state", "UPDATE"}, {"interactive_commands", "claimed_millis", "UPDATE"}, {"interactive_commands", "acknowledged_millis", "UPDATE"}, {"interactive_permissions", "ciphertext", "INSERT"}, {"interactive_permissions", "ciphertext", "SELECT"}, {"interactive_permissions", "decision_id", "UPDATE"}, {"interactive_finishes", "ready_id", "INSERT"}, {"interactive_finishes", "state", "UPDATE"}, {"interactive_finish_proofs", "digest", "INSERT"}, {"interactive_finish_proofs", "accepted_millis", "SELECT"}, {"interactive_suspend_intents", "execution_id", "SELECT"}, {"interactive_suspend_stop_proofs", "execution_id", "SELECT"}, {"interactive_suspend_stop_proofs", "stop_tag", "INSERT"}, {"interactive_suspend_intents", "checkpoint_id", "INSERT"}, {"interactive_resume_intents", "predecessor_execution_id", "SELECT"}, {"interactive_resume_intents", "successor_execution_id", "INSERT"}, {"interactive_resume_deliveries", "execution_id", "SELECT"}, {"interactive_resume_deliveries", "delivery_tag", "INSERT"}, {"interactive_resume_delivery_sents", "execution_id", "SELECT"}, {"interactive_resume_delivery_sents", "sent_tag", "INSERT"}, {"interactive_resume_import_proofs", "execution_id", "SELECT"}, {"interactive_resume_import_proofs", "import_tag", "INSERT"}, {"interactive_resume_activation_proofs", "execution_id", "SELECT"}, {"interactive_resume_activation_proofs", "activation_tag", "INSERT"}, {"workspace_resume_admissions", "execution_id", "SELECT"}, {"workspace_resume_plan_pins", "binding_json", "SELECT"}, {"workspace_resume_plan_pins", "binding_json", "INSERT"}, {"interactive_native_checkpoints", "ciphertext", "SELECT"}, {"interactive_native_checkpoints", "ciphertext", "INSERT"}, {"interactive_workspace_checkpoints", "ciphertext", "SELECT"}, {"interactive_workspace_checkpoints", "ciphertext", "INSERT"}, {"interactive_workspace_checkpoint_proofs", "receipt_tag", "SELECT"}, {"interactive_workspace_checkpoint_proofs", "receipt_tag", "INSERT"}, {"interactive_runtime_grants", "generation", "INSERT"}, {"interactive_runtime_grants", "generation", "SELECT"}, {"interactive_runtime_grants", "model_connection_id", "INSERT"}, {"interactive_runtime_grants", "model_generation_id", "SELECT"}, {"interactive_native_sessions", "creation_id", "INSERT"}, {"interactive_native_sessions", "ciphertext", "SELECT"}, {"interactive_native_sessions", "revision", "UPDATE"}, {"interactive_events", "ciphertext", "INSERT"}, {"interactive_events", "ciphertext", "SELECT"}, {"execution_usage", "execution_id", "INSERT"}} {
		var allowed bool
		if e := db.Raw("SELECT has_column_privilege(current_user, ?, ?, ?)", p.table, p.column, p.verb).Scan(&allowed).Error; e != nil || !allowed {
			return denied
		}
	}
	return nil
}
