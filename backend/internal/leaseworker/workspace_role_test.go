package leaseworker

import (
	"errors"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Exercise the same explicit grant file documented for the disposable
// coordinator, not a separately maintained approximation of its privileges.
func restrictedWorkspaceDB(t *testing.T, admin *gorm.DB, dsn string) *gorm.DB {
	t.Helper()
	if err := model.MigrateManaged(admin); err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Query().Get("search_path")
	if !regexp.MustCompile(`^test_lease_[a-f0-9]{32}$`).MatchString(schema) {
		t.Fatal("not a disposable schema")
	}
	role := "workspace_role_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	password := strings.ReplaceAll(uuid.NewString(), "-", "")
	if err = admin.Exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "'").Error; err != nil {
		t.Fatal("fixture role creation failed")
	}
	t.Cleanup(func() {
		if err := admin.Exec("DROP OWNED BY " + role).Error; err != nil {
			t.Error(err)
		}
		if err := admin.Exec("DROP ROLE " + role).Error; err != nil {
			t.Error(err)
		}
	})
	if err = admin.Exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role).Error; err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../../scripts/workspace-worker-grants.sql")
	if err != nil {
		t.Fatal(err)
	}
	// Grant statements have no data arguments and execute in the test schema.
	// Use one transaction, rather than a multi-statement prepared query.
	if err = admin.Transaction(func(tx *gorm.DB) error {
		// Strip full-line comments before splitting the static statements.
		lines := strings.Split(strings.ReplaceAll(string(raw), "delegrove_workspace_worker", role), "\n")
		for i, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "--") {
				lines[i] = ""
			}
		}
		for _, stmt := range strings.Split(strings.Join(lines, "\n"), ";") {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" || stmt == "BEGIN" || stmt == "COMMIT" {
				continue
			}
			if err := tx.Exec(stmt).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	parsed.User = url.UserPassword(role, password)
	db, err := gorm.Open(postgres.Open(parsed.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal("restricted fixture connection failed")
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(4)
	t.Cleanup(func() { _ = pool.Close() })

	if err := CheckWorkspaceWorkerRole(t.Context(), db); err != nil {
		t.Fatal("documented worker role rejected", err)
	}
	if err := CheckWorkspaceWorkerRole(t.Context(), admin); err == nil {
		t.Fatal("database owner accepted")
	}

	denied := func(query string) {
		t.Helper()
		var pg *pgconn.PgError
		if err := db.Exec(query).Error; !errors.As(err, &pg) || pg.Code != "42501" {
			t.Fatalf("expected insufficient privilege for %s: %v", query, err)
		}
	}
	for _, q := range []string{
		"SELECT prompt FROM sessions LIMIT 1", "SELECT title FROM sessions LIMIT 1",
		"SELECT secret_ref FROM credentials LIMIT 1", "SELECT token_digest FROM browser_sessions LIMIT 1", "SELECT id FROM management_login_sessions LIMIT 1",
		"UPDATE sessions SET execution_binding = '' WHERE FALSE",
		"SELECT group_policy FROM access_policies LIMIT 1", "UPDATE access_epochs SET revision = 0 WHERE FALSE", "DELETE FROM access_epochs WHERE FALSE", "INSERT INTO access_epochs(key,revision) SELECT 'fixture',0 WHERE FALSE", "UPDATE users SET suspended = FALSE WHERE FALSE",
		"UPDATE worker_leases SET binding = '' WHERE FALSE",
		"UPDATE external_workloads SET binding = '' WHERE FALSE",
		"UPDATE execution_workspaces SET plan_digest = '' WHERE FALSE",
		"UPDATE execution_workspaces SET agent_input_digest = '' WHERE FALSE",
		"UPDATE execution_workspaces SET agent_jira_enabled = TRUE WHERE FALSE",
		"UPDATE execution_workspaces SET stage_receiver_digest = '' WHERE FALSE",
		"UPDATE execution_workspaces SET artifact_digest = '' WHERE FALSE", "UPDATE execution_workspaces SET suspend_verified_at=NULL WHERE FALSE", "UPDATE execution_workspaces SET suspend_receipt_tag='' WHERE FALSE",
		"UPDATE execution_workspaces SET finalized_at = NULL WHERE FALSE",
		"UPDATE workspace_phases SET credential_digest = '' WHERE FALSE",
		"UPDATE workspace_phases SET plan_digest = '' WHERE FALSE",
		"UPDATE environment_revisions SET payload = NULL WHERE FALSE",
		"UPDATE session_environments SET payload = NULL WHERE FALSE",
		"UPDATE workspace_resume_plan_pins SET binding_json = '{}' WHERE FALSE", "INSERT INTO workspace_resume_plan_pins (binding_json) SELECT '{}' WHERE FALSE", "DELETE FROM workspace_resume_plan_pins WHERE FALSE", "DELETE FROM execution_workspaces WHERE FALSE", "DELETE FROM workspace_phases WHERE FALSE",
		"DELETE FROM external_workloads WHERE FALSE", "DELETE FROM execution_usage WHERE FALSE",
		"SELECT outcome FROM execution_usage LIMIT 1", "UPDATE execution_usage SET outcome = '' WHERE FALSE",
	} {
		denied(q)
	}
	for _, table := range []string{"desktop_pairing_attempts", "owner_stream_leases", "connections", "vault_generations", "connection_grants", "inference_tickets", "inference_attempts", "inference_usages", "mcp_budgets", "execution_artifacts", "interactive_cursors", "interactive_segment_cursors", "interactive_events", "interactive_commands", "interactive_permissions", "interactive_runtime_grants", "interactive_native_sessions", "interactive_native_checkpoints", "interactive_suspend_intents", "interactive_resume_intents", "interactive_resume_deliveries", "interactive_resume_delivery_sents", "interactive_resume_import_proofs", "interactive_resume_activation_proofs", "interactive_workspace_checkpoints", "interactive_finishes", "source_stage_receipts", "workspace_capability_grants", "browser_sessions", "management_login_sessions", "credentials"} {
		denied("SELECT 1 FROM " + table + " LIMIT 1")
		denied("DELETE FROM " + table + " WHERE FALSE")
		var hasWrite bool
		if err := db.Raw("SELECT has_any_column_privilege(current_user, ?, 'INSERT, UPDATE')", table).Scan(&hasWrite).Error; err != nil || hasWrite {
			t.Fatalf("restricted worker has write access to %s: %v", table, err)
		}
	}
	// The complete-tree receipt contains no ciphertext or source data.
	if err := db.Exec("SELECT execution_id FROM interactive_workspace_checkpoint_proofs LIMIT 1").Error; err != nil {
		t.Fatal("collection proof read denied", err)
	}
	for _, q := range []string{"INSERT INTO interactive_workspace_checkpoint_proofs(execution_id) SELECT NULL WHERE FALSE", "UPDATE interactive_workspace_checkpoint_proofs SET receipt_tag='' WHERE FALSE", "DELETE FROM interactive_workspace_checkpoint_proofs WHERE FALSE"} {
		denied(q)
	}
	// The coordinator may read only the nonsecret immutable stop proof.
	if err := db.Exec("SELECT execution_id FROM interactive_suspend_stop_proofs LIMIT 1").Error; err != nil {
		t.Fatal("stop proof read denied", err)
	}
	for _, q := range []string{"INSERT INTO interactive_suspend_stop_proofs(execution_id) SELECT NULL WHERE FALSE", "UPDATE interactive_suspend_stop_proofs SET stop_tag='' WHERE FALSE", "DELETE FROM interactive_suspend_stop_proofs WHERE FALSE"} {
		denied(q)
	}
	return db
}

func TestWorkspaceRoleRejectsRevokedQueuedAttempt(t *testing.T) {
	db, dsn := pgDB(t)
	f, plan := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	worker := wsStore(t, restrictedWorkspaceDB(t, db, dsn), binding, plan)
	session, execution := queueWorkspace(t, f, binding)
	if err := db.Model(&model.User{}).Where("id = ?", f.scope.Owner).Update("suspended", true).Error; err != nil {
		t.Fatal(err)
	}
	if c, g, err := worker.claimWorkspace(t.Context()); !errors.Is(err, ErrIdle) || c != nil || g != nil {
		t.Fatalf("revoked claim: %v", err)
	}
	assertStatus(t, db, session.ID, execution.ID, model.Cancelled)
	var usage model.ExecutionUsage
	if err := db.Take(&usage, "execution_id = ?", execution.ID).Error; err != nil || usage.EndReason != model.UsageAccessRevokedBeforeClaim {
		t.Fatalf("missing pre-claim usage: %v", err)
	}
}

func TestWorkspaceRoleRejectsAccidentalBroadGrant(t *testing.T) {
	db, dsn := pgDB(t)
	worker := restrictedWorkspaceDB(t, db, dsn)
	var role string
	if err := worker.Raw("SELECT current_user").Scan(&role).Error; err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^workspace_role_[a-f0-9]{32}$`).MatchString(role) {
		t.Fatal("unexpected disposable role")
	}
	for _, grant := range []string{
		"SELECT (prompt) ON sessions",
		"SELECT ON workspace_capability_grants",
		"SELECT (socket_digest) ON desktop_pairing_attempts", "INSERT ON desktop_pairing_attempts", "DELETE ON desktop_pairing_attempts", "MAINTAIN ON desktop_pairing_attempts", "SELECT (holder_id) ON owner_stream_leases", "DELETE ON owner_stream_leases", "MAINTAIN ON owner_stream_leases",
		"SELECT (intent_json) ON publication_approvals", "INSERT ON publication_operations", "SELECT ON publication_step_intents",
		"SELECT ON interactive_events",
		"SELECT ON management_login_sessions", "EXECUTE ON FUNCTION prepare_interactive_resume_execution(uuid,uuid,text)", "EXECUTE ON FUNCTION admit_interactive_resume_execution(uuid,uuid,text)", "INSERT ON workspace_resume_admissions", "UPDATE (expires_millis) ON workspace_resume_admissions", "DELETE ON workspace_resume_admissions", "SELECT ON interactive_resume_intents", "SELECT ON interactive_resume_deliveries", "SELECT ON interactive_resume_delivery_sents", "SELECT ON interactive_resume_import_proofs", "SELECT ON interactive_resume_activation_proofs",
		"UPDATE (last_sequence) ON interactive_cursors", "UPDATE (last_sequence) ON interactive_segment_cursors",
		"SELECT ON interactive_commands",
		"SELECT ON interactive_permissions",
		"SELECT ON interactive_runtime_grants",
		"SELECT ON interactive_native_sessions",
		"SELECT ON interactive_native_checkpoints", "SELECT ON interactive_suspend_intents", "SELECT ON interactive_workspace_checkpoints", "INSERT ON interactive_workspace_checkpoint_proofs", "UPDATE (receipt_tag) ON interactive_workspace_checkpoint_proofs", "DELETE ON interactive_workspace_checkpoint_proofs", "INSERT ON interactive_suspend_stop_proofs", "UPDATE (stop_tag) ON interactive_suspend_stop_proofs", "DELETE ON interactive_suspend_stop_proofs",
		"SELECT ON interactive_finishes",
		"INSERT ON interactive_finish_proofs",
		"UPDATE (digest) ON interactive_finish_proofs",
		"SELECT ON mcp_invocations",
		"UPDATE (artifact_digest) ON execution_workspaces", "UPDATE (suspend_verified_at) ON execution_workspaces", "UPDATE (suspend_receipt_tag) ON execution_workspaces",
		"UPDATE (agent_jira_enabled) ON execution_workspaces",
		"UPDATE (agent_run_mode) ON execution_workspaces", "INSERT ON workspace_resume_plan_pins", "UPDATE (binding_json) ON workspace_resume_plan_pins", "DELETE ON workspace_resume_plan_pins",
		"SELECT (message) ON session_events",
		"UPDATE (manual_role) ON memberships",
		"UPDATE (revision) ON access_epochs",
		"UPDATE (revision) ON schema_revisions", "SELECT ON operator_audit_events", "UPDATE (preclaim_check_micros) ON worker_leases",
		"DELETE ON access_epochs",
		"SELECT (email) ON users",
	} {
		if err := db.Exec("GRANT " + grant + " TO " + role).Error; err != nil {
			t.Fatal(err)
		}
		if err := CheckWorkspaceWorkerRole(t.Context(), worker); err == nil {
			t.Fatalf("broad grant accepted: %s", grant)
		}
		if err := db.Exec("REVOKE " + grant + " FROM " + role).Error; err != nil {
			t.Fatal(err)
		}
		if err := CheckWorkspaceWorkerRole(t.Context(), worker); err != nil {
			t.Fatal("restored narrow role rejected", err)
		}
	}
}
