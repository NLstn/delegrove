package broker

import (
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// The actual hosted combined process and local role checks use precisely the
// operator grant script on an independently generated disposable schema.
func processControlDB(t *testing.T, admin *gorm.DB) (*gorm.DB, string) {
	db, role, _ := processControlDBWithDSN(t, admin)
	return db, role
}

func processControlDBWithDSN(t *testing.T, admin *gorm.DB) (*gorm.DB, string, string) {
	t.Helper()
	var schema string
	combinedMust(t, admin.Raw("SELECT current_schema()").Scan(&schema).Error)
	if !regexp.MustCompile(`^broker_[a-f0-9]{32}$`).MatchString(schema) {
		t.Fatal("not a disposable broker schema")
	}
	combinedMust(t, model.MigrateManaged(admin))
	role := "workspace_control_fixture_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	pw := strings.ReplaceAll(uuid.NewString(), "-", "")
	combinedMust(t, admin.Exec("CREATE ROLE "+role+" LOGIN PASSWORD '"+pw+"'").Error)
	t.Cleanup(func() {
		if e := admin.Exec("DROP OWNED BY " + role).Error; e != nil {
			t.Error("cannot drop fixture role grants")
		}
		if e := admin.Exec("DROP ROLE " + role).Error; e != nil {
			t.Error("cannot drop fixture role")
		}
	})
	combinedMust(t, admin.Exec("GRANT USAGE ON SCHEMA "+schema+" TO "+role).Error)
	raw, e := os.ReadFile("../../../scripts/workspace-control-grants.sql")
	combinedMust(t, e)
	combinedMust(t, admin.Transaction(func(tx *gorm.DB) error {
		for _, stmt := range strings.Split(strings.Join(stripGrantComments(string(raw)), "\n"), ";") {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" || stmt == "BEGIN" || stmt == "COMMIT" {
				continue
			}
			if e := tx.Exec(strings.ReplaceAll(stmt, "delegrove_workspace_control", role)).Error; e != nil {
				return e
			}
		}
		return nil
	}))
	dsn, e := url.Parse(os.Getenv("DELEGROVE_TEST_POSTGRES"))
	combinedMust(t, e)
	q := dsn.Query()
	q.Set("search_path", schema)
	dsn.RawQuery = q.Encode()
	dsn.User = url.UserPassword(role, pw)
	control, e := gorm.Open(postgres.Open(dsn.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if e != nil {
		t.Fatal("could not connect restricted control role")
	}
	pool, e := control.DB()
	combinedMust(t, e)
	pool.SetMaxOpenConns(16)
	pool.SetMaxIdleConns(6)
	t.Cleanup(func() { _ = pool.Close() })
	combinedMust(t, CheckWorkspaceControlRole(control, role))
	return control, role, dsn.String()
}

func TestBrokerWorkspaceControlRole(t *testing.T) {
	if os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	admin := brokerDB(t)
	control, role := processControlDB(t, admin)
	if CheckWorkspaceControlRole(admin, role) == nil || CheckWorkspaceControlRole(control, "another_role") == nil {
		t.Fatal("wrong control role accepted")
	}
	for _, grant := range []string{"SELECT (intent_json) ON publication_approvals", "INSERT ON publication_operations", "SELECT ON browser_sessions", "SELECT (code_digest) ON desktop_pairing_attempts", "UPDATE (attempts) ON desktop_pairing_attempts", "DELETE ON desktop_pairing_attempts", "MAINTAIN ON desktop_pairing_attempts", "SELECT (holder_id) ON owner_stream_leases", "DELETE ON owner_stream_leases", "MAINTAIN ON owner_stream_leases", "UPDATE (ciphertext) ON interactive_workspace_checkpoints", "DELETE ON interactive_workspace_checkpoints", "UPDATE (receipt_tag) ON interactive_workspace_checkpoint_proofs", "DELETE ON interactive_workspace_checkpoint_proofs", "UPDATE (ciphertext) ON interactive_native_checkpoints", "DELETE ON interactive_native_checkpoints", "UPDATE (capture_by_millis) ON interactive_suspend_intents", "DELETE ON interactive_suspend_intents", "DELETE ON interactive_resume_intents", "DELETE ON interactive_resume_deliveries", "DELETE ON interactive_resume_delivery_sents", "DELETE ON interactive_resume_import_proofs", "DELETE ON interactive_resume_activation_proofs", "UPDATE (activation_tag) ON interactive_resume_activation_proofs", "UPDATE (binding_json) ON workspace_resume_plan_pins", "DELETE ON workspace_resume_plan_pins", "INSERT ON workspace_resume_admissions", "UPDATE (expires_millis) ON workspace_resume_admissions", "DELETE ON workspace_resume_admissions", "UPDATE (import_tag) ON interactive_resume_import_proofs", "UPDATE (sent_tag) ON interactive_resume_delivery_sents", "UPDATE (delivery_tag) ON interactive_resume_deliveries", "UPDATE (successor_execution_id) ON interactive_resume_intents", "UPDATE (expires_millis) ON interactive_resume_intents", "UPDATE (intent_tag) ON interactive_resume_intents", "UPDATE (stop_tag) ON interactive_suspend_stop_proofs", "DELETE ON interactive_suspend_stop_proofs", "UPDATE (execution_adapter) ON sessions", "UPDATE (holder_id) ON worker_leases", "UPDATE (preclaim_check_micros) ON worker_leases", "UPDATE (pod_uid) ON external_workloads", "UPDATE (reclaimed_at) ON execution_workspaces", "UPDATE (terminal_digest) ON workspace_phases", "UPDATE (agent_credential_requested_at) ON workspace_phases", "UPDATE (revision) ON connections", "UPDATE (revision) ON access_epochs", "DELETE ON access_epochs", "UPDATE (ciphertext) ON interactive_events", "DELETE ON interactive_cursors", "INSERT ON interactive_cursors", "UPDATE (last_sequence) ON interactive_cursors", "DELETE ON interactive_segment_cursors", "UPDATE (owner_id) ON interactive_segment_cursors", "UPDATE (execution_id) ON interactive_segment_cursors", "UPDATE (fence) ON interactive_segment_cursors", "UPDATE (ordinal) ON interactive_segment_cursors", "UPDATE (predecessor_execution_id) ON interactive_segment_cursors", "UPDATE (checkpoint_id) ON interactive_segment_cursors", "UPDATE (origin_sequence) ON interactive_segment_cursors", "UPDATE (origin_command_sequence) ON interactive_segment_cursors", "UPDATE (owner_id) ON interactive_cursors", "UPDATE (execution_id) ON interactive_cursors", "UPDATE (fence) ON interactive_cursors", "UPDATE (generation) ON interactive_runtime_grants", "DELETE ON interactive_runtime_grants", "UPDATE (creation_id) ON interactive_native_sessions", "UPDATE (grant_generation) ON interactive_finishes", "UPDATE (digest) ON interactive_finish_proofs", "DELETE ON interactive_finish_proofs", "UPDATE (retain_until_millis) ON interactive_finishes", "UPDATE (owner_id) ON interactive_native_sessions", "UPDATE (ciphertext) ON interactive_permissions", "UPDATE (owner_id) ON interactive_permissions", "UPDATE (ciphertext) ON interactive_commands", "UPDATE (expires_millis) ON interactive_commands"} {
		combinedMust(t, admin.Exec("GRANT "+grant+" TO "+role).Error)
		if CheckWorkspaceControlRole(control, role) == nil {
			t.Fatal("broader control grant accepted", grant)
		}
		combinedMust(t, admin.Exec("REVOKE "+grant+" FROM "+role).Error)
		combinedMust(t, CheckWorkspaceControlRole(control, role))
	}
	// The preceding deployed grant included table INSERT and column
	// UPDATE on the legacy cursor. Reapplying the revision-19 script
	// must remove both, rather than relying on a fresh role.
	combinedMust(t, admin.Exec("GRANT SELECT, INSERT, UPDATE (last_sequence,replay_floor,last_command_sequence) ON interactive_cursors TO "+role).Error)
	if CheckWorkspaceControlRole(control, role) == nil {
		t.Fatal("legacy writer accepted")
	}
	raw, e := os.ReadFile("../../../scripts/workspace-control-grants.sql")
	combinedMust(t, e)
	combinedMust(t, admin.Transaction(func(tx *gorm.DB) error {
		for _, stmt := range strings.Split(strings.Join(stripGrantComments(string(raw)), "\n"), ";") {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" || stmt == "BEGIN" || stmt == "COMMIT" {
				continue
			}
			if e := tx.Exec(strings.ReplaceAll(stmt, "delegrove_workspace_control", role)).Error; e != nil {
				return e
			}
		}
		return nil
	}))
	combinedMust(t, CheckWorkspaceControlRole(control, role))

}
