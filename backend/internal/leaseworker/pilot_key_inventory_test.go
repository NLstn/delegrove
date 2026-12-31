package leaseworker

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// Counts are intentionally conservative: expired ciphertext and immutable
// evidence still reference the old key. Only disposable synthetic rows are
// used; the script never reads payloads or changes data.
func TestPilotKeyInventory(t *testing.T) {
	db, _ := pgDB(t)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(model.MigrateManaged(db))
	now := time.Now().UTC().UnixMilli()
	makeArtifact := func(key string, expiry int64) model.ExecutionArtifact {
		return model.ExecutionArtifact{ExecutionID: uuid.New(), SessionID: uuid.New(), OwnerID: uuid.New(), TeamID: uuid.New(), KeyID: key, CreatedMillis: expiry - 1000, ExpiresMillis: expiry, Ciphertext: []byte("opaque synthetic fixture")}
	}
	for _, a := range []model.ExecutionArtifact{makeArtifact("old-fixture", now-1000), makeArtifact("old-fixture", now+600000), makeArtifact("new-fixture", now+600000)} {
		must(db.Create(&a).Error)
	}
	scope := model.Scope{Owner: uuid.New(), Team: uuid.New()}
	native := model.InteractiveNativeCheckpoint{ExecutionID: uuid.New(), SessionID: uuid.New(), OwnerID: scope.Owner, TeamID: scope.Team, Fence: 1, GrantGeneration: uuid.New(), CheckpointID: uuid.New(), KeyID: "old-fixture", ContentTag: strings.Repeat("a", 64), CreatedMillis: now - 2000, ExpiresMillis: now - 1000, CipherBytes: 3, Ciphertext: []byte{1, 2, 3}}
	must(db.Create(&native).Error)
	tree := model.InteractiveWorkspaceCheckpoint{ExecutionID: native.ExecutionID, SessionID: native.SessionID, OwnerID: scope.Owner, TeamID: scope.Team, Fence: 1, GrantGeneration: native.GrantGeneration, CheckpointID: native.CheckpointID, KeyID: native.KeyID, CreatedMillis: native.CreatedMillis, ExpiresMillis: native.ExpiresMillis, CipherBytes: 3, Ciphertext: []byte{4, 5, 6}}
	must(db.Create(&tree).Error)
	proof := model.InteractiveWorkspaceCheckpointProof{ExecutionID: native.ExecutionID, SessionID: native.SessionID, OwnerID: scope.Owner, TeamID: scope.Team, Fence: 1, GrantGeneration: native.GrantGeneration, CheckpointID: native.CheckpointID, KeyID: native.KeyID, CollectorDigest: strings.Repeat("a", 64), TerminalDigest: strings.Repeat("b", 64), ReservationTag: strings.Repeat("c", 64), NativeContentTag: native.ContentTag, ReceiptTag: strings.Repeat("d", 64), CreatedMillis: native.CreatedMillis, ExpiresMillis: native.ExpiresMillis}
	must(db.Create(&proof).Error)
	var database, schema string
	must(db.Raw("SELECT current_database()").Scan(&database).Error)
	must(db.Raw("SELECT current_schema()").Scan(&schema).Error)
	raw, e := os.ReadFile(filepath.Join("..", "..", "..", "scripts", "pilot-key-inventory.sql"))
	must(e)
	type row struct {
		CorrectTarget                             bool
		DataClass                                 sql.NullString
		RemainingReferences, PastPayloadRetention sql.NullInt64
	}
	run := func(targetDB, targetSchema, key string) []row {
		t.Helper()
		var result []row
		must(db.Transaction(func(tx *gorm.DB) error {
			if e := tx.Exec("SET TRANSACTION READ ONLY").Error; e != nil {
				return e
			}
			for k, v := range map[string]string{"delegrove.retention_database": targetDB, "delegrove.retention_schema": targetSchema, "delegrove.retention_key_id": key} {
				if e := tx.Exec("SELECT set_config(?, ?, true)", k, v).Error; e != nil {
					return e
				}
			}
			return tx.Raw(string(raw)).Scan(&result).Error
		}))
		return result
	}
	checkDenied := func(rows []row) {
		t.Helper()
		if len(rows) != 1 || rows[0].CorrectTarget || rows[0].DataClass.Valid || rows[0].RemainingReferences.Valid || rows[0].PastPayloadRetention.Valid {
			t.Fatalf("target gate returned counts: %+v", rows)
		}
	}
	checkDenied(run("wrong_database", schema, "old-fixture"))
	checkDenied(run(database, "wrong_schema", "old-fixture"))
	checkDenied(run(database, schema, ""))
	checkDenied(run(database, schema, "old-fixture with spaces"))
	must(db.Exec("UPDATE schema_revisions SET revision=? WHERE id=1", model.ManagedSchemaRevision+1).Error)
	checkDenied(run(database, schema, "old-fixture"))
	must(db.Exec("UPDATE schema_revisions SET revision=? WHERE id=1", model.ManagedSchemaRevision).Error)
	// New key-bearing schema records must be explicitly classified before a
	// same-version unexpected schema can report a deceptively complete count.
	must(db.Exec("CREATE TABLE synthetic_unclassified_key (key_id varchar(64))").Error)
	checkDenied(run(database, schema, "old-fixture"))
	must(db.Exec("DROP TABLE synthetic_unclassified_key").Error)
	rows := run(database, schema, "old-fixture")
	if len(rows) != 16 {
		t.Fatalf("incomplete inventory: %+v", rows)
	}
	refs := map[string]int64{"execution_artifacts": 2, "interactive_native_checkpoints": 1, "interactive_workspace_checkpoints": 1, "interactive_workspace_checkpoint_proofs": 1}
	past := map[string]int64{"execution_artifacts": 1, "interactive_native_checkpoints": 1, "interactive_workspace_checkpoints": 1}
	payloads := map[string]bool{"execution_artifacts": true, "interactive_events": true, "interactive_commands": true, "interactive_permissions": true, "interactive_native_sessions": true, "interactive_native_checkpoints": true, "interactive_workspace_checkpoints": true}
	for _, r := range rows {
		if !r.CorrectTarget || !r.DataClass.Valid || !r.RemainingReferences.Valid || r.RemainingReferences.Int64 != refs[r.DataClass.String] || r.PastPayloadRetention.Valid != payloads[r.DataClass.String] || r.PastPayloadRetention.Int64 != past[r.DataClass.String] {
			t.Fatalf("unexpected typed count: %+v", r)
		}
	}
	for _, r := range run(database, schema, "new-fixture") {
		want := int64(0)
		if r.DataClass.String == "execution_artifacts" {
			want = 1
		}
		if !r.CorrectTarget || r.RemainingReferences.Int64 != want || r.PastPayloadRetention.Int64 != 0 {
			t.Fatalf("new key inventory: %+v", r)
		}
	}
	var count int64
	must(db.Model(&model.ExecutionArtifact{}).Count(&count).Error)
	if count != 3 {
		t.Fatal("read-only inventory removed artifact")
	}
	must(db.Model(&model.InteractiveWorkspaceCheckpoint{}).Count(&count).Error)
	if count != 1 {
		t.Fatal("read-only inventory removed checkpoint")
	}
}
