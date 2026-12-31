package artifact

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestWorkspaceCheckpointCandidatePersistence(t *testing.T) {
	db := resultTestDB(t)
	ctx := t.Context()
	source, stopped, x, root, canaries := workspaceCheckpointFixture(t)
	c, e := NewWorkspaceCheckpointCipher(root)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	rollback := errors.New("synthetic rollback")
	if e = db.Transaction(func(tx *gorm.DB) error {
		if _, e := c.PersistWorkspaceCheckpointCandidate(ctx, tx, source, stopped, x, now, now.Add(time.Hour), DefaultLimits(), canaries); e != nil {
			return e
		}
		return rollback
	}); !errors.Is(e, rollback) {
		t.Fatal("candidate rollback failed", e)
	}
	var count int64
	if e = db.Model(&model.InteractiveWorkspaceCheckpoint{}).Count(&count).Error; e != nil || count != 0 {
		t.Fatal("candidate survived rollback")
	}
	first, e := c.PersistWorkspaceCheckpointCandidate(ctx, db, source, stopped, x, now, now.Add(time.Hour), DefaultLimits(), canaries)
	if e != nil {
		t.Fatal(e)
	}
	var row model.InteractiveWorkspaceCheckpoint
	if e = db.Take(&row).Error; e != nil || row.CipherBytes != int64(len(first.Ciphertext)) || !bytes.Equal(row.Ciphertext, first.Ciphertext) {
		t.Fatal("encrypted row changed", e)
	}
	if raw, e := json.Marshal(row); e != nil || string(raw) != "{}" {
		t.Fatal("private row serializes outside encryption")
	}
	opened, e := c.OpenStoredWorkspaceCheckpointCandidate(ctx, db, source, x, now, DefaultLimits(), canaries)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(opened)
	actual, e := DecodeSnapshotTransfer(ctx, bytes.NewReader(opened), x.Result, DefaultLimits(), canaries)
	if e != nil || len(actual.files) != len(stopped.files) {
		t.Fatal("reopened candidate not exact", e)
	}
	root.Active = "rotated"
	root.Keys["rotated"] = bytes.Repeat([]byte{27}, 32)
	rotated, e := NewWorkspaceCheckpointCipher(root)
	if e != nil {
		t.Fatal(e)
	}
	retry, e := rotated.PersistWorkspaceCheckpointCandidate(ctx, db, source, stopped, x, now.Add(time.Minute), now.Add(2*time.Hour), DefaultLimits(), canaries)
	if e != nil || retry.KeyID != first.KeyID || retry.CreatedMillis != first.CreatedMillis || retry.ExpiresMillis != first.ExpiresMillis || !bytes.Equal(retry.Ciphertext, first.Ciphertext) {
		t.Fatal("retry renewed or replaced", e)
	}
	// Reopen with the new active root while both generations are
	// retained, then create an independent checkpoint under the new key.
	nextSource, nextStopped, nextExpectation, _, nextCanaries := workspaceCheckpointFixture(t)
	next, e := rotated.PersistWorkspaceCheckpointCandidate(ctx, db, nextSource, nextStopped, nextExpectation, now, now.Add(time.Hour), DefaultLimits(), nextCanaries)
	if e != nil || next.KeyID != "rotated" {
		t.Fatal("fresh checkpoint did not use active key", e)
	}
	retired, e := NewWorkspaceCheckpointCipher(ResultKeyring{Active: "rotated", Keys: map[string][]byte{"rotated": root.Keys["rotated"]}})
	if e != nil {
		t.Fatal(e)
	}
	if got, e := retired.OpenStoredWorkspaceCheckpointCandidate(ctx, db, source, x, now, DefaultLimits(), canaries); e == nil || len(got) != 0 {
		clear(got)
		t.Fatal("historical persisted workspace opened without old key")
	}
	got, e := retired.OpenStoredWorkspaceCheckpointCandidate(ctx, db, nextSource, nextExpectation, now, DefaultLimits(), nextCanaries)
	if e != nil || len(got) == 0 {
		t.Fatal("new persisted workspace lost on removal of old key", e)
	}
	clear(got)
	if got, e := rotated.OpenStoredWorkspaceCheckpointCandidate(ctx, db, source, x, now, DefaultLimits(), canaries); e != nil || !bytes.Equal(got, opened) {
		clear(got)
		t.Fatal("historical workspace not recoverable with retained key", e)
	} else {
		clear(got)
	}
	wrong := x
	wrong.Scope.CheckpointID = uuid.New()
	if _, e = rotated.PersistWorkspaceCheckpointCandidate(ctx, db, source, stopped, wrong, now, now.Add(time.Hour), DefaultLimits(), canaries); !errors.Is(e, ErrArtifactConflict) {
		t.Fatal("competing checkpoint won", e)
	}
	wrong = x
	wrong.Scope.OwnerID = uuid.New()
	if raw, e := rotated.OpenStoredWorkspaceCheckpointCandidate(ctx, db, source, wrong, now, DefaultLimits(), canaries); e == nil || len(raw) != 0 {
		t.Fatal("wrong owner opened")
	}
	wrong = x
	wrong.NativeContentTag = "1" + x.NativeContentTag[1:]
	if raw, e := rotated.OpenStoredWorkspaceCheckpointCandidate(ctx, db, source, wrong, now, DefaultLimits(), canaries); e == nil || len(raw) != 0 {
		t.Fatal("wrong native capture lineage opened")
	}
	if _, e = rotated.PersistWorkspaceCheckpointCandidate(ctx, db, source, stopped, x, now.Add(time.Hour), now.Add(2*time.Hour), DefaultLimits(), canaries); !errors.Is(e, ErrArtifactConflict) {
		t.Fatal("expired candidate renewed", e)
	}
	if e = db.Model(&row).Update("cipher_bytes", 1).Error; e == nil {
		t.Fatal("invalid cipher size constraint missing")
	}
	if e = db.Model(&row).Update("expires_millis", row.CreatedMillis+maxWorkspaceCheckpointRetention+1).Error; e == nil {
		t.Fatal("retention constraint missing")
	}
	bad := bytes.Clone(row.Ciphertext)
	bad[len(bad)-1] ^= 1
	if e = db.Model(&row).Update("ciphertext", bad).Error; e != nil {
		t.Fatal("tamper fixture", e)
	}
	if _, e = rotated.OpenStoredWorkspaceCheckpointCandidate(ctx, db, source, x, now, DefaultLimits(), canaries); e == nil {
		t.Fatal("tampered ciphertext opened")
	}
	if _, e = rotated.PersistWorkspaceCheckpointCandidate(ctx, db, source, stopped, x, now, now.Add(time.Hour), DefaultLimits(), canaries); !errors.Is(e, ErrArtifactConflict) {
		t.Fatal("tampered candidate replaced", e)
	}
	if e = db.Model(&model.InteractiveWorkspaceCheckpoint{}).Count(&count).Error; e != nil || count != 2 {
		t.Fatal("candidate count changed")
	}
}

// Use the exact deployed control grant script in a synthetic schema.
// This separately proves that encryption persistence and exact recovery
// succeed without a migration-owner database login.
func workspaceCheckpointFixtureWriter(t *testing.T, admin *gorm.DB) *gorm.DB {
	t.Helper()
	var schema string
	if e := admin.Raw("SELECT current_schema()").Scan(&schema).Error; e != nil || !regexp.MustCompile(`^result_[a-f0-9]{32}$`).MatchString(schema) {
		t.Fatal("not a disposable result schema", e)
	}
	if e := model.MigrateManaged(admin); e != nil {
		t.Fatal(e)
	}
	role := "checkpoint_control_fixture_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	pw := strings.ReplaceAll(uuid.NewString(), "-", "")
	must := func(sql string) {
		t.Helper()
		if e := admin.Exec(sql).Error; e != nil {
			t.Fatal("fixture grant failed", e)
		}
	}
	must("CREATE ROLE " + role + " LOGIN PASSWORD '" + pw + "'")
	t.Cleanup(func() { must("DROP OWNED BY " + role); must("DROP ROLE " + role) })
	must("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
	raw, e := os.ReadFile("../../../scripts/workspace-control-grants.sql")
	if e != nil {
		t.Fatal(e)
	}
	var lines []string
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "--") {
			lines = append(lines, line)
		}
	}
	for _, stmt := range strings.Split(strings.Join(lines, "\n"), ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" || stmt == "BEGIN" || stmt == "COMMIT" {
			continue
		}
		must(strings.ReplaceAll(stmt, "delegrove_workspace_control", role))
	}
	dsn, e := url.Parse(os.Getenv("DELEGROVE_TEST_POSTGRES"))
	if e != nil {
		t.Fatal(e)
	}
	q := dsn.Query()
	q.Set("search_path", schema)
	dsn.RawQuery = q.Encode()
	dsn.User = url.UserPassword(role, pw)
	db, e := gorm.Open(postgres.Open(dsn.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if e != nil {
		t.Fatal("cannot connect fixture writer")
	}
	pool, e := db.DB()
	if e != nil {
		t.Fatal(e)
	}
	pool.SetMaxOpenConns(8)
	t.Cleanup(func() { _ = pool.Close() })
	if e = model.CheckManagedRuntimeRole(db); e != nil {
		t.Fatal("fixture control rejected", e)
	}
	for _, sql := range []string{"UPDATE interactive_workspace_checkpoints SET ciphertext=NULL WHERE FALSE", "DELETE FROM interactive_workspace_checkpoints WHERE FALSE"} {
		if db.Exec(sql).Error == nil {
			t.Fatal("control can rewrite immutable workspace candidate")
		}
	}
	return db
}

func TestWorkspaceCheckpointCandidateConcurrentPostgreSQL(t *testing.T) {
	if os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	db := resultTestDB(t)
	writer := workspaceCheckpointFixtureWriter(t, db)
	ctx := t.Context()
	source, stopped, x, root, canaries := workspaceCheckpointFixture(t)
	c, e := NewWorkspaceCheckpointCipher(root)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	var wg sync.WaitGroup
	type outcome struct {
		r WorkspaceCheckpointRecord
		e error
	}
	results := make(chan outcome, 6)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := c.PersistWorkspaceCheckpointCandidate(ctx, writer, source, stopped, x, now, now.Add(time.Hour), DefaultLimits(), canaries)
			results <- outcome{r, e}
		}()
	}
	wg.Wait()
	close(results)
	var winner []byte
	for result := range results {
		if result.e != nil {
			t.Fatal(result.e)
		}
		if winner == nil {
			winner = result.r.Ciphertext
		}
		if !bytes.Equal(winner, result.r.Ciphertext) {
			t.Fatal("concurrent retry returned different ciphertext")
		}
	}
	x.Scope.ExecutionID = uuid.New()
	x.Scope.GrantGeneration = uuid.New()
	x.Scope.SessionID = uuid.New()
	start := make(chan struct{})
	replies := make(chan error, 2)
	for range 2 {
		candidate := x
		candidate.Scope.CheckpointID = uuid.New()
		go func() {
			<-start
			_, e := c.PersistWorkspaceCheckpointCandidate(ctx, writer, source, stopped, candidate, now, now.Add(time.Hour), DefaultLimits(), canaries)
			replies <- e
		}()
	}
	close(start)
	a, b := <-replies, <-replies
	if !((a == nil && errors.Is(b, ErrArtifactConflict)) || (b == nil && errors.Is(a, ErrArtifactConflict))) {
		t.Fatal("competing IDs did not admit exactly one", a, b)
	}
	var count int64
	if e = db.Model(&model.InteractiveWorkspaceCheckpoint{}).Count(&count).Error; e != nil || count != 2 {
		t.Fatal("candidate count mismatch")
	}
}

func TestProvenWorkspaceCheckpointAtomic(t *testing.T) {
	admin := resultTestDB(t)
	db := admin
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db = workspaceCheckpointFixtureWriter(t, admin)
	}
	ctx := t.Context()
	source, stopped, x, root, canaries := workspaceCheckpointFixture(t)
	cipher, e := NewWorkspaceCheckpointCipher(root)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	rollback := errors.New("synthetic rollback")
	if e = db.Transaction(func(tx *gorm.DB) error {
		if _, e := cipher.PersistProvenWorkspaceCheckpoint(ctx, tx, source, stopped, x, now, now.Add(time.Hour), DefaultLimits(), canaries); e != nil {
			return e
		}
		return rollback
	}); !errors.Is(e, rollback) {
		t.Fatal("candidate/proof rollback failed", e)
	}
	for _, table := range []any{&model.InteractiveWorkspaceCheckpoint{}, &model.InteractiveWorkspaceCheckpointProof{}} {
		var n int64
		if e = admin.Model(table).Count(&n).Error; e != nil || n != 0 {
			t.Fatal("rollback left suspended evidence", e)
		}
	}
	first, e := cipher.PersistProvenWorkspaceCheckpoint(ctx, db, source, stopped, x, now, now.Add(time.Hour), DefaultLimits(), canaries)
	if e != nil || first.ReceiptTag == "" || first.CollectorDigest != x.CollectorDigest {
		t.Fatal("immutable receipt missing", e)
	}
	raw, e := cipher.OpenProvenWorkspaceCheckpoint(ctx, db, source, x, now, DefaultLimits(), canaries)
	if e != nil || len(raw) == 0 {
		t.Fatal("full candidate not recovered through exact proof", e)
	}
	clear(raw)
	root.Active = "rotated"
	root.Keys["rotated"] = bytes.Repeat([]byte{27}, 32)
	rotated, e := NewWorkspaceCheckpointCipher(root)
	if e != nil {
		t.Fatal(e)
	}
	again, e := rotated.PersistProvenWorkspaceCheckpoint(ctx, db, source, stopped, x, now.Add(time.Minute), now.Add(2*time.Hour), DefaultLimits(), canaries)
	if e != nil || first != again {
		t.Fatal("exact receipt retry replaced or extended", e)
	}
	different := x
	different.CollectorDigest = "1" + x.CollectorDigest[1:]
	if _, e = rotated.OpenProvenWorkspaceCheckpoint(ctx, db, source, different, now, DefaultLimits(), canaries); e == nil {
		t.Fatal("wrong collector proof opened")
	}
	if db.Dialector.Name() == "postgres" {
		for _, sql := range []string{"UPDATE interactive_workspace_checkpoint_proofs SET receipt_tag='' WHERE FALSE", "DELETE FROM interactive_workspace_checkpoint_proofs WHERE FALSE"} {
			if db.Exec(sql).Error == nil {
				t.Fatal("control can rewrite immutable collection proof")
			}
		}
	}
	if e = admin.Model(&first).Update("receipt_tag", strings.Repeat("a", 64)).Error; e != nil {
		t.Fatal(e)
	}
	if _, e = rotated.OpenProvenWorkspaceCheckpoint(ctx, db, source, x, now, DefaultLimits(), canaries); e == nil {
		t.Fatal("tampered proof opened")
	}
	if _, e = rotated.PersistProvenWorkspaceCheckpoint(ctx, db, source, stopped, x, now, now.Add(time.Hour), DefaultLimits(), canaries); !errors.Is(e, ErrArtifactConflict) {
		t.Fatal("tampered proof replaced", e)
	}
}

func TestRecoverWorkspaceManifestFromDurableProof(t *testing.T) {
	admin := resultTestDB(t)
	db := admin
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db = workspaceCheckpointFixtureWriter(t, admin)
	}
	ctx := t.Context()
	source, stopped, x, root, canaries := workspaceCheckpointFixture(t)
	cipher, e := NewWorkspaceCheckpointCipher(root)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	_, e = cipher.PersistProvenWorkspaceCheckpoint(ctx, db, source, stopped, x, now, now.Add(time.Hour), DefaultLimits(), canaries)
	if e != nil {
		t.Fatal(e)
	}
	var row model.InteractiveWorkspaceCheckpoint
	if e = admin.Take(&row, "execution_id = ?", x.Scope.ExecutionID).Error; e != nil {
		t.Fatal(e)
	}
	if row.ManifestBytes != int64(len(row.ManifestCiphertext)) || row.ManifestBytes == 0 || bytes.Contains(row.ManifestCiphertext, []byte(x.Result.GitTree)) || bytes.Contains(row.ManifestCiphertext, []byte(x.Result.WireSHA256)) {
		t.Fatal("manifest metadata missing or plaintext")
	}
	partial := x
	partial.Result = TransferProof{}
	recovered, e := cipher.RecoverProvenWorkspaceExpectation(ctx, db, source, partial, now, DefaultLimits(), canaries)
	if e != nil || recovered != x {
		t.Fatal("failed to reconstruct result proof from encrypted candidate", e)
	}
	bad := partial
	bad.CollectorDigest = "1" + partial.CollectorDigest[1:]
	if _, e = cipher.RecoverProvenWorkspaceExpectation(ctx, db, source, bad, now, DefaultLimits(), canaries); e == nil {
		t.Fatal("wrong collector lineage recovered")
	}
	bad = partial
	bad.Scope.OwnerID = uuid.New()
	if _, e = cipher.RecoverProvenWorkspaceExpectation(ctx, db, source, bad, now, DefaultLimits(), canaries); e == nil {
		t.Fatal("wrong owner recovered")
	}
	if _, e = cipher.RecoverProvenWorkspaceExpectation(ctx, db, source, x, now, DefaultLimits(), canaries); e == nil {
		t.Fatal("untrusted supplied result proof accepted in recovery")
	}
	if _, e = cipher.RecoverProvenWorkspaceExpectation(ctx, db, source, partial, now.Add(time.Hour), DefaultLimits(), canaries); e == nil {
		t.Fatal("expired manifest recovered")
	}
	original := bytes.Clone(row.ManifestCiphertext)
	corrupt := bytes.Clone(original)
	corrupt[len(corrupt)-1] ^= 1
	if e = admin.Model(&model.InteractiveWorkspaceCheckpoint{}).Where("execution_id = ?", x.Scope.ExecutionID).Update("manifest_ciphertext", corrupt).Error; e != nil {
		t.Fatal(e)
	}
	if _, e = cipher.RecoverProvenWorkspaceExpectation(ctx, db, source, partial, now, DefaultLimits(), canaries); e == nil {
		t.Fatal("corrupt manifest accepted")
	}
	if _, e = cipher.OpenProvenWorkspaceCheckpoint(ctx, db, source, x, now, DefaultLimits(), canaries); e == nil {
		t.Fatal("corrupt manifest bypassed using known proof")
	}
	if e = admin.Model(&model.InteractiveWorkspaceCheckpoint{}).Where("execution_id = ?", x.Scope.ExecutionID).Updates(map[string]any{"manifest_ciphertext": nil, "manifest_bytes": 0}).Error; e != nil {
		t.Fatal(e)
	}
	if _, e = cipher.RecoverProvenWorkspaceExpectation(ctx, db, source, partial, now, DefaultLimits(), canaries); e == nil {
		t.Fatal("legacy missing manifest fabricated")
	}
}
