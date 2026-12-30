package artifact

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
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
	if e = db.Model(&model.InteractiveWorkspaceCheckpoint{}).Count(&count).Error; e != nil || count != 1 {
		t.Fatal("candidate count changed")
	}
}

func TestWorkspaceCheckpointCandidateConcurrentPostgreSQL(t *testing.T) {
	if os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	db := resultTestDB(t)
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
			r, e := c.PersistWorkspaceCheckpointCandidate(ctx, db, source, stopped, x, now, now.Add(time.Hour), DefaultLimits(), canaries)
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
			_, e := c.PersistWorkspaceCheckpointCandidate(ctx, db, source, stopped, candidate, now, now.Add(time.Hour), DefaultLimits(), canaries)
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
