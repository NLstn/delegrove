package interactive

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func checkpointStoreFixture(t *testing.T, pg bool) *gorm.DB {
	t.Helper()
	cfg := &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}
	var db *gorm.DB
	var e error
	if pg {
		dsn := os.Getenv("DELEGROVE_TEST_POSTGRES")
		if dsn == "" {
			t.Skip("requires disposable PostgreSQL")
		}
		base, err := gorm.Open(postgres.Open(dsn), cfg)
		if err != nil {
			t.Fatal("fixture PostgreSQL unavailable")
		}
		pool, _ := base.DB()
		t.Cleanup(func() { pool.Close() })
		schema := "checkpoint_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		if base.Exec("CREATE SCHEMA "+schema).Error != nil {
			t.Fatal("fixture schema create")
		}
		t.Cleanup(func() {
			if base.Exec("DROP SCHEMA "+schema+" CASCADE").Error != nil {
				t.Error("fixture cleanup")
			}
		})
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal("invalid fixture DSN")
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		db, e = gorm.Open(postgres.Open(u.String()), cfg)
	} else {
		db, e = gorm.Open(sqlite.Open(t.TempDir()+"/checkpoint.db"), cfg)
	}
	if e != nil {
		t.Fatal("fixture DB unavailable")
	}
	pool, _ := db.DB()
	t.Cleanup(func() { pool.Close() })
	if pg {
		if e = model.MigrateManaged(db); e != nil {
			t.Fatal("managed fixture migration", e)
		}
	} else if e = model.Migrate(db); e != nil {
		t.Fatal("local fixture migration", e)
	}
	return db
}

func TestNativeCheckpointCandidateStore(t *testing.T) {
	for _, pg := range []bool{false, true} {
		name := "sqlite"
		if pg {
			name = "postgres"
		}
		t.Run(name, func(t *testing.T) {
			db := checkpointStoreFixture(t, pg)
			k, root, _, now := fixture(t)
			x, v, canaries := checkpointFixture()
			raw := cpJSON(t, v)
			// Rollback is controlled by the enclosing lifecycle transaction.
			rollback := errors.New("synthetic rollback")
			if e := db.Transaction(func(tx *gorm.DB) error {
				if _, e := k.PersistNativeCheckpointCandidate(tx, raw, x, now, now.Add(time.Hour), canaries); e != nil {
					return e
				}
				return rollback
			}); !errors.Is(e, rollback) {
				t.Fatal("candidate transactional write failed", e)
			}
			var n int64
			if e := db.Model(&model.InteractiveNativeCheckpoint{}).Count(&n).Error; e != nil || n != 0 {
				t.Fatal("candidate survived transaction rollback", e)
			}
			first, e := k.PersistNativeCheckpointCandidate(db, raw, x, now, now.Add(time.Hour), canaries)
			if e != nil {
				t.Fatal(e)
			}
			var row model.InteractiveNativeCheckpoint
			if e = db.Take(&row).Error; e != nil {
				t.Fatal("stored row missing")
			}
			if row.CipherBytes != int64(len(first.Ciphertext)) || !bytes.Equal(row.Ciphertext, first.Ciphertext) {
				t.Fatal("stored envelope changed")
			}
			if bytes.Contains(row.Ciphertext, []byte(x.Prompts[0].Text)) || bytes.Contains(row.Ciphertext, []byte(x.RuntimeID)) {
				t.Fatal("raw native state retained")
			}
			if b, e := json.Marshal(row); e != nil || string(b) != "{}" {
				t.Fatal("private row serializes outside encryption")
			}
			if strings.Contains(fmt.Sprintf("%+v %#v", row, row), first.ContentTag) {
				t.Fatal("private row formatting leaks metadata")
			}
			opened, e := k.OpenStoredNativeCheckpointCandidate(db, x, now, canaries)
			if e != nil {
				t.Fatal(e)
			}
			defer clear(opened)
			want, e := QualifyNativeCheckpoint(raw, x, canaries)
			if e != nil || !bytes.Equal(opened, want) {
				t.Fatal("stored authenticated payload differs", e)
			}
			defer clear(want)
			root.Active = "rotated"
			root.Keys["rotated"] = bytes.Repeat([]byte{22}, 32)
			rotated, e := NewKeyring(root)
			if e != nil {
				t.Fatal(e)
			}
			retry, e := rotated.PersistNativeCheckpointCandidate(db, raw, x, now.Add(time.Minute), now.Add(2*time.Hour), canaries)
			if e != nil || retry.KeyID != first.KeyID || retry.ExpiresMillis != first.ExpiresMillis || retry.CreatedMillis != first.CreatedMillis || !bytes.Equal(retry.Ciphertext, first.Ciphertext) {
				t.Fatal("retry replaced immutable candidate or extended expiry", e)
			}
			// Fresh native history uses the new active root; removing the
			// historical root must deny only the old checkpoint. This is a
			// disposable rehearsal, not authorization to destroy old keys.
			nextX, nextV, nextCanaries := checkpointFixture()
			nextRaw := cpJSON(t, nextV)
			next, e := rotated.PersistNativeCheckpointCandidate(db, nextRaw, nextX, now, now.Add(time.Hour), nextCanaries)
			if e != nil || next.KeyID != "rotated" {
				t.Fatal("new checkpoint did not use active key", e)
			}
			oldKey := root.Keys[first.KeyID]
			delete(root.Keys, first.KeyID)
			retired, e := NewKeyring(root)
			root.Keys[first.KeyID] = oldKey
			if e != nil {
				t.Fatal(e)
			}
			if got, e := retired.OpenStoredNativeCheckpointCandidate(db, x, now, canaries); e == nil || len(got) != 0 {
				clear(got)
				t.Fatal("historical native checkpoint opened without key")
			}
			got, e := retired.OpenStoredNativeCheckpointCandidate(db, nextX, now, nextCanaries)
			if e != nil || len(got) == 0 {
				t.Fatal("new native checkpoint lost on removal of old key", e)
			}
			clear(got)
			if got, e := rotated.OpenStoredNativeCheckpointCandidate(db, x, now, canaries); e != nil || !bytes.Equal(got, opened) {
				clear(got)
				t.Fatal("historical native checkpoint not recoverable with retained key", e)
			} else {
				clear(got)
			}
			other := x
			other.CheckpointID = uuid.New()
			if _, e = rotated.PersistNativeCheckpointCandidate(db, raw, other, now, now.Add(time.Hour), canaries); !errors.Is(e, ErrUnavailable) {
				t.Fatal("different checkpoint replaced candidate")
			}
			for _, mutate := range []func(*NativeCheckpointExpectation){
				func(q *NativeCheckpointExpectation) { q.Scope.Scope.OwnerID = uuid.New() },
				func(q *NativeCheckpointExpectation) { q.Scope.Scope.TeamID = uuid.New() },
				func(q *NativeCheckpointExpectation) { q.Scope.Scope.SessionID = uuid.New() },
				func(q *NativeCheckpointExpectation) { q.Scope.Scope.ExecutionID = uuid.New() },
				func(q *NativeCheckpointExpectation) { q.Scope.Scope.Fence++ },
				func(q *NativeCheckpointExpectation) { q.Scope.Generation = uuid.New() },
				func(q *NativeCheckpointExpectation) { q.CheckpointID = uuid.New() },
				func(q *NativeCheckpointExpectation) { q.Anchor = "msg_other" },
			} {
				q := x
				mutate(&q)
				if got, e := rotated.OpenStoredNativeCheckpointCandidate(db, q, now, canaries); !errors.Is(e, ErrUnavailable) || len(got) != 0 {
					t.Fatal("wrong expectation opened checkpoint")
				}
			}
			if _, e = rotated.OpenStoredNativeCheckpointCandidate(db, x, now.Add(time.Hour), canaries); !errors.Is(e, ErrUnavailable) {
				t.Fatal("expired checkpoint opened")
			}
			if _, e = rotated.PersistNativeCheckpointCandidate(db, raw, x, now.Add(time.Hour), now.Add(2*time.Hour), canaries); !errors.Is(e, ErrUnavailable) {
				t.Fatal("expired checkpoint renewed")
			}
			cpMap(cpMsg(v, 2)["content"].([]any)[0])["text"] = "changed response"
			if _, e = rotated.PersistNativeCheckpointCandidate(db, cpJSON(t, v), x, now, now.Add(time.Hour), canaries); !errors.Is(e, ErrUnavailable) {
				t.Fatal("changed content accepted")
			}
			// The SQL constraints reject an impossible size and excessive TTL.
			if e = db.Model(&row).Update("cipher_bytes", 1).Error; e == nil {
				t.Fatal("SQL accepted incorrect ciphertext size")
			}
			if e = db.Model(&row).Update("expires_millis", row.CreatedMillis+maxRetention+1).Error; e == nil {
				t.Fatal("SQL accepted excessive retention")
			}
			// A privileged administrator can alter ciphertext, but no
			// authenticated plaintext is returned after a same-size change.
			bad := bytes.Clone(row.Ciphertext)
			bad[len(bad)-1] ^= 1
			if e = db.Model(&row).Update("ciphertext", bad).Error; e != nil {
				t.Fatal("fixture tamper failed", e)
			}
			if _, e = rotated.OpenStoredNativeCheckpointCandidate(db, x, now, canaries); !errors.Is(e, ErrUnavailable) {
				t.Fatal("tampered stored checkpoint opened")
			}
			if _, e = rotated.PersistNativeCheckpointCandidate(db, raw, x, now, now.Add(time.Hour), canaries); !errors.Is(e, ErrUnavailable) {
				t.Fatal("tampered stored checkpoint replaced")
			}
			if e = db.Model(&model.InteractiveNativeCheckpoint{}).Count(&n).Error; e != nil || n != 2 {
				t.Fatal("unexpected candidate count", e)
			}
		})
	}
}

func TestNativeCheckpointCandidateConcurrentPostgreSQL(t *testing.T) {
	db := checkpointStoreFixture(t, true)
	k, _, _, now := fixture(t)
	x, v, c := checkpointFixture()
	raw := cpJSON(t, v)
	var wg sync.WaitGroup
	type outcome struct {
		r NativeCheckpointRecord
		e error
	}
	results := make(chan outcome, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := k.PersistNativeCheckpointCandidate(db, raw, x, now, now.Add(time.Hour), c)
			results <- outcome{r, e}
		}()
	}
	wg.Wait()
	close(results)
	var winner []byte
	for o := range results {
		if o.e != nil {
			t.Fatal("concurrent idempotent retry failed", o.e)
		}
		if winner == nil {
			winner = o.r.Ciphertext
		}
		if !bytes.Equal(winner, o.r.Ciphertext) {
			t.Fatal("concurrent retries returned different ciphertext")
		}
	}
	x2, v2, c2 := checkpointFixture()
	raw2 := cpJSON(t, v2)
	barrier := make(chan struct{})
	replies := make(chan error, 2)
	for range 2 {
		candidate := x2
		candidate.CheckpointID = uuid.New()
		go func() {
			<-barrier
			_, e := k.PersistNativeCheckpointCandidate(db, raw2, candidate, now, now.Add(time.Hour), c2)
			replies <- e
		}()
	}
	close(barrier)
	a, b := <-replies, <-replies
	if !((a == nil && errors.Is(b, ErrUnavailable)) || (b == nil && errors.Is(a, ErrUnavailable))) {
		t.Fatal("competing IDs did not admit exactly one", a, b)
	}
	var count int64
	if e := db.Model(&model.InteractiveNativeCheckpoint{}).Count(&count).Error; e != nil || count != 2 {
		t.Fatal("competing candidate row count", e)
	}
}
