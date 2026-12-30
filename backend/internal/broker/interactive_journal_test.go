package broker

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func interactiveFixture(t *testing.T, f *brokerFixture, owner model.Scope, sessionID uuid.UUID, fence int64) interactive.Scope {
	t.Helper()
	now := time.Now().UTC()
	executionID := uuid.New()
	if sessionID == uuid.Nil {
		sessionID = uuid.New()
		s := model.Session{ID: sessionID, OwnerID: &owner.Owner, TeamID: &owner.Team, ProfileID: f.profile.ID, RunnerMode: "shared", ExecutionAdapter: model.WorkspaceAdapter, ExecutionBinding: f.bind, Status: model.Running}
		combinedMust(t, f.db.Session(&gorm.Session{SkipHooks: true}).Create(&s).Error)
	} else {
		combinedMust(t, f.db.Model(&model.Session{}).Where("id = ?", sessionID).Update("status", model.Running).Error)
	}
	x := model.Execution{ID: executionID, SessionID: sessionID, OwnerID: &owner.Owner, TeamID: &owner.Team, Status: model.Running, StartedAt: &now}
	l := model.WorkerLease{ExecutionID: executionID, SessionID: sessionID, OwnerID: &owner.Owner, TeamID: &owner.Team, HolderID: uuid.New(), Fence: fence, Adapter: model.WorkspaceAdapter, Binding: f.bind, Phase: "executing", ExpiresAt: now.Add(time.Hour), Deadline: now.Add(time.Hour)}
	combinedMust(t, f.db.Create(&x).Error)
	combinedMust(t, f.db.Create(&l).Error)
	return interactive.Scope{SessionID: sessionID, ExecutionID: executionID, OwnerID: owner.Owner, TeamID: owner.Team, Fence: fence}
}

func interactiveKeys(t *testing.T) (*interactive.Keyring, artifact.ResultKeyring) {
	t.Helper()
	root := artifact.ResultKeyring{Active: "original", Keys: map[string][]byte{"original": bytes.Repeat([]byte{27}, 32)}}
	keys, e := interactive.NewKeyring(root)
	combinedMust(t, e)
	return keys, root
}
func interactiveJournal(t *testing.T, db *gorm.DB, keys *interactive.Keyring) *interactive.Journal {
	t.Helper()
	j, e := interactive.NewJournal(db, keys)
	combinedMust(t, e)
	return j
}
func fixtureLive(scope interactive.Scope) interactive.LiveGuard {
	// Test the persistence layer only. This trusted synthetic fixture guard
	// is not a real workload certificate, ingress or provider authority.
	return func(*gorm.DB) (interactive.Scope, error) { return scope, nil }
}
func fixtureOwner(*gorm.DB, model.Scope, uuid.UUID) error { return nil }

func TestBrokerInteractiveJournal(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	keys, root := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	metadata := f.request(t, f.alice, "GET", "/odata/$metadata", "", 200)
	if bytes.Contains(metadata, []byte("InteractiveEvent")) || bytes.Contains(metadata, []byte("InteractiveCursor")) || bytes.Contains(metadata, []byte("LegacyInteractiveCursor")) {
		t.Fatal("private journal exposed in OData metadata")
	}
	ctx := t.Context()
	secret := "synthetic-private-interactive-capability"
	parts := []string{"answer ", secret[:10], secret[10:]}
	canaries := [][]byte{[]byte(secret)}
	source := "runtime-event:synthetic-opaque"
	// A rejected append cannot leave an allocated cursor or consume seq 1.
	if _, e := j.AppendCompleted(ctx, fixtureLive(scope), source, parts, nil); !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatalf("missing canary: %v", e)
	}
	var count int64
	combinedMust(t, f.db.Model(&model.InteractiveCursor{}).Where("session_id = ?", scope.SessionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("failed append left cursor")
	}
	if _, e := j.AppendCompleted(ctx, nil, source, parts, canaries); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("unguarded append accepted")
	}
	// Independent PostgreSQL connections and repeated identical delivery
	// compete for one sequence, not one row per retry.
	type outcome struct {
		r interactive.AppendResult
		e error
	}
	results := make(chan outcome, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := j.AppendCompleted(ctx, fixtureLive(scope), source, parts, canaries)
			results <- outcome{r, e}
		}()
	}
	wg.Wait()
	close(results)
	fresh := 0
	for x := range results {
		if x.e != nil || x.r.Sequence != 1 {
			t.Fatalf("concurrent append: %+v", x)
		}
		if !x.r.Duplicate {
			fresh++
		}
	}
	if fresh != 1 {
		t.Fatalf("fresh append count %d", fresh)
	}
	if _, e := j.AppendCompleted(ctx, fixtureLive(scope), source, []string{"conflicting"}, canaries); !errors.Is(e, interactive.ErrConflict) {
		t.Fatalf("conflicting duplicate: %v", e)
	}
	var row model.InteractiveEvent
	combinedMust(t, f.db.Take(&row, "session_id = ? AND sequence = 1", scope.SessionID).Error)
	if bytes.Contains(row.Ciphertext, []byte(secret)) || strings.Contains(row.SourceTag, source) || row.CipherBytes != int64(len(row.Ciphertext)) {
		t.Fatal("invalid encrypted storage")
	}
	page, e := j.Replay(ctx, scope, 0, fixtureOwner)
	if e != nil || page.Gap || len(page.Items) != 1 || page.Items[0].Sequence != 1 || page.Items[0].Event.Text != "answer [REDACTED]" {
		t.Fatalf("replay: %+v %v", page, e)
	}
	foreignOwner := scope
	foreignOwner.OwnerID, foreignOwner.TeamID = f.bob.Owner, f.bob.Team
	if _, e = j.Replay(ctx, foreignOwner, 0, fixtureOwner); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign owner accepted")
	}
	if _, e = j.Replay(ctx, scope, 0, func(*gorm.DB, model.Scope, uuid.UUID) error { return errors.New("entitlement revoked") }); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("current provider guard bypassed")
	}
	// Same account in another team cannot use the session's ID.
	combinedMust(t, f.db.Create(&model.Membership{UserID: f.alice.Owner, TeamID: f.bob.Team, ManualRole: model.TeamMember}).Error)
	foreignTeam := scope
	foreignTeam.TeamID = f.bob.Team
	if _, e = j.Replay(ctx, foreignTeam, 0, fixtureOwner); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign team accepted")
	}
	for _, wrong := range []interactive.Scope{
		{SessionID: scope.SessionID, ExecutionID: uuid.New(), OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: scope.Fence},
		{SessionID: scope.SessionID, ExecutionID: scope.ExecutionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: scope.Fence + 1},
	} {
		if p, e := j.Replay(ctx, wrong, 1, fixtureOwner); !errors.Is(e, interactive.ErrDenied) || len(p.Items) != 0 || p.LastSequence != 0 {
			t.Fatal("wrong execution/fence replay metadata escaped", e)
		}
	}
	// Rotate with old source tags retained. Retrying under the original
	// encryption key never creates a new sequence.
	root.Active = "next"
	root.Keys["next"] = bytes.Repeat([]byte{77}, 32)
	rotated, e := interactive.NewKeyring(root)
	combinedMust(t, e)
	j = interactiveJournal(t, db, rotated)
	r, e := j.AppendCompleted(ctx, fixtureLive(scope), source, parts, canaries)
	if e != nil || !r.Duplicate || r.Sequence != 1 {
		t.Fatalf("rotation lost dedupe: %+v %v", r, e)
	}
	for n := 2; n <= 36; n++ {
		r, e = j.AppendCompleted(ctx, fixtureLive(scope), fmt.Sprintf("runtime-event:%d", n), []string{fmt.Sprintf("answer %d", n)}, canaries)
		if e != nil || r.Duplicate || r.Sequence != int64(n) {
			t.Fatalf("append %d: %+v %v", n, r, e)
		}
	}
	page, e = j.Replay(ctx, scope, 0, fixtureOwner)
	if e != nil || page.LastSequence != 36 || len(page.Items) != 32 || page.Items[31].Sequence != 32 || page.Gap {
		t.Fatalf("first page: %+v %v", page, e)
	}
	page, e = j.Replay(ctx, scope, 32, fixtureOwner)
	if e != nil || len(page.Items) != 4 || page.Items[0].Sequence != 33 || page.Items[3].Sequence != 36 {
		t.Fatalf("second page: %+v %v", page, e)
	}
	if _, e = j.Replay(ctx, scope, 37, fixtureOwner); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("future cursor accepted")
	}
	delete(root.Keys, "original")
	retired, e := interactive.NewKeyring(root)
	combinedMust(t, e)
	if _, e = interactiveJournal(t, db, retired).AppendCompleted(ctx, fixtureLive(scope), "new-source", parts, canaries); !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("unavailable retained key admitted new source")
	}
	if _, e = interactiveJournal(t, db, retired).Replay(ctx, scope, 0, fixtureOwner); !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("unavailable key admitted replay")
	}
	// Fences and lease expiry cannot be bypassed using a previously
	// authenticated scope or idempotent retry.
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).Update("fence", 2).Error)
	if _, e = j.AppendCompleted(ctx, fixtureLive(scope), source, parts, canaries); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("stale fence accepted")
	}
	scope.Fence = 2
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).Update("expires_at", time.Now().Add(-time.Minute)).Error)
	if _, e = j.AppendCompleted(ctx, fixtureLive(scope), "new-source", parts, canaries); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("expired lease accepted")
	}
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).Update("expires_at", time.Now().Add(time.Hour)).Error)
	combinedMust(t, f.db.Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		return tx.Where("user_id = ? AND team_id = ?", f.alice.Owner, f.alice.Team).Delete(&model.Membership{}).Error
	}))
	if _, e = j.Replay(ctx, scope, 32, fixtureOwner); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("revoked replay accepted")
	}
	if _, e = j.AppendCompleted(ctx, fixtureLive(scope), "new-source", parts, canaries); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("revoked append accepted")
	}
	combinedMust(t, f.db.Model(&model.InteractiveEvent{}).Where("session_id = ?", scope.SessionID).Count(&count).Error)
	if count != 36 {
		t.Fatalf("failed operations mutated journal: %d", count)
	}
}

func TestBrokerInteractiveJournalRetention(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	keys, _ := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	now := time.Now().UTC().Truncate(time.Millisecond)
	canaries := [][]byte{[]byte("synthetic-canary")}
	seed := func(seq int64, expired bool) {
		t.Helper()
		created := now.Add(-time.Hour)
		expires := now.Add(time.Hour)
		if expired {
			created = now.Add(-2 * time.Hour)
			expires = now.Add(-time.Hour)
		}
		r, e := keys.SealCompletedText(scope, seq, fmt.Sprintf("fixture-event:%d", seq), created, expires, []string{fmt.Sprintf("event %d", seq)}, canaries)
		combinedMust(t, e)
		row := model.InteractiveEvent{SessionID: scope.SessionID, Sequence: r.Sequence, ExecutionID: scope.ExecutionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: scope.Fence, KeyID: r.Source.KeyID, SourceTag: r.Source.Value, ContentTag: r.ContentTag, CreatedMillis: r.CreatedMillis, ExpiresMillis: r.ExpiresMillis, CipherBytes: int64(len(r.Ciphertext)), Ciphertext: r.Ciphertext}
		combinedMust(t, f.db.Create(&row).Error)
	}
	combinedMust(t, f.db.Create(&model.InteractiveCursor{SessionID: scope.SessionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, ExecutionID: &scope.ExecutionID, Fence: scope.Fence, LastSequence: 3}).Error)
	if e := f.db.Model(&model.InteractiveCursor{}).Where("session_id = ?", scope.SessionID).Update("replay_floor", 4).Error; e == nil {
		t.Fatal("database accepted replay floor beyond sequence")
	}
	seed(1, true)
	seed(2, true)
	seed(3, false)
	ctx := t.Context()
	p, e := j.Replay(ctx, scope, 0, fixtureOwner)
	if e != nil || !p.Gap || len(p.Items) != 0 || p.ReplayFloor != 0 {
		t.Fatalf("expired candidate disclosed: %+v %v", p, e)
	}
	if _, e = j.PruneExpired(ctx, f.alice, scope.SessionID); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("active stream pruned")
	}
	combinedMust(t, f.db.Model(&model.Session{}).Where("id = ?", scope.SessionID).Update("status", model.Succeeded).Error)
	if _, e = j.PruneExpired(ctx, f.alice, scope.SessionID); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("live lease pruned")
	}
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).Update("phase", "terminal").Error)
	combinedMust(t, f.db.Model(&model.Execution{}).Where("id = ?", scope.ExecutionID).Updates(map[string]any{"status": model.Succeeded, "finished_at": now}).Error)
	n, e := j.PruneExpired(ctx, f.alice, scope.SessionID)
	if e != nil || n != 2 {
		t.Fatalf("prune %d %v", n, e)
	}
	n, e = j.PruneExpired(ctx, f.alice, scope.SessionID)
	if e != nil || n != 0 {
		t.Fatalf("repeat prune %d %v", n, e)
	}
	p, e = j.Replay(ctx, scope, 1, fixtureOwner)
	if e != nil || !p.Gap || p.ReplayFloor != 2 || p.LastSequence != 3 || len(p.Items) != 0 {
		t.Fatalf("floor missing: %+v %v", p, e)
	}
	p, e = j.Replay(ctx, scope, 2, fixtureOwner)
	if e != nil || p.Gap || len(p.Items) != 1 || p.Items[0].Sequence != 3 || p.Items[0].Event.Text != "event 3" {
		t.Fatalf("post-prune replay: %+v %v", p, e)
	}
	if _, e = j.AppendCompleted(ctx, fixtureLive(scope), "fixture-event:1", []string{"event 1"}, canaries); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("old terminal source reappended")
	}
	// A later execution cannot reuse the old bound cursor or its floor.
	// Resume requires explicit independent execution segments.
	newScope := interactiveFixture(t, f, f.alice, scope.SessionID, 2)
	if _, e := j.AppendCompleted(ctx, fixtureLive(newScope), "fixture-event:1", []string{"new attempt"}, canaries); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("later execution reused bound cursor", e)
	}
	if p, e := j.Replay(ctx, newScope, 3, fixtureOwner); !errors.Is(e, interactive.ErrDenied) || len(p.Items) != 0 || p.LastSequence != 0 {
		t.Fatal("later execution reused retained cursor metadata", e)
	}
	// A corrupted database can still contain a foreign legacy row;
	// every replay position must fail closed instead of opening it.
	raw, e := keys.SealCompletedText(newScope, 4, "fixture-event:foreign", now, now.Add(time.Hour), []string{"foreign legacy row"}, canaries)
	combinedMust(t, e)
	row := model.InteractiveEvent{SessionID: newScope.SessionID, Sequence: raw.Sequence, ExecutionID: newScope.ExecutionID, OwnerID: newScope.OwnerID, TeamID: newScope.TeamID, Fence: newScope.Fence, KeyID: raw.Source.KeyID, SourceTag: raw.Source.Value, ContentTag: raw.ContentTag, CreatedMillis: raw.CreatedMillis, ExpiresMillis: raw.ExpiresMillis, CipherBytes: int64(len(raw.Ciphertext)), Ciphertext: raw.Ciphertext}
	combinedMust(t, f.db.Create(&row).Error)
	combinedMust(t, f.db.Model(&model.InteractiveCursor{}).Where("session_id = ?", scope.SessionID).Update("last_sequence", 4).Error)
	for _, attempt := range []interactive.Scope{scope, newScope} {
		for _, after := range []int64{0, 2, 3, 4} {
			p, e = j.Replay(ctx, attempt, after, fixtureOwner)
			if !errors.Is(e, interactive.ErrDenied) || len(p.Items) != 0 || p.LastSequence != 0 || p.ReplayFloor != 0 {
				t.Fatal("mixed execution replay or metadata escaped", e)
			}
		}
	}
}

func TestBrokerInteractiveJournalCapacityAndRollback(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	keys, _ := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	ctx := t.Context()
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	now := time.Now().UTC().Truncate(time.Millisecond)
	canaries := [][]byte{[]byte("synthetic-canary")}
	makeRow := func(scope interactive.Scope, seq int64, source string) model.InteractiveEvent {
		t.Helper()
		r, e := keys.SealCompletedText(scope, seq, source, now.Add(-time.Second), now.Add(time.Hour), []string{"bounded synthetic fixture"}, canaries)
		combinedMust(t, e)
		return model.InteractiveEvent{SessionID: scope.SessionID, Sequence: r.Sequence, ExecutionID: scope.ExecutionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: scope.Fence, KeyID: r.Source.KeyID, SourceTag: r.Source.Value, ContentTag: r.ContentTag, CreatedMillis: r.CreatedMillis, ExpiresMillis: r.ExpiresMillis, CipherBytes: int64(len(r.Ciphertext)), Ciphertext: r.Ciphertext}
	}
	// Inject a deliberately inconsistent globally unique source tag into
	// another scope, using only the disposable schema owner. The attempted
	// new row must fail and its preceding cursor insertion must roll back.
	foreign := interactiveFixture(t, f, f.bob, uuid.Nil, 1)
	conflict := makeRow(scope, 1, "conflict-source")
	conflict.SessionID = foreign.SessionID
	conflict.ExecutionID = foreign.ExecutionID
	conflict.OwnerID = foreign.OwnerID
	conflict.TeamID = foreign.TeamID
	combinedMust(t, f.db.Create(&conflict).Error)
	if _, e := j.AppendCompleted(ctx, fixtureLive(scope), "conflict-source", []string{"safe text"}, canaries); !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatalf("unique constraint failure: %v", e)
	}
	var count int64
	combinedMust(t, f.db.Model(&model.InteractiveCursor{}).Where("session_id = ?", scope.SessionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("failed row insertion left cursor")
	}
	combinedMust(t, f.db.Where("session_id = ? AND sequence = 1", foreign.SessionID).Delete(&model.InteractiveEvent{}).Error)
	// Fill the caps with authenticated encrypted fixture events (not fake
	// plaintext size claims) in four different sessions. The account-wide
	// limit remains independent of the selected team.
	fill := func(s interactive.Scope, n int) {
		t.Helper()
		combinedMust(t, f.db.Create(&model.InteractiveCursor{SessionID: s.SessionID, OwnerID: s.OwnerID, TeamID: s.TeamID, ExecutionID: &s.ExecutionID, Fence: s.Fence, LastSequence: int64(n)}).Error)
		rows := make([]model.InteractiveEvent, 0, n)
		for i := 1; i <= n; i++ {
			rows = append(rows, makeRow(s, int64(i), fmt.Sprintf("fixture:%d", i)))
		}
		combinedMust(t, f.db.CreateInBatches(&rows, 64).Error)
	}
	fill(scope, 512)
	if _, e := j.AppendCompleted(ctx, fixtureLive(scope), "over-session-cap", []string{"safe text"}, canaries); !errors.Is(e, interactive.ErrCapacity) {
		t.Fatalf("session count cap: %v", e)
	}
	// Identical retries remain idempotent even when the bucket is full.
	// Use a real fixture's first source and exact completed content.
	result, e := j.AppendCompleted(ctx, fixtureLive(scope), "fixture:1", []string{"bounded synthetic fixture"}, canaries)
	if e != nil || !result.Duplicate || result.Sequence != 1 {
		t.Fatalf("duplicate at capacity: %+v %v", result, e)
	}
	combinedMust(t, f.db.Create(&model.Membership{UserID: f.alice.Owner, TeamID: f.bob.Team, ManualRole: model.TeamMember}).Error)
	otherTeam := model.Scope{Owner: f.alice.Owner, Team: f.bob.Team}
	for range 3 {
		fill(interactiveFixture(t, f, otherTeam, uuid.Nil, 1), 512)
	}
	last := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	if _, e := j.AppendCompleted(ctx, fixtureLive(last), "over-owner-cap", []string{"safe text"}, canaries); !errors.Is(e, interactive.ErrCapacity) {
		t.Fatalf("cross-team owner cap: %v", e)
	}
	combinedMust(t, f.db.Model(&model.InteractiveCursor{}).Where("session_id = ?", last.SessionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("capacity rejection left cursor")
	}
	if r, e := j.AppendCompleted(ctx, fixtureLive(foreign), "bob-independent", []string{"bob text"}, canaries); e != nil || r.Sequence != 1 {
		t.Fatalf("another owner lost capacity: %+v %v", r, e)
	}
}

func TestBrokerInteractiveJournalByteCap(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	keys, _ := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	ctx := t.Context()
	// JSON escaping increases the actual encrypted envelope well beyond the
	// plaintext characters. Enforce bytes, not just row count or plaintext.
	text := strings.Repeat("<", interactive.TextLimit)
	canaries := [][]byte{[]byte("synthetic-canary")}
	var last int64
	for i := 1; i <= 64; i++ {
		r, e := j.AppendCompleted(ctx, fixtureLive(scope), fmt.Sprintf("byte-fixture:%d", i), []string{text}, canaries)
		if errors.Is(e, interactive.ErrCapacity) {
			break
		}
		if e != nil || r.Sequence != int64(i) {
			t.Fatalf("byte fixture %d: %+v %v", i, r, e)
		}
		last = r.Sequence
	}
	if last < 40 || last >= 64 {
		t.Fatalf("unexpected independent byte cap after %d events", last)
	}
	var used struct{ Count, Bytes int64 }
	combinedMust(t, f.db.Model(&model.InteractiveEvent{}).Where("session_id = ?", scope.SessionID).Select("COUNT(*) AS count, SUM(cipher_bytes) AS bytes").Scan(&used).Error)
	if used.Count != last || used.Bytes > 16<<20 || used.Bytes < 15<<20 {
		t.Fatalf("byte accounting: %+v", used)
	}
	var cursor model.InteractiveCursor
	combinedMust(t, f.db.Take(&cursor, "session_id = ?", scope.SessionID).Error)
	if cursor.LastSequence != last {
		t.Fatal("byte cap consumed sequence")
	}
}

func TestBrokerInteractiveJournalBoundEmptyCursorDeniesLaterScope(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	keys, _ := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	row := model.InteractiveCursor{SessionID: scope.SessionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, ExecutionID: &scope.ExecutionID, Fence: scope.Fence, LastSequence: 7, ReplayFloor: 7, LastCommandSequence: 3}
	combinedMust(t, f.db.Create(&row).Error)
	if p, e := j.Replay(t.Context(), scope, 0, fixtureOwner); e != nil || !p.Gap || p.ReplayFloor != 7 || p.LastSequence != 7 || len(p.Items) != 0 {
		t.Fatal("original pruned cursor lost", e)
	}
	other := scope
	other.ExecutionID = uuid.New()
	if p, e := j.Replay(t.Context(), other, 7, fixtureOwner); !errors.Is(e, interactive.ErrDenied) || len(p.Items) != 0 || p.LastSequence != 0 {
		t.Fatal("later scope read pruned metadata", e)
	}
	// The operator migration may quarantine an unprovable historical
	// cursor. Live control may never turn that absence into authorization.
	combinedMust(t, f.db.Delete(&row).Error)
	combinedMust(t, f.db.Create(&model.LegacyInteractiveCursor{SessionID: row.SessionID, OwnerID: row.OwnerID, TeamID: row.TeamID, LastSequence: row.LastSequence, ReplayFloor: row.ReplayFloor, LastCommandSequence: row.LastCommandSequence}).Error)
	if p, e := j.Replay(t.Context(), scope, 0, fixtureOwner); !errors.Is(e, interactive.ErrDenied) || p.LastSequence != 0 {
		t.Fatal("unbound cursor replay", e)
	}
	if _, e := j.AppendCompleted(t.Context(), fixtureLive(scope), "fixture:unbound", []string{"synthetic"}, [][]byte{[]byte("synthetic-canary")}); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("unbound cursor rebound", e)
	}
}

func TestBrokerInteractiveJournalUnqualifiedSegmentDenied(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	keys, _ := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	canaries := [][]byte{[]byte("fixture-sensitive-canary")}
	if r, e := j.AppendCompleted(t.Context(), fixtureLive(scope), "fixture:root", []string{"root event"}, canaries); e != nil || r.Sequence != 1 {
		t.Fatal("root segment append", e)
	}
	root := scope.ExecutionID
	var c model.InteractiveCursor
	combinedMust(t, f.db.Take(&c, "execution_id = ?", root).Error)
	if c.Ordinal != 1 || c.LastSequence != 1 || c.OriginSequence != 0 || c.PredecessorExecutionID != nil {
		t.Fatal("root cursor not independently bound")
	}
	// The schema can describe a future exact successor but the runtime has
	// no authority to open one merely because a row has been inserted.
	other, checkpoint := uuid.New(), uuid.New()
	successor := model.InteractiveCursor{SessionID: scope.SessionID, ExecutionID: &other, OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: 2, Ordinal: 2, PredecessorExecutionID: &root, CheckpointID: &checkpoint, OriginSequence: 1, LastSequence: 1, ReplayFloor: 1}
	combinedMust(t, f.db.Create(&successor).Error)
	third := uuid.New()
	branch := successor
	branch.ExecutionID, branch.Ordinal = &third, 3
	if e := f.db.Create(&branch).Error; e == nil {
		t.Fatal("database accepted a second successor for one predecessor")
	}
	if p, e := j.Replay(t.Context(), scope, 0, fixtureOwner); !errors.Is(e, interactive.ErrDenied) || p.LastSequence != 0 || len(p.Items) != 0 {
		t.Fatal("unqualified successor allowed replay metadata", e)
	}
	if _, e := j.AppendCompleted(t.Context(), fixtureLive(scope), "fixture:no", []string{"denied"}, canaries); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("unqualified successor allowed new history", e)
	}
	combinedMust(t, f.db.Delete(&successor).Error)
	if p, e := j.Replay(t.Context(), scope, 0, fixtureOwner); e != nil || p.LastSequence != 1 || len(p.Items) != 1 || p.Items[0].Event.Text != "root event" {
		t.Fatal("root history changed", e)
	}
}
