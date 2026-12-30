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
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func fixtureMessageOwner(scope interactive.Scope) interactive.MessageOwnerGuard {
	// Synthetic trusted fixture guard, not an actual OIDC or upstream
	// authorization boundary. Independent DB scope/lease/membership checks
	// must still pass.
	return func(*gorm.DB) (interactive.Scope, error) { return scope, nil }
}
func fixtureRuntimeID(id uuid.UUID) string {
	return "msg_dg_" + strings.ReplaceAll(id.String(), "-", "")
}

func TestBrokerInteractiveCommandAdmissionAndObservation(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	keys, _ := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	ctx := t.Context()
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	id := uuid.New()
	prompt := " exact synthetic owner prompt\n"
	type admission struct {
		s interactive.MessageStatus
		e error
	}
	ch := make(chan admission, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, e := j.AdmitMessage(ctx, fixtureMessageOwner(scope), id, prompt)
			ch <- admission{s, e}
		}()
	}
	wg.Wait()
	close(ch)
	var expiry int64
	for r := range ch {
		if r.e != nil || r.s.ID != id || r.s.Sequence != 1 || r.s.State != "queued" {
			t.Fatalf("concurrent admission: %+v", r)
		}
		if expiry != 0 && r.s.ExpiresMillis != expiry {
			t.Fatal("retry renewed deadline")
		}
		expiry = r.s.ExpiresMillis
	}
	var row model.InteractiveCommand
	combinedMust(t, f.db.Take(&row, "session_id = ? AND id = ?", scope.SessionID, id).Error)
	if bytes.Contains(row.Ciphertext, []byte(prompt)) || strings.Contains(row.PayloadTag, prompt) || row.State != "queued" {
		t.Fatal("stored raw or unexpected command state")
	}
	if _, e := j.AdmitMessage(ctx, fixtureMessageOwner(scope), id, "different"); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("conflicting retry accepted")
	}
	if _, e := j.AdmitMessage(ctx, nil, id, prompt); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("unguarded owner admitted")
	}
	foreignStatus := scope
	foreignStatus.OwnerID, foreignStatus.TeamID = f.bob.Owner, f.bob.Team
	if _, e := j.GetMessageStatus(ctx, foreignStatus, id, fixtureOwner); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign owner status")
	}
	if _, e := j.GetMessageStatus(ctx, scope, id, func(*gorm.DB, model.Scope, uuid.UUID) error { return errors.New("source denied") }); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("repository guard ignored")
	}
	if _, e := j.ObserveMessageAdmission(ctx, fixtureLive(scope), id, fixtureRuntimeID(id), prompt); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("unclaimed command acknowledged")
	}
	if ref, e := j.ClaimedMessage(ctx, fixtureLive(scope)); e != nil || ref != nil {
		t.Fatal("unclaimed command presented as claimed")
	}

	type claim struct {
		d *interactive.MessageDelivery
		e error
	}
	results := make(chan claim, 8)
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); d, e := j.ClaimMessage(ctx, fixtureLive(scope)); results <- claim{d, e} }()
	}
	wg.Wait()
	close(results)
	fresh := 0
	for r := range results {
		if r.e == nil && r.d != nil {
			fresh++
			if r.d.ID != id || r.d.RuntimeMessageID != fixtureRuntimeID(id) || r.d.Text != prompt || r.d.ExpiresMillis != expiry {
				t.Fatal("claim returned wrong command")
			}
		} else if r.d != nil || !errors.Is(r.e, interactive.ErrAmbiguous) {
			t.Fatalf("duplicate claim: %+v", r)
		}
	}
	if fresh != 1 {
		t.Fatalf("plaintext dispatched %d times", fresh)
	}
	if ref, e := j.ClaimedMessage(ctx, fixtureLive(scope)); e != nil || ref == nil || ref.ID != id || ref.RuntimeMessageID != fixtureRuntimeID(id) || ref.State != "claimed" {
		t.Fatal("claimed source identity not recoverable", e)
	}

	second := uuid.New()
	s, e := j.AdmitMessage(ctx, fixtureMessageOwner(scope), second, "second message")
	if e != nil || s.Sequence != 2 {
		t.Fatalf("second admission: %+v %v", s, e)
	}
	if d, e := j.ClaimMessage(ctx, fixtureLive(scope)); d != nil || !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("queued work advanced across ambiguous claim")
	}
	if _, e = j.ObserveMessageAdmission(ctx, fixtureLive(scope), id, fixtureRuntimeID(second), prompt); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign runtime ID accepted")
	}
	if _, e = j.ObserveMessageAdmission(ctx, fixtureLive(scope), id, fixtureRuntimeID(id), "wrong prompt"); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("conflicting observed payload accepted")
	}
	s, e = j.ObserveMessageAdmission(ctx, fixtureLive(scope), id, fixtureRuntimeID(id), prompt)
	if e != nil || s.State != "acknowledged" {
		t.Fatalf("observation: %+v %v", s, e)
	}
	retry, e := j.ObserveMessageAdmission(ctx, fixtureLive(scope), id, fixtureRuntimeID(id), prompt)
	if e != nil || retry != s {
		t.Fatalf("duplicate acknowledgement: %+v %v", retry, e)
	}
	retry, e = j.AdmitMessage(ctx, fixtureMessageOwner(scope), id, prompt)
	if e != nil || retry != s {
		t.Fatal("owner retry reset acknowledged state")
	}
	if ref, e := j.ClaimedMessage(ctx, fixtureLive(scope)); e != nil || ref != nil {
		t.Fatal("acknowledged source still ambiguous")
	}

	d, e := j.ClaimMessage(ctx, fixtureLive(scope))
	if e != nil || d == nil || d.ID != second || d.Text != "second message" {
		t.Fatalf("ordered second claim: %+v %v", d, e)
	}
	// Simulate a changed fence. Old ambiguous commands may not be
	// resurrected, and a new fence cannot observe the old source.
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).Update("fence", 2).Error)
	if _, e = j.ObserveMessageAdmission(ctx, fixtureLive(scope), second, fixtureRuntimeID(second), "second message"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("stale fence observation accepted")
	}
	newScope := scope
	newScope.Fence = 2
	if _, e = j.AdmitMessage(ctx, fixtureMessageOwner(newScope), second, "second message"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("stale idempotency key reused across fence")
	}
	if _, e = j.ObserveMessageAdmission(ctx, fixtureLive(newScope), second, fixtureRuntimeID(second), "second message"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("new fence acknowledged old source")
	}
	if ref, e := j.ClaimedMessage(ctx, fixtureLive(newScope)); ref != nil || !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("new fence received old source identity")
	}

	third := uuid.New()
	if _, e = j.AdmitMessage(ctx, fixtureMessageOwner(newScope), third, "third message"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("new fence admitted third message into old cursor", e)
	}
	if d, e = j.ClaimMessage(ctx, fixtureLive(newScope)); d != nil || !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("changed fence bypassed ambiguous old admission")
	}
	// Current membership revocation denies every entrance, including
	// metadata reads and acknowledgement retries.
	combinedMust(t, f.db.Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		return tx.Where("user_id = ? AND team_id = ?", f.alice.Owner, f.alice.Team).Delete(&model.Membership{}).Error
	}))
	if _, e = j.GetMessageStatus(ctx, scope, id, fixtureOwner); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("revoked metadata access")
	}
	if _, e = j.AdmitMessage(ctx, fixtureMessageOwner(newScope), uuid.New(), "new"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("revoked owner admission")
	}
	if _, e = j.ClaimMessage(ctx, fixtureLive(newScope)); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("revoked bridge claim")
	}
}

func TestBrokerInteractiveCommandExpiryAndRetention(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	keys, _ := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	ctx := t.Context()
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	short := func() (uuid.UUID, interactive.MessageStatus) {
		t.Helper()
		// Cap the command at a short actual DB lease deadline, then
		// extend the disposable fixture's lease deadline only. This
		// proves its immutable admission deadline remains short while
		// the same execution is still otherwise live.
		id := uuid.New()
		combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).Update("deadline", time.Now().Add(2*time.Second)).Error)
		s, e := j.AdmitMessage(ctx, fixtureMessageOwner(scope), id, "short exact prompt")
		if e != nil {
			t.Fatal(e)
		}
		combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).Update("deadline", time.Now().Add(time.Hour)).Error)
		return id, s
	}
	awaitExpiry := func(s interactive.MessageStatus) {
		t.Helper()
		if wait := time.Until(time.UnixMilli(s.ExpiresMillis).Add(50 * time.Millisecond)); wait > 0 {
			time.Sleep(wait)
		}
	}
	id, status := short()
	awaitExpiry(status)
	if d, e := j.ClaimMessage(ctx, fixtureLive(scope)); d != nil || e != nil {
		t.Fatal("expired unclaimed prompt dispatched", e)
	}
	s, e := j.AdmitMessage(ctx, fixtureMessageOwner(scope), id, "short exact prompt")
	if e != nil || s.State != "expired" || s.ExpiresMillis != status.ExpiresMillis {
		t.Fatalf("expiry retry: %+v %v", s, e)
	}
	claimedID, claimed := short()
	d, e := j.ClaimMessage(ctx, fixtureLive(scope))
	if e != nil || d == nil || d.ID != claimedID {
		t.Fatalf("short claim: %+v %v", d, e)
	}
	awaitExpiry(claimed)
	s, e = j.GetMessageStatus(ctx, scope, claimedID, fixtureOwner)
	if e != nil || s.State != "indeterminate" {
		t.Fatalf("lost response not visible: %+v %v", s, e)
	}
	if ref, e := j.ClaimedMessage(ctx, fixtureLive(scope)); e != nil || ref == nil || ref.ID != claimedID || ref.State != "indeterminate" {
		t.Fatal("indeterminate source identity unavailable")
	}

	newID := uuid.New()
	if _, e = j.AdmitMessage(ctx, fixtureMessageOwner(scope), newID, "later prompt"); e != nil {
		t.Fatal(e)
	}
	if out, e := j.ClaimMessage(ctx, fixtureLive(scope)); out != nil || !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("expired ambiguous claim skipped")
	}
	s, e = j.ObserveMessageAdmission(ctx, fixtureLive(scope), claimedID, fixtureRuntimeID(claimedID), "short exact prompt")
	if e != nil || s.State != "acknowledged" {
		t.Fatalf("positive late observation: %+v %v", s, e)
	}
	if d, e = j.ClaimMessage(ctx, fixtureLive(scope)); e != nil || d == nil || d.ID != newID {
		t.Fatal("later message did not follow reconciled command", e)
	}
	if _, e = j.PruneCommands(ctx, f.alice, scope.SessionID); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("active commands pruned")
	}
	// Seed old opaque encrypted-shaped data solely for testing the
	// metadata retention gate. The maintenance path must never decrypt
	// expired payloads or modify the durable sequence.
	old := time.Now().Add(-8 * 24 * time.Hour).UnixMilli()
	oldID := uuid.New()
	opaque := bytes.Repeat([]byte{55}, 40)
	oldRow := model.InteractiveCommand{SessionID: scope.SessionID, ID: oldID, ExecutionID: scope.ExecutionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: scope.Fence,
		Sequence: 4, Kind: "SendMessage", KeyID: "fixture-old", PayloadTag: strings.Repeat("a", 64), CreatedMillis: old, ExpiresMillis: old + 60000, RetainUntilMillis: old + 7*24*60*60*1000, CipherBytes: int64(len(opaque)), Ciphertext: opaque, State: "queued"}
	combinedMust(t, f.db.Create(&oldRow).Error)
	combinedMust(t, f.db.Model(&model.InteractiveCursor{}).Where("session_id = ?", scope.SessionID).Update("last_command_sequence", 4).Error)
	combinedMust(t, f.db.Model(&model.Session{}).Where("id = ?", scope.SessionID).Update("status", model.Cancelled).Error)
	if _, e = j.PruneCommands(ctx, f.alice, scope.SessionID); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("live lease commands pruned")
	}
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).Update("phase", "terminal").Error)
	n, e := j.PruneCommands(ctx, f.alice, scope.SessionID)
	if e != nil || n != 1 {
		t.Fatalf("terminal prune: %d %v", n, e)
	}
	n, e = j.PruneCommands(ctx, f.alice, scope.SessionID)
	if e != nil || n != 0 {
		t.Fatal("repeat prune changed retained rows")
	}
	if _, e = j.GetMessageStatus(ctx, scope, oldID, fixtureOwner); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("pruned status exposed")
	}
	s, e = j.GetMessageStatus(ctx, scope, claimedID, fixtureOwner)
	if e != nil || s.State != "acknowledged" {
		t.Fatal("terminal owner status missing", e)
	}
	newScope := interactiveFixture(t, f, f.alice, scope.SessionID, 2)
	if _, e = j.AdmitMessage(ctx, fixtureMessageOwner(newScope), uuid.New(), "new execution message"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("new execution reused old cursor", e)
	}
	if _, e = j.GetMessageStatus(ctx, newScope, claimedID, fixtureOwner); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("new execution read old command metadata", e)
	}
}

func TestBrokerInteractiveCommandCapacity(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	keys, _ := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	ctx := t.Context()
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	large := strings.Repeat("x", interactive.TextLimit)
	var count int64
	for i := 1; i <= 128; i++ {
		s, e := j.AdmitMessage(ctx, fixtureMessageOwner(scope), uuid.New(), large)
		if errors.Is(e, interactive.ErrCapacity) {
			break
		}
		if e != nil || s.Sequence != int64(i) {
			t.Fatalf("byte cap fixture: %+v %v", s, e)
		}
		count = s.Sequence
	}
	if count != 127 {
		t.Fatalf("actual independent byte cap after %d", count)
	}
	var usage struct{ Count, Bytes int64 }
	combinedMust(t, f.db.Model(&model.InteractiveCommand{}).Where("session_id = ?", scope.SessionID).Select("COUNT(*) AS count, SUM(cipher_bytes) AS bytes").Scan(&usage).Error)
	if usage.Count != count || usage.Bytes > 8<<20 || usage.Bytes < 7<<20 {
		t.Fatalf("command byte accounting %+v", usage)
	}
	// Additional sessions with small commands hit row cap; use distinct
	// owner to avoid reusing the first session's byte budget.
	other := interactiveFixture(t, f, f.bob, uuid.Nil, 1)
	var first uuid.UUID
	for i := 1; i <= 128; i++ {
		id := uuid.New()
		if i == 1 {
			first = id
		}
		s, e := j.AdmitMessage(ctx, fixtureMessageOwner(other), id, fmt.Sprintf("small %d", i))
		if e != nil || s.Sequence != int64(i) {
			t.Fatal("row cap fixture", e)
		}
	}
	if _, e := j.AdmitMessage(ctx, fixtureMessageOwner(other), uuid.New(), "over count"); !errors.Is(e, interactive.ErrCapacity) {
		t.Fatal("row cap bypass")
	}
	if s, e := j.AdmitMessage(ctx, fixtureMessageOwner(other), first, "small 1"); e != nil || s.Sequence != 1 {
		t.Fatal("retry at cap lost idempotency")
	}
	// Cross-team owner capacity is independent of per-session limits.
	combinedMust(t, f.db.Create(&model.Membership{UserID: f.bob.Owner, TeamID: f.alice.Team, ManualRole: model.TeamMember}).Error)
	otherTeam := model.Scope{Owner: f.bob.Owner, Team: f.alice.Team}
	for range 3 {
		x := interactiveFixture(t, f, otherTeam, uuid.Nil, 1)
		for i := 1; i <= 128; i++ {
			if s, e := j.AdmitMessage(ctx, fixtureMessageOwner(x), uuid.New(), "small fixture"); e != nil || s.Sequence != int64(i) {
				t.Fatal("owner cap fixture", e)
			}
		}
	}
	last := interactiveFixture(t, f, f.bob, uuid.Nil, 1)
	if _, e := j.AdmitMessage(ctx, fixtureMessageOwner(last), uuid.New(), "over owner limit"); !errors.Is(e, interactive.ErrCapacity) {
		t.Fatal("cross-team owner cap bypass", e)
	}
	var cursorCount int64
	combinedMust(t, f.db.Model(&model.InteractiveCursor{}).Where("session_id = ?", last.SessionID).Count(&cursorCount).Error)
	if cursorCount != 0 {
		t.Fatal("capacity rejection allocated a cursor")
	}
}

func TestBrokerInitialInteractiveSubmission(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	keys, _ := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	ctx := t.Context()
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	id := interactive.InitialMessageID(scope)
	prompt := "immutable initial synthetic text"
	owner := fixtureMessageOwner(scope)
	initial := func(*gorm.DB) (interactive.Scope, string, error) { return scope, prompt, nil }
	if _, e := j.AdmitMessage(ctx, owner, id, prompt); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("owner supplied reserved id", e)
	}
	type outcome struct {
		v interactive.MessageStatus
		e error
	}
	out := make(chan outcome, 6)
	for range 6 {
		go func() { v, e := j.AdmitInitialMessage(ctx, initial); out <- outcome{v, e} }()
	}
	var first interactive.MessageStatus
	for range 6 {
		a := <-out
		if a.e != nil || a.v.ID != id || a.v.Sequence != 1 || a.v.State != "queued" {
			t.Fatal("initial concurrent admission", a.e)
		}
		if first.ID != uuid.Nil && first != a.v {
			t.Fatal("initial retry changed receipt")
		}
		first = a.v
	}
	if _, e := j.AdmitInitialMessage(ctx, func(*gorm.DB) (interactive.Scope, string, error) { return scope, "altered", nil }); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("changed original", e)
	}
	cmd, e := j.ClaimMessage(ctx, fixtureLive(scope))
	if e != nil || cmd == nil || cmd.ID != id || cmd.Text != prompt {
		t.Fatal("initial payload", e)
	}
	retry, e := j.AdmitInitialMessage(ctx, initial)
	if e != nil || retry.State != "claimed" || retry.ExpiresMillis != first.ExpiresMillis {
		t.Fatal("initial claim reset", e)
	}
	if _, e = j.ClaimMessage(ctx, fixtureLive(scope)); !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("initial replay", e)
	}
	other := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	if _, e = j.AdmitMessage(ctx, fixtureMessageOwner(other), uuid.New(), "follow up"); e != nil {
		t.Fatal(e)
	}
	if _, e = j.AdmitInitialMessage(ctx, func(*gorm.DB) (interactive.Scope, string, error) { return other, prompt, nil }); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("initial after follow-up", e)
	}
}
