package broker

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func TestBrokerInteractiveNativeBindingAndAnchor(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	ctx := t.Context()
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	s := interactive.NativeScope{Scope: scope, Generation: uuid.New()}
	now := time.Now()
	var lease model.WorkerLease
	combinedMust(t, f.db.Take(&lease, "execution_id = ?", scope.ExecutionID).Error)
	// Only scoped metadata fixture. The real runtime grant/leaf/upstream
	// guard is independently qualified by the private bridge tests.
	grant := model.InteractiveRuntimeGrant{ExecutionID: scope.ExecutionID, SessionID: scope.SessionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: scope.Fence, HolderID: lease.HolderID, PodID: uuid.New(), Installation: f.bind, InputDigest: strings.Repeat("a", 64), PhasePlanDigest: strings.Repeat("b", 64), CertificateDigest: strings.Repeat("c", 64), AccessEpoch: 0, Mode: env.WorkspaceInteractiveV1, Generation: s.Generation, KeyID: "fixture", IssuedMillis: now.Add(-time.Second).UnixMilli(), ExpiresMillis: now.Add(5 * time.Minute).UnixMilli()}
	combinedMust(t, f.db.Create(&grant).Error)
	guard := func(*gorm.DB) (interactive.NativeScope, error) { return s, nil }
	keys, _ := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	empty, e := j.NativeSession(ctx, guard)
	if e != nil || empty != nil {
		t.Fatal("unexpected native state", e)
	}
	foreign := s
	foreign.Generation = uuid.New()
	if _, e = j.BeginNativeSession(ctx, func(*gorm.DB) (interactive.NativeScope, error) { return foreign, nil }); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign grant accepted", e)
	}
	type creation struct {
		id uuid.UUID
		e  error
	}
	ch := make(chan creation, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); id, e := j.BeginNativeSession(ctx, guard); ch <- creation{id, e} }()
	}
	wg.Wait()
	close(ch)
	var id uuid.UUID
	for c := range ch {
		if c.e == nil {
			if id != uuid.Nil {
				t.Fatal("duplicate creation admitted")
			}
			id = c.id
		} else if !errors.Is(c.e, interactive.ErrAmbiguous) {
			t.Fatal("unexpected creation denial", c.e)
		}
	}
	if id == uuid.Nil {
		t.Fatal("no durable native creation intent")
	}
	if _, e = j.NativeSession(ctx, guard); !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("unobserved creation treated as new", e)
	}
	if _, e = j.BindNativeSession(ctx, guard, uuid.New(), "ses_fixture"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("wrong creation receipt", e)
	}
	bound, e := j.BindNativeSession(ctx, guard, id, "ses_fixture")
	if e != nil || bound.RuntimeID != "ses_fixture" || bound.Revision != 1 || bound.Anchor != "" {
		t.Fatal("native binding lost", e)
	}
	again, e := j.BindNativeSession(ctx, guard, id, "ses_fixture")
	if e != nil || again != bound {
		t.Fatal("binding retry changed", e)
	}
	if _, e = j.BindNativeSession(ctx, guard, id, "ses_other"); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("different session binding accepted", e)
	}
	if _, e = j.BeginNativeSession(ctx, guard); !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("bound runtime recreated", e)
	}
	var row model.InteractiveNativeSession
	combinedMust(t, f.db.Take(&row, "execution_id = ?", scope.ExecutionID).Error)
	if bytes.Contains(row.Ciphertext, []byte("ses_fixture")) {
		t.Fatal("native session ID exposed")
	}
	cmd := uuid.New()
	if _, e = j.AdmitMessage(ctx, fixtureMessageOwner(scope), cmd, "first exact prompt"); e != nil {
		t.Fatal(e)
	}
	if _, e = j.InitializeNativeAnchor(ctx, guard, cmd); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("unacknowledged anchor accepted", e)
	}
	d, e := j.ClaimMessage(ctx, fixtureLive(scope))
	if e != nil || d == nil {
		t.Fatal("message claim", e)
	}
	if _, e = j.ObserveMessageAdmission(ctx, fixtureLive(scope), cmd, d.RuntimeMessageID, d.Text); e != nil {
		t.Fatal(e)
	}
	initial, e := j.InitializeNativeAnchor(ctx, guard, cmd)
	if e != nil || initial.Anchor != d.RuntimeMessageID || initial.Revision != 2 || initial.LastEventSequence != 0 {
		t.Fatal("wrong initial anchor", e)
	}
	retry, e := j.InitializeNativeAnchor(ctx, guard, cmd)
	if e != nil || retry != initial {
		t.Fatal("initial anchor retry changed", e)
	}
	canaries := [][]byte{[]byte("synthetic-control-canary")}
	for _, mid := range []string{"msg_assistant_one", "msg_assistant_two"} {
		if _, e = j.AppendCompleted(ctx, fixtureLive(scope), "assistant-message:"+mid, []string{"synthetic output"}, canaries); e != nil {
			t.Fatal(e)
		}
	}
	a := interactive.NativeAdvance{Revision: initial.Revision, OldAnchor: initial.Anchor, NewAnchor: "msg_idle", Receipts: []interactive.NativeEventReceipt{{MessageID: "msg_assistant_one", Sequence: 1}, {MessageID: "msg_assistant_two", Sequence: 2}}}
	missing := a
	missing.Receipts = missing.Receipts[:1]
	if _, e = j.AdvanceNativeAnchor(ctx, guard, missing); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("missing durable receipt advanced", e)
	}
	wrong := a
	wrong.Receipts = append([]interactive.NativeEventReceipt(nil), a.Receipts...)
	wrong.Receipts[0].MessageID = "msg_other"
	if _, e = j.AdvanceNativeAnchor(ctx, guard, wrong); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("foreign source ID advanced", e)
	}
	advanced, e := j.AdvanceNativeAnchor(ctx, guard, a)
	if e != nil || advanced.Anchor != "msg_idle" || advanced.Revision != 3 || advanced.LastEventSequence != 2 {
		t.Fatal("exact checkpoint failed", e)
	}
	retry, e = j.AdvanceNativeAnchor(ctx, guard, a)
	if e != nil || retry != advanced {
		t.Fatal("lost anchor ack not idempotent", e)
	}
	if _, e = j.AdvanceNativeAnchor(ctx, guard, wrong); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("different receipts passed replay", e)
	}
	// A settled turn without text is legal but must not reset its watermark.
	emptyTurn := interactive.NativeAdvance{Revision: advanced.Revision, OldAnchor: advanced.Anchor, NewAnchor: "msg_idle_without_text", Receipts: []interactive.NativeEventReceipt{}}
	next, e := j.AdvanceNativeAnchor(ctx, guard, emptyTurn)
	if e != nil || next.Revision != 4 || next.LastEventSequence != 2 {
		t.Fatal("empty settled turn not checkpointed", e)
	}
	view, e := j.NativeSession(ctx, guard)
	if e != nil || view == nil || *view != next {
		t.Fatal("restart did not recover exact bound anchor", e)
	}
	combinedMust(t, f.db.Take(&row, "execution_id = ?", scope.ExecutionID).Error)
	for _, v := range []string{"ses_fixture", "msg_idle_without_text", d.RuntimeMessageID} {
		if bytes.Contains(row.Ciphertext, []byte(v)) {
			t.Fatal("raw native checkpoint exposed")
		}
	}
	if _, e = j.PruneNativeSessions(ctx, f.alice, scope.SessionID); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("live native checkpoint pruned", e)
	}
	// Simulate retained metadata after terminal; maintenance never opens
	// encrypted data or resets the global cursor.
	old := time.Now().Add(-8 * 24 * time.Hour).UnixMilli()
	combinedMust(t, f.db.Model(&model.InteractiveNativeSession{}).Where("execution_id = ?", scope.ExecutionID).Updates(map[string]any{"created_millis": old, "retain_until_millis": old + 7*24*60*60*1000}).Error)
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).Update("fence", 2).Error)
	if _, e = j.NativeSession(ctx, guard); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("stale fence recovered native session", e)
	}
	combinedMust(t, f.db.Model(&model.Session{}).Where("id = ?", scope.SessionID).Update("status", model.Cancelled).Error)
	if _, e = j.PruneNativeSessions(ctx, f.alice, scope.SessionID); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("live lease prune", e)
	}
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).Update("phase", "terminal").Error)
	if n, e := j.PruneNativeSessions(ctx, f.alice, scope.SessionID); e != nil || n != 1 {
		t.Fatal("terminal native retention failed", n, e)
	}
	var c model.InteractiveCursor
	combinedMust(t, f.db.Take(&c, "session_id = ?", scope.SessionID).Error)
	if c.LastSequence != 2 || c.LastCommandSequence != 1 {
		t.Fatal("native prune reset cursor")
	}

}
