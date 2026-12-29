package leaseworker

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/model"
)

// Real PostgreSQL reservations can drain while new submissions are blocked.
// This uses the authorized platform quota store, not a direct policy fixture.
func TestPilotDrainRetainsActiveAndAdmitsQueuedWork(t *testing.T) {
	db, _ := pgDB(t)
	a := newFixture(t, db)
	b := newScopeFixture(t, a, uuid.Nil, uuid.Nil)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(db.Model(&model.User{}).Where("id = ?", a.scope.Owner).Update("platform_admin", true).Error)
	policy := access.New(db)
	original, e := policy.GetPlatformQuota(t.Context(), a.scope.Owner)
	must(e)
	first := queuedSize(t, a, "Before pause alpha", "small")
	second := queuedSize(t, b, "Before pause beta", "small")
	store := makeStore(t, db, 20*time.Second, time.Minute)
	c, g := claim(t, store)
	defer g.Close()
	if c.Session.ID != first.ID && c.Session.ID != second.ID {
		t.Fatal("unexpected claim")
	}
	stop, e := store.Start(t.Context(), c)
	must(e)
	if stop != "" {
		t.Fatal("unexpected stop", stop)
	}
	paused := original
	paused.UserCeiling.Queued = n(0)
	must(policy.SetPlatformQuota(t.Context(), a.scope.Owner, paused))
	for _, f := range []fixture{a, b} {
		r := submit(f, "While paused", "small")
		if r.Code != 403 || !strings.Contains(r.Body.String(), "SubmissionDisabled") {
			t.Fatalf("pause failed: %d %s", r.Code, r.Body)
		}
	}
	stop, e = store.Heartbeat(t.Context(), c)
	must(e)
	if stop != "" {
		t.Fatal("pause stopped active reservation", stop)
	}
	finishClaim(t, store, c, g)
	// The existing queue drains under the same policy.
	c2, g2 := claim(t, store)
	defer g2.Close()
	if c2.Session.ID == c.Session.ID || (c2.Session.ID != first.ID && c2.Session.ID != second.ID) {
		t.Fatal("did not drain remaining pre-pause task")
	}
	stop, e = store.Start(t.Context(), c2)
	must(e)
	if stop != "" {
		t.Fatal("pre-pause task not runnable", stop)
	}
	finishClaim(t, store, c2, g2)
	if _, _, e = store.ClaimNext(t.Context()); !errors.Is(e, ErrIdle) {
		t.Fatalf("queue not drained: %v", e)
	}
	var active, receipts int64
	must(db.Model(&model.WorkerLease{}).Where("phase <> ?", "terminal").Count(&active).Error)
	must(db.Model(&model.ExecutionUsage{}).Count(&receipts).Error)
	if active != 0 || receipts != 2 {
		t.Fatalf("unexpected drain evidence: %d active, %d receipts", active, receipts)
	}
	must(policy.SetPlatformQuota(t.Context(), a.scope.Owner, original))
	queuedSize(t, b, "After pause", "small")
}
