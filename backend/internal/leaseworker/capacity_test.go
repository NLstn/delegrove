package leaseworker

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func n(v int64) *int64 { return &v }
func newScopeFixture(t *testing.T, f fixture, owner, team uuid.UUID) fixture {
	t.Helper()
	if owner == uuid.Nil {
		u := model.User{ID: model.ID(), Issuer: "https://fixture.example.test", Subject: uuid.NewString(), Email: "fixture2@example.test"}
		if err := f.db.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
		owner = u.ID
	}
	if team == uuid.Nil {
		v := model.Team{ID: model.ID(), Name: "Synthetic other", Slug: uuid.NewString()}
		if err := f.db.Create(&v).Error; err != nil {
			t.Fatal(err)
		}
		team = v.ID
	}
	if err := f.db.Create(&model.Membership{UserID: owner, TeamID: team, ManualRole: model.TeamMember}).Error; err != nil {
		t.Fatal(err)
	}
	f.scope = model.Scope{Owner: owner, Team: team}
	return f
}
func setPlatform(t *testing.T, db *gorm.DB, change func(*model.PlatformQuotaConfig)) {
	t.Helper()
	p := access.DefaultPlatformQuota()
	change(&p)
	if err := db.Clauses(clause.OnConflict{UpdateAll: true}).Create(&model.PlatformQuota{ID: 1, Config: p}).Error; err != nil {
		t.Fatal(err)
	}
}
func submit(f fixture, title, size string) *httptest.ResponseRecorder {
	v := map[string]any{"Title": title, "Repository": "https://github.com/NLstn/delegrove", "Prompt": "Synthetic simulation only", "TeamID": f.scope.Team.String(), "ProfileID": f.profile.ID.String()}
	if size != "" {
		v["RunnerSize"] = size
	}
	body, _ := json.Marshal(v)
	r := httptest.NewRequest("POST", "/odata/Sessions", strings.NewReader(string(body)))
	r = r.WithContext(model.WithScope(r.Context(), f.scope))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}
func queuedSize(t *testing.T, f fixture, title, size string) model.Session {
	t.Helper()
	w := submit(f, title, size)
	if w.Code != 201 {
		t.Fatalf("submit %s: %d %s", title, w.Code, w.Body)
	}
	var s model.Session
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil || s.ID == uuid.Nil {
		t.Fatalf("bad response: %s %v", w.Body, err)
	}
	return s
}
func cancelQueued(t *testing.T, f fixture, id uuid.UUID) {
	t.Helper()
	f.request(t, "POST", "/odata/Sessions("+id.String()+")/Delegrove.Cancel", `{}`, 204)
}
func assert429(t *testing.T, w *httptest.ResponseRecorder, reason string) {
	t.Helper()
	if w.Code != 429 || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), reason) {
		t.Fatalf("want 429 and retry info %s, got %d %s %s", reason, w.Code, w.Header(), w.Body)
	}
}

func TestAtomicQuotaAdmission(t *testing.T) {
	db, _ := pgDB(t)
	a := newFixture(t, db)
	b := newScopeFixture(t, a, a.scope.Owner, uuid.Nil)
	setPlatform(t, db, func(p *model.PlatformQuotaConfig) { p.UserCeiling.Queued = n(1); p.UserCeiling.RatePerMinute = n(2) })
	if w := submit(a, "unknown", "nonexistent"); w.Code != 400 {
		t.Fatalf("unknown size %d %s", w.Code, w.Body)
	}
	if w := submit(a, "disabled", "large"); w.Code != 403 {
		t.Fatalf("disabled size %d %s", w.Code, w.Body)
	}
	var results [2]*httptest.ResponseRecorder
	var wg sync.WaitGroup
	for i, f := range []fixture{a, b} {
		wg.Add(1)
		go func(i int, f fixture) { defer wg.Done(); results[i] = submit(f, fmt.Sprintf("race %d", i), "medium") }(i, f)
	}
	wg.Wait()
	accepted := 0
	var win model.Session
	var winner fixture
	for i, w := range results {
		if w.Code == 201 {
			accepted++
			if err := json.Unmarshal(w.Body.Bytes(), &win); err != nil {
				t.Fatal(err)
			}
			winner = []fixture{a, b}[i]
		} else {
			assert429(t, w, "QueueFull")
		}
	}
	if accepted != 1 || win.RunnerSize != "medium" || win.CPUMilli != 2000 || win.MemoryMiB != 4096 {
		t.Fatalf("bad atomic admission: %d %+v", accepted, win)
	}
	cancelQueued(t, winner, win.ID)
	second := queuedSize(t, b, "second accepted", "small")
	cancelQueued(t, b, second.ID)
	assert429(t, submit(a, "third after cancellation", "small"), "RateLimit")
	// The rejected requests did not consume admissions; cancelled ones did.
	var count int64
	if err := db.Model(&model.Session{}).Where("owner_id = ?", a.scope.Owner).Count(&count).Error; err != nil || count != 2 {
		t.Fatalf("wrong accepted count %d %v", count, err)
	}
	if err := db.Model(&model.Session{}).Where("owner_id = ?", a.scope.Owner).Update("created_at", gorm.Expr("clock_timestamp() - interval '61 seconds'")).Error; err != nil {
		t.Fatal(err)
	}
	queuedSize(t, a, "after window", "small")
}
func TestResumeAdmissionsShareSubmissionRate(t *testing.T) {
	db, _ := pgDB(t)
	a := newFixture(t, db)
	b := newScopeFixture(t, a, a.scope.Owner, uuid.Nil)
	setPlatform(t, db, func(p *model.PlatformQuotaConfig) { p.UserCeiling.RatePerMinute = n(2) })
	root := queuedSize(t, a, "old session", "small")
	now := time.Now().UTC()
	earlier := now.Add(-3 * time.Minute)
	finished := now.Add(-2 * time.Minute)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(db.Model(&model.Session{}).Where("id = ?", root.ID).Updates(map[string]any{"status": model.Suspended, "created_at": earlier}).Error)
	var predecessor model.Execution
	must(db.Take(&predecessor, "session_id = ?", root.ID).Error)
	must(db.Model(&predecessor).Updates(map[string]any{"status": model.Suspended, "created_at": earlier, "started_at": earlier, "finished_at": finished}).Error)
	pending := model.Execution{ID: uuid.New(), SessionID: root.ID, OwnerID: root.OwnerID, TeamID: root.TeamID, Status: model.ResumePending, CreatedAt: now}
	must(db.Create(&pending).Error)
	// Pending is not an accepted submission, so one ordinary submission is allowed.
	one := queuedSize(t, b, "ordinary submission", "small")
	cancelQueued(t, b, one.ID)
	// Queue admission is checked under AccessPolicy, before the state transition.
	must(db.Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		return capacity.CheckResumeAdmission(tx, root.ID, a.scope)
	}))
	// The migration-owner test fixture models the narrow function's admitted
	// successor timestamp; ordinary public APIs cannot edit execution status.
	must(db.Model(&pending).Updates(map[string]any{"status": model.Queued, "created_at": now}).Error)
	must(db.Model(&model.Session{}).Where("id = ?", root.ID).Update("status", model.Queued).Error)
	assert429(t, submit(b, "rate includes resumed execution", "small"), "RateLimit")
	// Admission counts even if the session is later cancelled.
	must(db.Model(&pending).Update("status", model.Cancelled).Error)
	must(db.Model(&model.Session{}).Where("id = ?", root.ID).Update("status", model.Cancelled).Error)
	assert429(t, submit(a, "cancelled resume still charged", "small"), "RateLimit")
	must(db.Model(&pending).Update("created_at", now.Add(-61*time.Second)).Error)
	queuedSize(t, a, "after resume rate expires", "small")
}

func TestTeamAndMemberQueueAndRate(t *testing.T) {
	db, _ := pgDB(t)
	a := newFixture(t, db)
	b := newScopeFixture(t, a, uuid.Nil, a.scope.Team)
	c := newScopeFixture(t, a, uuid.Nil, uuid.Nil)
	setPlatform(t, db, func(p *model.PlatformQuotaConfig) {
		p.TeamCeiling.Queued = n(2)
		p.TeamCeiling.RatePerMinute = n(2)
		p.MemberDefault.Queued = n(1)
	})
	a1 := queuedSize(t, a, "member one", "small")
	assert429(t, submit(a, "member full", "small"), "team member")
	b1 := queuedSize(t, b, "team second", "small")
	third := newScopeFixture(t, a, uuid.Nil, a.scope.Team)
	assert429(t, submit(third, "team full", "small"), "team queue")
	queuedSize(t, c, "unrelated team", "small")
	cancelQueued(t, a, a1.ID)
	cancelQueued(t, b, b1.ID)
	assert429(t, submit(third, "team rate", "small"), "RateLimit")
}
func claim(t *testing.T, s *Store) (*Claim, *Guard) {
	t.Helper()
	c, g, err := s.ClaimNext(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return c, g
}
func finishClaim(t *testing.T, s *Store, c *Claim, g *Guard) {
	t.Helper()
	defer g.Close()
	if err := s.BeginCleanup(t.Context(), c, model.Succeeded); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(t.Context(), c); err != nil {
		t.Fatal(err)
	}
}
func reason(t *testing.T, db *gorm.DB, id uuid.UUID, needle string) {
	t.Helper()
	var s model.Session
	if err := db.Take(&s, "id = ?", id).Error; err != nil || s.Status != model.Queued || !strings.Contains(s.QueueReason, needle) {
		t.Fatalf("expected queue reason %q, got %+v %v", needle, s, err)
	}
}
func TestAtomicReservationsAcrossTeams(t *testing.T) {
	db, _ := pgDB(t)
	a := newFixture(t, db)
	b := newScopeFixture(t, a, a.scope.Owner, uuid.Nil)
	setPlatform(t, db, func(p *model.PlatformQuotaConfig) { p.UserCeiling.Active = n(1) })
	q1 := queuedSize(t, a, "first team", "medium")
	q2 := queuedSize(t, b, "second team", "medium")
	s1 := makeStore(t, db, 10*time.Second, 30*time.Second)
	s2 := makeStore(t, db, 10*time.Second, 30*time.Second)
	type result struct {
		s   *Store
		c   *Claim
		g   *Guard
		err error
	}
	out := make(chan result, 2)
	for _, s := range []*Store{s1, s2} {
		go func(s *Store) { c, g, err := s.ClaimNext(t.Context()); out <- result{s, c, g, err} }(s)
	}
	var win result
	var blocked *Store
	for i := 0; i < 2; i++ {
		r := <-out
		if errors.Is(r.err, ErrIdle) {
			blocked = r.s
		} else if r.err != nil {
			t.Fatal(r.err)
		} else {
			if win.c != nil {
				r.g.Close()
				t.Fatal("overbooked last cross-team slot")
			}
			win = r
		}
	}
	if win.c == nil || blocked == nil || win.c.Lease.ReservedCPUMilli != 2000 || win.c.Lease.ReservedMemoryMiB != 4096 {
		t.Fatalf("unexpected reservation %+v", win.c)
	}
	defer win.g.Close()
	other := q1
	if win.c.Session.ID == q1.ID {
		other = q2
	}
	reason(t, db, other.ID, "cross-team user active slots")
	if err := win.s.BeginCleanup(t.Context(), win.c, model.Succeeded); err != nil {
		t.Fatal(err)
	}
	if _, _, err := blocked.ClaimNext(t.Context()); !errors.Is(err, ErrIdle) {
		t.Fatalf("capacity released before cleanup finished: %v", err)
	}
	// Terminal status, reservation release and event are one transaction. If
	// the final event fails, the reservation must still block competitors.
	if err := db.Callback().Create().Before("gorm:create").Register("test:fail-terminal-event", func(tx *gorm.DB) {
		if tx.Statement.Table == "session_events" {
			tx.AddError(errors.New("injected terminal event failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := win.s.Finish(t.Context(), win.c); err == nil {
		t.Fatal("terminal event failure did not roll back")
	}
	if err := db.Callback().Create().Remove("test:fail-terminal-event"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := blocked.ClaimNext(t.Context()); !errors.Is(err, ErrIdle) {
		t.Fatalf("failed terminal transaction released capacity: %v", err)
	}
	if err := win.s.Finish(t.Context(), win.c); err != nil {
		t.Fatal(err)
	}
	win.g.Close()
	if err := win.s.Finish(t.Context(), win.c); !errors.Is(err, ErrStale) {
		t.Fatalf("duplicate finish accepted: %v", err)
	}
	next, g := claim(t, blocked)
	if next.Session.ID != other.ID {
		t.Fatal("released capacity not reused")
	}
	finishClaim(t, blocked, next, g)
}
func TestFairRotationAndAging(t *testing.T) {
	t.Run("rotate teams then members", func(t *testing.T) {
		db, _ := pgDB(t)
		a := newFixture(t, db)
		peer := newScopeFixture(t, a, uuid.Nil, a.scope.Team)
		b := newScopeFixture(t, a, uuid.Nil, uuid.Nil)
		s := makeStore(t, db, 10*time.Second, 30*time.Second)
		first := queuedSize(t, a, "first", "small")
		second := queuedSize(t, a, "second same member", "small")
		third := queuedSize(t, peer, "other member", "small")
		fourth := queuedSize(t, b, "other team", "small")
		for _, want := range []uuid.UUID{first.ID, fourth.ID, third.ID, second.ID} {
			c, g := claim(t, s)
			if c.Session.ID != want {
				g.Close()
				t.Fatalf("unfair rotation %s want %s", c.Session.ID, want)
			}
			finishClaim(t, s, c, g)
		}
	})
	t.Run("aged larger job drains conflicting scope", func(t *testing.T) {
		db, _ := pgDB(t)
		a := newFixture(t, db)
		peer := newScopeFixture(t, a, uuid.Nil, a.scope.Team)
		other := newScopeFixture(t, a, uuid.Nil, uuid.Nil)
		setPlatform(t, db, func(p *model.PlatformQuotaConfig) { p.TeamCeiling.CPUMilli = n(3000) })
		s := makeStore(t, db, 10*time.Second, 30*time.Second)
		first := queuedSize(t, a, "running medium", "medium")
		active, g := claim(t, s)
		if active.Session.ID != first.ID {
			t.Fatal("wrong first claim")
		}
		defer g.Close()
		aged := queuedSize(t, peer, "aged medium", "medium")
		if err := db.Model(&model.Session{}).Where("id = ?", aged.ID).Update("created_at", gorm.Expr("clock_timestamp() - interval '3 minutes'")).Error; err != nil {
			t.Fatal(err)
		}
		newer := queuedSize(t, peer, "newer small", "small")
		unrelated := queuedSize(t, other, "unrelated team", "small")
		c, cg := claim(t, s)
		if c.Session.ID != unrelated.ID {
			cg.Close()
			t.Fatal("aged job did not hold conflicting capacity or blocked unrelated team")
		}
		finishClaim(t, s, c, cg)
		reason(t, db, aged.ID, "team CPU")
		if _, _, err := s.ClaimNext(t.Context()); !errors.Is(err, ErrIdle) {
			t.Fatalf("aged hold bypassed: %v", err)
		}
		reason(t, db, newer.ID, "older task")
		finishClaim(t, s, active, g)
		c, cg = claim(t, s)
		if c.Session.ID != aged.ID {
			cg.Close()
			t.Fatal("aged job starved")
		}
		finishClaim(t, s, c, cg)
		c, cg = claim(t, s)
		if c.Session.ID != newer.ID {
			cg.Close()
			t.Fatal("newer job did not resume")
		}
		finishClaim(t, s, c, cg)
	})
}
func TestReservationRecoveryAndPolicyChange(t *testing.T) {
	db, _ := pgDB(t)
	a := newFixture(t, db)
	b := newScopeFixture(t, a, a.scope.Owner, uuid.Nil)
	setPlatform(t, db, func(p *model.PlatformQuotaConfig) { p.UserCeiling.Active = n(1) })
	s := makeStore(t, db, 3*time.Second, 30*time.Second)
	other := makeStore(t, db, 3*time.Second, 30*time.Second)
	q1 := queuedSize(t, a, "abandoned", "small")
	q2 := queuedSize(t, b, "waiting", "small")
	c, g := claim(t, s)
	if c.Session.ID != q1.ID {
		t.Fatal("wrong claim")
	}
	defer g.Close()
	if err := db.Model(&model.WorkerLease{}).Where("execution_id = ?", c.Execution.ID).Update("expires_at", gorm.Expr("clock_timestamp() - interval '1 second'")).Error; err != nil {
		t.Fatal(err)
	}
	if err := other.ReconcileOne(t.Context()); !errors.Is(err, ErrIdle) {
		t.Fatalf("reconciled live guard: %v", err)
	}
	if _, _, err := other.ClaimNext(t.Context()); !errors.Is(err, ErrIdle) {
		t.Fatalf("expired lease released capacity: %v", err)
	}
	g.Close()
	if err := other.ReconcileOne(t.Context()); err != nil {
		t.Fatal(err)
	}
	next, ng := claim(t, other)
	if next.Session.ID != q2.ID {
		ng.Close()
		t.Fatal("guarded recovery did not release capacity")
	}
	finishClaim(t, other, next, ng)
	q3 := queuedSize(t, a, "changed size", "medium")
	setPlatform(t, db, func(p *model.PlatformQuotaConfig) { p.Sizes[1].CPUMilli = 1500 })
	if _, _, err := s.ClaimNext(t.Context()); !errors.Is(err, ErrIdle) {
		t.Fatalf("changed snapshot claimed: %v", err)
	}
	reason(t, db, q3.ID, capacity.SizeChanged)
	cancelQueued(t, a, q3.ID)
}

func TestIndependentResourceAndRuntimeLimits(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configure  func(*model.PlatformQuotaConfig)
		sameMember bool
		want       string
	}{{"team memory", func(p *model.PlatformQuotaConfig) { p.TeamCeiling.MemoryMiB = n(4096) }, false, "team memory"}, {"team slots", func(p *model.PlatformQuotaConfig) { p.TeamCeiling.Active = n(1) }, false, "team active slots"}, {"member slots", func(p *model.PlatformQuotaConfig) { p.MemberDefault.Active = n(1) }, true, "team member active slots"}, {"user CPU", func(p *model.PlatformQuotaConfig) { p.UserCeiling.CPUMilli = n(2000) }, true, "cross-team user CPU"}} {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := pgDB(t)
			a := newFixture(t, db)
			b := a
			if !tc.sameMember {
				b = newScopeFixture(t, a, uuid.Nil, a.scope.Team)
			}
			setPlatform(t, db, tc.configure)
			first := queuedSize(t, a, "one", "medium")
			second := queuedSize(t, b, "two", "medium")
			worker := makeStore(t, db, 10*time.Second, 30*time.Second)
			c, g := claim(t, worker)
			defer g.Close()
			if c.Session.ID != first.ID {
				t.Fatal("wrong claim")
			}
			if _, _, err := worker.ClaimNext(t.Context()); !errors.Is(err, ErrIdle) {
				t.Fatalf("overbooked scope: %v", err)
			}
			reason(t, db, second.ID, tc.want)
			finishClaim(t, worker, c, g)
			c, g = claim(t, worker)
			finishClaim(t, worker, c, g)
		})
	}
	t.Run("runtime ceiling", func(t *testing.T) {
		db, _ := pgDB(t)
		f := newFixture(t, db)
		setPlatform(t, db, func(p *model.PlatformQuotaConfig) { p.MemberDefault.RuntimeSeconds = n(1) })
		s := queuedSize(t, f, "one second", "small")
		var execution model.Execution
		if err := db.Take(&execution, "session_id = ?", s.ID).Error; err != nil {
			t.Fatal(err)
		}
		w := Worker{Store: makeStore(t, db, 3*time.Second, 10*time.Second)}
		if err := w.Step(t.Context()); err != nil {
			t.Fatal(err)
		}
		assertStatus(t, db, s.ID, execution.ID, model.Failed)
		var lease model.WorkerLease
		if err := db.Take(&lease, "execution_id = ?", execution.ID).Error; err != nil || lease.Deadline.Sub(*executionStarted(t, db, execution.ID)) != time.Second {
			t.Fatalf("incorrect admitted deadline: %+v %v", lease, err)
		}
	})
	t.Run("legacy live allocation fails closed", func(t *testing.T) {
		db, _ := pgDB(t)
		a := newFixture(t, db)
		b := newScopeFixture(t, a, uuid.Nil, uuid.Nil)
		first := queuedSize(t, a, "old allocation", "small")
		second := queuedSize(t, b, "other team", "small")
		worker := makeStore(t, db, 10*time.Second, 30*time.Second)
		c, g := claim(t, worker)
		defer g.Close()
		if c.Session.ID != first.ID {
			t.Fatal("wrong first claim")
		}
		if err := db.Model(&model.WorkerLease{}).Where("execution_id = ?", c.Execution.ID).Updates(map[string]any{"reserved_cpu_milli": 0, "reserved_memory_mib": 0, "owner_id": nil, "team_id": nil}).Error; err != nil {
			t.Fatal(err)
		}
		if _, _, err := worker.ClaimNext(t.Context()); !errors.Is(err, ErrIdle) {
			t.Fatalf("legacy allocation ignored: %v", err)
		}
		reason(t, db, second.ID, capacity.LegacyBlocked)
		finishClaim(t, worker, c, g)
		c, g = claim(t, worker)
		finishClaim(t, worker, c, g)
	})
}
func executionStarted(t *testing.T, db *gorm.DB, id uuid.UUID) *time.Time {
	t.Helper()
	var e model.Execution
	if err := db.Take(&e, "id = ?", id).Error; err != nil || e.StartedAt == nil {
		t.Fatalf("missing execution start %v", err)
	}
	return e.StartedAt
}
