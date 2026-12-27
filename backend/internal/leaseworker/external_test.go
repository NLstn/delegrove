package leaseworker

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

var fixtureBinding = "sha256:" + strings.Repeat("a", 64)

func externalStore(t *testing.T, db *gorm.DB) *Store {
	return externalStoreBound(t, db, fixtureBinding)
}
func externalStoreBound(t *testing.T, db *gorm.DB, binding string) *Store {
	t.Helper()
	s, err := NewProbeStore(db, uuid.New(), 15*time.Second, 30*time.Minute, binding)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func externalPlan(c *Claim) ExternalPlan {
	return ExternalPlan{Binding: c.Lease.Binding, Namespace: "delegrove-sandbox-fixture", NamespaceUID: uuid.NewString(),
		Name: expectedPodName(c.Execution.ID, c.Lease.Fence), Digest: strings.Repeat("a", 64), RunSeconds: 60}
}
func externalID(c *Claim, p ExternalPlan) ExternalIdentity {
	return ExternalIdentity{Binding: p.Binding, ExecutionID: c.Execution.ID, LaunchFence: c.Lease.Fence, Namespace: p.Namespace, NamespaceUID: p.NamespaceUID,
		Name: p.Name, PlanDigest: p.Digest, PodUID: uuid.NewString()}
}
func syntheticTerminal(id ExternalIdentity, phase string, exit int32) TerminalEvidence {
	now := time.Now().UTC().Truncate(time.Microsecond)
	return TerminalEvidence{Identity: id, ContainerID: "synthetic://" + uuid.NewString(), StartedAt: now.Add(-time.Second), FinishedAt: now, Phase: phase, Reason: "Completed", ExitCode: exit}
}
func expireExternal(t *testing.T, db *gorm.DB, c *Claim) {
	t.Helper()
	if err := db.Model(&model.WorkerLease{}).Where("execution_id = ?", c.Execution.ID).Update("expires_at", gorm.Expr("clock_timestamp() - interval '1 second'")).Error; err != nil {
		t.Fatal(err)
	}
}
func claimExternal(t *testing.T, s *Store) (*Claim, *Guard) {
	t.Helper()
	c, g, err := s.claimKubernetesProbe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return c, g
}
func recoverExternal(t *testing.T, s *Store) (*Claim, *Guard) {
	t.Helper()
	c, g, err := s.recoverExternal(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return c, g
}
func assertExternalIdle(t *testing.T, s *Store) {
	t.Helper()
	c, g, err := s.ClaimNext(t.Context())
	if g != nil {
		g.Close()
	}
	if c != nil || !errors.Is(err, ErrIdle) {
		t.Fatalf("capacity was released early: %+v %v", c, err)
	}
}
func leasePhase(t *testing.T, db *gorm.DB, id uuid.UUID, want string) {
	t.Helper()
	var l model.WorkerLease
	if err := db.Take(&l, "execution_id = ?", id).Error; err != nil || l.Phase != want {
		t.Fatalf("lease phase: %+v %v", l, err)
	}
}

func TestExternalIntentRecovery(t *testing.T) {
	db, _ := pgDB(t)
	f := newFixture(t, db)
	setPlatform(t, db, func(p *model.PlatformQuotaConfig) { p.UserCeiling.Active = n(1) })
	first, _ := f.queueProbe(t, "first external fixture")
	second, _ := f.queue(t, "second waiting for capacity")
	a, b, demo := externalStore(t, db), externalStore(t, db), externalStore(t, db)
	c, g := claimExternal(t, a)
	defer g.Close()
	if c.Session.ID != first.ID || c.Lease.Adapter != KubernetesProbeAdapter {
		t.Fatal("unexpected claim")
	}
	if _, err := a.Start(t.Context(), c); !errors.Is(err, ErrStale) {
		t.Fatal("demo start accepted external lease")
	}
	if err := a.Finish(t.Context(), c); !errors.Is(err, ErrStale) {
		t.Fatal("demo finish accepted external lease")
	}
	p := externalPlan(c)
	id := externalID(c, p)
	bad := p
	bad.Name = "unrelated"
	if err := a.planExternal(t.Context(), c, bad); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("unbound external plan accepted")
	}
	if err := a.createExternalIntent(t.Context(), c); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("create before plan accepted")
	}
	if err := a.planExternal(t.Context(), c, p); err != nil {
		t.Fatal(err)
	}
	if err := a.planExternal(t.Context(), c, p); err != nil {
		t.Fatal("idempotent plan", err)
	}
	bad = p
	bad.Digest = strings.Repeat("b", 64)
	if err := a.planExternal(t.Context(), c, bad); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("plan overwritten")
	}
	if err := a.createExternalIntent(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if err := a.createExternalIntent(t.Context(), c); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("second create request approved")
	}
	assertExternalIdle(t, demo)
	expireExternal(t, db, c)
	if _, _, err := b.recoverExternal(t.Context()); !errors.Is(err, ErrIdle) {
		t.Fatal("live original guard did not fence recovery", err)
	}
	if err := demo.ReconcileOne(t.Context()); !errors.Is(err, ErrIdle) {
		t.Fatal("demo reconciler treated external workload as demo", err)
	}
	g.Close()
	current, guard := recoverExternal(t, b)
	defer guard.Close()
	if current.Lease.Fence != c.Lease.Fence+1 || current.Lease.Phase != Cleaning {
		t.Fatal("recovery did not fence")
	}
	if err := a.bindExternalUID(t.Context(), c, id); !errors.Is(err, ErrStale) {
		t.Fatal("expired holder bound UID")
	}
	if err := b.finishExternal(t.Context(), current); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("ambiguous create released capacity")
	}
	if err := b.createExternalIntent(t.Context(), current); !errors.Is(err, ErrStale) {
		t.Fatal("recovery allowed new launch")
	}
	w, err := b.inspectExternal(t.Context(), current)
	if err != nil || w == nil || w.LaunchFence != c.Lease.Fence || w.PodUID != "" || w.CreateRequestedAt == nil {
		t.Fatalf("launch identity lost: %+v %v", w, err)
	}
	badID := id
	badID.NamespaceUID = uuid.NewString()
	if err = b.bindExternalUID(t.Context(), current, badID); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("different namespace incarnation accepted")
	}
	if err = b.bindExternalUID(t.Context(), current, id); err != nil {
		t.Fatal("recover lost UID response", err)
	}
	badID = id
	badID.PodUID = uuid.NewString()
	if err = b.bindExternalUID(t.Context(), current, badID); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("bound UID changed")
	}
	if err = b.activateExternalIntent(t.Context(), current, id); !errors.Is(err, ErrStale) {
		t.Fatal("takeover allowed activation")
	}
	assertExternalIdle(t, demo)
	e := syntheticTerminal(id, "Failed", 137)
	digest, err := e.digest()
	if err != nil {
		t.Fatal(err)
	}
	if err = b.confirmExternalCleanup(t.Context(), current, CleanupEvidence{Identity: id, TerminalDigest: digest}); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("cleanup without durable observation")
	}
	if observed, err := b.recordExternalTermination(t.Context(), current, e); err != nil || observed != digest {
		t.Fatal("record terminal", observed, err)
	}
	if err = b.finishExternal(t.Context(), current); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("terminal without absence released capacity")
	}
	// Lose the worker again after the terminal receipt commits but before
	// deletion/absence acknowledgment. A later owner can use the same receipt.
	expireExternal(t, db, current)
	guard.Close()
	last, lastGuard := recoverExternal(t, demo)
	defer lastGuard.Close()
	w, err = demo.inspectExternal(t.Context(), last)
	if err != nil || w == nil || w.TerminalDigest != digest || w.TerminalObservedAt == nil || identity(w) != id {
		t.Fatal("terminal evidence lost", err)
	}
	if err = b.confirmExternalCleanup(t.Context(), current, CleanupEvidence{Identity: id, TerminalDigest: digest}); !errors.Is(err, ErrStale) {
		t.Fatal("old fence confirmed cleanup")
	}
	if err = demo.confirmExternalCleanup(t.Context(), last, CleanupEvidence{Identity: badID, TerminalDigest: digest}); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("replacement Pod cleanup accepted")
	}
	if err = demo.confirmExternalCleanup(t.Context(), last, CleanupEvidence{Identity: id, TerminalDigest: strings.Repeat("b", 64)}); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("wrong receipt accepted")
	}
	if err = demo.confirmExternalCleanup(t.Context(), last, CleanupEvidence{Identity: id, TerminalDigest: digest}); err != nil {
		t.Fatal(err)
	}
	// A corrupted durable receipt must not be treated as a release proof.
	if err = db.Model(&model.ExternalWorkload{}).Where("execution_id = ?", c.Execution.ID).Update("container_id", "corrupt").Error; err != nil {
		t.Fatal(err)
	}
	if err = demo.finishExternal(t.Context(), last); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("corrupt durable receipt released capacity")
	}
	if err = db.Model(&model.ExternalWorkload{}).Where("execution_id = ?", c.Execution.ID).Update("container_id", e.ContainerID).Error; err != nil {
		t.Fatal(err)
	}
	assertExternalIdle(t, a) // reservation releases only with final DB transaction
	if err = demo.finishExternal(t.Context(), last); err != nil {
		t.Fatal(err)
	}
	if err = demo.finishExternal(t.Context(), last); !errors.Is(err, ErrStale) {
		t.Fatal("double finish")
	}
	leasePhase(t, db, c.Execution.ID, Terminal)
	next, nextGuard := claim(t, a)
	defer nextGuard.Close()
	if next.Session.ID != second.ID {
		t.Fatal("waiting work not released")
	}
}

func TestExternalActivationAndTerminalRollback(t *testing.T) {
	db, _ := pgDB(t)
	f := newFixture(t, db)
	setPlatform(t, db, func(p *model.PlatformQuotaConfig) { p.UserCeiling.Active = n(1) })
	session, _ := f.queueProbe(t, "activated")
	f.queue(t, "wait")
	a, b := externalStore(t, db), externalStore(t, db)
	c, g := claimExternal(t, a)
	defer g.Close()
	p := externalPlan(c)
	id := externalID(c, p)
	if err := a.planExternal(t.Context(), c, p); err != nil {
		t.Fatal(err)
	}
	if err := a.createExternalIntent(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if err := a.bindExternalUID(t.Context(), c, id); err != nil {
		t.Fatal(err)
	}
	if err := a.activateExternalIntent(t.Context(), c, id); err != nil {
		t.Fatal(err)
	}
	if err := a.activateExternalIntent(t.Context(), c, id); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("duplicate activation request")
	}
	if err := a.recordExternalActivation(t.Context(), c, id); err != nil {
		t.Fatal(err)
	}
	if err := a.recordExternalActivation(t.Context(), c, id); err != nil {
		t.Fatal("idempotent activation acknowledgment", err)
	}
	if stop, err := a.heartbeatExternal(t.Context(), c); stop != "" || err != nil {
		t.Fatal(stop, err)
	}
	f.request(t, "POST", "/odata/Sessions("+session.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	if stop, err := a.heartbeatExternal(t.Context(), c); stop != model.Cancelled || err != nil {
		t.Fatal("cancellation not observed", stop, err)
	}
	if err := a.beginExternalCleanup(t.Context(), c, model.Failed); err != nil {
		t.Fatal(err)
	}
	e := syntheticTerminal(id, "Failed", 0) // graceful exit after cancellation
	digest, err := a.recordExternalTermination(t.Context(), c, e)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := a.recordExternalTermination(t.Context(), c, e); again != digest || err != nil {
		t.Fatal("duplicate terminal observation not idempotent", err)
	}
	changed := e
	changed.ContainerID = "synthetic://other"
	if _, err := a.recordExternalTermination(t.Context(), c, changed); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("terminal evidence overwritten")
	}
	if err := a.confirmExternalCleanup(t.Context(), c, CleanupEvidence{Identity: id, TerminalDigest: digest}); err != nil {
		t.Fatal(err)
	}
	if err := a.confirmExternalCleanup(t.Context(), c, CleanupEvidence{Identity: id, TerminalDigest: digest}); err != nil {
		t.Fatal("duplicate cleanup proof", err)
	}
	if err := db.Callback().Create().Before("gorm:create").Register("test:fail-external-final", func(tx *gorm.DB) {
		if tx.Statement.Schema != nil && tx.Statement.Schema.Table == "session_events" {
			tx.AddError(errors.New("synthetic event failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.finishExternal(t.Context(), c); err == nil {
		t.Fatal("terminal event failure not rolled back")
	}
	leasePhase(t, db, c.Execution.ID, Cleaning)
	assertExternalIdle(t, b)
	if err := db.Callback().Create().Remove("test:fail-external-final"); err != nil {
		t.Fatal(err)
	}
	if err := a.finishExternal(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	var s model.Session
	if err := db.Take(&s, "id = ?", session.ID).Error; err != nil || s.Status != model.Cancelled {
		t.Fatal("wrong terminal result", s.Status, err)
	}
	if err := a.finishExternal(t.Context(), c); !errors.Is(err, ErrStale) {
		t.Fatal("duplicate terminal")
	}
}

func TestExternalNoCreateRecoveryAndRevocation(t *testing.T) {
	db, _ := pgDB(t)
	f := newFixture(t, db)
	f.queueProbe(t, "before create")
	a, b := externalStore(t, db), externalStore(t, db)
	c, g := claimExternal(t, a)
	defer g.Close()
	p := externalPlan(c)
	if err := a.planExternal(t.Context(), c, p); err != nil {
		t.Fatal(err)
	}
	if got := f.request(t, "GET", "/odata/$metadata", "", 200).Body.String(); strings.Contains(got, "ExternalWorkload") {
		t.Fatal("external receipt exposed in OData metadata")
	}
	// Revocation before creation must prevent the provider request.
	if err := db.Where("user_id = ? AND team_id = ?", f.scope.Owner, f.scope.Team).Delete(&model.Membership{}).Error; err != nil {
		t.Fatal(err)
	}
	if err := a.createExternalIntent(t.Context(), c); !errors.Is(err, ErrStale) {
		t.Fatal("revocation not checked before create")
	}
	expireExternal(t, db, c)
	g.Close()
	cur, guard := recoverExternal(t, b)
	defer guard.Close()
	if err := b.finishExternal(t.Context(), cur); err != nil {
		t.Fatal("no create intent means safe release", err)
	}
	leasePhase(t, db, c.Execution.ID, Terminal)
}

func TestExternalTerminalEvidenceValidation(t *testing.T) {
	e := syntheticTerminal(ExternalIdentity{}, "Succeeded", 0)
	if _, err := e.digest(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*TerminalEvidence){
		func(x *TerminalEvidence) { x.ContainerID = "" },
		func(x *TerminalEvidence) { x.FinishedAt = time.Time{} },
		func(x *TerminalEvidence) { x.StartedAt = x.FinishedAt.Add(time.Second) },
		func(x *TerminalEvidence) { x.Phase = "Running" },
		func(x *TerminalEvidence) { x.Reason = "ContainerStatusUnknown" },
		func(x *TerminalEvidence) { x.ExitCode = 1 },
	} {
		bad := e
		change(&bad)
		if _, err := bad.digest(); !errors.Is(err, ErrExternalUncertain) {
			t.Fatal("bad terminal evidence accepted")
		}
	}
}
