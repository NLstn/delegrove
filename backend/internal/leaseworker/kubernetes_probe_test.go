package leaseworker

import (
	"context"
	"errors"
	"testing"

	"github.com/nlstn/delegrove/backend/internal/model"
)

// The provider fake models ambiguous replies and observed provider status.
// It cannot certify a runtime. The real API/controller and CI sandbox smoke
// cover those contracts separately.
type probeFixture struct {
	id                                                                ExternalIdentity
	created, activated, absent                                        bool
	terminal                                                          *TerminalEvidence
	completeOnActivate                                                bool
	loseCreateReply, loseCleanupReply                                 bool
	createCalls, adoptCalls, activateCalls, cancelCalls, cleanupCalls int
	onActivate                                                        func()
}

func (p *probeFixture) plan(_ context.Context, c *Claim) (ExternalPlan, error) {
	plan := externalPlan(c)
	p.id = externalID(c, plan)
	return plan, nil
}
func (p *probeFixture) prepare(_ context.Context, _ *Claim, w *model.ExternalWorkload) (ExternalIdentity, error) {
	p.createCalls++
	if w.CreateRequestedAt == nil || p.created {
		return ExternalIdentity{}, ErrExternalUncertain
	}
	p.created = true
	if p.loseCreateReply {
		return ExternalIdentity{}, ErrExternalUncertain
	}
	return p.id, nil
}
func (p *probeFixture) adopt(_ context.Context, _ *Claim, w *model.ExternalWorkload) (ExternalIdentity, error) {
	p.adoptCalls++
	if !p.created || p.activated || p.absent || w.CreateRequestedAt == nil {
		return ExternalIdentity{}, ErrExternalUncertain
	}
	return p.id, nil
}
func (p *probeFixture) activate(_ context.Context, _ *Claim, w *model.ExternalWorkload) error {
	p.activateCalls++
	if !p.created || p.activated || w.ActivationRequestedAt == nil || identity(w) != p.id {
		return ErrExternalUncertain
	}
	p.activated = true
	if p.onActivate != nil {
		p.onActivate()
	}
	if p.completeOnActivate {
		e := syntheticTerminal(p.id, "Succeeded", 0)
		p.terminal = &e
	}
	return nil
}
func (p *probeFixture) observe(_ context.Context, w *model.ExternalWorkload) (*TerminalEvidence, error) {
	if p.absent || !p.created || identity(w) != p.id {
		return nil, ErrExternalUncertain
	}
	return p.terminal, nil
}
func (p *probeFixture) cancel(_ context.Context, w *model.ExternalWorkload) error {
	p.cancelCalls++
	if !p.created || p.absent || identity(w) != p.id {
		return ErrExternalUncertain
	}
	if p.terminal == nil {
		e := syntheticTerminal(p.id, "Failed", 0)
		p.terminal = &e
	}
	return nil
}
func (p *probeFixture) cleanup(_ context.Context, w *model.ExternalWorkload) (CleanupEvidence, error) {
	p.cleanupCalls++
	// The driver is never called for cleanup before durable positive
	// terminal evidence exists in the DB and matches the provider.
	e, err := persistedTerminal(w)
	if err != nil {
		return CleanupEvidence{}, err
	}
	if e.Identity != p.id || p.terminal == nil {
		return CleanupEvidence{}, ErrExternalUncertain
	}
	d, err := p.terminal.digest()
	if err != nil || d != w.TerminalDigest {
		return CleanupEvidence{}, ErrExternalUncertain
	}
	p.absent = true
	if p.loseCleanupReply {
		p.loseCleanupReply = false
		return CleanupEvidence{}, ErrExternalUncertain
	}
	return CleanupEvidence{Identity: p.id, TerminalDigest: d}, nil
}

func TestExternalCoordinatorSuccess(t *testing.T) {
	db, _ := pgDB(t)
	f := newFixture(t, db)
	session, execution := f.queueProbe(t, "synthetic success")
	store := externalStore(t, db)
	provider := &probeFixture{completeOnActivate: true}
	w := probeCoordinator{store: store, provider: provider}
	if err := w.runOne(t.Context()); err != nil {
		t.Fatal(err)
	}
	if provider.createCalls != 1 || provider.activateCalls != 1 || provider.cleanupCalls != 1 || provider.cancelCalls != 0 || !provider.absent {
		t.Fatalf("bad provider lifecycle: %+v", provider)
	}
	var s model.Session
	if err := db.Take(&s, "id = ?", session.ID).Error; err != nil || s.Status != model.Succeeded {
		t.Fatal(s.Status, err)
	}
	leasePhase(t, db, execution.ID, Terminal)
	var rec model.ExternalWorkload
	if err := db.Take(&rec, "execution_id = ?", execution.ID).Error; err != nil || rec.TerminalObservedAt == nil || rec.CleanupConfirmedAt == nil || rec.ActivatedAt == nil {
		t.Fatal("missing durable lifecycle", err)
	}
	if _, err := persistedTerminal(&rec); err != nil {
		t.Fatal("durable digest roundtrip", err)
	}
}

func TestExternalCoordinatorLostReplies(t *testing.T) {
	db, _ := pgDB(t)
	f := newFixture(t, db)
	setPlatform(t, db, func(p *model.PlatformQuotaConfig) { p.UserCeiling.Active = n(1) })
	first, execution := f.queueProbe(t, "lost create reply")
	second, _ := f.queue(t, "wait")
	a, b, c := externalStore(t, db), externalStore(t, db), externalStore(t, db)
	provider := &probeFixture{loseCreateReply: true, loseCleanupReply: true}
	if err := (probeCoordinator{a, provider}).runOne(t.Context()); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("create ambiguity unexpected", err)
	}
	if provider.createCalls != 1 || provider.activateCalls != 0 {
		t.Fatal("ambiguous create was retried or activated")
	}
	assertExternalIdle(t, b)
	// Simulate actual expired lease using database clock.
	expireExternal(t, db, &Claim{Execution: execution})
	if err := (probeCoordinator{b, provider}).recoverOne(t.Context()); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("cleanup ambiguity unexpected", err)
	}
	if provider.createCalls != 1 || provider.adoptCalls != 1 || provider.activateCalls != 0 || provider.cancelCalls != 1 || provider.cleanupCalls != 1 || !provider.absent {
		t.Fatalf("bad recovery lifecycle: %+v", provider)
	}
	leasePhase(t, db, execution.ID, Cleaning)
	assertExternalIdle(t, c)
	expireExternal(t, db, &Claim{Execution: execution})
	if err := (probeCoordinator{c, provider}).recoverOne(t.Context()); err != nil {
		t.Fatal(err)
	}
	if provider.createCalls != 1 || provider.activateCalls != 0 || provider.cleanupCalls != 2 {
		t.Fatal("recovery duplicated workload")
	}
	var s model.Session
	if err := db.Take(&s, "id = ?", first.ID).Error; err != nil || s.Status != model.Failed {
		t.Fatal(s.Status, err)
	}
	next, g := claim(t, a)
	defer g.Close()
	if next.Session.ID != second.ID {
		t.Fatal("capacity not released")
	}
}

func TestExternalCoordinatorCancellation(t *testing.T) {
	db, _ := pgDB(t)
	f := newFixture(t, db)
	session, _ := f.queueProbe(t, "cancel at activation")
	provider := &probeFixture{onActivate: func() {
		f.request(t, "POST", "/odata/Sessions("+session.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	}}
	if err := (probeCoordinator{externalStore(t, db), provider}).runOne(t.Context()); err != nil {
		t.Fatal(err)
	}
	if provider.cancelCalls != 1 || provider.cleanupCalls != 1 || !provider.absent {
		t.Fatal("cancel not cleaned")
	}
	var s model.Session
	if err := db.Take(&s, "id = ?", session.ID).Error; err != nil || s.Status != model.Cancelled {
		t.Fatal(s.Status, err)
	}
}
