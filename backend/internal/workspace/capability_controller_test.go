package workspace

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"gorm.io/gorm"
)

func TestCapabilityControllerDerivesAndSerializesOperations(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		f.allocate()
		p := capabilityPlan(f, kube.WorkspaceTransferActor, kube.WorkspaceLaunchCapability)
		provider, _ := managerProvider(t, p)
		m := CapabilityManager{Journal: f.j, Provider: provider, Audience: "fixture-api"}
		drift := false
		guard := func(context.Context) error {
			if drift {
				return ErrUncertain
			}
			return nil
		}
		c, e := NewCapabilityController(m, f.ref.Binding, p.ControlNamespace, p.ControlNamespaceUID, guard)
		if db.Dialector.Name() != "postgres" {
			if e == nil {
				t.Fatal("non-Postgres controller accepted")
			}
			return
		}
		ok(t, e)
		r := f.ref
		ctx := f.ctx
		second, e := NewCapabilityController(m, r.Binding, p.ControlNamespace, p.ControlNamespaceUID, guard)
		ok(t, e)
		limited, e := NewCapabilityControllerWithConcurrency(m, r.Binding, p.ControlNamespace, p.ControlNamespaceUID, guard, 1)
		ok(t, e)
		if _, e = NewCapabilityControllerWithConcurrency(m, r.Binding, p.ControlNamespace, p.ControlNamespaceUID, guard, 5); e == nil {
			t.Fatal("pool-exhausting concurrency accepted")
		}
		limited.slots <- struct{}{}
		_, e = limited.AcquireStep(ctx, r, p.Actor, p.Mode)
		<-limited.slots
		if !errors.Is(e, ErrCapabilityBusy) || provider.creates != 0 {
			t.Fatal("saturated controller entered provider", e)
		}

		// A management operation in another controller replica must not
		// overlap provider creates or even begin another token intent.
		entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		go func() {
			finished <- c.withOperation(ctx, r, func(kube.PhaseGuard) error {
				close(entered)
				<-release
				return nil
			})
		}()
		select {
		case <-entered:
		case e := <-finished:
			t.Fatal("first operation did not obtain lock", e)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		_, e = second.AcquireStep(ctx, r, p.Actor, p.Mode)
		close(release)
		ok(t, <-finished)
		if !errors.Is(e, ErrCapabilityBusy) || provider.creates != 0 {
			t.Fatal("concurrent controller entered provider", e)
		}
		foreign := r
		foreign.HolderID = uuid.New()
		if _, e = c.AcquireStep(ctx, foreign, p.Actor, p.Mode); e == nil {
			t.Fatal("foreign holder accepted")
		}
		foreign = r
		foreign.ExecutionID = uuid.New()
		if _, e = c.AcquireStep(ctx, foreign, p.Actor, p.Mode); e == nil {
			t.Fatal("foreign execution accepted")
		}
		if _, e = c.AcquireStep(ctx, r, "custom", p.Mode); e == nil {
			t.Fatal("unreviewed role accepted")
		}
		if _, e = c.AcquireStep(ctx, r, kube.WorkspaceAgentActor, p.Mode); e == nil {
			t.Fatal("agent granted before stage")
		}
		if _, e = c.AcquireStep(ctx, r, kube.WorkspaceReclaimActor, kube.WorkspaceCleanupCapability); e == nil {
			t.Fatal("reclaim granted before stop proof")
		}
		drift = true
		if _, e = c.AcquireStep(ctx, r, p.Actor, p.Mode); e == nil || provider.creates != 0 {
			t.Fatal("drifted install created grant")
		}
		drift = false
		provider.loseToken = true
		// Lost first external create, then three successful steps:
		// recover its exact UID, create role and create binding.
		if _, e = c.AcquireStep(ctx, r, p.Actor, p.Mode); e == nil || provider.creates != 1 {
			t.Fatal("lost create accepted")
		}
		for i := 0; i < 3; i++ {
			res, e := c.AcquireStep(ctx, r, p.Actor, p.Mode)
			ok(t, e)
			if res.Ready || res.RetireDigest != "" || res.Plan != p {
				t.Fatal("unexpected derived plan or handoff", i)
			}
		}
		if _, e = c.AcquireStep(ctx, r, p.Actor, p.Mode); e == nil || provider.tokens != 1 {
			t.Fatal("lost token accepted")
		}
		res, e := c.AcquireStep(ctx, r, p.Actor, p.Mode)
		ok(t, e)
		d := grantDigestForTest(t, p)
		if res.RetireDigest != d || res.Ready || res.Token.BearerToken() != "" || provider.tokens != 1 {
			t.Fatal("ambiguous token replayed")
		}
		if _, e = c.RetireStep(ctx, r, kube.WorkspaceAgentActor, d); e == nil {
			t.Fatal("foreign actor retired grant")
		}
		if _, e = c.RetireStep(ctx, r, p.Actor, strings.Repeat("a", 64)); e == nil {
			t.Fatal("invented grant retired")
		}
		drift = true
		if done, e := c.RetireStep(ctx, r, p.Actor, d); e == nil || done {
			t.Fatal("lost delete response accepted")
		}
		for i := 0; i < 5; i++ {
			done, e := c.RetireStep(ctx, r, p.Actor, d)
			ok(t, e)
			if done {
				break
			}
			if i == 4 {
				t.Fatal("retirement did not finish")
			}
		}
		drift = false
		// Rotation is derived from the exact retired generation. The old
		// digest remains idempotent and can never retire the new grant.
		p.Generation++
		provider.loseToken = false
		var acquired CapabilityControllerResult
		for i := 0; i < 5; i++ {
			acquired, e = c.AcquireStep(ctx, r, p.Actor, p.Mode)
			ok(t, e)
			if acquired.Plan != p {
				t.Fatal("incorrect generation or pinned plan")
			}
			if acquired.Ready {
				break
			}
		}
		if !acquired.Ready || acquired.Token.BearerToken() != "synthetic-private-token" || provider.tokens != 2 {
			t.Fatal("missing second generation handoff")
		}
		raw, e := json.Marshal(acquired)
		ok(t, e)
		if strings.Contains(string(raw), "synthetic-private-token") {
			t.Fatal("bearer serialized")
		}
		if done, e := c.RetireStep(ctx, r, p.Actor, d); !done || e != nil {
			t.Fatal("retirement retry did not remain idempotent", e)
		}
		secondDigest := grantDigestForTest(t, p)
		res, e = c.AcquireStep(ctx, r, p.Actor, p.Mode)
		ok(t, e)
		if res.Ready || res.RetireDigest != secondDigest || provider.tokens != 2 {
			t.Fatal("new grant lost on old retirement retry")
		}
		for i := 0; i < 5; i++ {
			done, e := c.RetireStep(ctx, r, p.Actor, secondDigest)
			ok(t, e)
			if done {
				return
			}
		}
		t.Fatal("second grant did not retire")
	})
}

func TestCapabilityControllerSuccessorRetiresPriorActor(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		if db.Dialector.Name() != "postgres" {
			t.Skip("requires PostgreSQL advisory lock")
		}
		f := makeFixture(t, db)
		f.allocate()
		r, ctx := f.ref, f.ctx
		p := capabilityPlan(f, kube.WorkspaceTransferActor, kube.WorkspaceLaunchCapability)
		provider, _ := managerProvider(t, p)
		provider.loseCreate, provider.loseDelete = false, false
		m := CapabilityManager{Journal: f.j, Provider: provider, Audience: "fixture-api"}
		c, e := NewCapabilityController(m, r.Binding, p.ControlNamespace, p.ControlNamespaceUID, func(context.Context) error { return nil })
		ok(t, e)
		for i := 0; i < 4; i++ {
			res, e := c.AcquireStep(ctx, r, p.Actor, p.Mode)
			ok(t, e)
			if res.Ready != (i == 3) || res.Plan != p {
				t.Fatal("unexpected initial grant")
			}
		}
		stage := f.start(Stage)
		next := r
		next.HolderID = uuid.New()
		next.Fence++
		// The separate management lock serializes even an old controller
		// HTTP request that survives a change of worker fence.
		entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		go func() {
			finished <- c.withOperation(ctx, r, func(kube.PhaseGuard) error { close(entered); <-release; return nil })
		}()
		select {
		case <-entered:
		case e := <-finished:
			t.Fatal(e)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		e = db.Model(&model.WorkerLease{}).Where("execution_id = ?", r.ExecutionID).Updates(map[string]any{"holder_id": next.HolderID, "fence": next.Fence, "expires_at": time.Now().Add(time.Minute)}).Error
		if e != nil {
			close(release)
			<-finished
			t.Fatal(e)
		}
		e = f.j.Recover(ctx, next)
		if e != nil {
			close(release)
			<-finished
			t.Fatal(e)
		}
		_, e = c.AcquireStep(ctx, next, p.Actor, kube.WorkspaceCleanupCapability)
		close(release)
		ok(t, <-finished)
		if !errors.Is(e, ErrCapabilityBusy) {
			t.Fatal("successor overlapped old management operation", e)
		}
		if _, e = c.AcquireStep(ctx, r, p.Actor, p.Mode); e == nil {
			t.Fatal("stale holder retained access")
		}
		d := grantDigestForTest(t, p)
		res, e := c.AcquireStep(ctx, next, p.Actor, kube.WorkspaceCleanupCapability)
		ok(t, e)
		if res.RetireDigest != d || res.Ready {
			t.Fatal("successor did not identify original grant")
		}
		for i := 0; i < 4; i++ {
			done, e := c.RetireStep(ctx, next, p.Actor, d)
			ok(t, e)
			if done != (i == 3) {
				t.Fatal("unexpected retirement step")
			}
		}
		if _, e = c.AcquireStep(ctx, next, p.Actor, p.Mode); e == nil {
			t.Fatal("successor obtained launch permission")
		}
		if _, e = c.AcquireStep(ctx, next, kube.WorkspaceAgentActor, kube.WorkspaceCleanupCapability); e == nil {
			t.Fatal("successor obtained unrelated cleanup actor")
		}
		p.HolderID, p.Fence, p.Mode = next.HolderID, next.Fence, kube.WorkspaceCleanupCapability
		for i := 0; i < 4; i++ {
			res, e := c.AcquireStep(ctx, next, p.Actor, p.Mode)
			ok(t, e)
			if res.Plan != p || res.Ready != (i == 3) {
				t.Fatal("successor plan was not exact cleanup-only")
			}
		}
		f.ref = next
		f.stop(stage, false)
		d = grantDigestForTest(t, p)
		for i := 0; i < 4; i++ {
			done, e := c.RetireStep(ctx, next, p.Actor, d)
			ok(t, e)
			if done != (i == 3) {
				t.Fatal("unexpected successor retirement step")
			}
		}
		ok(t, f.j.RequestReclaim(ctx, next, f.reclaimProof(f.bound)))
		ok(t, f.j.ObserveReclaimed(ctx, next, f.reclaimProof(f.bound)))
		ok(t, f.j.Finish(ctx, next))
	})
}

// Lose the second provider response, after the first independently
// journaled effect has committed, in the same bounded controller call.
type batchFaultCapabilityProvider struct {
	*faultCapabilityProvider
	loseSecond bool
}

func (p *batchFaultCapabilityProvider) CreateCapabilityObject(ctx context.Context, plan kube.WorkspaceCapabilityPlan, i int, g kube.PhaseGuard) (kube.WorkspaceCapabilityObjectReceipt, error) {
	id, e := p.faultCapabilityProvider.CreateCapabilityObject(ctx, plan, i, g)
	if e == nil && i == 1 && p.loseSecond {
		p.loseSecond = false
		return kube.WorkspaceCapabilityObjectReceipt{}, errors.New("lost second create response")
	}
	return id, e
}
func TestCapabilityAcquisitionBatchPreservesJournalRecovery(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		f.allocate()
		p := capabilityPlan(f, kube.WorkspaceTransferActor, kube.WorkspaceLaunchCapability)
		provider, _ := managerProvider(t, p)
		provider.loseCreate = false
		provider.loseDelete = false
		provider.loseToken = true
		fault := &batchFaultCapabilityProvider{faultCapabilityProvider: provider, loseSecond: true}
		m := CapabilityManager{Journal: f.j, Provider: fault, Audience: "fixture-api"}
		guard := func(context.Context) error { return nil }
		c, e := NewCapabilityControllerWithAcquisitionBatch(m, f.ref.Binding, p.ControlNamespace, p.ControlNamespaceUID, guard, 2, 2)
		if db.Dialector.Name() != "postgres" {
			if e == nil {
				t.Fatal("non-Postgres bounded controller accepted")
			}
			return
		}
		ok(t, e)
		for _, n := range []int{0, 3, -1} {
			if _, e = NewCapabilityControllerWithAcquisitionBatch(m, f.ref.Binding, p.ControlNamespace, p.ControlNamespaceUID, guard, 2, n); e == nil {
				t.Fatal("unbounded batch accepted")
			}
		}
		ctx, r := f.ctx, f.ref
		if res, e := c.AcquireStep(ctx, r, p.Actor, p.Mode); e == nil || res.Ready || res.Token.BearerToken() != "" || provider.creates != 2 || provider.tokens != 0 {
			t.Fatal("lost second create exposed progress/token")
		}
		d := grantDigestForTest(t, p)
		state, e := m.state(ctx, r, d)
		ok(t, e)
		if state.Objects[0].ObservedAt == nil || state.Objects[1].CreateRequestedAt == nil || state.Objects[1].ObservedAt != nil || state.Objects[2].CreateRequestedAt != nil {
			t.Fatal("batch did not retain exact partial journal")
		}
		res, e := c.AcquireStep(ctx, r, p.Actor, p.Mode)
		ok(t, e)
		if res.Ready || res.Plan != p || provider.creates != 3 || provider.tokens != 0 {
			t.Fatal("lost create retried or batch unexpectedly issued token")
		}
		if res, e = c.AcquireStep(ctx, r, p.Actor, p.Mode); e == nil || res.Ready || provider.tokens != 1 {
			t.Fatal("lost token accepted")
		}
		res, e = c.AcquireStep(ctx, r, p.Actor, p.Mode)
		ok(t, e)
		if res.RetireDigest != d || provider.tokens != 1 || res.Token.BearerToken() != "" {
			t.Fatal("lost token was reissued")
		}
		for i := 0; i < 5; i++ {
			done, e := c.RetireStep(ctx, r, p.Actor, d)
			ok(t, e)
			if done {
				break
			}
			if i == 4 {
				t.Fatal("exact revocation did not complete")
			}
		}
		p.Generation++
		provider.loseToken = false
		res, e = c.AcquireStep(ctx, r, p.Actor, p.Mode)
		ok(t, e)
		if res.Ready || provider.creates != 5 || provider.tokens != 1 {
			t.Fatal("first bounded creation exceeded two steps")
		}
		res, e = c.AcquireStep(ctx, r, p.Actor, p.Mode)
		ok(t, e)
		if !res.Ready || res.Plan != p || provider.creates != 6 || provider.tokens != 2 || res.Token.BearerToken() != "synthetic-private-token" {
			t.Fatal("bounded successful token handoff incorrect")
		}
		d = grantDigestForTest(t, p)
		for i := 0; i < 5; i++ {
			done, e := c.RetireStep(ctx, r, p.Actor, d)
			ok(t, e)
			if done {
				break
			}
			if i == 4 {
				t.Fatal("rotated generation retirement did not complete")
			}
		}
		p.Generation++
		short, cancel := context.WithTimeout(ctx, 15*time.Second)
		res, e = c.AcquireStep(short, r, p.Actor, p.Mode)
		cancel()
		ok(t, e)
		if res.Ready || provider.creates != 7 || provider.tokens != 2 {
			t.Fatal("second step began with insufficient deadline budget")
		}
		d = grantDigestForTest(t, p)
		state, e = m.state(ctx, r, d)
		ok(t, e)
		if state.Objects[0].ObservedAt == nil || state.Objects[1].CreateRequestedAt != nil {
			t.Fatal("low-budget batch left another create intent")
		}
		res, e = c.AcquireStep(ctx, r, p.Actor, p.Mode)
		ok(t, e)
		if res.Ready || provider.creates != 9 || provider.tokens != 2 {
			t.Fatal("later full-budget batch incorrect")
		}
		res, e = c.AcquireStep(ctx, r, p.Actor, p.Mode)
		ok(t, e)
		if !res.Ready || provider.tokens != 3 {
			t.Fatal("full-budget token handoff failed")
		}
		for i := 0; i < 5; i++ {
			done, e := c.RetireStep(ctx, r, p.Actor, d)
			ok(t, e)
			if done {
				break
			}
			if i == 4 {
				t.Fatal("short-budget generation retirement did not complete")
			}
		}
	})
}
