package leaseworker

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

type neverWorkerCapabilities struct{ calls int }

func (s *neverWorkerCapabilities) Active(context.Context, workspace.Ref) ([]workspace.ActiveCapability, error) {
	s.calls++
	return nil, workspace.ErrUncertain
}
func (s *neverWorkerCapabilities) Acquire(context.Context, workspace.Ref, kube.WorkspacePlan, kube.BoundWorkspace, string, string) (scopedWorkspaceAcquisition, error) {
	s.calls++
	return scopedWorkspaceAcquisition{}, workspace.ErrUncertain
}
func (s *neverWorkerCapabilities) Retire(context.Context, workspace.Ref, string, string) (bool, error) {
	s.calls++
	return false, workspace.ErrUncertain
}

// An actual worker loop must not query an idle installation, claim on
// drift, or use drift as an excuse to abandon an expired cancellation.
func TestPrivateWorkspaceWorkerIdleDriftAndRecovery(t *testing.T) {
	db, _ := pgDB(t)
	f, template := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	store := wsStore(t, db, binding, template)
	result := &resultControllerFixture{journal: workspace.New(db)}
	source := &neverWorkerCapabilities{}
	checks := 0
	guard := func(context.Context) error { checks++; return workspace.ErrUncertain }
	w, e := newWorkspaceWorkerWithSource(workspaceDriver{store: store, result: result}, source, guard)
	if e != nil {
		t.Fatal(e)
	}
	w.poll = time.Millisecond
	ctx := t.Context()
	if e = w.claimOne(ctx); !errors.Is(e, ErrIdle) || checks != 0 {
		t.Fatal("idle queue checked installation", e)
	}
	session, x := queueWorkspace(t, f, binding)
	if e = w.claimOne(ctx); !errors.Is(e, workspace.ErrUncertain) || checks != 1 {
		t.Fatal("drifted claim was not refused", e)
	}
	assertWorkspaceNonterminal(t, db, session.ID, x.ID, model.Queued)
	var leases int64
	if e = db.Model(&model.WorkerLease{}).Where("execution_id = ?", x.ID).Count(&leases).Error; e != nil || leases != 0 {
		t.Fatal("drifted installation reserved capacity", e)
	}
	// Simulate a previous independently verified worker losing its
	// process after allocation was planned but before any provider I/O.
	c, g, e := store.claimWorkspace(ctx)
	if e != nil {
		t.Fatal(e)
	}
	f.request(t, "POST", "/odata/Sessions("+session.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	expireExternal(t, db, c)
	g.Close()
	successor := wsStore(t, db, binding, template)
	other, e := newWorkspaceWorkerWithSource(workspaceDriver{store: successor, result: result}, source, guard)
	if e != nil {
		t.Fatal(e)
	}
	other.poll = time.Millisecond
	if e = other.recoverOne(ctx); e != nil {
		t.Fatal("drifted installation stranded cancellation", e)
	}
	assertStatus(t, db, session.ID, x.ID, model.Cancelled)
	if checks != 1 || source.calls != 0 || result.finishes != 1 || result.observes != 0 {
		t.Fatal("recovery attempted new launch or replay")
	}
	if e = other.recoverOne(ctx); !errors.Is(e, ErrIdle) {
		t.Fatal("terminal attempt recovered twice", e)
	}
}

// A missing provider response must yield the process without releasing its
// reserved capacity. Recovery can later positively reconcile the exact
// durable allocation intent. Cancellation of the process likewise leaves
// the worker lease and journal for a new fence.
func TestPrivateWorkspaceWorkerBoundedUncertainty(t *testing.T) {
	db, _ := pgDB(t)
	f, template := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	store := wsStore(t, db, binding, template)
	session, x := queueWorkspace(t, f, binding)
	ctx := t.Context()
	c, g, e := store.claimWorkspace(ctx)
	if e != nil {
		t.Fatal(e)
	}
	result := &resultControllerFixture{journal: workspace.New(db)}
	source := &neverWorkerCapabilities{}
	w, e := newWorkspaceWorkerWithSource(workspaceDriver{store: store, result: result}, source, syntheticLaunchGuard)
	if e != nil {
		t.Fatal(e)
	}
	w.poll = time.Millisecond
	// Unavailable provider, after exact create intent. Repeated reads
	// cannot confirm creation or absence. The loop must not spin forever.
	if e = w.runAttempt(ctx, c, g, false); !errors.Is(e, errWorkspaceDeferred) {
		t.Fatal("ambiguous attempt not deferred", e)
	}
	if g.conn != nil || result.finishes != 0 || source.calls != 0 {
		t.Fatal("guard leaked or reservation finalized")
	}
	var l model.WorkerLease
	if e = db.Take(&l, "execution_id = ?", x.ID).Error; e != nil || l.Phase == Terminal || l.ReservedCPUMilli <= 0 || l.ReservedMemoryMiB <= 0 {
		t.Fatal("ambiguous capacity released", e)
	}
	var row model.ExecutionWorkspace
	if e = db.Take(&row, "execution_id = ?", x.ID).Error; e != nil || row.ClaimCreateRequestedAt == nil || row.BoundAt != nil {
		t.Fatal("durable ambiguous intent absent", e)
	}
	assertWorkspaceNonterminal(t, db, session.ID, x.ID, model.Running)
	again, e := store.tryGuard(ctx, x.ID)
	if e != nil {
		t.Fatal("execution guard not released", e)
	}
	again.Close()
	// A process shutdown before a fresh attempt also releases only its
	// local advisory lock. No synthetic cleanup success is recorded.
	// Use the original holder's still-reserved attempt to exercise
	// shutdown without altering the quota policy.
	again, e = store.tryGuard(ctx, x.ID)
	if e != nil {
		t.Fatal(e)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if e = w.runAttempt(stopped, c, again, false); e == nil {
		t.Fatal("shutdown unexpectedly reported success")
	}
	if again.conn != nil || result.finishes != 0 {
		t.Fatal("shutdown released result")
	}
	assertWorkspaceNonterminal(t, db, session.ID, x.ID, model.Running)
}

type autoReclaimFixtureClaims struct {
	*provisionFixtureClaims
	pv **core.PersistentVolume
}

func (c autoReclaimFixtureClaims) Patch(ctx context.Context, n string, pt types.PatchType, raw []byte, o meta.PatchOptions, sub ...string) (*core.PersistentVolumeClaim, error) {
	out, e := c.provisionFixtureClaims.Patch(ctx, n, pt, raw, o, sub...)
	if e == nil {
		// The disposable CSI fixture now reports normal provider removal
		// after exact finalizer mutation. The actual reclaimer still has
		// to observe independent positive PVC/PV absence.
		c.obj = nil
		*c.pv = nil
	}
	return out, e
}

// The worker loop drives the genuine DB-backed manager and scoped
// coordinator through a lost delete response, reclaimer grant retirement
// and terminal result acknowledgement. Kubernetes is a fixture here;
// hosted combined tests independently exercise actual CSI.
func TestPrivateWorkspaceWorkerRunsScopedCancellationToTerminal(t *testing.T) {
	db, dsn := pgDB(t)
	f, template := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	store := wsStore(t, restrictedWorkspaceDB(t, db, dsn), binding, template)
	session, x := queueWorkspace(t, f, binding)
	ctx := t.Context()
	c, g, e := store.claimWorkspace(ctx)
	if e != nil {
		t.Fatal(e)
	}
	j := workspace.New(db)
	_, _, plan, e := store.workspaceRecord(ctx, c, g)
	if e != nil {
		t.Fatal(e)
	}
	api, reclaimer, claims, pv := workspaceProviderFixture(t, plan)
	claims.loseCreate = false
	if _, e = store.provisionWorkspace(ctx, c, g, api); e != nil {
		t.Fatal(e)
	}
	reclaimer.Claims = autoReclaimFixtureClaims{claims, pv}
	provider := &scopedCapabilityFixtureProvider{objects: map[string]map[int]kube.WorkspaceCapabilityObjectReceipt{}}
	controller, e := workspace.NewCapabilityController(workspace.CapabilityManager{Journal: j, Provider: provider, Audience: "fixture-api"}, binding, "delegrove-workspace-control-fixture", types.UID(uuid.NewString()), syntheticLaunchGuard)
	if e != nil {
		t.Fatal(e)
	}
	source := &scopedCapabilitySourceFixture{c: controller, reclaimer: reclaimer}
	result := &resultControllerFixture{journal: j, loseAck: true}
	w, e := newWorkspaceWorkerWithSource(workspaceDriver{store: store, storage: api, result: result}, source, syntheticLaunchGuard)
	if e != nil {
		t.Fatal(e)
	}
	w.poll = time.Millisecond
	f.request(t, "POST", "/odata/Sessions("+session.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	if e = w.runAttempt(ctx, c, g, false); e != nil {
		t.Fatal("scoped worker failed exact cleanup", e)
	}
	if g.conn != nil || result.finishes != 1 || result.observes != 0 || claims.deletes != 1 || claims.patches != 1 || claims.obj != nil || *pv != nil || len(provider.issued) != 1 || provider.issued[0].Actor != kube.WorkspaceReclaimActor || provider.issued[0].Mode != kube.WorkspaceCleanupCapability {
		t.Fatal("wrong scoped cleanup outcome")
	}
	var grants []model.WorkspaceCapabilityGrant
	if e = db.Where("execution_id = ?", x.ID).Find(&grants).Error; e != nil || len(grants) != 1 || grants[0].RevokedAt == nil || grants[0].RevocationDigest == "" {
		t.Fatal("finalized without revocation")
	}
	assertStatus(t, db, session.ID, x.ID, model.Cancelled)
}

// The actual long-lived scheduler loop recovers first and refuses a
// separate queued attempt when the new-claim installation guard fails.
func TestPrivateWorkspaceWorkerRunRecoversBeforeNewClaim(t *testing.T) {
	db, dsn := pgDB(t)
	f, template := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	workerDB := restrictedWorkspaceDB(t, db, dsn)
	store := wsStore(t, workerDB, binding, template)
	session, x := queueWorkspace(t, f, binding)
	c, g, e := store.claimWorkspace(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	f.request(t, "POST", "/odata/Sessions("+session.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	expireExternal(t, db, c)
	g.Close()
	queued, qx := queueWorkspace(t, f, binding)
	successor := wsStore(t, workerDB, binding, template)
	result := &resultControllerFixture{journal: workspace.New(db)}
	source := &neverWorkerCapabilities{}
	var checked atomic.Int32
	w, e := newWorkspaceWorkerWithSource(workspaceDriver{store: successor, result: result}, source, func(context.Context) error { checked.Add(1); return workspace.ErrUncertain })
	if e != nil {
		t.Fatal(e)
	}
	w.poll = time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	finished := make(chan struct{})
	go func() { defer close(finished); w.Run(ctx) }()
	defer func() { cancel(); <-finished }()
	for checked.Load() == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("worker loop did not finish recovery and check queued work")
		case <-time.After(20 * time.Millisecond):
		}
	}
	cancel()
	<-finished
	// Read counters only after worker shutdown; exact terminal row is
	// already committed before the second claim was checked.
	assertStatus(t, db, session.ID, x.ID, model.Cancelled)
	assertWorkspaceNonterminal(t, db, queued.ID, qx.ID, model.Queued)
	if result.finishes != 1 || source.calls != 0 {
		t.Fatal("worker loop leaked or repeated cleanup")
	}
	var leases int64
	if e = db.Model(&model.WorkerLease{}).Where("execution_id = ?", qx.ID).Count(&leases).Error; e != nil || leases != 0 {
		t.Fatal("drifted second claim reserved capacity", e)
	}
}

func assertWorkspaceNonterminal(t *testing.T, db *gorm.DB, session, execution uuid.UUID, want string) {
	t.Helper()
	var s model.Session
	var e model.Execution
	if err := db.Take(&s, "id = ?", session).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Take(&e, "id = ?", execution).Error; err != nil {
		t.Fatal(err)
	}
	if s.Status != want || e.Status != want || e.FinishedAt != nil {
		t.Fatalf("expected nonterminal %s: session=%s execution=%s", want, s.Status, e.Status)
	}
}

func TestWorkspaceReconcileDelayBoundsSuccessfulProgress(t *testing.T) {
	fast := 0
	for i := 0; i < workspaceMaxFastSteps; i++ {
		if got := workspaceReconcileDelay(time.Second, true, &fast); got != 0 || fast != i+1 {
			t.Fatalf("confirmed progress %d did not accelerate: %v %d", i, got, fast)
		}
	}
	if got := workspaceReconcileDelay(time.Second, true, &fast); got != time.Second || fast != 0 {
		t.Fatal("bounded burst did not restore normal poll")
	}
	if got := workspaceReconcileDelay(time.Second, true, &fast); got != 0 || fast != 1 {
		t.Fatal("fresh verified progress did not start new burst")
	}
	if got := workspaceReconcileDelay(time.Second, false, &fast); got != time.Second || fast != 0 {
		t.Fatal("pending/no-progress bypassed normal poll")
	}
}
