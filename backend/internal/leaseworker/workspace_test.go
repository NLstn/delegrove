package leaseworker

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/api"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	core "k8s.io/api/core/v1"
	storage "k8s.io/api/storage/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func wsPtr[T any](v T) *T { return &v }

func workspaceFixture(t *testing.T, db *gorm.DB) (fixture, kube.WorkspacePlan) {
	f := newFixture(t, db)
	alias := "fixture"
	p := env.PlatformPolicy{ID: "platform", Version: 1, Image: "registry.example.test/runner@sha256:" + strings.Repeat("c", 64), CLI: env.OpenCodeVersion, AllowedModels: []string{alias}, Defaults: env.Preferences{Model: &alias}}
	if e := model.InstallEnvironmentBundle(db, model.EnvironmentBundle{Platform: &p, Teams: []model.TeamEnvironment{{TeamID: f.scope.Team, Version: 1, AllowedModels: []string{alias}}}}); e != nil {
		t.Fatal(e)
	}
	h, e := api.NewShared(db)
	if e != nil {
		t.Fatal(e)
	}
	f.handler = h
	sc := &storage.StorageClass{ObjectMeta: meta.ObjectMeta{Name: "synthetic-class", UID: types.UID(uuid.NewString())}, Provisioner: "test.csi.example", ReclaimPolicy: wsPtr(core.PersistentVolumeReclaimDelete), VolumeBindingMode: wsPtr(storage.VolumeBindingImmediate), Parameters: map[string]string{"csi.storage.k8s.io/fstype": "ext4"}}
	driver := &storage.CSIDriver{ObjectMeta: meta.ObjectMeta{Name: sc.Provisioner, UID: types.UID(uuid.NewString())}, Spec: storage.CSIDriverSpec{VolumeLifecycleModes: []storage.VolumeLifecycleMode{storage.VolumeLifecyclePersistent}}}
	pin, e := kube.InspectWorkspaceStorage(sc, driver, "ext4", 1024)
	if e != nil {
		t.Fatal(e)
	}
	return f, kube.WorkspacePlan{Namespace: "delegrove-sandbox-workspace-test", NamespaceUID: types.UID(uuid.NewString()), Storage: pin}
}

func queueWorkspace(t *testing.T, f fixture, binding string) (model.Session, model.Execution) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"Title": "Workspace scheduler synthetic fixture", "Repository": "https://github.com/example/synthetic", "RepositoryCommit": strings.Repeat("b", 40), "Prompt": "Synthetic only", "TeamID": f.scope.Team.String(), "ProfileID": f.profile.ID.String()})
	var session model.Session
	if e := json.Unmarshal(f.request(t, "POST", "/odata/Sessions", string(body), 201).Body.Bytes(), &session); e != nil {
		t.Fatal(e)
	}
	if model.ValidSharedAssignment(model.WorkspaceAdapter, binding) {
		t.Fatal("public assignment was enabled")
	}
	if _, e := api.NewSharedWithAdapter(f.db, model.WorkspaceAdapter, binding); e == nil {
		t.Fatal("public workspace API enabled")
	}
	// Only the disposable fixture sets the reserved adapter.
	if e := f.db.Model(&model.Session{}).Where("id = ?", session.ID).Updates(map[string]any{"execution_adapter": model.WorkspaceAdapter, "execution_binding": binding}).Error; e != nil {
		t.Fatal(e)
	}
	if e := f.db.Take(&session, "id = ?", session.ID).Error; e != nil {
		t.Fatal(e)
	}
	var x model.Execution
	if e := f.db.Take(&x, "session_id = ?", session.ID).Error; e != nil {
		t.Fatal(e)
	}
	return session, x
}

func wsStore(t *testing.T, db *gorm.DB, binding string, plan kube.WorkspacePlan) *Store {
	t.Helper()
	s, e := newWorkspaceStore(db, uuid.New(), time.Minute, 5*time.Minute, binding, plan)
	if e != nil {
		t.Fatal(e)
	}
	return s
}

func TestWorkspaceSchedulerGuardedRecovery(t *testing.T) {
	db, _ := pgDB(t)
	f, plan := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	a, b := wsStore(t, db, binding, plan), wsStore(t, db, binding, plan)
	foreign := wsStore(t, db, "sha256:"+strings.Repeat("d", 64), plan)
	sn, x := queueWorkspace(t, f, binding)
	if _, _, e := foreign.claimWorkspace(t.Context()); !errors.Is(e, ErrIdle) {
		t.Fatalf("foreign claimed: %v", e)
	}
	other := externalStore(t, db)
	if _, _, e := other.ClaimNext(t.Context()); !errors.Is(e, ErrIdle) {
		t.Fatalf("demo claimed: %v", e)
	}
	if _, _, e := other.claimKubernetesProbe(t.Context()); !errors.Is(e, ErrIdle) {
		t.Fatalf("probe claimed: %v", e)
	}
	preclaim := int64(12345)
	c, g, e := a.claimWorkspaceMeasured(t.Context(), &preclaim)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if c.Execution.ID != x.ID || c.Lease.Adapter != model.WorkspaceAdapter || c.Lease.Fence != 1 || c.Lease.PreclaimCheckMicros == nil || *c.Lease.PreclaimCheckMicros != preclaim {
		t.Fatal("wrong claim")
	}
	j := workspace.New(db)
	w, phases, e := j.Inspect(t.Context(), workspaceRef(c))
	if e != nil {
		t.Fatal(e)
	}
	if w.ClaimCreateRequestedAt != nil || len(phases) != 0 || w.LaunchHolderID != a.holder {
		t.Fatal("claim made external intent")
	}
	var allocation kube.WorkspacePlan
	if e = json.Unmarshal([]byte(w.PlanJSON), &allocation); e != nil {
		t.Fatal(e)
	}
	if allocation.SizeMiB <= 0 || allocation.SizeMiB > sn.ScratchMiB/2 || allocation.ExecutionID != x.ID {
		t.Fatal("wrong quota split")
	}
	if _, _, e = b.claimWorkspace(t.Context()); !errors.Is(e, ErrIdle) {
		t.Fatalf("duplicate claim: %v", e)
	}
	if cleaning, e := a.heartbeatWorkspace(t.Context(), c, g); cleaning || e != nil {
		t.Fatalf("heartbeat: %v %v", cleaning, e)
	}
	expireExternal(t, db, c)
	if _, _, e = b.recoverWorkspace(t.Context()); !errors.Is(e, ErrIdle) {
		t.Fatalf("recovered live guard: %v", e)
	}
	g.Close()
	if _, _, e = foreign.recoverWorkspace(t.Context()); !errors.Is(e, ErrIdle) {
		t.Fatalf("foreign recovered: %v", e)
	}
	r, rg, e := b.recoverWorkspace(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer rg.Close()
	if r.Lease.Fence != 2 || r.Lease.Phase != Cleaning || r.Lease.EndReason != model.UsageWorkerLost || r.Lease.PreclaimCheckMicros == nil || *r.Lease.PreclaimCheckMicros != preclaim {
		t.Fatalf("wrong recovered lease: %+v", r.Lease)
	}
	if e = j.RequestClaimCreate(t.Context(), workspaceRef(c)); e == nil {
		t.Fatal("stale holder created")
	}
	if e = j.RequestClaimCreate(t.Context(), workspaceRef(r)); e == nil {
		t.Fatal("recovered holder created")
	}
	if cleaning, e := b.heartbeatWorkspace(t.Context(), r, rg); !cleaning || e != nil {
		t.Fatalf("cleanup heartbeat: %v %v", cleaning, e)
	}
	if e = j.Finish(t.Context(), workspaceRef(r)); e != nil {
		t.Fatal(e)
	}
	if e = j.Finish(t.Context(), workspaceRef(r)); e == nil {
		t.Fatal("duplicate finish")
	}
	assertStatus(t, db, sn.ID, x.ID, model.Failed)
	var usage model.ExecutionUsage
	if e := db.Take(&usage, "execution_id = ?", x.ID).Error; e != nil || usage.PreclaimCheckMicros == nil || *usage.PreclaimCheckMicros != preclaim {
		t.Fatal("preclaim observation lost during fenced recovery", e)
	}
	var events int64
	if e = db.Model(&model.SessionEvent{}).Where("execution_id = ? AND kind = ? AND message LIKE ?", x.ID, "status", "Workspace execution %").Count(&events).Error; e != nil || events != 1 {
		t.Fatalf("terminal events: %d %v", events, e)
	}
}

func TestWorkspaceSchedulerLostClaimRetainsReservation(t *testing.T) {
	db, _ := pgDB(t)
	f, plan := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	a, b := wsStore(t, db, binding, plan), wsStore(t, db, binding, plan)
	sn, x := queueWorkspace(t, f, binding)
	c, g, e := a.claimWorkspace(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	j := workspace.New(db)
	if e = j.RequestClaimCreate(t.Context(), workspaceRef(c)); e != nil {
		t.Fatal(e)
	}
	expireExternal(t, db, c)
	g.Close()
	r, rg, e := b.recoverWorkspace(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer rg.Close()
	if e = j.Finish(t.Context(), workspaceRef(r)); e == nil {
		t.Fatal("unknown claim released reservation")
	}
	var lease model.WorkerLease
	if e = db.Take(&lease, "execution_id = ?", x.ID).Error; e != nil {
		t.Fatal(e)
	}
	if lease.Phase != Cleaning || lease.ReservedCPUMilli <= 0 {
		t.Fatal("reservation lost")
	}
	var current model.Session
	var attempt model.Execution
	if e = db.Take(&current, "id = ?", sn.ID).Error; e != nil {
		t.Fatal(e)
	}
	if e = db.Take(&attempt, "id = ?", x.ID).Error; e != nil {
		t.Fatal(e)
	}
	if current.Status != model.Running || attempt.Status != model.Running || attempt.FinishedAt != nil {
		t.Fatal("uncertain claim became terminal")
	}
}

func TestWorkspaceSchedulerInvalidEnvironmentAndCancellation(t *testing.T) {
	db, _ := pgDB(t)
	f, plan := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	a := wsStore(t, db, binding, plan)
	bad, bx := queueWorkspace(t, f, binding)
	if e := db.Model(&model.Session{}).Where("id = ?", bad.ID).Update("environment_digest", "broken").Error; e != nil {
		t.Fatal(e)
	}
	sn, x := queueWorkspace(t, f, binding)
	c, g, e := a.claimWorkspace(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if c.Execution.ID != x.ID {
		t.Fatal("invalid environment blocked another candidate")
	}
	var n int64
	if e = db.Model(&model.WorkerLease{}).Where("execution_id = ?", bx.ID).Count(&n).Error; e != nil || n != 0 {
		t.Fatal("invalid environment reserved capacity", e)
	}
	f.request(t, "POST", "/odata/Sessions("+sn.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	f.request(t, "POST", "/odata/Sessions("+sn.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	if cleaning, e := a.heartbeatWorkspace(t.Context(), c, g); !cleaning || e != nil {
		t.Fatalf("cancel heartbeat: %v %v", cleaning, e)
	}
	j := workspace.New(db)
	if e = j.RequestClaimCreate(t.Context(), workspaceRef(c)); e == nil {
		t.Fatal("cancelled attempt created")
	}
	if e = j.Finish(t.Context(), workspaceRef(c)); e != nil {
		t.Fatal(e)
	}
	assertStatus(t, db, sn.ID, x.ID, model.Cancelled)
}

func TestWorkspaceSchedulerAtomicClaimAndMissingJournal(t *testing.T) {
	db, _ := pgDB(t)
	f, plan := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	a, b := wsStore(t, db, binding, plan), wsStore(t, db, binding, plan)
	_, x := queueWorkspace(t, f, binding)
	type outcome struct {
		store *Store
		claim *Claim
		guard *Guard
		err   error
	}
	results := make(chan outcome, 2)
	for _, s := range []*Store{a, b} {
		go func(s *Store) { c, g, e := s.claimWorkspace(t.Context()); results <- outcome{s, c, g, e} }(s)
	}
	first, second := <-results, <-results
	if first.err != nil {
		first, second = second, first
	}
	if first.err != nil || !errors.Is(second.err, ErrIdle) || first.claim.Execution.ID != x.ID {
		t.Fatalf("concurrent claims: %v / %v", first.err, second.err)
	}
	defer first.guard.Close()
	if _, e := second.store.heartbeatWorkspace(t.Context(), first.claim, first.guard); !errors.Is(e, ErrStale) {
		t.Fatalf("foreign holder heartbeat: %v", e)
	}
	if _, e := first.store.heartbeatWorkspace(t.Context(), first.claim, nil); !errors.Is(e, ErrStale) {
		t.Fatalf("unguarded heartbeat: %v", e)
	}
	// Deliberate DB corruption in an isolated fixture: an absent journal
	// must not be interpreted by recovery as proof of no provider activity.
	if e := db.Where("execution_id = ?", x.ID).Delete(&model.ExecutionWorkspace{}).Error; e != nil {
		t.Fatal(e)
	}
	expireExternal(t, db, first.claim)
	first.guard.Close()
	if c, g, e := second.store.recoverWorkspace(t.Context()); e == nil || c != nil || g != nil {
		t.Fatal("missing journal recovered")
	}
	var lease model.WorkerLease
	if e := db.Take(&lease, "execution_id = ?", x.ID).Error; e != nil {
		t.Fatal(e)
	}
	if lease.Fence != 1 || lease.HolderID != first.claim.Lease.HolderID || lease.Phase != Starting {
		t.Fatal("invalid recovery committed")
	}
}

func TestWorkspaceSchedulerRevokesOnPolicyChange(t *testing.T) {
	db, _ := pgDB(t)
	f, plan := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	a := wsStore(t, db, binding, plan)
	sn, x := queueWorkspace(t, f, binding)
	c, g, e := a.claimWorkspace(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if e = model.AdvanceGlobalAccessEpoch(db); e != nil {
		t.Fatal(e)
	}
	if cleaning, e := a.heartbeatWorkspace(t.Context(), c, g); !cleaning || e != nil {
		t.Fatalf("revocation heartbeat: %v %v", cleaning, e)
	}
	j := workspace.New(db)
	if e = j.RequestClaimCreate(t.Context(), workspaceRef(c)); e == nil {
		t.Fatal("revoked attempt created")
	}
	if e = j.Finish(t.Context(), workspaceRef(c)); e != nil {
		t.Fatal(e)
	}
	assertStatus(t, db, sn.ID, x.ID, model.Cancelled)
}

func TestWorkspaceSchedulerNeverClaimsUnqualifiedResume(t *testing.T) {
	db, dsn := pgDB(t)
	f, plan := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	a := wsStore(t, restrictedWorkspaceDB(t, db, dsn), binding, plan)
	sn, old := queueWorkspace(t, f, binding)
	now := time.Now().UTC()
	if e := db.Model(&model.Execution{}).Where("id = ?", old.ID).Updates(map[string]any{"status": model.Suspended, "started_at": now, "finished_at": now}).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Model(&model.Session{}).Where("id = ?", sn.ID).Update("status", model.Suspended).Error; e != nil {
		t.Fatal(e)
	}
	pending := model.Execution{ID: uuid.New(), SessionID: sn.ID, OwnerID: old.OwnerID, TeamID: old.TeamID, Status: model.ResumePending}
	if e := db.Create(&pending).Error; e != nil {
		t.Fatal(e)
	}
	if c, g, e := a.claimWorkspace(t.Context()); !errors.Is(e, ErrIdle) || c != nil || g != nil {
		t.Fatalf("pending successor became claimable: %v", e)
	}
	// Deliberately simulate a mistakenly queued successor using the
	// disposable migration-owner fixture, not a supported API action.
	if e := db.Model(&model.Session{}).Where("id = ?", sn.ID).Update("status", model.Queued).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Model(&model.Execution{}).Where("id = ?", pending.ID).Update("status", model.Queued).Error; e != nil {
		t.Fatal(e)
	}
	if c, g, e := a.claimWorkspace(t.Context()); !errors.Is(e, ErrIdle) || c != nil || g != nil {
		t.Fatalf("ordinary source workflow claimed resume: %v", e)
	}
	var n int64
	if e := db.Model(&model.WorkerLease{}).Where("execution_id = ?", pending.ID).Count(&n).Error; e != nil || n != 0 {
		t.Fatal("unqualified resume reserved capacity", e)
	}
	var current model.Session
	if e := db.Take(&current, "id = ?", sn.ID).Error; e != nil || current.QueueReason != "Waiting for qualified resume restore support" {
		t.Fatal("resume block not visible", e)
	}
	_, normal := queueWorkspace(t, f, binding)
	c, g, e := a.claimWorkspace(t.Context())
	if e != nil || c == nil || g == nil || c.Execution.ID != normal.ID {
		t.Fatalf("blocked resume starved ordinary work: %v", e)
	}
	defer g.Close()
}

func TestWorkspaceSchedulerRequiresExactResumeAdmission(t *testing.T) {
	db, dsn := pgDB(t)
	f, plan := workspaceFixture(t, db)
	setPlatform(t, db, func(p *model.PlatformQuotaConfig) { p.UserCeiling.Active = n(1) })
	binding := "sha256:" + strings.Repeat("a", 64)
	workerDB := restrictedWorkspaceDB(t, db, dsn)
	ordinary := wsStore(t, workerDB, binding, plan)
	a, b := wsStore(t, workerDB, binding, plan), wsStore(t, workerDB, binding, plan)
	a.restoredWorkspace, b.restoredWorkspace = true, true
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	sn, old := queueWorkspace(t, f, binding)
	c, g, e := ordinary.claimWorkspace(t.Context())
	must(e)
	if c.Execution.ID != old.ID {
		t.Fatal("wrong initial claim")
	}
	g.Close()
	now := time.Now().UTC().Truncate(time.Microsecond)
	// The migration-owner fixture supplies synthetic positive stopped and
	// reclaimed evidence after the real initial worker allocation. No K8s
	// provider is invoked; separate live tests cover actual reclamation.
	tag := strings.Repeat("d", 64)
	collector := strings.Repeat("e", 64)
	must(db.Model(&model.Session{}).Where("id = ?", sn.ID).Update("status", model.Suspended).Error)
	must(db.Model(&model.Execution{}).Where("id = ?", old.ID).Updates(map[string]any{"status": model.Suspended, "finished_at": now}).Error)
	must(db.Model(&model.WorkerLease{}).Where("execution_id = ?", old.ID).Updates(map[string]any{"phase": Terminal, "result": model.Suspended}).Error)
	must(db.Model(&model.ExecutionWorkspace{}).Where("execution_id = ?", old.ID).Updates(map[string]any{"suspend_verified_at": now, "reclaim_requested_at": now, "reclaimed_at": now, "finalized_at": now, "reclaim_proof_digest": strings.Repeat("f", 64), "suspend_receipt_tag": tag, "collector_digest": collector}).Error)
	var w model.ExecutionWorkspace
	must(db.Take(&w, "execution_id = ?", old.ID).Error)
	receipt := model.InteractiveWorkspaceCheckpointProof{ExecutionID: old.ID, SessionID: sn.ID, OwnerID: *sn.OwnerID, TeamID: *sn.TeamID, Fence: c.Lease.Fence, GrantGeneration: uuid.New(), CheckpointID: uuid.New(), KeyID: "fixture", CollectorDigest: collector, TerminalDigest: strings.Repeat("c", 64), ReservationTag: strings.Repeat("b", 64), NativeContentTag: strings.Repeat("a", 64), ReceiptTag: tag, CreatedMillis: now.UnixMilli(), ExpiresMillis: now.Add(10 * time.Minute).UnixMilli()}
	must(db.Create(&receipt).Error)
	successor := model.Execution{ID: uuid.New(), SessionID: sn.ID, OwnerID: sn.OwnerID, TeamID: sn.TeamID, Status: model.Queued, CreatedAt: now.Add(time.Microsecond)}
	must(db.Create(&successor).Error)
	must(db.Model(&model.Session{}).Where("id = ?", sn.ID).Update("status", model.Queued).Error)
	idle := func(s *Store) {
		t.Helper()
		cc, gg, e := s.claimWorkspace(t.Context())
		if !errors.Is(e, ErrIdle) || cc != nil || gg != nil {
			if gg != nil {
				gg.Close()
			}
			t.Fatalf("unexpected claim: %v", e)
		}
	}
	idle(a)
	// The immutable admission is modeled directly only in this migration-owner
	// fixture. Actual control issuance is tested independently with real roles.
	pin := model.WorkspaceResumeAdmission{ExecutionID: successor.ID, PredecessorExecutionID: old.ID, SessionID: sn.ID, OwnerID: *sn.OwnerID, TeamID: *sn.TeamID, PredecessorFence: c.Lease.Fence, Installation: binding, AccessEpoch: w.AccessRevision, CheckpointID: receipt.CheckpointID, ExpiresMillis: receipt.ExpiresMillis, CreatedAt: successor.CreatedAt}
	must(db.Create(&pin).Error)
	idle(ordinary)
	must(db.Model(&pin).Update("checkpoint_id", uuid.New()).Error)
	idle(a)
	// GORM updates the passed struct; restore from immutable fixture receipt.
	must(db.Model(&pin).Update("checkpoint_id", receipt.CheckpointID).Error)
	must(db.Model(&pin).Update("expires_millis", now.Add(-time.Second).UnixMilli()).Error)
	idle(a)
	must(db.Model(&pin).Update("expires_millis", receipt.ExpiresMillis).Error)
	must(db.Model(&pin).Update("access_epoch", w.AccessRevision+1).Error)
	idle(a)
	must(db.Model(&pin).Update("access_epoch", w.AccessRevision).Error)
	must(db.Model(&w).Update("reclaimed_at", nil).Error)
	idle(a)
	must(db.Model(&w).Update("reclaimed_at", now).Error)
	var count int64
	must(db.Model(&model.WorkerLease{}).Where("execution_id = ?", successor.ID).Count(&count).Error)
	if count != 0 {
		t.Fatal("unqualified resume reserved capacity")
	}
	// The previous terminal lease has released its slot. A different root can
	// claim it, and a resume must wait for that same user's capacity.
	_, other := queueWorkspace(t, f, binding)
	busy, busyGuard, e := ordinary.claimWorkspace(t.Context())
	must(e)
	if busy.Execution.ID != other.ID {
		t.Fatal("restored session starved ordinary work")
	}
	idle(a)
	var queued model.Session
	must(db.Take(&queued, "id = ?", sn.ID).Error)
	if !strings.Contains(queued.QueueReason, "Waiting for capacity") {
		t.Fatal("wrong capacity reason", queued.QueueReason)
	}
	busyGuard.Close()
	must(db.Model(&model.WorkerLease{}).Where("execution_id = ?", other.ID).Updates(map[string]any{"phase": Terminal, "result": model.Succeeded}).Error)
	// Exactly one guarded new allocation, with a new execution and no live
	// grants. The other concurrent scheduler cannot steal or duplicate it.
	type result struct {
		c *Claim
		g *Guard
		e error
	}
	ch := make(chan result, 2)
	for _, s := range []*Store{a, b} {
		go func(s *Store) { cc, gg, e := s.claimWorkspace(t.Context()); ch <- result{cc, gg, e} }(s)
	}
	wins := 0
	for range 2 {
		r := <-ch
		if r.e == nil {
			wins++
			if r.c.Execution.ID != successor.ID || r.c.Lease.Fence != 1 || r.c.Lease.HolderID == c.Lease.HolderID || r.g == nil {
				t.Fatal("wrong restored claim")
			}
			defer r.g.Close()
		} else if !errors.Is(r.e, ErrIdle) {
			t.Fatal(r.e)
		}
	}
	if wins != 1 {
		t.Fatal("duplicate successor claim", wins)
	}
	var allocated model.ExecutionWorkspace
	must(db.Take(&allocated, "execution_id = ?", successor.ID).Error)
	if allocated.ClaimCreateRequestedAt != nil || allocated.LaunchFence != 1 || allocated.AccessRevision != w.AccessRevision {
		t.Fatal("allocation created provider side effect or changed access")
	}
	must(db.Model(&model.WorkerLease{}).Where("session_id = ? AND phase <> ?", sn.ID, Terminal).Count(&count).Error)
	if count != 1 {
		t.Fatal("incorrect capacity reservation")
	}
	must(db.Model(&model.InteractiveRuntimeGrant{}).Where("execution_id = ?", successor.ID).Count(&count).Error)
	if count != 0 {
		t.Fatal("scheduler created runtime grant")
	}
}

func TestCancelledSuspendedSessionPreservesOldUsage(t *testing.T) {
	for _, withPending := range []bool{false, true} {
		name := "root-only"
		if withPending {
			name = "prepared-successor"
		}
		t.Run(name, func(t *testing.T) {
			db, dsn := pgDB(t)
			f, plan := workspaceFixture(t, db)
			binding := "sha256:" + strings.Repeat("a", 64)
			store := wsStore(t, restrictedWorkspaceDB(t, db, dsn), binding, plan)
			sn, old := queueWorkspace(t, f, binding)
			c, g, e := store.claimWorkspace(t.Context())
			if e != nil {
				t.Fatal(e)
			}
			g.Close()
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			now := time.Now().UTC().Truncate(time.Microsecond)
			started := now.Add(-time.Millisecond)
			must(db.Model(&model.Session{}).Where("id=?", sn.ID).Update("status", model.Suspended).Error)
			must(db.Model(&model.Execution{}).Where("id=?", old.ID).Updates(map[string]any{"status": model.Suspended, "finished_at": now}).Error)
			cancelPath := "/odata/Sessions(" + sn.ID.String() + ")/Delegrove.Cancel"
			// A misleading logical state must not release an active reservation.
			f.request(t, "POST", cancelPath, `{}`, 409)
			must(db.Model(&model.WorkerLease{}).Where("execution_id=?", old.ID).Updates(map[string]any{"phase": Terminal, "result": model.Suspended, "work_started_at": started}).Error)
			// Terminal alone is not enough; require positive stopped collection and reclaim.
			f.request(t, "POST", cancelPath, `{}`, 409)
			must(db.Model(&model.ExecutionWorkspace{}).Where("execution_id=?", old.ID).Updates(map[string]any{"suspend_verified_at": now, "reclaimed_at": now, "finalized_at": now, "reclaim_proof_digest": strings.Repeat("f", 64), "suspend_receipt_tag": strings.Repeat("e", 64)}).Error)
			must(db.Take(&sn, "id=?", sn.ID).Error)
			must(db.Take(&old, "id=?", old.ID).Error)
			end := now.Add(time.Millisecond)
			must(db.Transaction(func(tx *gorm.DB) error {
				return model.RecordExecutionUsage(tx, sn, old, model.UsageEnd{Reserved: true, WorkStartedAt: &started, At: end, Outcome: model.Suspended, Reason: model.UsageSuspended})
			}))
			var usage model.ExecutionUsage
			must(db.Take(&usage, "execution_id=?", old.ID).Error)
			if usage.AllocatedMicros == nil {
				t.Fatal("fixture usage not settled")
			}
			var pending model.Execution
			if withPending {
				pending = model.Execution{ID: uuid.New(), SessionID: sn.ID, OwnerID: sn.OwnerID, TeamID: sn.TeamID, Status: model.ResumePending}
				must(db.Create(&pending).Error)
			}
			foreign := newScopeFixture(t, f, uuid.Nil, f.scope.Team)
			foreign.request(t, "POST", cancelPath, `{}`, 404)
			f.request(t, "POST", cancelPath, `{}`, 204)
			f.request(t, "POST", cancelPath, `{}`, 204)
			var logical model.Session
			var history model.Execution
			var after model.ExecutionUsage
			must(db.Take(&logical, "id=?", sn.ID).Error)
			must(db.Take(&history, "id=?", old.ID).Error)
			must(db.Take(&after, "execution_id=?", old.ID).Error)
			if logical.Status != model.Cancelled || history.Status != model.Suspended || history.FinishedAt == nil || !history.FinishedAt.Equal(*old.FinishedAt) || after.Outcome != usage.Outcome || after.EndReason != usage.EndReason || after.AllocatedMicros == nil || *after.AllocatedMicros != *usage.AllocatedMicros || !after.ReleasedAt.Equal(usage.ReleasedAt) {
				t.Fatal("cancel rewrote historical suspension or usage")
			}
			var n int64
			must(db.Model(&model.ExecutionUsage{}).Where("session_id=?", sn.ID).Count(&n).Error)
			if n != 1 {
				t.Fatal("cancel charged again")
			}
			must(db.Model(&model.SessionEvent{}).Where("session_id=? AND message=?", sn.ID, "Suspended session cancelled; no compute reserved").Count(&n).Error)
			if n != 1 {
				t.Fatal("cancellation audit duplicated")
			}
			if withPending {
				var abandoned model.Execution
				must(db.Take(&abandoned, "id=?", pending.ID).Error)
				if abandoned.Status != model.ResumeAbandoned || abandoned.FinishedAt == nil || abandoned.StartedAt != nil {
					t.Fatal("pending successor was not safely abandoned")
				}
				must(db.Model(&model.WorkerLease{}).Where("execution_id=?", pending.ID).Count(&n).Error)
				if n != 0 {
					t.Fatal("abandoned successor acquired lease")
				}
				// Abandonment was never admitted: after the original request expires
				// from the rate window, it cannot consume a new submission allowance.
				must(db.Model(&model.Session{}).Where("id=?", sn.ID).Update("created_at", now.Add(-2*time.Minute)).Error)
				setPlatform(t, db, func(p *model.PlatformQuotaConfig) { one := int64(1); p.UserCeiling.RatePerMinute = &one })
				queuedSize(t, f, "submission after unadmitted abandon", "small")
			}
			if c.Lease.ExecutionID != old.ID {
				t.Fatal("wrong old lease")
			}
		})
	}
}
