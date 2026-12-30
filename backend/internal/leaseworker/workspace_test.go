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
	c, g, e := a.claimWorkspace(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if c.Execution.ID != x.ID || c.Lease.Adapter != model.WorkspaceAdapter || c.Lease.Fence != 1 {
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
	if r.Lease.Fence != 2 || r.Lease.Phase != Cleaning || r.Lease.EndReason != model.UsageWorkerLost {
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
