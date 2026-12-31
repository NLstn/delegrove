package workspace

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/api"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	core "k8s.io/api/core/v1"
	storage "k8s.io/api/storage/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func ptr[T any](v T) *T { return &v }
func testDatabases(t *testing.T, run func(*testing.T, *gorm.DB)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		db, e := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "workspace.db")+"?_busy_timeout=5000"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
		if e != nil {
			t.Fatal(e)
		}
		pool, e := db.DB()
		if e != nil {
			t.Fatal(e)
		}
		pool.SetMaxOpenConns(1)
		t.Cleanup(func() { _ = pool.Close() })
		if e = model.Migrate(db); e != nil {
			t.Fatal(e)
		}
		run(t, db)
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("DELEGROVE_TEST_POSTGRES")
		if dsn == "" {
			t.Skip("provide disposable PostgreSQL")
		}
		admin, e := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
		if e != nil {
			t.Fatal(e)
		}
		pool, e := admin.DB()
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = pool.Close() })
		schema := "test_workspace_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		if e = admin.Exec("CREATE SCHEMA " + schema).Error; e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() {
			if e := admin.Exec("DROP SCHEMA " + schema + " CASCADE").Error; e != nil {
				t.Error(e)
			}
		})
		u, e := url.Parse(dsn)
		if e != nil {
			t.Fatal(e)
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		db, e := gorm.Open(postgres.Open(u.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
		if e != nil {
			t.Fatal(e)
		}
		pool2, e := db.DB()
		if e != nil {
			t.Fatal(e)
		}
		pool2.SetMaxOpenConns(8)
		t.Cleanup(func() { _ = pool2.Close() })
		if e = model.Migrate(db); e != nil {
			t.Fatal(e)
		}
		run(t, db)
	})
}

type fixture struct {
	t           *testing.T
	db          *gorm.DB
	j           *Journal
	scope       model.Scope
	ref         Ref
	plan        kube.WorkspacePlan
	bound       kube.BoundWorkspace
	ctx         context.Context
	credentials map[string]PhaseCredential
	secrets     map[string]kube.WorkspacePhaseSecretReceipt
}

func makeFixture(t *testing.T, db *gorm.DB) *fixture {
	t.Helper()
	ctx := t.Context()
	user := model.User{ID: model.ID(), Issuer: "https://fixture.example.test", Subject: uuid.NewString(), Email: "fixture@example.test"}
	team := model.Team{ID: model.ID(), Name: "Synthetic", Slug: uuid.NewString()}
	profile := model.Profile{ID: model.ID(), Name: "Fixture", Model: "fixture", Version: 1, SharedDefault: true}
	for _, row := range []any{&user, &team, &model.AccessPolicy{ID: 1}, &model.Membership{UserID: user.ID, TeamID: team.ID, ManualRole: model.TeamMember}, &profile} {
		if e := db.Create(row).Error; e != nil {
			t.Fatal(e)
		}
	}
	alias := "fixture"
	policy := env.PlatformPolicy{ID: "platform", Version: 1, Image: "registry.example.test/runner@sha256:" + strings.Repeat("c", 64), CLI: env.OpenCodeVersion, AllowedModels: []string{alias}, Defaults: env.Preferences{Model: &alias}}
	if e := model.InstallEnvironmentBundle(db, model.EnvironmentBundle{Platform: &policy, Teams: []model.TeamEnvironment{{TeamID: team.ID, Version: 1, AllowedModels: []string{alias}}}}); e != nil {
		t.Fatal(e)
	}
	h, e := api.NewShared(db)
	if e != nil {
		t.Fatal(e)
	}
	scope := model.Scope{Owner: user.ID, Team: team.ID}
	binding := "sha256:" + strings.Repeat("a", 64)
	if model.ValidSharedAssignment(model.WorkspaceAdapter, binding) {
		t.Fatal("future adapter accidentally enabled")
	}
	if _, e = api.NewSharedWithAdapter(db, model.WorkspaceAdapter, binding); e == nil {
		t.Fatal("future adapter assignable to public API")
	}
	// Create through the real OData entry point; only the trusted synthetic
	// fixture changes the adapter afterward. No public dispatch path exists.
	payload, _ := json.Marshal(map[string]string{"Title": "Workspace journal fixture", "Repository": "https://github.com/example/synthetic", "RepositoryCommit": strings.Repeat("b", 40), "Prompt": "Synthetic only", "TeamID": team.ID.String(), "ProfileID": profile.ID.String()})
	r := httptest.NewRequest(http.MethodPost, "/odata/Sessions", strings.NewReader(string(payload))).WithContext(model.WithScope(ctx, scope))
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusCreated {
		t.Fatalf("public session create %d: %s", rec.Code, rec.Body.String())
	}
	var session model.Session
	if e = json.Unmarshal(rec.Body.Bytes(), &session); e != nil {
		t.Fatal(e)
	}
	if e = db.Take(&session, "id = ?", session.ID).Error; e != nil {
		t.Fatal(e)
	}
	var execution model.Execution
	if e = db.Take(&execution, "session_id = ?", session.ID).Error; e != nil {
		t.Fatal(e)
	}
	if session.ScratchMiB < 64 || session.CPUMilli <= 0 || session.MemoryMiB <= 0 || session.RunnerSize == "" || !model.ValidExecutionBinding(session.EnvironmentDigest) {
		t.Fatal("fixture admission did not reserve acceptable limits")
	}
	metaRequest := httptest.NewRequest("GET", "/odata/$metadata", nil).WithContext(model.WithScope(ctx, scope))
	metaRec := httptest.NewRecorder()
	h.ServeHTTP(metaRec, metaRequest)
	if metaRec.Code != 200 || strings.Contains(metaRec.Body.String(), "ExecutionWorkspace") || strings.Contains(metaRec.Body.String(), "WorkspacePhase") {
		t.Fatal("private workspace records exposed")
	}
	now := time.Now().UTC()
	if e = db.Model(&model.Session{}).Where("id = ?", session.ID).Updates(map[string]any{"execution_adapter": model.WorkspaceAdapter, "execution_binding": binding, "status": model.Running}).Error; e != nil {
		t.Fatal(e)
	}
	if e = db.Model(&model.Execution{}).Where("id = ?", execution.ID).Updates(map[string]any{"status": model.Running, "started_at": now}).Error; e != nil {
		t.Fatal(e)
	}
	holder := uuid.New()
	lease := model.WorkerLease{ExecutionID: execution.ID, SessionID: session.ID, HolderID: holder, Fence: 1, Adapter: model.WorkspaceAdapter, Binding: binding,
		Phase: Starting, ExpiresAt: now.Add(8 * time.Minute), Deadline: now.Add(6 * time.Minute), OwnerID: &scope.Owner, TeamID: &scope.Team,
		ReservedSize: session.RunnerSize, ReservedCPUMilli: session.CPUMilli, ReservedMemoryMiB: session.MemoryMiB, PreclaimCheckMicros: ptr(int64(54321))}
	if e = db.Create(&lease).Error; e != nil {
		t.Fatal(e)
	}
	sc := &storage.StorageClass{ObjectMeta: meta.ObjectMeta{Name: "synthetic-class", UID: types.UID(uuid.NewString())}, Provisioner: "test.csi.example",
		ReclaimPolicy: ptr(core.PersistentVolumeReclaimDelete), VolumeBindingMode: ptr(storage.VolumeBindingImmediate),
		Parameters: map[string]string{"csi.storage.k8s.io/fstype": "ext4"}}
	driver := &storage.CSIDriver{ObjectMeta: meta.ObjectMeta{Name: sc.Provisioner, UID: types.UID(uuid.NewString())}, Spec: storage.CSIDriverSpec{VolumeLifecycleModes: []storage.VolumeLifecycleMode{storage.VolumeLifecyclePersistent}}}
	pin, e := kube.InspectWorkspaceStorage(sc, driver, "ext4", 1024)
	if e != nil {
		t.Fatal(e)
	}
	plan := kube.WorkspacePlan{Namespace: "delegrove-sandbox-workspace-test", NamespaceUID: types.UID(uuid.NewString()), ExecutionID: execution.ID, LaunchFence: 1, SizeMiB: 64, Storage: pin}
	d, e := plan.Digest()
	if e != nil {
		t.Fatal(e)
	}
	bound := kube.BoundWorkspace{Claim: kube.ClaimReceipt{Name: plan.ClaimName(), UID: types.UID(uuid.NewString()), PlanDigest: d}, PVName: "pv-" + uuid.NewString(), PVUID: types.UID(uuid.NewString()), VolumeDigest: strings.Repeat("c", 64)}
	return &fixture{t: t, db: db, j: New(db), scope: scope, ref: Ref{execution.ID, session.ID, holder, 1, binding}, plan: plan, bound: bound, ctx: ctx}
}
func ok(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func denied(t *testing.T, e error) {
	t.Helper()
	if !errors.Is(e, ErrUncertain) && !errors.Is(e, ErrStale) {
		t.Fatalf("expected fenced denial, got %v", e)
	}
}
func (f *fixture) reclaimProof(b kube.BoundWorkspace) kube.ReclaimProof {
	f.t.Helper()
	d, e := kube.ReclaimDigest(f.plan, b)
	if e != nil {
		f.t.Fatal(e)
	}
	return kube.ReclaimProof{Bound: b, Digest: d}
}
func (f *fixture) allocate() {
	t := f.t
	ok(t, f.j.PlanAllocation(f.ctx, f.ref, f.plan))
	ok(t, f.j.RequestClaimCreate(f.ctx, f.ref))
	ok(t, f.j.ObserveClaim(f.ctx, f.ref, f.bound.Claim))
	ok(t, f.j.ObserveBound(f.ctx, f.ref, f.bound))
}
func (f *fixture) phase(phase string) (PhasePlan, PhaseIdentity) {
	p := PhasePlan{Phase: phase, Name: ExpectedPhaseName(f.ref.ExecutionID, f.plan.LaunchFence, phase), Digest: strings.Repeat("d", 64), RunSeconds: 15}
	id := PhaseIdentity{ExecutionID: f.ref.ExecutionID, Binding: f.ref.Binding, LaunchFence: f.plan.LaunchFence, NamespaceUID: string(f.plan.NamespaceUID), ClaimUID: string(f.bound.Claim.UID),
		PVUID: string(f.bound.PVUID), VolumeDigest: f.bound.VolumeDigest, Phase: phase, Name: p.Name, PlanDigest: p.Digest, PodUID: uuid.NewString()}
	return p, id
}
func (f *fixture) issue(id PhaseIdentity) {
	f.t.Helper()
	if !transferPhase(id.Phase) {
		return
	}
	a, ca, _ := testPhaseAuthority(f.t, "journal-fixture")
	csr, _ := phaseCSR(f.t, "")
	cert, e := a.Issue(f.ctx, f.j, f.ref, id, csr, time.Now().Add(time.Minute))
	ok(f.t, e)
	leaf, e := x509.ParseCertificate(cert.DER)
	ok(f.t, e)
	req := httptest.NewRequest("GET", "https://fixture/workspace", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca}}}
	credential, e := a.Verifier().Authenticate(req)
	ok(f.t, e)
	if f.credentials == nil {
		f.credentials = map[string]PhaseCredential{}
	}
	f.credentials[id.Phase] = credential
}
func (f *fixture) recordTransfer(ctx context.Context, r Ref, kind string, evidence TransferEvidence, verify TransferVerifier) error {
	if kind == SenderProof {
		return f.j.RecordTransfer(ctx, r, kind, evidence, verify)
	}
	if r != f.ref {
		return ErrStale
	}
	return f.j.RecordAuthenticatedTransfer(ctx, f.credentials[evidence.Identity.Phase], kind, evidence, verify)
}

func (f *fixture) secret(id PhaseIdentity) {
	f.t.Helper()
	if !transferPhase(id.Phase) {
		return
	}
	ok(f.t, f.j.RequestPhaseSecret(f.ctx, f.ref, id))
	_, rows, e := f.j.Inspect(f.ctx, f.ref)
	ok(f.t, e)
	var fp string
	for _, p := range rows {
		if p.Phase == id.Phase {
			fp = p.CredentialDigest
		}
	}
	r := kube.WorkspacePhaseSecretReceipt{Name: id.Name + "-transfer", UID: types.UID(uuid.NewString()), CertificateDigest: fp, DataDigest: strings.Repeat("a", 64)}
	ok(f.t, f.j.ObservePhaseSecret(f.ctx, f.ref, id, r))
	if f.secrets == nil {
		f.secrets = map[string]kube.WorkspacePhaseSecretReceipt{}
	}
	f.secrets[id.Phase] = r
}
func providerStopFixture(id PhaseIdentity, success bool) kube.WorkspacePhaseStopReceipt {
	e := terminalEvidence(id, success)
	stop := kube.WorkspacePhaseStopReceipt{Handle: kube.Handle{Name: id.Name, UID: types.UID(id.PodUID)}, PlanDigest: id.PlanDigest, Kind: kube.WorkspacePhaseTerminated, NodeName: e.NodeName, ContainerID: e.ContainerID, StartedAt: e.StartedAt, FinishedAt: e.FinishedAt, Phase: e.Phase, Reason: e.Reason, ExitCode: e.ExitCode}
	stop.Digest, _ = digest(stop)
	return stop
}
func (f *fixture) releaseSecret(r Ref, id PhaseIdentity, stop kube.WorkspacePhaseStopReceipt) {
	f.t.Helper()
	secret, okSecret := f.secrets[id.Phase]
	if !okSecret {
		return
	}
	ok(f.t, f.j.RequestPhaseSecretRemoval(f.ctx, r, id, stop, secret))
	ok(f.t, f.j.CheckPhaseSecretRemoval(f.ctx, r, id, stop, secret))
	ok(f.t, f.j.ObservePhaseSecretRemoved(f.ctx, r, id, stop, secret))
	ok(f.t, f.j.CheckPhaseRelease(f.ctx, r, id, stop))
}

func (f *fixture) start(phase string) PhaseIdentity {
	t := f.t
	p, id := f.phase(phase)
	ok(t, f.j.PlanPhase(f.ctx, f.ref, p))
	ok(t, f.j.RequestPhaseCreate(f.ctx, f.ref, p))
	ok(t, f.j.ObservePod(f.ctx, f.ref, id))
	f.issue(id)
	ok(t, f.j.RequestActivate(f.ctx, f.ref, id))
	ok(t, f.j.ConfirmActivation(f.ctx, f.ref, id))
	f.secret(id)
	return id
}
func proof(id PhaseIdentity) TransferEvidence {
	ev := TransferEvidence{Identity: id, TransferID: uuid.New(), GitTree: strings.Repeat("e", 40), WireSHA256: strings.Repeat("f", 64), Files: 2, ContentBytes: 2048}
	if id.Phase == Collector {
		ev.OutputSHA256 = strings.Repeat("a", 64)
		ev.OutputBytes = 12
	}
	return ev
}
func terminalEvidence(id PhaseIdentity, success bool) TerminalEvidence {
	now := time.Now().UTC().Truncate(time.Microsecond)
	e := TerminalEvidence{Identity: id, ProviderDigest: strings.Repeat("1", 64), ContainerID: "synthetic://" + uuid.NewString(), NodeName: "fixture-node", StartedAt: now.Add(-time.Second), FinishedAt: now, Phase: "Succeeded", Reason: "Completed"}
	if !success {
		e.Phase = "Failed"
		e.ExitCode = 1
		e.Reason = "Error"
	}
	return e
}
func (f *fixture) stop(id PhaseIdentity, success bool) string {
	t := f.t
	var d string
	var e error
	if transferPhase(id.Phase) {
		stop := providerStopFixture(id, success)
		d, e = f.j.ObserveProviderStop(f.ctx, f.ref, id, stop)
		ok(t, e)
		f.releaseSecret(f.ref, id, stop)
	} else {
		d, e = f.j.ObserveTerminal(f.ctx, f.ref, terminalEvidence(id, success))
		ok(t, e)
	}
	ok(t, f.j.ObserveAbsent(f.ctx, f.ref, id, d))
	return d
}

// A synthetic stand-in for the future distinct authenticated transport
// verifier. Production must check actual phase-bound mTLS/grant and source
// authorization evidence; this asserts the journal passes trusted scope.
func (f *fixture) verifyTransfer(tx *gorm.DB, scope model.Scope, session uuid.UUID, kind string, e TransferEvidence) error {
	if scope != f.scope || session != f.ref.SessionID || e.Identity.ExecutionID != f.ref.ExecutionID ||
		e.Identity.ClaimUID != string(f.bound.Claim.UID) || e.Identity.PVUID != string(f.bound.PVUID) || tx == nil ||
		(kind != SenderProof && kind != ReceiverProof && kind != CollectorProof) {
		return ErrUncertain
	}
	return nil
}

func (f *fixture) stageDone() PhaseIdentity {
	t := f.t
	id := f.start(Stage)
	p := proof(id)
	ok(t, f.recordTransfer(f.ctx, f.ref, SenderProof, p, f.verifyTransfer))
	ok(t, f.recordTransfer(f.ctx, f.ref, ReceiverProof, p, f.verifyTransfer))
	f.stop(id, true)
	return id
}
func (f *fixture) leaseNow() model.WorkerLease {
	var l model.WorkerLease
	ok(f.t, f.db.Take(&l, "execution_id = ?", f.ref.ExecutionID).Error)
	return l
}

type fixtureArtifact struct {
	ID              uuid.UUID `gorm:"type:uuid;primaryKey"`
	ExecutionID     uuid.UUID `gorm:"type:uuid"`
	SessionID       uuid.UUID `gorm:"type:uuid"`
	OwnerID         uuid.UUID `gorm:"type:uuid"`
	TeamID          uuid.UUID `gorm:"type:uuid"`
	Digest          string
	CollectorDigest string
}

func (f *fixture) artifact(e ResultEvidence) ResultVerifier {
	t := f.t
	ok(t, f.db.AutoMigrate(&fixtureArtifact{}))
	ok(t, f.db.Create(&fixtureArtifact{ID: e.ArtifactID, ExecutionID: f.ref.ExecutionID, SessionID: f.ref.SessionID, OwnerID: f.scope.Owner, TeamID: f.scope.Team, Digest: e.ArtifactDigest, CollectorDigest: e.CollectorDigest}).Error)
	return func(tx *gorm.DB, scope model.Scope, session uuid.UUID, e ResultEvidence) error {
		var a fixtureArtifact
		if err := scope.Rows(tx).Take(&a, "id = ? AND session_id = ? AND execution_id = ?", e.ArtifactID, session, e.Collector.ExecutionID).Error; err != nil {
			return ErrUncertain
		}
		if a.Digest != e.ArtifactDigest || a.CollectorDigest != e.CollectorDigest {
			return ErrUncertain
		}
		return nil
	}
}

func TestWorkspaceJournalSuccessfulSequence(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		j, r, ctx := f.j, f.ref, f.ctx
		// Model the age of a resumed logical session independently of the
		// new attempt. The terminal ledger must read the persisted attempt
		// timestamp even through the restricted journal column projection.
		var attempt model.Execution
		ok(t, db.Take(&attempt, "id = ?", r.ExecutionID).Error)
		ok(t, db.Model(&model.Session{}).Where("id = ?", r.SessionID).Update("created_at", attempt.CreatedAt.Add(-72*time.Hour)).Error)
		ok(t, db.Model(&model.Execution{}).Where("id = ?", r.ExecutionID).Update("created_at", attempt.StartedAt.Add(-time.Minute)).Error)
		denied(t, j.RequestClaimCreate(ctx, r))
		wrongRef := r
		wrongRef.HolderID = uuid.New()
		denied(t, j.PlanAllocation(ctx, wrongRef, f.plan))
		wrongRef = r
		wrongRef.SessionID = uuid.New()
		denied(t, j.PlanAllocation(ctx, wrongRef, f.plan))
		wrongRef = r
		wrongRef.Binding = "sha256:" + strings.Repeat("0", 64)
		denied(t, j.PlanAllocation(ctx, wrongRef, f.plan))
		tooLarge := f.plan
		tooLarge.SizeMiB = tooLarge.Storage.MaxMiB + 1
		denied(t, j.PlanAllocation(ctx, r, tooLarge))
		ok(t, j.PlanAllocation(ctx, r, f.plan))
		ok(t, j.PlanAllocation(ctx, r, f.plan))
		changed := f.plan
		changed.SizeMiB++
		denied(t, j.PlanAllocation(ctx, r, changed))
		ok(t, j.RequestClaimCreate(ctx, r))
		denied(t, j.RequestClaimCreate(ctx, r))
		denied(t, j.ObserveBound(ctx, r, f.bound))
		ok(t, j.ObserveClaim(ctx, r, f.bound.Claim))
		ok(t, j.ObserveClaim(ctx, r, f.bound.Claim))
		b := f.bound
		b.Claim.UID = types.UID(uuid.NewString())
		denied(t, j.ObserveClaim(ctx, r, b.Claim))
		ok(t, j.ObserveBound(ctx, r, f.bound))
		ok(t, j.ObserveBound(ctx, r, f.bound))
		b = f.bound
		b.PVUID = types.UID(uuid.NewString())
		denied(t, j.ObserveBound(ctx, r, b))
		pAgent, _ := f.phase(Agent)
		pCollector, _ := f.phase(Collector)
		denied(t, j.PlanPhase(ctx, r, pAgent))
		denied(t, j.PlanPhase(ctx, r, pCollector))
		pStage, stage := f.phase(Stage)
		denied(t, j.RequestPhaseCreate(ctx, r, pStage))
		ok(t, j.PlanPhase(ctx, r, pStage))
		ok(t, j.PlanPhase(ctx, r, pStage))
		badPlan := pStage
		badPlan.Digest = strings.Repeat("a", 64)
		denied(t, j.PlanPhase(ctx, r, badPlan))
		ok(t, j.RequestPhaseCreate(ctx, r, pStage))
		denied(t, j.RequestPhaseCreate(ctx, r, pStage))
		denied(t, j.RequestActivate(ctx, r, stage))
		ok(t, j.ObservePod(ctx, r, stage))
		ok(t, j.ObservePod(ctx, r, stage))
		bad := stage
		bad.PodUID = uuid.NewString()
		denied(t, j.ObservePod(ctx, r, bad))
		bad = stage
		bad.VolumeDigest = strings.Repeat("0", 64)
		denied(t, j.RequestActivate(ctx, r, bad))
		denied(t, j.ConfirmActivation(ctx, r, stage))
		denied(t, j.RequestActivate(ctx, r, stage))
		f.issue(stage)
		ok(t, j.RequestActivate(ctx, r, stage))
		denied(t, j.RequestActivate(ctx, r, stage))
		denied(t, f.recordTransfer(ctx, r, SenderProof, proof(stage), f.verifyTransfer))
		ok(t, j.ConfirmActivation(ctx, r, stage))
		ok(t, j.ConfirmActivation(ctx, r, stage))
		f.secret(stage)
		// ACK may arrive before the sender transaction commits.
		p := proof(stage)
		denied(t, f.recordTransfer(ctx, r, ReceiverProof, p, nil))
		denied(t, f.recordTransfer(ctx, r, ReceiverProof, p, func(*gorm.DB, model.Scope, uuid.UUID, string, TransferEvidence) error { return ErrUncertain }))
		ok(t, f.recordTransfer(ctx, r, ReceiverProof, p, f.verifyTransfer))
		mismatch := p
		mismatch.WireSHA256 = strings.Repeat("0", 64)
		denied(t, f.recordTransfer(ctx, r, SenderProof, mismatch, f.verifyTransfer))
		ok(t, f.recordTransfer(ctx, r, SenderProof, p, f.verifyTransfer))
		ok(t, f.recordTransfer(ctx, r, SenderProof, p, f.verifyTransfer))
		tooMuch := p
		tooMuch.ContentBytes = 65 << 20
		denied(t, f.recordTransfer(ctx, r, SenderProof, tooMuch, f.verifyTransfer))
		denied(t, j.PlanPhase(ctx, r, pAgent))
		denied(t, j.ObserveAbsent(ctx, r, stage, strings.Repeat("a", 64)))
		stop := providerStopFixture(stage, true)
		te := terminalFromStop(stage, stop)
		d, e := j.ObserveTerminal(ctx, r, te)
		ok(t, e)
		if d2, e := j.ObserveTerminal(ctx, r, te); e != nil || d2 != d {
			t.Fatal("terminal observation not idempotent", e)
		}
		te.ProviderDigest = strings.Repeat("2", 64)
		_, e = j.ObserveTerminal(ctx, r, te)
		denied(t, e)
		denied(t, j.PlanPhase(ctx, r, pAgent))
		denied(t, j.ObserveAbsent(ctx, r, stage, strings.Repeat("0", 64)))
		denied(t, j.ObserveAbsent(ctx, r, stage, d))
		actual, e := j.ObserveProviderStop(ctx, r, stage, stop)
		ok(t, e)
		if actual != d {
			t.Fatal("provider evidence changed")
		}
		f.releaseSecret(r, stage, stop)
		ok(t, j.ObserveAbsent(ctx, r, stage, d))
		agent := f.start(Agent)
		if l := f.leaseNow(); l.Phase != Executing || l.WorkStartedAt == nil {
			t.Fatal("agent not durably activated")
		}
		denied(t, j.PlanPhase(ctx, r, pCollector))
		f.stop(agent, true)
		if l := f.leaseNow(); l.Phase != Cleaning || l.Result != model.Succeeded {
			t.Fatal("agent outcome wrong")
		}
		collector := f.start(Collector)
		resultProof := proof(collector)
		ok(t, f.recordTransfer(ctx, r, CollectorProof, resultProof, f.verifyTransfer))
		d, e = resultProof.digest(f.plan.SizeMiB)
		ok(t, e)
		result := ResultEvidence{Collector: collector, CollectorDigest: d, ArtifactID: uuid.New(), ArtifactDigest: strings.Repeat("3", 64)}
		verify := f.artifact(result)
		denied(t, j.ObserveResult(ctx, r, result, verify))
		f.stop(collector, true)
		denied(t, j.RequestReclaim(ctx, r, f.reclaimProof(f.bound)))
		denied(t, j.ObserveResult(ctx, r, result, nil))
		wrongResult := result
		wrongResult.ArtifactID = uuid.New()
		denied(t, j.ObserveResult(ctx, r, wrongResult, verify))
		ok(t, j.ObserveResult(ctx, r, result, verify))
		ok(t, j.ObserveResult(ctx, r, result, verify))
		denied(t, j.ObserveResult(ctx, r, wrongResult, verify))
		denied(t, j.FinalizationReady(ctx, r))
		denied(t, j.Finish(ctx, r))
		proof := f.reclaimProof(f.bound)
		wrongProof := proof
		wrongProof.Digest = strings.Repeat("0", 64)
		denied(t, j.CheckReclaim(ctx, r, proof))
		denied(t, j.RequestReclaim(ctx, r, wrongProof))
		ok(t, j.CanReclaim(ctx, r, f.bound))
		ok(t, j.RequestReclaim(ctx, r, proof))
		denied(t, j.CanReclaim(ctx, r, f.bound))
		ok(t, j.CheckReclaim(ctx, r, proof))
		denied(t, j.CheckReclaim(ctx, r, wrongProof))
		denied(t, j.ObserveReclaimed(ctx, r, wrongProof))
		denied(t, j.RequestReclaim(ctx, r, proof))
		denied(t, j.FinalizationReady(ctx, r))
		denied(t, j.ObserveReclaimed(ctx, r, f.reclaimProof(b)))
		ok(t, j.ObserveReclaimed(ctx, r, f.reclaimProof(f.bound)))
		ok(t, j.ObserveReclaimed(ctx, r, f.reclaimProof(f.bound)))
		ok(t, j.FinalizationReady(ctx, r))
		w, phases, e := j.Inspect(ctx, r)
		ok(t, e)
		if len(phases) != 3 || w.ArtifactID == nil || *w.ArtifactID != result.ArtifactID || w.ReclaimedAt == nil || w.AbortedAt != nil {
			t.Fatal("wrong journal final state")
		}
		// A usage-write failure rolls back every terminal state, including
		// the workspace marker and capacity release.
		if f.leaseNow().Phase != Cleaning {
			t.Fatal("capacity released by advisory read")
		}
		duplicate := model.ExecutionUsage{ExecutionID: r.ExecutionID, SessionID: r.SessionID, OwnerID: f.scope.Owner, TeamID: f.scope.Team, Adapter: model.WorkspaceAdapter, ReleasedAt: time.Now(), Outcome: model.Failed, EndReason: model.UsageInfrastructureFailure}
		ok(t, db.Create(&duplicate).Error)
		if e = j.Finish(ctx, r, verify); e == nil {
			t.Fatal("duplicate usage allowed terminal commit")
		}
		w, _, e = j.Inspect(ctx, r)
		ok(t, e)
		if w.FinalizedAt != nil || f.leaseNow().Phase != Cleaning {
			t.Fatal("failed usage write released capacity")
		}
		ok(t, db.Delete(&duplicate).Error)
		// Concurrent finish is exactly once; a stale duplicate cannot
		// produce another usage receipt or terminal event.
		var wg sync.WaitGroup
		answers := make(chan error, 4)
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); answers <- j.Finish(ctx, r, verify) }()
		}
		wg.Wait()
		close(answers)
		wins := 0
		for e := range answers {
			if e == nil {
				wins++
			} else {
				denied(t, e)
			}
		}
		if wins != 1 {
			t.Fatal("finish not exactly once", wins)
		}
		f.assertFinished(model.Succeeded, model.UsageCompleted)
	})
}

func TestWorkspaceJournalNoCreateAndLostCreate(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		j, r, ctx := f.j, f.ref, f.ctx
		ok(t, j.PlanAllocation(ctx, r, f.plan))
		ok(t, j.Abort(ctx, r, model.Cancelled))
		ok(t, j.FinalizationReady(ctx, r))
		denied(t, j.RequestClaimCreate(ctx, r))
		ok(t, j.Finish(ctx, r))
		f.assertFinished(model.Cancelled, model.UsageCancelled)
	})
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		j, r, ctx := f.j, f.ref, f.ctx
		ok(t, j.PlanAllocation(ctx, r, f.plan))
		ok(t, j.RequestClaimCreate(ctx, r))
		ok(t, j.Abort(ctx, r, model.Failed))
		denied(t, j.FinalizationReady(ctx, r))
		denied(t, j.RequestReclaim(ctx, r, f.reclaimProof(f.bound)))
		// Even after abort, recovery can bind the original provider object
		// and reclaim it; it cannot start a second volume or Pod.
		ok(t, j.ObserveClaim(ctx, r, f.bound.Claim))
		ok(t, j.ObserveBound(ctx, r, f.bound))
		p, _ := f.phase(Stage)
		denied(t, j.PlanPhase(ctx, r, p))
		ok(t, j.RequestReclaim(ctx, r, f.reclaimProof(f.bound)))
		ok(t, j.ObserveReclaimed(ctx, r, f.reclaimProof(f.bound)))
		ok(t, j.FinalizationReady(ctx, r))
		ok(t, j.Finish(ctx, r))
		f.assertFinished(model.Failed, model.UsageInfrastructureFailure)
	})
}

func TestWorkspaceJournalTakeoverAndRevocation(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		j, r, ctx := f.j, f.ref, f.ctx
		f.allocate()
		stage := f.start(Stage)
		// Simulate actual scheduler recovery on the synthetic future adapter.
		// Old launch UID/fence remains immutable after current holder rotates.
		newRef := r
		newRef.HolderID = uuid.New()
		newRef.Fence++
		ok(t, db.Model(&model.WorkerLease{}).Where("execution_id = ?", r.ExecutionID).Updates(map[string]any{"holder_id": newRef.HolderID, "fence": newRef.Fence, "phase": Cleaning, "result": model.Failed, "expires_at": time.Now().Add(time.Minute)}).Error)
		denied(t, f.recordTransfer(ctx, r, SenderProof, proof(stage), f.verifyTransfer))
		denied(t, f.recordTransfer(ctx, newRef, ReceiverProof, proof(stage), f.verifyTransfer))
		denied(t, j.ConfirmActivation(ctx, newRef, stage))
		denied(t, j.RequestReclaim(ctx, newRef, f.reclaimProof(f.bound)))
		denied(t, j.FinalizationReady(ctx, newRef))
		bad := stage
		bad.LaunchFence = newRef.Fence
		_, e := j.ObserveTerminal(ctx, newRef, terminalEvidence(bad, true))
		denied(t, e)
		stop := providerStopFixture(stage, true)
		d, e := j.ObserveProviderStop(ctx, newRef, stage, stop)
		ok(t, e)
		f.releaseSecret(newRef, stage, stop)
		denied(t, j.RequestReclaim(ctx, newRef, f.reclaimProof(f.bound)))
		ok(t, j.ObserveAbsent(ctx, newRef, stage, d))
		p, _ := f.phase(Agent)
		denied(t, j.PlanPhase(ctx, newRef, p))
		ok(t, j.RequestReclaim(ctx, newRef, f.reclaimProof(f.bound)))
		ok(t, j.ObserveReclaimed(ctx, newRef, f.reclaimProof(f.bound)))
		ok(t, j.FinalizationReady(ctx, newRef))
		if f.leaseNow().Result != model.Failed {
			t.Fatal("abandoned stage reported success")
		}
		ok(t, j.Finish(ctx, newRef))
		f.assertFinished(model.Failed, model.UsageInfrastructureFailure)
	})
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		j, r, ctx := f.j, f.ref, f.ctx
		f.allocate()
		stage := f.start(Stage)
		p := proof(stage)
		ok(t, f.recordTransfer(ctx, r, SenderProof, p, f.verifyTransfer))
		ok(t, db.Model(&model.User{}).Where("id = ?", f.scope.Owner).Update("suspended", true).Error)
		ok(t, model.AdvanceGlobalAccessEpoch(db))
		denied(t, f.recordTransfer(ctx, r, ReceiverProof, p, f.verifyTransfer))
		f.stop(stage, true)
		pAgent, _ := f.phase(Agent)
		denied(t, j.PlanPhase(ctx, r, pAgent))
		ok(t, j.RequestReclaim(ctx, r, f.reclaimProof(f.bound)))
		ok(t, j.ObserveReclaimed(ctx, r, f.reclaimProof(f.bound)))
		ok(t, j.FinalizationReady(ctx, r))
		if l := f.leaseNow(); l.Result != model.Cancelled || l.EndReason != model.UsageAccessRevoked {
			t.Fatal("revocation not reflected", l.Result, l.EndReason)
		}
		ok(t, j.Finish(ctx, r))
		f.assertFinished(model.Cancelled, model.UsageAccessRevoked)
	})
}

func TestWorkspaceJournalUnknownWriterAndConcurrentIntent(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		j, r, ctx := f.j, f.ref, f.ctx
		ok(t, j.PlanAllocation(ctx, r, f.plan))
		var wg sync.WaitGroup
		results := make(chan error, 8)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); results <- j.RequestClaimCreate(ctx, r) }()
		}
		wg.Wait()
		close(results)
		wins := 0
		for e := range results {
			if e == nil {
				wins++
			} else {
				denied(t, e)
			}
		}
		if wins != 1 {
			t.Fatal("expected one create intent", wins)
		}
		ok(t, j.ObserveClaim(ctx, r, f.bound.Claim))
		ok(t, j.ObserveBound(ctx, r, f.bound))
		p, id := f.phase(Stage)
		ok(t, j.PlanPhase(ctx, r, p))
		ok(t, j.RequestPhaseCreate(ctx, r, p))
		ok(t, j.Abort(ctx, r, model.Failed))
		// A missing Pod after ambiguous create doesn't prove no writer.
		denied(t, j.RequestReclaim(ctx, r, f.reclaimProof(f.bound)))
		denied(t, j.FinalizationReady(ctx, r))
		denied(t, j.ObserveAbsent(ctx, r, id, strings.Repeat("a", 64)))
		ok(t, j.ObservePod(ctx, r, id))
		denied(t, j.RequestActivate(ctx, r, id))
		// No activation intent: do not accept fabricated terminal status or
		// reclaim without positive, exact-UID gated-never-scheduled evidence.
		_, e := j.ObserveTerminal(ctx, r, terminalEvidence(id, true))
		denied(t, e)
		denied(t, j.RequestReclaim(ctx, r, f.reclaimProof(f.bound)))
		denied(t, j.Finish(ctx, r))
		if f.leaseNow().Phase != Cleaning {
			t.Fatal("uncertain writer released")
		}
		foreign := id
		foreign.PodUID = uuid.NewString()
		_, e = j.ObserveNeverActivated(ctx, r, foreign, strings.Repeat("a", 64))
		denied(t, e)
		d, e := j.ObserveNeverActivated(ctx, r, id, strings.Repeat("a", 64))
		ok(t, e)
		d2, e := j.ObserveNeverActivated(ctx, r, id, strings.Repeat("a", 64))
		ok(t, e)
		if d2 != d {
			t.Fatal("unstable no-launch proof")
		}
		_, e = j.ObserveNeverActivated(ctx, r, id, strings.Repeat("0", 64))
		denied(t, e)
		denied(t, j.RequestReclaim(ctx, r, f.reclaimProof(f.bound)))
		denied(t, j.ObserveAbsent(ctx, r, id, strings.Repeat("0", 64)))
		ok(t, j.ObserveAbsent(ctx, r, id, d))
		ok(t, j.RequestReclaim(ctx, r, f.reclaimProof(f.bound)))
		ok(t, j.ObserveReclaimed(ctx, r, f.reclaimProof(f.bound)))
		ok(t, j.Finish(ctx, r))
		f.assertFinished(model.Failed, model.UsageInfrastructureFailure)
	})
}

func (f *fixture) assertFinished(outcome, reason string) {
	t := f.t
	l := f.leaseNow()
	if l.Phase != "terminal" || l.Result != outcome || l.EndReason != reason {
		t.Fatal("lease not finalized", l.Phase, l.Result, l.EndReason)
	}
	var s model.Session
	ok(t, f.db.Take(&s, "id = ?", f.ref.SessionID).Error)
	var x model.Execution
	ok(t, f.db.Take(&x, "id = ?", f.ref.ExecutionID).Error)
	var w model.ExecutionWorkspace
	ok(t, f.db.Take(&w, "execution_id = ?", f.ref.ExecutionID).Error)
	if s.Status != outcome || x.Status != outcome || x.FinishedAt == nil || w.FinalizedAt == nil {
		t.Fatal("terminal transaction incomplete")
	}
	var u model.ExecutionUsage
	ok(t, f.db.Take(&u, "execution_id = ?", f.ref.ExecutionID).Error)
	if u.Outcome != outcome || u.EndReason != reason || u.Adapter != model.WorkspaceAdapter || u.OwnerID != f.scope.Owner || u.TeamID != f.scope.Team || u.ReservedAt == nil || u.AllocatedMicros == nil || *u.AllocatedMicros < 0 || u.PreclaimCheckMicros == nil || *u.PreclaimCheckMicros != 54321 || u.MeasuredCPUUsec != nil || u.PeakMemoryBytes != nil {
		t.Fatal("wrong usage receipt")
	}
	if x.StartedAt == nil || x.CreatedAt.IsZero() || u.QueueWaitMicros == nil || *u.QueueWaitMicros != x.StartedAt.Sub(x.CreatedAt).Microseconds() {
		t.Fatal("workspace terminal usage lost the exact attempt queue interval")
	}
	var count int64
	ok(t, f.db.Model(&model.SessionEvent{}).Where("execution_id = ? AND kind = ? AND message LIKE ?", f.ref.ExecutionID, "status", "Workspace execution %").Count(&count).Error)
	if count != 1 {
		t.Fatal("duplicate or missing terminal event", count)
	}
}

func TestWorkspaceJournalRevokedDuringReclaim(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		j, r, ctx := f.j, f.ref, f.ctx
		f.allocate()
		f.stageDone()
		f.stop(f.start(Agent), true)
		collector := f.start(Collector)
		resultProof := proof(collector)
		ok(t, f.recordTransfer(ctx, r, CollectorProof, resultProof, f.verifyTransfer))
		d, e := resultProof.digest(f.plan.SizeMiB)
		ok(t, e)
		f.stop(collector, true)
		result := ResultEvidence{Collector: collector, CollectorDigest: d, ArtifactID: uuid.New(), ArtifactDigest: strings.Repeat("3", 64)}
		ok(t, j.ObserveResult(ctx, r, result, f.artifact(result)))
		ok(t, j.RequestReclaim(ctx, r, f.reclaimProof(f.bound)))
		ok(t, db.Model(&model.User{}).Where("id = ?", f.scope.Owner).Update("suspended", true).Error)
		ok(t, model.AdvanceGlobalAccessEpoch(db))
		// Revocation doesn't strand the storage allocation; it overrides
		// the successful outcome and cannot authorize new source access.
		ok(t, j.ObserveReclaimed(ctx, r, f.reclaimProof(f.bound)))
		ok(t, j.Finish(ctx, r))
		f.assertFinished(model.Cancelled, model.UsageAccessRevoked)
	})
}

func TestWorkspaceJournalLostActivationDoesNotProveNoLaunch(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		j, r, ctx := f.j, f.ref, f.ctx
		f.allocate()
		p, id := f.phase(Stage)
		ok(t, j.PlanPhase(ctx, r, p))
		ok(t, j.RequestPhaseCreate(ctx, r, p))
		ok(t, j.ObservePod(ctx, r, id))
		f.issue(id)
		// Provider activation response was lost. Even a fresh still-gated
		// GET cannot disambiguate a delayed request. No gated-no-launch path.
		ok(t, j.RequestActivate(ctx, r, id))
		ok(t, j.Abort(ctx, r, model.Failed))
		_, e := j.ObserveNeverActivated(ctx, r, id, strings.Repeat("a", 64))
		denied(t, e)
		denied(t, j.ObserveAbsent(ctx, r, id, strings.Repeat("a", 64)))
		denied(t, j.RequestReclaim(ctx, r, f.reclaimProof(f.bound)))
		denied(t, j.Finish(ctx, r))
		// Later positive provider termination is useful to reclaim, never
		// to treat an indeterminate launch as a successful stage/export.
		d, e := j.ObserveTerminal(ctx, r, terminalEvidence(id, true))
		ok(t, e)
		ok(t, j.ObserveAbsent(ctx, r, id, d))
		ok(t, j.RequestReclaim(ctx, r, f.reclaimProof(f.bound)))
		ok(t, j.ObserveReclaimed(ctx, r, f.reclaimProof(f.bound)))
		ok(t, j.Finish(ctx, r))
		f.assertFinished(model.Failed, model.UsageInfrastructureFailure)
	})
}

func TestWorkspaceHeartbeatCancelsActiveCollector(t *testing.T) {
	for _, reason := range []string{"cancellation", "suspension", "deadline"} {
		t.Run(reason, func(t *testing.T) {
			testDatabases(t, func(t *testing.T, db *gorm.DB) {
				f := makeFixture(t, db)
				j, r, ctx := f.j, f.ref, f.ctx
				f.allocate()
				f.stageDone()
				f.stop(f.start(Agent), true)
				id := f.start(Collector)
				cleaning, e := j.Heartbeat(ctx, r, time.Minute)
				ok(t, e)
				if !cleaning || f.leaseNow().Result != model.Succeeded {
					t.Fatal("authorized collector aborted")
				}
				want := model.Cancelled
				switch reason {
				case "cancellation":
					ok(t, db.Model(&model.Session{}).Where("id = ?", r.SessionID).Update("status", model.CancelRequested).Error)
				case "suspension":
					ok(t, db.Model(&model.User{}).Where("id = ?", f.scope.Owner).Update("suspended", true).Error)
				case "deadline":
					ok(t, db.Model(&model.WorkerLease{}).Where("execution_id = ?", r.ExecutionID).Update("deadline", time.Now().Add(-time.Second)).Error)
					want = model.Failed
				}
				cleaning, e = j.Heartbeat(ctx, r, time.Minute)
				ok(t, e)
				if !cleaning || f.leaseNow().Result != want {
					t.Fatal("active collector not aborted", reason)
				}
				w, _, e := j.Inspect(ctx, r)
				ok(t, e)
				if w.AbortedAt == nil {
					t.Fatal("missing abort receipt")
				}
				ok(t, j.CheckPhaseCancel(ctx, r, id))
				denied(t, f.recordTransfer(ctx, r, CollectorProof, proof(id), f.verifyTransfer))
				// No reclaim until the active reader stops and is absent.
				denied(t, j.RequestReclaim(ctx, r, f.reclaimProof(f.bound)))
				f.stop(id, false)
				ok(t, j.RequestReclaim(ctx, r, f.reclaimProof(f.bound)))
				ok(t, j.ObserveReclaimed(ctx, r, f.reclaimProof(f.bound)))
				ok(t, j.Finish(ctx, r))
				if f.leaseNow().Result != want {
					t.Fatal("incorrect terminal result")
				}
			})
		})
	}
}
