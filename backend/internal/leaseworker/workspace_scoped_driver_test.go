package leaseworker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	core "k8s.io/api/core/v1"
	node "k8s.io/api/node/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// The actual PostgreSQL journal, advisory controller and manager are real
// here. Only Kubernetes RBAC and workload/provider observations are
// deterministic fixtures; hosted CSI tests exercise the real API.
type scopedCapabilityFixtureProvider struct {
	objects   map[string]map[int]kube.WorkspaceCapabilityObjectReceipt
	loseToken bool
	issued    []kube.WorkspaceCapabilityPlan
}

func (p *scopedCapabilityFixtureProvider) CreateCapabilityObject(ctx context.Context, plan kube.WorkspaceCapabilityPlan, i int, g kube.PhaseGuard) (id kube.WorkspaceCapabilityObjectReceipt, e error) {
	if e = g(ctx); e != nil {
		return id, e
	}
	d, e := plan.Digest()
	if e != nil {
		return id, e
	}
	objects, e := plan.ExpectedCapabilityObjects()
	if e != nil || i < 0 || i >= len(objects) {
		return id, workspace.ErrUncertain
	}
	if p.objects[d] == nil {
		p.objects[d] = map[int]kube.WorkspaceCapabilityObjectReceipt{}
	}
	if _, ok := p.objects[d][i]; ok {
		return id, workspace.ErrUncertain
	}
	id = objects[i]
	id.UID = types.UID(uuid.NewString())
	p.objects[d][i] = id
	return id, g(ctx)
}
func (p *scopedCapabilityFixtureProvider) RecoverCapabilityObject(ctx context.Context, plan kube.WorkspaceCapabilityPlan, i int, g kube.PhaseGuard) (id kube.WorkspaceCapabilityObjectReceipt, e error) {
	if e = g(ctx); e != nil {
		return id, e
	}
	d, e := plan.Digest()
	if e != nil {
		return id, e
	}
	id, ok := p.objects[d][i]
	if !ok {
		return id, workspace.ErrUncertain
	}
	return id, g(ctx)
}
func (p *scopedCapabilityFixtureProvider) IssueCapabilityToken(ctx context.Context, plan kube.WorkspaceCapabilityPlan, r kube.WorkspaceCapabilityReceipt, aud string, g kube.PhaseGuard) (kube.WorkspaceCapabilityToken, error) {
	if e := g(ctx); e != nil {
		return kube.WorkspaceCapabilityToken{}, e
	}
	d, e := plan.Digest()
	if e != nil || r.PlanDigest != d || aud != "fixture-api" || len(r.Objects) != len(p.objects[d]) {
		return kube.WorkspaceCapabilityToken{}, workspace.ErrUncertain
	}
	for i, id := range r.Objects {
		if p.objects[d][i] != id {
			return kube.WorkspaceCapabilityToken{}, workspace.ErrUncertain
		}
	}
	p.issued = append(p.issued, plan)
	if p.loseToken {
		p.loseToken = false
		return kube.WorkspaceCapabilityToken{}, errors.New("synthetic lost token response")
	}
	return kube.AcceptWorkspaceCapabilityHandoff(plan, d, "synthetic-token", time.Now().Add(5*time.Minute))
}
func (p *scopedCapabilityFixtureProvider) ReconcileCapabilityRemoval(ctx context.Context, plan kube.WorkspaceCapabilityPlan, i int, id kube.WorkspaceCapabilityObjectReceipt, g kube.PhaseGuard) (bool, error) {
	if e := g(ctx); e != nil {
		return false, e
	}
	d, e := plan.Digest()
	if e != nil || p.objects[d][i] != id {
		return false, workspace.ErrUncertain
	}
	delete(p.objects[d], i)
	return true, g(ctx)
}
func (p *scopedCapabilityFixtureProvider) VerifyCapabilityRevocation(ctx context.Context, plan kube.WorkspaceCapabilityPlan, ids []kube.WorkspaceCapabilityObjectReceipt, g kube.PhaseGuard) (string, error) {
	if e := g(ctx); e != nil {
		return "", e
	}
	d, e := plan.Digest()
	if e != nil || len(p.objects[d]) != 0 {
		return "", workspace.ErrUncertain
	}
	return kube.CapabilityRevocationDigest(plan, ids)
}

type cleanupFixturePods struct{ kube.PodAPI }

func (cleanupFixturePods) Create(context.Context, *core.Pod, meta.CreateOptions) (*core.Pod, error) {
	return nil, errors.New("cleanup actor cannot create Pod")
}
func (p cleanupFixturePods) Patch(ctx context.Context, name string, pt types.PatchType, raw []byte, opts meta.PatchOptions, sub ...string) (*core.Pod, error) {
	if strings.Contains(string(raw), "schedulingGates") {
		return nil, errors.New("cleanup actor tried to activate gated Pod")
	}
	return p.PodAPI.Patch(ctx, name, pt, raw, opts, sub...)
}

type cleanupFixtureSecrets struct{ kube.PhaseSecretAPI }

func (cleanupFixtureSecrets) Create(context.Context, *core.Secret, meta.CreateOptions) (*core.Secret, error) {
	return nil, errors.New("cleanup actor cannot create Secret")
}

type scopedAPIClientFixture struct {
	plan      kube.WorkspaceCapabilityPlan
	closed    bool
	pods      kube.PodAPI
	secrets   kube.PhaseSecretAPI
	reclaimer kube.WorkspaceReclaimAPI
}

func (c *scopedAPIClientFixture) Close() { c.closed = true }
func (c *scopedAPIClientFixture) Phase(plan kube.WorkspaceCapabilityPlan) (kube.PodAPI, kube.PhaseSecretAPI, error) {
	if c.closed || c.plan != plan || plan.Actor == kube.WorkspaceReclaimActor {
		return nil, nil, workspace.ErrUncertain
	}
	if plan.Mode == kube.WorkspaceCleanupCapability {
		return cleanupFixturePods{c.pods}, cleanupFixtureSecrets{c.secrets}, nil
	}
	return c.pods, c.secrets, nil
}
func (c *scopedAPIClientFixture) Reclaimer(plan kube.WorkspaceCapabilityPlan) (kube.WorkspaceReclaimAPI, error) {
	if c.closed || c.plan != plan || plan.Actor != kube.WorkspaceReclaimActor || plan.Mode != kube.WorkspaceCleanupCapability {
		return kube.WorkspaceReclaimAPI{}, workspace.ErrUncertain
	}
	return c.reclaimer, nil
}

type scopedCapabilitySourceFixture struct {
	c         *workspace.CapabilityController
	pods      kube.PodAPI
	secrets   kube.PhaseSecretAPI
	reclaimer kube.WorkspaceReclaimAPI
	clients   []*scopedAPIClientFixture
}

func (s *scopedCapabilitySourceFixture) Active(ctx context.Context, r workspace.Ref) ([]workspace.ActiveCapability, error) {
	return s.c.Active(ctx, r)
}
func (s *scopedCapabilitySourceFixture) Acquire(ctx context.Context, r workspace.Ref, p kube.WorkspacePlan, b kube.BoundWorkspace, actor, mode string) (out scopedWorkspaceAcquisition, e error) {
	result, e := s.c.AcquireStep(ctx, r, actor, mode)
	if e != nil {
		return out, e
	}
	out.plan, out.retire = result.Plan, result.RetireDigest
	if result.Ready {
		if result.Plan.Workspace != p || result.Plan.Bound != b {
			return scopedWorkspaceAcquisition{}, workspace.ErrUncertain
		}
		client := &scopedAPIClientFixture{plan: result.Plan, pods: s.pods, secrets: s.secrets, reclaimer: s.reclaimer}
		s.clients = append(s.clients, client)
		out.client, out.expiry = client, result.Token.ExpiresAt
	}
	return out, nil
}
func (s *scopedCapabilitySourceFixture) Retire(ctx context.Context, r workspace.Ref, actor, digest string) (bool, error) {
	return s.c.RetireStep(ctx, r, actor, digest)
}

func TestScopedWorkspaceDriverLostTokenAndSuccessorCleanup(t *testing.T) {
	db, _ := pgDB(t)
	f, template := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	store := wsStore(t, db, binding, template)
	session, execution := queueWorkspace(t, f, binding)
	ctx := t.Context()
	c, g, e := store.claimWorkspace(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	j := workspace.New(db)
	_, _, plan, e := store.workspaceRecord(ctx, c, g)
	if e != nil {
		t.Fatal(e)
	}
	api, reclaimer, claims, pv := workspaceProviderFixture(t, plan)
	claims.loseCreate = false
	pods, secrets := &transferFixturePods{}, &transferFixtureSecrets{}
	policy := kube.Policy{Namespace: plan.Namespace, RuntimeClass: "delegrove-gvisor", Handler: "runsc", Pool: "fixture-pool", ProbeImage: "registry.example.test/delegrove/probe@sha256:" + strings.Repeat("a", 64), PIDLimit: 64, Routes: []kube.Route{{Name: "artifact", Namespace: "delegrove-fixture", Port: 9443}}}
	rc := &node.RuntimeClass{ObjectMeta: meta.ObjectMeta{Name: policy.RuntimeClass, UID: types.UID(uuid.NewString())}, Handler: policy.Handler, Scheduling: &node.Scheduling{NodeSelector: map[string]string{kube.PoolLabel: policy.Pool}}}
	drift := false
	guard := func(context.Context) error {
		if drift {
			return workspace.ErrUncertain
		}
		return nil
	}
	stage := phaseProviderConfig{Policy: kube.WorkspaceTransferPolicy{Sandbox: policy, HelperImage: "registry.example.test/delegrove/helper@sha256:" + strings.Repeat("b", 64), BrokerOrigin: "https://10.42.0.4:9443"}, Runtime: rc, LaunchGuard: guard}
	authority, _, ca := workspacePhaseCA(t)
	result := &resultControllerFixture{journal: j}
	base := workspaceDriver{store: store, storage: api, stage: stage, issuer: driftAfterIssue{testPhaseIssuer{authority, j}, &drift}, transferCA: ca, result: result}
	provider := &scopedCapabilityFixtureProvider{objects: map[string]map[int]kube.WorkspaceCapabilityObjectReceipt{}, loseToken: true}
	controller, e := workspace.NewCapabilityController(workspace.CapabilityManager{Journal: j, Provider: provider, Audience: "fixture-api"}, binding, "delegrove-workspace-control-fixture", types.UID(uuid.NewString()), guard)
	if e != nil {
		t.Fatal(e)
	}
	source := &scopedCapabilitySourceFixture{c: controller, pods: pods, secrets: secrets, reclaimer: reclaimer}
	// The production-shaped adapter cannot silently use static phase or
	// reclaim clients. A short worker lease is also rejected.
	bad := base
	bad.stage.Pods = pods
	if _, e := newScopedWorkspaceDriverWithSource(bad, source); e == nil {
		t.Fatal("ambient phase fallback accepted")
	}
	bad = base
	bad.reclaimer = reclaimer
	if _, e := newScopedWorkspaceDriverWithSource(bad, source); e == nil {
		t.Fatal("ambient reclaim fallback accepted")
	}
	d, e := newScopedWorkspaceDriverWithSource(base, source)
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	if done, _, e := d.step(ctx, c, g); done || e != nil {
		t.Fatal("allocation failed", e)
	}
	// Simulate lost token acknowledgement, fully retire generation 1,
	// then obtain generation 2 before creating any Pod. Drift occurs
	// after the one-shot phase certificate, preventing activation.
	var lost bool
	for i := 0; i < 30 && pods.creates == 0; i++ {
		done, advanced, e := d.step(ctx, c, g)
		if e != nil && advanced {
			t.Fatal("uncertain acquisition was reported as progress")
		}
		if done {
			t.Fatal("premature finish")
		}
		if e != nil {
			if strings.Contains(e.Error(), "synthetic lost token") {
				lost = true
				continue
			}
			if !drift {
				t.Fatal("unexpected acquisition error", i, e)
			}
		}
	}
	if !lost || !drift || pods.creates != 1 || pods.patches != 0 || secrets.creates != 0 || len(provider.issued) != 2 || provider.issued[1].Generation != 2 {
		t.Fatal("launch after lost grant or drift unsafe")
	}
	if done, _, e := d.step(ctx, c, g); done || e != nil {
		t.Fatal("abort on drift", e)
	}
	w, _, _, e := store.workspaceRecord(ctx, c, g)
	if e != nil || w.AbortedAt == nil {
		t.Fatal("aborted state absent", e)
	}
	// Lose local cache and worker lease while the old launch grant is
	// still active. The successor must retire it, then use a new
	// cleanup-only generation without reopening the scheduling gate.
	d.Close()
	expireExternal(t, db, c)
	g.Close()
	successor := wsStore(t, db, binding, template)
	c2, g2, e := successor.recoverWorkspace(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer g2.Close()
	if done, advanced, e := d.step(ctx, c, g); done || advanced || e == nil {
		t.Fatal("stale worker authorized or accelerated")
	}
	base.store = successor
	next, e := newScopedWorkspaceDriverWithSource(base, source)
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	var lostDelete bool
	for i := 0; i < 50; i++ {
		done, _, e := next.step(ctx, c2, g2)
		if done || result.finishes != 0 {
			t.Fatal("terminal before exact storage reclaim")
		}
		if e != nil {
			if !lostDelete && claims.deletes == 1 && claims.patches == 0 && errors.Is(e, kube.ErrUncertain) {
				lostDelete = true
				continue
			}
			t.Fatal("cleanup failed", i, e)
		}
		if claims.patches == 1 {
			break
		}
	}
	if !lostDelete || pods.pod != nil || secrets.secret != nil || pods.creates != 1 || pods.patches != 1 || pods.deletes != 1 || claims.deletes != 1 || claims.patches != 1 || len(provider.issued) != 4 {
		t.Fatalf("cleanup sequence: lostDelete=%t podPresent=%t secretPresent=%t podCreates=%d podPatches=%d claimDeletes=%d claimPatches=%d issuance=%d", lostDelete, pods.pod != nil, secrets.secret != nil, pods.creates, pods.patches, claims.deletes, claims.patches, len(provider.issued))
	}
	for _, p := range provider.issued[2:] {
		if p.Mode != kube.WorkspaceCleanupCapability || p.HolderID != c2.Lease.HolderID || p.Fence != c2.Lease.Fence {
			t.Fatal("successor obtained launch or old fence")
		}
	}
	claims.obj = nil
	*pv = nil
	for i := 0; i < 20; i++ {
		done, _, e := next.step(ctx, c2, g2)
		if e != nil {
			t.Fatal("terminal cleanup", i, e)
		}
		if done {
			break
		}
		if result.finishes != 0 {
			t.Fatal("premature result finalization")
		}
	}
	if result.finishes != 1 || result.observes != 0 {
		t.Fatal("missing or duplicate finalization")
	}
	assertStatus(t, db, session.ID, execution.ID, model.Failed)
	var grants []model.WorkspaceCapabilityGrant
	if e = db.Where("execution_id = ?", execution.ID).Find(&grants).Error; e != nil || len(grants) != 4 {
		t.Fatal("wrong durable grant count", e)
	}
	for _, g := range grants {
		if g.RevokedAt == nil || g.RevocationDigest == "" {
			t.Fatal("finalized without exact revocation")
		}
	}
	for _, client := range source.clients {
		if !client.closed {
			t.Fatal("transient client retained")
		}
	}
}

func TestScopedWorkspaceDriverNormalPhaseRotationAndCancel(t *testing.T) {
	db, dsn := pgDB(t)
	f, template := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	store := wsStore(t, restrictedWorkspaceDB(t, db, dsn), binding, template)
	session, execution := queueWorkspace(t, f, binding)
	ctx := t.Context()
	c, g, e := store.claimWorkspace(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	j, r := workspace.New(db), workspaceRef(c)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	_, _, plan, e := store.workspaceRecord(ctx, c, g)
	must(e)
	api, reclaimer, claims, pv := workspaceProviderFixture(t, plan)
	claims.loseCreate = false
	pods, secrets := &transferFixturePods{}, &transferFixtureSecrets{}
	policy := kube.Policy{Namespace: plan.Namespace, RuntimeClass: "delegrove-gvisor", Handler: "runsc", Pool: "fixture-pool", ProbeImage: "registry.example.test/delegrove/probe@sha256:" + strings.Repeat("a", 64), PIDLimit: 64, Routes: []kube.Route{{Name: "artifact", Namespace: "delegrove-fixture", Port: 9443}, {Name: "broker", Namespace: "delegrove-fixture", Port: 8443}}}
	rc := &node.RuntimeClass{ObjectMeta: meta.ObjectMeta{Name: policy.RuntimeClass, UID: types.UID(uuid.NewString())}, Handler: policy.Handler, Scheduling: &node.Scheduling{NodeSelector: map[string]string{kube.PoolLabel: policy.Pool}}}
	authority, phaseCA, brokerCA := workspacePhaseCA(t)
	stage := phaseProviderConfig{Policy: kube.WorkspaceTransferPolicy{Sandbox: policy, HelperImage: "registry.example.test/delegrove/helper@sha256:" + strings.Repeat("b", 64), BrokerOrigin: "https://10.42.0.4:9443"}, Runtime: rc, LaunchGuard: syntheticLaunchGuard}
	provisioner := &syntheticAgentProvisioner{j: j}
	input := &syntheticAgentInput{journal: j}
	agent := agentProviderConfig{Sandbox: policy, Runtime: rc, LaunchGuard: syntheticLaunchGuard, BridgeImage: "registry.example.test/delegrove/bridge@sha256:" + strings.Repeat("d", 64), BrokerOrigin: "https://10.42.0.4:8443", BrokerCA: brokerCA, Provisioner: provisioner, InputSource: input}
	result := &resultControllerFixture{journal: j}
	base := workspaceDriver{store: store, storage: api, stage: stage, collector: stage, agent: agent, issuer: testPhaseIssuer{authority, j}, transferCA: brokerCA, result: result}
	provider := &scopedCapabilityFixtureProvider{objects: map[string]map[int]kube.WorkspaceCapabilityObjectReceipt{}}
	controller, e := workspace.NewCapabilityController(workspace.CapabilityManager{Journal: j, Provider: provider, Audience: "fixture-api"}, binding, "delegrove-workspace-control-fixture", types.UID(uuid.NewString()), syntheticLaunchGuard)
	must(e)
	source := &scopedCapabilitySourceFixture{c: controller, pods: pods, secrets: secrets, reclaimer: reclaimer}
	d, e := newScopedWorkspaceDriverWithSource(base, source)
	must(e)
	defer d.Close()
	advance := func(label string, until func() bool, expectedError func(error) bool) {
		t.Helper()
		for i := 0; i < 35; i++ {
			done, _, e := d.step(ctx, c, g)
			if done {
				t.Fatalf("%s finalized early", label)
			}
			if e != nil && !(expectedError != nil && expectedError(e)) {
				t.Fatalf("%s step %d: %v", label, i, e)
			}
			if until() {
				return
			}
		}
		t.Fatalf("%s did not advance", label)
	}
	advance("stage launch", func() bool { return secrets.secret != nil }, nil)
	// Stage proof and exact termination, identical to the existing
	// phase tests. Stop now rotates to a narrow cleanup credential.
	withStage := stage
	withStage.Pods, withStage.Secrets, withStage.Storage = pods, secrets, api
	state, e := store.transferPhaseState(ctx, c, g, workspace.Stage, withStage)
	must(e)
	block, _ := pem.Decode(secrets.secret.Data["workload-cert.pem"])
	if block == nil {
		t.Fatal("phase leaf missing")
	}
	leaf, e := x509.ParseCertificate(block.Bytes)
	must(e)
	req := httptest.NewRequest("GET", "https://fixture/workspace", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, phaseCA}}}
	cred, e := authority.Verifier().Authenticate(req)
	must(e)
	ev := workspace.TransferEvidence{Identity: state.id, TransferID: uuid.New(), GitTree: strings.Repeat("e", 40), WireSHA256: strings.Repeat("f", 64), Files: 1, ContentBytes: 19}
	verify := func(_ *gorm.DB, scope model.Scope, session uuid.UUID, _ string, _ workspace.TransferEvidence) error {
		if scope != f.scope || session != r.SessionID {
			return workspace.ErrUncertain
		}
		return nil
	}
	must(j.RecordTransfer(ctx, r, workspace.SenderProof, ev, verify))
	must(j.RecordAuthenticatedTransfer(ctx, cred, workspace.ReceiverProof, ev, verify))
	terminated := func(name string) core.ContainerStatus {
		return core.ContainerStatus{Name: name, ContainerID: "synthetic/" + name, State: core.ContainerState{Terminated: &core.ContainerStateTerminated{ContainerID: "synthetic/" + name, StartedAt: meta.NewTime(time.Now().Add(-time.Second)), FinishedAt: meta.Now(), ExitCode: 0, Reason: "Completed"}}}
	}
	pods.pod.Spec.NodeName = "fixture-node"
	pods.pod.Status.Phase = core.PodSucceeded
	pods.pod.Status.ContainerStatuses = []core.ContainerStatus{terminated("workspace-stage")}
	advance("stage cleanup", func() bool { return pods.pod == nil }, nil)
	if len(provider.issued) != 2 || provider.issued[1].Mode != kube.WorkspaceCleanupCapability || provider.issued[1].Generation != 2 {
		t.Fatal("normal stage did not rotate to cleanup")
	}
	secrets.loseCreate = true
	advance("agent launch lost Secret", func() bool { return secrets.secret != nil }, func(e error) bool { return errors.Is(e, kube.ErrUncertain) })
	if provisioner.calls != 1 || input.calls != 1 || pods.creates != 2 || secrets.creates != 2 || len(provider.issued) != 3 {
		t.Fatal("agent launch not exact")
	}
	// Recovery uses same cached launch grant and original Secret UID;
	// it cannot acquire a second token or credential.
	if done, _, e := d.step(ctx, c, g); done || e != nil {
		t.Fatal("agent read-only recovery", e)
	}
	if provisioner.calls != 1 || input.calls != 1 || secrets.creates != 2 || len(provider.issued) != 3 {
		t.Fatal("agent Secret retry replayed issuance")
	}
	pods.pod.Spec.NodeName = "fixture-node"
	pods.pod.Status.Phase = core.PodSucceeded
	pods.pod.Status.ContainerStatuses = []core.ContainerStatus{terminated("opencode")}
	// A native bridge still running (no positive receipt) cannot release.
	advance("agent cleanup capability", func() bool { return len(provider.issued) == 4 }, nil)
	if done, advanced, e := d.step(ctx, c, g); done || advanced || e != nil || pods.pod == nil {
		t.Fatal("missing bridge receipt released Pod or accelerated polling", e)
	}
	pods.pod.Status.InitContainerStatuses = []core.ContainerStatus{terminated("inference-bridge")}
	advance("agent cleanup", func() bool { return pods.pod == nil }, nil)
	if provisioner.calls != 1 || input.calls != 1 {
		t.Fatal("cleanup reread agent input")
	}
	secrets.loseCreate = false
	advance("collector launch", func() bool { return pods.creates == 3 && secrets.secret != nil }, nil)
	if len(provider.issued) != 5 || provider.issued[4].Actor != kube.WorkspaceTransferActor || provider.issued[4].Generation != 3 {
		t.Fatal("collector did not rotate transfer generation")
	}
	pods.pod.Spec.NodeName = "fixture-node"
	pods.pod.Status.Phase = core.PodRunning
	f.request(t, "POST", "/odata/Sessions("+session.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	advance("collector guarded delete", func() bool { return pods.pod != nil && pods.pod.DeletionTimestamp != nil }, nil)
	pods.pod.Status.Phase = core.PodFailed
	status := terminated("workspace-collector")
	status.State.Terminated.ExitCode = 137
	status.State.Terminated.Reason = "Error"
	pods.pod.Status.ContainerStatuses = []core.ContainerStatus{status}
	advance("collector cleanup", func() bool { return pods.pod == nil }, nil)
	advance("exact reclaim", func() bool { return claims.patches == 1 }, func(e error) bool { return claims.deletes == 1 && errors.Is(e, kube.ErrUncertain) })
	if len(provider.issued) != 7 || provider.issued[6].Actor != kube.WorkspaceReclaimActor || result.finishes != 0 {
		t.Fatal("reclaim actor or finish wrong")
	}
	claims.obj = nil
	*pv = nil
	for i := 0; i < 20; i++ {
		done, _, e := d.step(ctx, c, g)
		must(e)
		if done {
			break
		}
	}
	if result.finishes != 1 || result.observes != 0 || input.calls != 1 {
		t.Fatal("terminal transaction missing or unauthorized input")
	}
	assertStatus(t, db, session.ID, execution.ID, model.Cancelled)
	var grants []model.WorkspaceCapabilityGrant
	must(db.Where("execution_id = ?", execution.ID).Find(&grants).Error)
	if len(grants) != 7 {
		t.Fatal("unexpected durable grant count")
	}
	for _, g := range grants {
		if g.RevokedAt == nil || g.RevocationDigest == "" {
			t.Fatal("unrevoked grant at terminal")
		}
	}
	for _, client := range source.clients {
		if !client.closed {
			t.Fatal("local client leaked")
		}
	}
}

func TestScopedWorkspaceDriverExpiredClientRequiresRotation(t *testing.T) {
	db, _ := pgDB(t)
	f, template := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	store := wsStore(t, db, binding, template)
	_, _ = queueWorkspace(t, f, binding)
	ctx := t.Context()
	c, g, e := store.claimWorkspace(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	j, r := workspace.New(db), workspaceRef(c)
	_, _, plan, e := store.workspaceRecord(ctx, c, g)
	if e != nil {
		t.Fatal(e)
	}
	api, reclaimer, claims, _ := workspaceProviderFixture(t, plan)
	claims.loseCreate = false
	bound, e := store.provisionWorkspace(ctx, c, g, api)
	if e != nil {
		t.Fatal(e)
	}
	provider := &scopedCapabilityFixtureProvider{objects: map[string]map[int]kube.WorkspaceCapabilityObjectReceipt{}}
	controller, e := workspace.NewCapabilityController(workspace.CapabilityManager{Journal: j, Provider: provider, Audience: "fixture-api"}, binding, "delegrove-workspace-control-fixture", types.UID(uuid.NewString()), syntheticLaunchGuard)
	if e != nil {
		t.Fatal(e)
	}
	source := &scopedCapabilitySourceFixture{c: controller, pods: &transferFixturePods{}, secrets: &transferFixtureSecrets{}, reclaimer: reclaimer}
	d, e := newScopedWorkspaceDriverWithSource(workspaceDriver{store: store, storage: api, result: &resultControllerFixture{journal: j}}, source)
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	acquire := func() {
		for i := 0; i < 20; i++ {
			ready, advanced, e := d.reconcileGrant(ctx, r, plan, bound, kube.WorkspaceTransferActor, kube.WorkspaceLaunchCapability)
			if e != nil {
				t.Fatal(e)
			}
			if ready {
				if advanced {
					t.Fatal("cached client falsely reported a new grant step")
				}
				return
			}
			// Each successful plan-only response or fresh token is a
			// durable acquisition step, never an authorization shortcut.
			if !advanced && i == 0 && len(provider.issued) == 0 {
				t.Fatal("initial committed grant object did not report progress")
			}
		}
		t.Fatal("no scoped client")
	}
	acquire()
	before := d.cached
	before.expiry = time.Now().Add(-time.Second)
	ready, _, e := d.reconcileGrant(ctx, r, plan, bound, kube.WorkspaceTransferActor, kube.WorkspaceLaunchCapability)
	if ready || e != nil || !before.client.(*scopedAPIClientFixture).closed || d.cached != nil {
		t.Fatal("expired credential reused", e)
	}
	acquire()
	if d.cached.plan.Generation != 2 || d.cached.digest == before.digest || len(provider.issued) != 2 {
		t.Fatal("expired generation did not rotate")
	}
	// Explicit cleanup of the newly acquired generation; no workload
	// was ever launched in this fixture.
	retired := false
	for i := 0; i < 10; i++ {
		ready, advanced, e := d.reconcileGrant(ctx, r, plan, bound, "", "")
		if e != nil {
			t.Fatal(e)
		}
		if ready {
			if d.cached != nil || !retired || advanced {
				t.Fatal("retirement progress or local client state incorrect")
			}
			return
		}
		if advanced {
			if retired {
				t.Fatal("pending retirement reported extra completed steps")
			}
			active, e := source.Active(ctx, r)
			if e != nil || len(active) != 0 {
				t.Fatal("advanced without positive complete retirement", e)
			}
			retired = true
		}
	}
	t.Fatal("retirement incomplete")
}
