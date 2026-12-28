package leaseworker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	"gorm.io/gorm"
	core "k8s.io/api/core/v1"
	node "k8s.io/api/node/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

func syntheticLaunchGuard(context.Context) error { return nil }

type transferFixturePods struct {
	pod                       *core.Pod
	creates, patches, deletes int
	createDelay               time.Duration
}

func (p *transferFixturePods) Create(_ context.Context, want *core.Pod, _ meta.CreateOptions) (*core.Pod, error) {
	p.creates++
	if p.createDelay > 0 {
		time.Sleep(p.createDelay)
	}
	if p.pod != nil {
		return nil, errors.New("duplicate")
	}
	p.pod = want.DeepCopy()
	p.pod.UID = types.UID(uuid.NewString())
	p.pod.ResourceVersion = "1"
	p.pod.Spec.Priority = wsPtr(int32(-1000))
	p.pod.Spec.PreemptionPolicy = wsPtr(core.PreemptNever)
	return p.pod.DeepCopy(), nil
}
func (p *transferFixturePods) Get(_ context.Context, n string, _ meta.GetOptions) (*core.Pod, error) {
	if p.pod == nil || p.pod.Name != n {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "pods"}, n)
	}
	return p.pod.DeepCopy(), nil
}
func (p *transferFixturePods) Patch(_ context.Context, n string, pt types.PatchType, raw []byte, _ meta.PatchOptions, _ ...string) (*core.Pod, error) {
	if p.pod == nil || p.pod.Name != n || pt != types.JSONPatchType {
		return nil, errors.New("bad patch")
	}
	patch, e := jsonpatch.DecodePatch(raw)
	if e != nil {
		return nil, e
	}
	v, _ := json.Marshal(p.pod)
	v, e = patch.Apply(v)
	if e != nil {
		return nil, e
	}
	var next core.Pod
	if e = json.Unmarshal(v, &next); e != nil {
		return nil, e
	}
	next.ResourceVersion += "p"
	p.patches++
	p.pod = &next
	out := next.DeepCopy()
	if next.DeletionTimestamp != nil && len(next.Finalizers) == 0 {
		p.pod = nil
	}
	return out, nil
}
func (p *transferFixturePods) Delete(_ context.Context, n string, o meta.DeleteOptions) error {
	if p.pod == nil || p.pod.Name != n || o.Preconditions == nil || o.Preconditions.UID == nil || *o.Preconditions.UID != p.pod.UID || o.Preconditions.ResourceVersion == nil ||
		*o.Preconditions.ResourceVersion != p.pod.ResourceVersion || o.GracePeriodSeconds == nil || *o.GracePeriodSeconds <= 0 {
		return errors.New("unsafe delete")
	}
	p.deletes++
	d := meta.Now()
	p.pod.DeletionTimestamp = &d
	p.pod.ResourceVersion += "d"
	return nil
}

type transferFixtureSecrets struct {
	secret                 *core.Secret
	creates, deletes       int
	loseCreate, loseDelete bool
	onCreate               func() error
}

func (s *transferFixtureSecrets) Create(_ context.Context, want *core.Secret, _ meta.CreateOptions) (*core.Secret, error) {
	if s.secret != nil {
		return nil, errors.New("duplicate")
	}
	if s.onCreate != nil {
		if e := s.onCreate(); e != nil {
			return nil, e
		}
	}
	s.creates++
	s.secret = want.DeepCopy()
	s.secret.UID = types.UID(uuid.NewString())
	s.secret.ResourceVersion = "1"
	if s.loseCreate {
		return nil, errors.New("lost Secret create")
	}
	return s.secret.DeepCopy(), nil
}
func (s *transferFixtureSecrets) Get(_ context.Context, n string, _ meta.GetOptions) (*core.Secret, error) {
	if s.secret == nil || s.secret.Name != n {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, n)
	}
	return s.secret.DeepCopy(), nil
}
func (s *transferFixtureSecrets) Delete(_ context.Context, n string, o meta.DeleteOptions) error {
	if s.secret == nil || s.secret.Name != n || o.Preconditions == nil || o.Preconditions.UID == nil || *o.Preconditions.UID != s.secret.UID || o.Preconditions.ResourceVersion == nil || *o.Preconditions.ResourceVersion != s.secret.ResourceVersion {
		return errors.New("unsafe secret delete")
	}
	s.deletes++
	s.secret = nil
	if s.loseDelete {
		return errors.New("lost Secret delete")
	}
	return nil
}

type testPhaseIssuer struct {
	authority *workspace.PhaseAuthority
	journal   *workspace.Journal
}

func (i testPhaseIssuer) IssueWorkspacePhase(ctx context.Context, r workspace.Ref, id workspace.PhaseIdentity, csr []byte, deadline time.Time) (workspace.PhaseCertificate, error) {
	return i.authority.Issue(ctx, i.journal, r, id, csr, deadline)
}
func workspacePhaseCA(t *testing.T) (*workspace.PhaseAuthority, *x509.Certificate, []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(17), Subject: pkix.Name{CommonName: "synthetic transfer CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	raw, e := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	a, e := workspace.NewPhaseAuthority(parsed, key)
	if e != nil {
		t.Fatal(e)
	}
	return a, parsed, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
}

func TestWorkspaceSchedulerTransferController(t *testing.T) {
	db, _ := pgDB(t)
	f, template := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	a, b := wsStore(t, db, binding, template), wsStore(t, db, binding, template)
	_, x := queueWorkspace(t, f, binding)
	ctx := t.Context()
	c, g, e := a.claimWorkspace(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	j := workspace.New(db)
	r := workspaceRef(c)
	w, _, e := j.Inspect(ctx, r)
	if e != nil {
		t.Fatal(e)
	}
	var plan kube.WorkspacePlan
	if e = json.Unmarshal([]byte(w.PlanJSON), &plan); e != nil {
		t.Fatal(e)
	}
	api, _, claims, _ := workspaceProviderFixture(t, plan)
	if _, e = a.provisionWorkspace(ctx, c, g, api); e == nil || claims.creates != 1 {
		t.Fatal("lost allocation", e)
	}
	if _, e = a.provisionWorkspace(ctx, c, g, api); e != nil || claims.creates != 1 {
		t.Fatal("allocation recovery", e)
	}
	policy := kube.Policy{Namespace: plan.Namespace, RuntimeClass: "delegrove-gvisor", Handler: "runsc", Pool: "fixture-pool", ProbeImage: "registry.example.test/delegrove/probe@sha256:" + strings.Repeat("a", 64), PIDLimit: 64, Routes: []kube.Route{{Name: "artifact", Namespace: "delegrove-fixture", Port: 9443}}}
	rc := &node.RuntimeClass{ObjectMeta: meta.ObjectMeta{Name: policy.RuntimeClass, UID: types.UID(uuid.NewString())}, Handler: policy.Handler, Scheduling: &node.Scheduling{NodeSelector: map[string]string{kube.PoolLabel: policy.Pool}}}
	pods := &transferFixturePods{}
	secrets := &transferFixtureSecrets{loseCreate: true, loseDelete: true}
	secrets.onCreate = func() error {
		_, rows, e := j.Inspect(ctx, r)
		if e != nil {
			return e
		}
		if len(rows) != 1 || rows[0].ActivatedAt == nil || rows[0].SecretCreateRequestedAt == nil || len(pods.pod.Spec.SchedulingGates) != 0 {
			return errors.New("Secret before durable activation")
		}
		return nil
	}
	cfg := phaseProviderConfig{Pods: pods, Secrets: secrets, Storage: api, Policy: kube.WorkspaceTransferPolicy{Sandbox: policy, HelperImage: "registry.example.test/delegrove/helper@sha256:" + strings.Repeat("b", 64), BrokerOrigin: "https://10.42.0.4:9443"}, Runtime: rc, LaunchGuard: syntheticLaunchGuard}
	authority, ca, brokerCA := workspacePhaseCA(t)
	id, e := a.startWorkspaceTransfer(ctx, c, g, workspace.Stage, cfg, testPhaseIssuer{authority, j}, brokerCA)
	if e == nil || pods.creates != 1 || pods.patches != 1 || secrets.creates != 1 {
		t.Fatal("lost Secret reply not held", e)
	}
	again, e := a.startWorkspaceTransfer(ctx, c, g, workspace.Stage, cfg, testPhaseIssuer{authority, j}, brokerCA)
	if e != nil || again != id || pods.creates != 1 || pods.patches != 1 || secrets.creates != 1 {
		t.Fatal("safe exact credential recovery failed", e)
	}
	// Synthetic provider sends the exact committed leaf; actual mTLS is
	// independently exercised by the broker and phase authority tests.
	block, _ := pem.Decode(secrets.secret.Data["workload-cert.pem"])
	if block == nil {
		t.Fatal("missing cert")
	}
	leaf, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	req := httptest.NewRequest("GET", "https://fixture/workspace", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca}}}
	credential, e := authority.Verifier().Authenticate(req)
	if e != nil {
		t.Fatal(e)
	}
	ev := workspace.TransferEvidence{Identity: id, TransferID: uuid.New(), GitTree: strings.Repeat("e", 40), WireSHA256: strings.Repeat("f", 64), Files: 1, ContentBytes: 19}
	verify := func(_ *gorm.DB, scope model.Scope, session uuid.UUID, _ string, _ workspace.TransferEvidence) error {
		if scope != f.scope || session != r.SessionID {
			return workspace.ErrUncertain
		}
		return nil
	}
	if e = j.RecordTransfer(ctx, r, workspace.SenderProof, ev, verify); e != nil {
		t.Fatal(e)
	}
	if e = j.RecordAuthenticatedTransfer(ctx, credential, workspace.ReceiverProof, ev, verify); e != nil {
		t.Fatal(e)
	}
	pods.pod.Spec.NodeName = "fixture-node"
	pods.pod.Status.Phase = core.PodSucceeded
	pods.pod.Status.ContainerStatuses = []core.ContainerStatus{{Name: "workspace-stage", ContainerID: "synthetic://stage", State: core.ContainerState{Terminated: &core.ContainerStateTerminated{ContainerID: "synthetic://stage", StartedAt: meta.NewTime(time.Now().Add(-time.Second)), FinishedAt: meta.Now(), ExitCode: 0, Reason: "Completed"}}}}
	if done, e := a.finishWorkspaceTransfer(ctx, c, g, workspace.Stage, cfg); done || e == nil || secrets.deletes != 1 || pods.deletes != 0 {
		t.Fatal("lost cleanup prematurely released Pod", e)
	}
	_, rows, e := j.Inspect(ctx, r)
	if e != nil || len(rows) != 1 || rows[0].ProviderStopJSON == "" || rows[0].SecretDeleteRequestedAt == nil || rows[0].SecretRemovedAt != nil {
		t.Fatal("cleanup journal missing", e)
	}
	raw, _ := json.Marshal(rows)
	if bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Fatal("private key persisted")
	}
	expireExternal(t, db, c)
	g.Close()
	recovered, rg, e := b.recoverWorkspace(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer rg.Close()
	if done, e := a.finishWorkspaceTransfer(ctx, c, g, workspace.Stage, cfg); done || e == nil {
		t.Fatal("old holder cleaned")
	}
	if done, e := b.finishWorkspaceTransfer(ctx, recovered, rg, workspace.Stage, cfg); !done || e != nil || pods.pod != nil || secrets.secret != nil || pods.deletes != 1 || secrets.deletes != 1 {
		t.Fatal("fenced cleanup recovery failed", e)
	}
	var lease model.WorkerLease
	if e = db.Take(&lease, "execution_id = ?", x.ID).Error; e != nil || lease.Phase != Cleaning || lease.ReservedCPUMilli <= 0 {
		t.Fatal("quota released before storage reclaim", e)
	}
}
