package leaseworker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/broker"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	core "k8s.io/api/core/v1"
	node "k8s.io/api/node/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

type syntheticAgentInput struct {
	journal *workspace.Journal
	calls   int
}

func (s *syntheticAgentInput) WorkspaceAgentInput(ctx context.Context, ref workspace.Ref) ([]byte, error) {
	s.calls++
	input, e := s.journal.PrepareAgentInput(ctx, ref, func(frozen env.Resolution, prompt string) ([]byte, string, error) {
		return runner.EncodeWorkspaceAgentInput(runner.WorkspaceAgentInput{Resolution: frozen, Prompt: prompt})
	})
	return input.Data, e
}

type syntheticAgentProvisioner struct {
	j     *workspace.Journal
	calls int
}

func (p *syntheticAgentProvisioner) Provision(ctx context.Context, r broker.ExecutionRef) (broker.WorkloadCredentials, error) {
	p.calls++
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return broker.WorkloadCredentials{}, e
	}
	expiry := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
	uri, _ := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(r.Binding, "sha256:") + "/pod/" + r.PodUID + "/execution/" + r.ExecutionID.String())
	leaf := &x509.Certificate{SerialNumber: big.NewInt(30), NotBefore: time.Now().Add(-time.Minute), NotAfter: expiry, URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if e != nil {
		return broker.WorkloadCredentials{}, e
	}
	fp := sha256.Sum256(raw)
	e = p.j.RecordAgentCredential(ctx, workspace.Ref{ExecutionID: r.ExecutionID, SessionID: r.SessionID, HolderID: r.HolderID, Fence: r.Fence, Binding: r.Binding}, r.PodUID, hex.EncodeToString(fp[:]), expiry)
	if e != nil {
		return broker.WorkloadCredentials{}, e
	}
	k, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return broker.WorkloadCredentials{}, e
	}
	return broker.WorkloadCredentials{Ticket: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)), CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), PrivateKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}), ExpiresAt: expiry}, nil
}

func TestWorkspaceSchedulerAgentController(t *testing.T) {
	db, _ := pgDB(t)
	f, template := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	a := wsStore(t, db, binding, template)
	session, x := queueWorkspace(t, f, binding)
	ctx := t.Context()
	c, g, e := a.claimWorkspace(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	j := workspace.New(db)
	r := workspaceRef(c)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	w, _, e := j.Inspect(ctx, r)
	must(e)
	var plan kube.WorkspacePlan
	must(json.Unmarshal([]byte(w.PlanJSON), &plan))
	api, reclaimer, claims, pv := workspaceProviderFixture(t, plan)
	claims.loseCreate = false
	_, e = a.provisionWorkspace(ctx, c, g, api)
	must(e)
	policy := kube.Policy{Namespace: plan.Namespace, RuntimeClass: "delegrove-gvisor", Handler: "runsc", Pool: "fixture-pool", ProbeImage: "registry.example.test/delegrove/probe@sha256:" + strings.Repeat("a", 64), PIDLimit: 64, Routes: []kube.Route{{Name: "artifact", Namespace: "delegrove-fixture", Port: 9443}, {Name: "broker", Namespace: "delegrove-fixture", Port: 8443}}}
	rc := &node.RuntimeClass{ObjectMeta: meta.ObjectMeta{Name: policy.RuntimeClass, UID: types.UID(uuid.NewString())}, Handler: policy.Handler, Scheduling: &node.Scheduling{NodeSelector: map[string]string{kube.PoolLabel: policy.Pool}}}
	pods := &transferFixturePods{}
	secrets := &transferFixtureSecrets{}
	stageCfg := phaseProviderConfig{Pods: pods, Secrets: secrets, Storage: api, Policy: kube.WorkspaceTransferPolicy{Sandbox: policy, HelperImage: "registry.example.test/delegrove/helper@sha256:" + strings.Repeat("b", 64), BrokerOrigin: "https://10.42.0.4:9443"}, Runtime: rc, LaunchGuard: syntheticLaunchGuard}
	authority, ca, brokerCA := workspacePhaseCA(t)
	result := &resultControllerFixture{journal: j}
	driver := workspaceDriver{store: a, storage: api, stage: stageCfg, collector: stageCfg, issuer: testPhaseIssuer{authority, j}, transferCA: brokerCA, reclaimer: reclaimer, result: result}
	if done, e := driver.step(ctx, c, g); done || e != nil {
		t.Fatal("stage launch", e)
	}
	stageState, e := a.transferPhaseState(ctx, c, g, workspace.Stage, stageCfg)
	must(e)
	stage := stageState.id
	block, _ := pem.Decode(secrets.secret.Data["workload-cert.pem"])
	leaf, e := x509.ParseCertificate(block.Bytes)
	must(e)
	req := httptest.NewRequest("GET", "https://fixture/workspace", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca}}}
	cred, e := authority.Verifier().Authenticate(req)
	must(e)
	ev := workspace.TransferEvidence{Identity: stage, TransferID: uuid.New(), GitTree: strings.Repeat("e", 40), WireSHA256: strings.Repeat("f", 64), Files: 1, ContentBytes: 19}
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
	done, e := driver.step(ctx, c, g)
	if e != nil || done || pods.pod != nil || secrets.secret != nil {
		t.Fatal("stage cleanup", e)
	}
	provisioner := &syntheticAgentProvisioner{j: j}
	inputSource := &syntheticAgentInput{journal: j}
	cfg := agentProviderConfig{Pods: pods, Secrets: secrets, Storage: api, Sandbox: policy, Runtime: rc, LaunchGuard: syntheticLaunchGuard, BridgeImage: "registry.example.test/delegrove/bridge@sha256:" + strings.Repeat("d", 64), BrokerOrigin: "https://10.42.0.4:8443", BrokerCA: brokerCA, Provisioner: provisioner, InputSource: inputSource}
	driver.agent = cfg
	// Actual Kubernetes admission and guarded reads consume session time.
	// The pinned Pod deadline must leave time for those operations.
	pods.createDelay = 2200 * time.Millisecond
	secrets.loseCreate = true
	if done, e = driver.step(ctx, c, g); done || e == nil || provisioner.calls != 1 || pods.creates != 2 || secrets.creates != 2 {
		t.Fatal("lost agent Secret reply not held", e)
	}
	agentState, _, e := a.agentPhaseState(ctx, c, g, cfg, false)
	must(e)
	agent := agentState.id
	if done, e = driver.step(ctx, c, g); done || e != nil || inputSource.calls != 1 || provisioner.calls != 1 || pods.creates != 2 || secrets.creates != 2 {
		t.Fatal("agent recovery duplicated issuance", e)
	}
	again, _, e := a.agentPhaseState(ctx, c, g, cfg, false)
	must(e)
	if again.id != agent {
		t.Fatal("different recovered agent")
	}
	raw, _ := json.Marshal(pods.pod)
	if bytes.Contains(raw, []byte("Synthetic only")) || !bytes.Contains(secrets.secret.Data["input.json"], []byte("Synthetic only")) || len(secrets.secret.Data) != 6 {
		t.Fatal("session input not confined")
	}
	if bytes.Equal(secrets.secret.Data["broker-ticket"], secrets.secret.Data["local-capability"]) {
		t.Fatal("local and broker capability same")
	}
	pods.pod.Spec.NodeName = "fixture-node"
	pods.pod.Status.Phase = core.PodSucceeded
	pods.pod.Status.ContainerStatuses = []core.ContainerStatus{terminated("opencode")}
	if done, e = driver.step(ctx, c, g); done || e != nil || pods.pod == nil {
		t.Fatal("running bridge must hold cleanup", e)
	}
	pods.pod.Status.InitContainerStatuses = []core.ContainerStatus{terminated("inference-bridge")}
	done, e = driver.step(ctx, c, g)
	if done || e != nil || inputSource.calls != 1 || pods.pod != nil || secrets.secret != nil {
		t.Fatal("agent cleanup read prompt or failed", e)
	}
	var ext model.ExternalWorkload
	must(db.Take(&ext, "execution_id = ?", x.ID).Error)
	if ext.PodUID != agent.PodUID || ext.CleanupConfirmedAt == nil || ext.TerminalDigest == "" || ext.ContainerPhase != "Succeeded" || ext.ContainerExitCode != 0 {
		t.Fatal("external agent receipt incomplete")
	}
	_, phases, e := j.Inspect(ctx, r)
	must(e)
	if len(phases) != 2 || phases[1].TerminalDigest != ext.TerminalDigest || phases[1].SecretRemovedAt == nil || phases[1].ProviderStopJSON == "" {
		t.Fatal("phase receipt incomplete")
	}
	// A normal step starts the actual guarded collector only after the
	// agent and its native bridge are positively stopped and absent.
	secrets.loseCreate = false
	if done, e = driver.step(ctx, c, g); done || e != nil || pods.creates != 3 || secrets.creates != 3 {
		t.Fatal("collector launch", e)
	}
	pods.pod.Spec.NodeName = "fixture-node"
	pods.pod.Status.Phase = core.PodRunning
	f.request(t, "POST", "/odata/Sessions("+session.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	if done, e = driver.step(ctx, c, g); done || e != nil || pods.pod == nil || pods.pod.DeletionTimestamp == nil || result.finishes != 0 {
		t.Fatal("collector cancellation did not request guarded delete", e)
	}
	pods.pod.Status.Phase = core.PodFailed
	status := terminated("workspace-collector")
	status.State.Terminated.ExitCode = 137
	status.State.Terminated.Reason = "Error"
	pods.pod.Status.ContainerStatuses = []core.ContainerStatus{status}
	if done, e = driver.step(ctx, c, g); done || e != nil || pods.pod != nil || secrets.secret != nil || result.finishes != 0 {
		t.Fatal("collector cleanup", e)
	}
	if done, e = driver.step(ctx, c, g); done || e == nil || claims.deletes != 1 || result.finishes != 0 {
		t.Fatal("lost PV cleanup", e)
	}
	if done, e = driver.step(ctx, c, g); done || e != nil || claims.patches != 1 {
		t.Fatal("PVC finalizer reconciliation", e)
	}
	claims.obj = nil
	*pv = nil
	if done, e = driver.step(ctx, c, g); !done || e != nil || result.finishes != 1 || result.observes != 0 || inputSource.calls != 1 {
		t.Fatal("cancelled session finalization", e)
	}
	assertStatus(t, db, session.ID, x.ID, model.Cancelled)
}
