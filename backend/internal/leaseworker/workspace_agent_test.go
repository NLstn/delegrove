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
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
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

type syntheticInteractiveProvisioner struct {
	journal                       *workspace.Journal
	ca                            *x509.Certificate
	key                           *ecdsa.PrivateKey
	roots                         *runtimegrant.RuntimeCapabilityKeyring
	calls, inputs                 int
	restoredCalls, restoredInputs int
	resume                        *env.WorkspaceResumeBinding
	modelPin                      model.InteractiveModelPin
}

func (p *syntheticInteractiveProvisioner) WorkspaceInteractiveInput(ctx context.Context, r workspace.Ref) ([]byte, error) {
	p.inputs++
	input, e := p.journal.PrepareInteractiveAgentInput(ctx, r, func(frozen env.Resolution, prompt string) ([]byte, string, error) {
		return runner.EncodeWorkspaceAgentInput(runner.WorkspaceAgentInput{Resolution: frozen, Prompt: prompt, RunMode: env.WorkspaceInteractiveV1})
	}, func(*gorm.DB, model.Scope, env.Resolution) error { return nil })
	return input.Data, e
}
func (p *syntheticInteractiveProvisioner) WorkspaceRestoredInteractiveInput(ctx context.Context, r workspace.Ref) ([]byte, error) {
	p.restoredInputs++
	if p.resume == nil {
		return nil, workspace.ErrUncertain
	}
	v, e := p.journal.PrepareResumeAgentInput(ctx, r, func(*gorm.DB) (env.WorkspaceResumeBinding, error) { return *p.resume, nil })
	return v.Data, e
}
func (p *syntheticInteractiveProvisioner) Provision(ctx context.Context, r broker.ExecutionRef, policy kube.WorkspaceInteractivePolicy, input []byte, deadline time.Time) (broker.InteractiveIssuedCredential, error) {
	p.calls++
	return p.issue(ctx, r, policy, input, deadline, false)
}
func (p *syntheticInteractiveProvisioner) ProvisionRestored(ctx context.Context, r broker.ExecutionRef, policy kube.WorkspaceInteractivePolicy, input []byte, deadline time.Time) (broker.InteractiveIssuedCredential, error) {
	p.restoredCalls++
	decoded, e := env.DecodeWorkspaceResumeInput(input, policy.InputDigest)
	if e != nil || p.resume == nil || decoded.Binding != *p.resume {
		return broker.InteractiveIssuedCredential{}, workspace.ErrUncertain
	}
	return p.issue(ctx, r, policy, input, deadline, true)
}
func (p *syntheticInteractiveProvisioner) issue(ctx context.Context, r broker.ExecutionRef, policy kube.WorkspaceInteractivePolicy, input []byte, deadline time.Time, restored bool) (broker.InteractiveIssuedCredential, error) {

	var zero broker.InteractiveIssuedCredential
	ref := workspace.Ref{ExecutionID: r.ExecutionID, SessionID: r.SessionID, HolderID: r.HolderID, Fence: r.Fence, Binding: r.Binding}
	w, rows, e := p.journal.Inspect(ctx, ref)
	if e != nil {
		return zero, e
	}
	var id workspace.PhaseIdentity
	for _, row := range rows {
		if row.Phase == workspace.Agent && row.PodUID == r.PodUID {
			id = workspace.PhaseIdentity{ExecutionID: w.ExecutionID, Binding: w.Binding, LaunchFence: w.LaunchFence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID, VolumeDigest: w.VolumeDigest, Phase: row.Phase, Name: row.PodName, PlanDigest: row.PlanDigest, PodUID: row.PodUID}
		}
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return zero, e
	}
	var der []byte
	if p.ca.NotAfter.Before(deadline) {
		deadline = p.ca.NotAfter
	}
	modelAuth := func(_ *gorm.DB, _ model.Scope, alias string) (model.InteractiveModelPin, error) {
		if restored {
			if p.modelPin.Alias != alias {
				return model.InteractiveModelPin{}, workspace.ErrUncertain
			}
			return p.modelPin, nil
		}
		return model.InteractiveModelPin{ConnectionID: uuid.New(), GenerationID: uuid.New(), ConnectionRevision: 1, PolicyDigest: strings.Repeat("a", 64), Alias: alias}, nil
	}
	sign := func(binding runtimegrant.RuntimeBinding, now, expires time.Time) (string, error) {
		uri, _ := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(binding.Installation, "sha256:") + "/pod/" + binding.PodID.String() + "/execution/" + binding.Scope.ExecutionID.String() + "/interactive/v1")
		leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: expires, URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
		der, e = x509.CreateCertificate(rand.Reader, leaf, p.ca, &key.PublicKey, p.key)
		if e != nil {
			return "", e
		}
		sum := sha256.Sum256(der)
		return hex.EncodeToString(sum[:]), nil
	}
	var grant runtimegrant.RuntimeGrantPin
	var secrets runtimegrant.RuntimeGrantSecrets
	if restored {
		grant, secrets, e = p.journal.IssueRestoredInteractiveCredential(ctx, ref, id, p.roots, deadline, func(*gorm.DB) (env.WorkspaceResumeBinding, error) { return *p.resume, nil }, modelAuth, sign)
	} else {
		grant, secrets, e = p.journal.IssueInteractiveCredential(ctx, ref, id, p.roots, deadline, modelAuth, sign)
	}
	if e != nil {
		return zero, e
	}
	raw, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return zero, e
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw})
	return broker.InteractiveIssuedCredential{Fingerprint: grant.Binding.CertificateDigest, Generation: grant.Generation, ExpiresAt: time.UnixMilli(grant.ExpiresMillis).UTC(), Material: kube.WorkspaceInteractiveCredentials{BrokerCA: caPEM, Certificate: append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), caPEM...), PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), Bearer: secrets.InteractiveBearer, LocalCapability: secrets.LocalCapability, NativePassword: secrets.ServerPassword, Input: bytes.Clone(input)}}, nil
}
func TestWorkspaceSchedulerAgentController(t *testing.T) {
	t.Run("one-shot", func(t *testing.T) { testWorkspaceSchedulerAgentController(t, false, false) })
	t.Run("interactive", func(t *testing.T) { testWorkspaceSchedulerAgentController(t, true, false) })
	t.Run("restored", func(t *testing.T) { testWorkspaceSchedulerAgentController(t, true, true) })
}
func testWorkspaceSchedulerAgentController(t *testing.T, private, restored bool) {
	db, dsn := pgDB(t)
	f, template := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	workerDB := db
	if restored {
		workerDB = restrictedWorkspaceDB(t, db, dsn)
	}
	a := wsStore(t, workerDB, binding, template)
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
	var interactiveProvisioner *syntheticInteractiveProvisioner
	inputCalls := func() int { return inputSource.calls }
	provisionCalls := func() int { return provisioner.calls }
	if private {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(e)
		caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		caDER, e := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &key.PublicKey, key)
		must(e)
		caParsed, e := x509.ParseCertificate(caDER)
		must(e)
		roots, e := runtimegrant.NewRuntimeCapabilityKeyring("fixture", map[string][]byte{"fixture": bytes.Repeat([]byte{9}, 32)})
		must(e)
		interactiveProvisioner = &syntheticInteractiveProvisioner{journal: j, ca: caParsed, key: key, roots: roots}
		digest := sha256.Sum256(caDER)
		cfg.Interactive = &interactiveAgentConfig{IssuerDigest: hex.EncodeToString(digest[:]), Provisioner: interactiveProvisioner}
		cfg.Provisioner, cfg.InputSource, cfg.BrokerCA = nil, nil, nil
		inputCalls = func() int { return interactiveProvisioner.inputs }
		provisionCalls = func() int { return interactiveProvisioner.calls }
		if restored {
			staged, _, e := j.Inspect(ctx, r)
			must(e)
			old := uuid.New()
			oldTime := time.Now().UTC().Add(-time.Minute)
			owner, team := f.scope.Owner, f.scope.Team
			// Synthetic historical metadata only: exercise the worker's
			// typed input and provider lifecycle; real predecessor/source
			// qualification is separately covered by the broker mTLS tests.
			must(db.Create(&model.Execution{ID: old, SessionID: r.SessionID, OwnerID: &owner, TeamID: &team, Status: model.Suspended, StartedAt: &oldTime, FinishedAt: &oldTime}).Error)
			oldHolder := uuid.New()
			must(db.Create(&model.WorkerLease{ExecutionID: old, SessionID: r.SessionID, HolderID: oldHolder, Fence: 1, Adapter: model.WorkspaceAdapter, Binding: r.Binding, OwnerID: &owner, TeamID: &team, Phase: "terminal", Result: model.Suspended, ExpiresAt: oldTime, Deadline: oldTime}).Error)
			alias := c.Session.Model
			if alias == "" {
				must(db.Model(&model.Session{}).Where("id = ?", r.SessionID).Pluck("model", &alias).Error)
			}
			interactiveProvisioner.modelPin = model.InteractiveModelPin{ConnectionID: uuid.New(), GenerationID: uuid.New(), ConnectionRevision: 1, PolicyDigest: strings.Repeat("a", 64), Alias: alias}
			prior := model.InteractiveRuntimeGrant{ExecutionID: old, SessionID: r.SessionID, OwnerID: owner, TeamID: team, HolderID: oldHolder, PodID: uuid.New(), Fence: 1, Installation: r.Binding, InputDigest: strings.Repeat("a", 64), PhasePlanDigest: strings.Repeat("b", 64), CertificateDigest: strings.Repeat("c", 64), AccessEpoch: staged.AccessRevision, Mode: env.WorkspaceInteractiveV1, Generation: uuid.New(), KeyID: "fixture", IssuedMillis: oldTime.Add(-time.Minute).UnixMilli(), ExpiresMillis: oldTime.UnixMilli()}
			prior.BindModel(interactiveProvisioner.modelPin)
			must(db.Create(&prior).Error)
			provenance := env.WorkspaceResumeBinding{SessionID: r.SessionID, ExecutionID: r.ExecutionID, Fence: r.Fence, PredecessorExecutionID: old, PredecessorFence: 1, CheckpointID: uuid.New(), IntentTag: strings.Repeat("a", 64), StageID: ev.TransferID, StageDigest: staged.StageSenderDigest, BaseCommit: staged.RepositoryCommit, BaseTree: strings.Repeat("b", 40), RestoredTree: ev.GitTree, RestoredWireSHA256: ev.WireSHA256}
			interactiveProvisioner.resume = &provenance
			if _, _, e = a.agentPhaseState(ctx, c, g, cfg, true); e == nil {
				t.Fatal("ordinary installation selected restored path")
			}
			if interactiveProvisioner.inputs != 0 || interactiveProvisioner.calls != 0 {
				t.Fatal("ordinary route called for successor")
			}
			cfg.Interactive.RestoredProvisioner = interactiveProvisioner
			inputCalls = func() int { return interactiveProvisioner.restoredInputs }
			provisionCalls = func() int { return interactiveProvisioner.restoredCalls }
		}

	}
	driver.agent = cfg
	// Actual Kubernetes admission and guarded reads consume session time.
	// The pinned Pod deadline must leave time for those operations.
	pods.createDelay = 2200 * time.Millisecond
	secrets.loseCreate = true
	if done, e = driver.step(ctx, c, g); done || e == nil || provisionCalls() != 1 || pods.creates != 2 || secrets.creates != 2 {
		t.Fatal("lost agent Secret reply not held", e)
	}
	agentState, _, e := a.agentPhaseState(ctx, c, g, cfg, false)
	must(e)
	agent := agentState.id
	if done, e = driver.step(ctx, c, g); done || e != nil || inputCalls() != 1 || provisionCalls() != 1 || pods.creates != 2 || secrets.creates != 2 {
		t.Fatal("agent recovery duplicated issuance", e)
	}
	again, _, e := a.agentPhaseState(ctx, c, g, cfg, false)
	must(e)
	if again.id != agent {
		t.Fatal("different recovered agent")
	}
	raw, _ := json.Marshal(pods.pod)
	if bytes.Contains(raw, []byte("Synthetic only")) || bytes.Contains(secrets.secret.Data["input.json"], []byte("Synthetic only")) == restored || len(secrets.secret.Data) != map[bool]int{false: 6, true: 7}[private] {
		t.Fatal("session input not confined")
	}
	if private && (len(secrets.secret.Data["broker-ticket"]) != 0 || len(secrets.secret.Data["interactive-bearer"]) != 43 || len(secrets.secret.Data["native-password"]) != 43 || bytes.Equal(secrets.secret.Data["interactive-bearer"], secrets.secret.Data["local-capability"]) || pods.pod.Spec.Containers[0].Command[0] != map[bool]string{false: "/interactive-agent", true: "/restored-interactive-agent"}[restored] || pods.pod.Spec.InitContainers[0].Command[0] != map[bool]string{false: "/interactive-bridge", true: "/restored-interactive-bridge"}[restored]) {
		t.Fatal("incorrect private projection")
	}
	if restored {
		in, e := env.DecodeWorkspaceResumeInput(secrets.secret.Data["input.json"], agentState.interactivePolicy.InputDigest)
		must(e)
		if in.Binding != *interactiveProvisioner.resume || agentState.resumeBinding == nil || *agentState.resumeBinding != in.Binding || interactiveProvisioner.inputs != 0 || interactiveProvisioner.calls != 0 {
			t.Fatal("restored provider lost lineage or used ordinary path")
		}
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
	if done || e != nil || inputCalls() != 1 || pods.pod != nil || secrets.secret != nil {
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
	if private {
		// A physical zero exit without independent explicit owner finish
		// cannot launch the collector and leaves failed cleanup only.
		var lease model.WorkerLease
		must(db.Take(&lease, "execution_id = ?", x.ID).Error)
		if lease.Result != model.Failed || lease.Phase != workspace.Cleaning {
			t.Fatal("private zero exit treated as success")
		}
		if inputSource.calls != 0 || provisioner.calls != 0 {
			t.Fatal("legacy fallback")
		}
		_, e = driver.step(ctx, c, g)
		if pods.creates != 2 || inputCalls() != 1 || provisionCalls() != 1 {
			t.Fatal("collector launched after unwitnessed finish", e)
		}
		return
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
	if done, e = driver.step(ctx, c, g); !done || e != nil || result.finishes != 1 || result.observes != 0 || inputCalls() != 1 {
		t.Fatal("cancelled session finalization", e)
	}
	assertStatus(t, db, session.ID, x.ID, model.Cancelled)
}
