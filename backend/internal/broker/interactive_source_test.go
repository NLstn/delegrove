package broker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"k8s.io/apimachinery/pkg/types"
)

// This test-only HTTPS endpoint joins actual dedicated TLS, real restricted
// grant persistence, real native GitHub fixture and encrypted journal. Its
// synthetic reserved agent receipt is NOT an installed runtime attestation.
type privateInteractiveFixtureOptions struct {
	binary                                                                                                                                                                      string
	lostCreate, finishCase, processCase, suspendCase, interruptTransfer, typedRestore, denyDelivery, admissionCase, managementCase, abandonCase, cancelToolCase, disconnectCase bool
}

func TestPrivateInteractiveSourceAuthorization(t *testing.T) {
	t.Run("typed", func(t *testing.T) { testPrivateInteractiveSourceAuthorization(t, privateInteractiveFixtureOptions{}) })
	if binary := os.Getenv("DELEGROVE_TEST_OPENCODE"); binary != "" {
		t.Run("native", func(t *testing.T) {
			testPrivateInteractiveSourceAuthorization(t, privateInteractiveFixtureOptions{binary: binary})
		})
		t.Run("lost-native-create", func(t *testing.T) {
			testPrivateInteractiveSourceAuthorization(t, privateInteractiveFixtureOptions{binary: binary, lostCreate: true})
		})
		t.Run("native-finish", func(t *testing.T) {
			testPrivateInteractiveSourceAuthorization(t, privateInteractiveFixtureOptions{binary: binary, finishCase: true})
		})
		t.Run("native-process-loop", func(t *testing.T) {
			testPrivateInteractiveSourceAuthorization(t, privateInteractiveFixtureOptions{binary: binary, finishCase: true, processCase: true})
		})
	}
}
func TestPrivateInteractiveSourceSuspendCapture(t *testing.T) {
	testPrivateInteractiveSourceAuthorization(t, privateInteractiveFixtureOptions{suspendCase: true})
}
func TestPrivateInteractiveSourceSuspendTransferInterrupted(t *testing.T) {
	testPrivateInteractiveSourceAuthorization(t, privateInteractiveFixtureOptions{suspendCase: true, interruptTransfer: true})
}
func TestPrivateInteractiveSourceTypedRestore(t *testing.T) {
	testPrivateInteractiveSourceAuthorization(t, privateInteractiveFixtureOptions{suspendCase: true, typedRestore: true})
}
func TestPrivateRestoredIssuerRevokedBeforeDelivery(t *testing.T) {
	testPrivateInteractiveSourceAuthorization(t, privateInteractiveFixtureOptions{suspendCase: true, typedRestore: true, denyDelivery: true})
}
func TestPrivateInteractiveResumeAdmission(t *testing.T) {
	testPrivateInteractiveSourceAuthorization(t, privateInteractiveFixtureOptions{suspendCase: true, admissionCase: true})
}
func TestPrivateInteractiveOwnerLifecycle(t *testing.T) {
	testPrivateInteractiveSourceAuthorization(t, privateInteractiveFixtureOptions{suspendCase: true, managementCase: true})
}
func TestPrivateInteractiveOwnerDisconnectSuspended(t *testing.T) {
	if os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	testPrivateInteractiveSourceAuthorization(t, privateInteractiveFixtureOptions{suspendCase: true, managementCase: true, disconnectCase: true})
}
func TestPrivateInteractiveOwnerAbandonSuspended(t *testing.T) {
	if os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	testPrivateInteractiveSourceAuthorization(t, privateInteractiveFixtureOptions{suspendCase: true, abandonCase: true})
}
func TestPrivateInteractiveNativeToolCancellation(t *testing.T) {
	binary := os.Getenv("DELEGROVE_TEST_OPENCODE")
	if binary == "" || os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires pinned native process and disposable PostgreSQL")
	}
	testPrivateInteractiveSourceAuthorization(t, privateInteractiveFixtureOptions{binary: binary, processCase: true, cancelToolCase: true})
}
func testPrivateInteractiveSourceAuthorization(t *testing.T, opts privateInteractiveFixtureOptions) {
	binary, lostCreate, finishCase, processCase, suspendCase := opts.binary, opts.lostCreate, opts.finishCase, opts.processCase, opts.suspendCase
	x := makeInferenceFixture(t)
	x.f.b = x.broker
	f := makeGitHubBrokerFixtureOn(t, x.f)
	admin := f.f.db
	ctx := t.Context()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	alias := "small"
	platform := env.PlatformPolicy{ID: "platform", Version: 2, Image: "registry.example.test/runner@sha256:" + strings.Repeat("c", 64), CLI: env.OpenCodeVersion, AllowedModels: []string{alias}, Defaults: env.Preferences{Model: &alias}}
	must(model.InstallEnvironmentBundle(admin, model.EnvironmentBundle{Platform: &platform, Teams: []model.TeamEnvironment{{TeamID: f.f.alice.Team, Version: 2, AllowedModels: []string{alias}}, {TeamID: f.f.bob.Team, Version: 2, AllowedModels: []string{alias}}}}))
	f.put(t, f.f.alice, 0, githubAliceToken)
	b := f.f.b
	phaseCA := makeWorkloadCA(t)
	phaseAuthority, e := workspace.NewPhaseAuthority(phaseCA.cert, phaseCA.key)
	must(e)
	sourceRef := f.claimPrompt(t, f.f.alice, f.a, f.a.commit, "Synthetic private interactive source")
	j, ref, stage, tlsCred := prepareWorkspaceStage(t, f, sourceRef, phaseAuthority)
	must(j.RequestActivate(ctx, ref, stage))
	must(j.ConfirmActivation(ctx, ref, stage))
	must(j.RequestPhaseSecret(ctx, ref, stage))
	stageLeaf, e := x509.ParseCertificate(tlsCred.Certificate[0])
	must(e)
	stageFP := sha256.Sum256(stageLeaf.Raw)
	stageSecret := kube.WorkspacePhaseSecretReceipt{Name: stage.Name + "-transfer", UID: types.UID(uuid.NewString()), CertificateDigest: hex.EncodeToString(stageFP[:]), DataDigest: strings.Repeat("a", 64)}
	must(j.ObservePhaseSecret(ctx, ref, stage, stageSecret))
	parent := t.TempDir()
	must(os.Chmod(parent, 0700))
	h, e := b.WorkspaceStageHandler(phaseAuthority.Verifier(), parent)
	must(e)
	stageServer := httptest.NewUnstartedServer(h)
	stageServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: phaseCA.pool}
	stageServer.StartTLS()
	defer stageServer.Close()
	stageClient := inferenceClient(t, stageServer, tlsCred)
	response, e := stageClient.Get(stageServer.URL + workspaceStagePath)
	must(e)
	if response.StatusCode != 200 {
		response.Body.Close()
		t.Fatal("actual stage GET", response.StatusCode)
	}
	transfer, e := decodeWorkspaceStageProof(response.Header.Values(workspaceProofHeader))
	must(e)
	stageBytes, e := io.ReadAll(response.Body)
	response.Body.Close()
	must(e)
	ack, e := http.NewRequestWithContext(ctx, "POST", stageServer.URL+workspaceStageAckPath, nil)
	must(e)
	ack.Header.Set(workspaceProofHeader, encodeWorkspaceStageProof(transfer))
	response, e = stageClient.Do(ack)
	must(e)
	response.Body.Close()
	if response.StatusCode != 204 {
		t.Fatal("actual source handoff not acknowledged", response.StatusCode)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	stop := kube.WorkspacePhaseStopReceipt{Handle: kube.Handle{Name: stage.Name, UID: types.UID(stage.PodUID)}, PlanDigest: stage.PlanDigest, Kind: kube.WorkspacePhaseTerminated, NodeName: "fixture-node", ContainerID: "synthetic-stage", StartedAt: now.Add(-time.Second), FinishedAt: now, Phase: "Succeeded", Reason: "Completed"}
	raw, _ := json.Marshal(stop)
	sum := sha256.Sum256(raw)
	stop.Digest = hex.EncodeToString(sum[:])
	digest, e := j.ObserveProviderStop(ctx, ref, stage, stop)
	must(e)
	must(j.RequestPhaseSecretRemoval(ctx, ref, stage, stop, stageSecret))
	must(j.ObservePhaseSecretRemoved(ctx, ref, stage, stop, stageSecret))
	must(j.ObserveAbsent(ctx, ref, stage, digest))
	interactiveCA, legacyCA, controllerCA := makeWorkloadCA(t), makeWorkloadCA(t), makeWorkloadCA(t)
	controlDB := admin
	var controlRole string
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		controlDB, controlRole = processControlDB(t, admin)
		private, e := newBroker(controlDB, b.vault, b.policy, b.http.Transport)
		must(e)
		private.github = b.github
		b = private
	}
	keys, e := runtimegrant.NewRuntimeCapabilityKeyring("control", map[string][]byte{"control": bytes.Repeat([]byte{92}, 32)})
	must(e)
	authority, e := newInteractiveWorkloadAuthority(interactiveCA.cert, controllerCA.cert, legacyCA.cert, phaseCA.cert, interactiveCA.key, ref.Binding)
	must(e)
	if _, e = newInteractiveWorkloadAuthority(interactiveCA.cert, controllerCA.cert, legacyCA.cert, interactiveCA.cert, interactiveCA.key, ref.Binding); e == nil {
		t.Fatal("transfer CA reused as private interactive issuer")
	}
	handler, e := authority.handler(b, "litellm-personal", keys)
	must(e)
	inputHandler, e := b.privateInteractiveInputHandler(controllerCA.cert, ref.Binding, "litellm-personal")
	must(e)
	issueServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == privateInteractiveInputPath {
			inputHandler.ServeHTTP(w, r)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	issueServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: controllerCA.pool}
	issueServer.StartTLS()
	defer issueServer.Close()
	issueRoots := x509.NewCertPool()
	issueRoots.AddCert(issueServer.Certificate())
	controller := controllerCredential(t, controllerCA, ref.Binding, ref.HolderID)
	provisioner, e := NewInteractiveIssuerClient(issueServer.URL, issueRoots, controller, controllerCA.cert, interactiveCA.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issueServer.Certificate().Raw}))
	must(e)
	defer provisioner.Close()
	wrongInput := ref
	wrongInput.HolderID = uuid.New()
	if _, e = provisioner.WorkspaceInteractiveInput(ctx, wrongInput); e == nil {
		t.Fatal("foreign holder input accepted")
	}
	rawInput, e := provisioner.WorkspaceInteractiveInput(ctx, ref)
	must(e)
	defer clear(rawInput)
	repeatedInput, e := provisioner.WorkspaceInteractiveInput(ctx, ref)
	must(e)
	if !bytes.Equal(rawInput, repeatedInput) {
		t.Fatal("input recovery changed bytes")
	}
	clear(repeatedInput)
	var pinnedWorkspace model.ExecutionWorkspace
	must(admin.Take(&pinnedWorkspace, "execution_id = ?", ref.ExecutionID).Error)
	inputPin, e := workspace.PinnedAgentInput(pinnedWorkspace)
	must(e)
	input := workspace.PreparedAgentInput{Pin: inputPin, Data: rawInput}
	// Reserved mode is intentionally not dispatchable. Only test admin
	// creates the synthetic active receipt for authentication qualification.
	pod := uuid.New()
	uri, e := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(ref.Binding, "sha256:") + "/pod/" + pod.String() + "/execution/" + ref.ExecutionID.String() + "/interactive/v1")
	must(e)
	certificateExpiry := time.Now().UTC().Add(2 * time.Minute).Truncate(time.Second)
	makeCredential := func() (tls.Certificate, string) {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(e)
		serial, e := rand.Int(rand.Reader, big.NewInt(1<<50))
		must(e)
		leaf := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute), NotAfter: certificateExpiry, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri}}
		der, e := x509.CreateCertificate(rand.Reader, leaf, interactiveCA.cert, &key.PublicKey, interactiveCA.key)
		must(e)
		fp := sha256.Sum256(der)
		return tls.Certificate{Certificate: [][]byte{der, interactiveCA.cert.Raw}, PrivateKey: key}, hex.EncodeToString(fp[:])
	}
	var w model.ExecutionWorkspace
	must(admin.Take(&w, "execution_id = ?", ref.ExecutionID).Error)
	var allocation kube.WorkspacePlan
	must(json.Unmarshal([]byte(w.PlanJSON), &allocation))
	now = time.Now().UTC().Truncate(time.Microsecond)
	prior := now.Add(-time.Millisecond)
	name := workspace.ExpectedPhaseName(ref.ExecutionID, ref.Fence, workspace.Agent)
	planDigest := strings.Repeat("e", 64)
	phase := model.WorkspacePhase{ExecutionID: ref.ExecutionID, Phase: workspace.Agent, LaunchFence: ref.Fence, NamespaceUID: w.NamespaceUID, PodName: name, PlanDigest: planDigest, RunSeconds: 60, PodUID: pod.String(), CreateRequestedAt: &prior, BoundAt: &prior, ActivationRequestedAt: &prior, ActivatedAt: &prior}
	receipt := model.ExternalWorkload{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, Binding: ref.Binding, LaunchFence: ref.Fence, Namespace: allocation.Namespace, NamespaceUID: w.NamespaceUID, Name: name, PlanDigest: planDigest, RunSeconds: 60, PodUID: pod.String(), PlannedAt: prior, CreateRequestedAt: &prior, BoundAt: &prior, ActivationRequestedAt: &prior, ActivatedAt: &prior}
	must(admin.Create(&phase).Error)
	must(admin.Create(&receipt).Error)
	must(admin.Model(&model.WorkerLease{}).Where("execution_id = ?", ref.ExecutionID).Updates(map[string]any{"phase": workspace.Executing, "work_started_at": prior}).Error)
	if _, e = provisioner.WorkspaceInteractiveInput(ctx, ref); e == nil {
		t.Fatal("postactivation input disclosed")
	}
	requestKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(e)
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, requestKey)
	must(e)
	issueReq := interactiveIssueRequest{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, Fence: ref.Fence, PodID: pod, CSR: csr}
	issuerClient := inferenceClient(t, issueServer, controllerCredential(t, controllerCA, ref.Binding, ref.HolderID))
	sendIssue := func(client *http.Client, req interactiveIssueRequest, want int) interactiveIssueResponse {
		t.Helper()
		raw, e := json.Marshal(req)
		must(e)
		response, e := client.Post(issueServer.URL+privateInteractiveIssuePath, "application/json", bytes.NewReader(raw))
		must(e)
		defer response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("interactive issuer status=%d want=%d", response.StatusCode, want)
		}
		var out interactiveIssueResponse
		if want == 200 {
			must(wire.DecodeCanonical(response.Body, &out))
		}
		return out
	}
	sendIssue(inferenceClient(t, issueServer, controllerCredential(t, controllerCA, ref.Binding, uuid.New())), issueReq, 403)
	wrong := issueReq
	wrong.PodID = uuid.New()
	sendIssue(issuerClient, wrong, 403)
	badCSR, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"unauthorized.test"}}, requestKey)
	must(e)
	wrong = issueReq
	wrong.CSR = badCSR
	sendIssue(issuerClient, wrong, 403)
	// The signing control process cannot fabricate the coordinator's
	// positive credential request. Use the actual separately restricted
	// worker login to commit intent before calling the issuer.
	sendIssue(issuerClient, issueReq, 403)
	workerDB := admin
	id := workspace.PhaseIdentity{ExecutionID: w.ExecutionID, Binding: w.Binding, LaunchFence: w.LaunchFence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID, VolumeDigest: w.VolumeDigest, Phase: workspace.Agent, Name: name, PlanDigest: planDigest, PodUID: pod.String()}
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		if e = workspace.New(controlDB).RequestInteractiveCredential(ctx, ref, id); e == nil {
			t.Fatal("signer fabricated worker intent")
		}
		workerDB, e = gorm.Open(postgres.Open(processRole(t, admin)), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
		must(e)
		pool, e := workerDB.DB()
		must(e)
		t.Cleanup(func() { _ = pool.Close() })
	}
	must(workspace.New(workerDB).RequestInteractiveCredential(ctx, ref, id))
	if e = workspace.New(workerDB).RequestInteractiveCredential(ctx, ref, id); e == nil {
		t.Fatal("worker repeated issuance intent")
	}
	// Exercise the trusted worker client against the real private issuer
	// and its independently restricted DB role. The key never crosses TLS.
	refClient := ExecutionRef{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, HolderID: ref.HolderID, Fence: ref.Fence, PodUID: pod.String(), Binding: ref.Binding}
	issuerHash := sha256.Sum256(interactiveCA.cert.Raw)
	policy := kube.WorkspaceInteractivePolicy{WorkspaceAgentPolicy: kube.WorkspaceAgentPolicy{
		Sandbox:    kube.Policy{Namespace: allocation.Namespace, RuntimeClass: "runsc", Handler: "runsc", Pool: "fixture", ProbeImage: "registry.example.test/probe@sha256:" + strings.Repeat("a", 64), PIDLimit: 16, Routes: []kube.Route{{Name: "broker", Namespace: "delegrove-control", Port: 8443}}},
		AgentImage: input.Pin.Image, BridgeImage: "registry.example.test/bridge@sha256:" + strings.Repeat("e", 64), BrokerOrigin: "https://10.42.0.4:8443", ModelAlias: input.Pin.ModelAlias, ManifestDigest: w.EnvironmentDigest, InputDigest: input.Pin.Digest, RunMode: input.Pin.RunMode},
		Installation: ref.Binding, InteractiveIssuerDigest: hex.EncodeToString(issuerHash[:])}
	var issuanceLease model.WorkerLease
	must(admin.Take(&issuanceLease, "execution_id = ?", ref.ExecutionID).Error)
	incorrect := policy
	incorrect.InteractiveIssuerDigest = strings.Repeat("0", 64)
	if _, e = provisioner.Provision(ctx, refClient, incorrect, input.Data, issuanceLease.Deadline); e == nil {
		t.Fatal("unapproved issuer accepted")
	}
	if _, e = provisioner.Provision(ctx, refClient, policy, []byte("wrong input"), issuanceLease.Deadline); e == nil {
		t.Fatal("unapproved input accepted")
	}
	issued, e := provisioner.Provision(ctx, refClient, policy, input.Data, issuanceLease.Deadline)
	must(e)
	if _, e = provisioner.Provision(ctx, refClient, policy, input.Data, issuanceLease.Deadline); e == nil {
		t.Fatal("ambiguous request minted more credentials")
	}
	sendIssue(issuerClient, issueReq, 403)
	credential, e := tls.X509KeyPair(issued.Material.Certificate, issued.Material.PrivateKey)
	must(e)
	leaf, e := x509.ParseCertificate(credential.Certificate[0])
	must(e)
	certificateExpiry = leaf.NotAfter.UTC()
	fp := sha256.Sum256(leaf.Raw)
	leafDigest := hex.EncodeToString(fp[:])
	if leaf.CheckSignatureFrom(interactiveCA.cert) != nil || !bytes.Equal(credential.Certificate[1], interactiveCA.cert.Raw) || issued.ExpiresAt != certificateExpiry || issued.Fingerprint != leafDigest {
		t.Fatal("issuer exact CSR and expiry witness")
	}
	var persisted model.InteractiveRuntimeGrant
	must(admin.Take(&persisted, "execution_id = ?", ref.ExecutionID).Error)
	if persisted.Generation != issued.Generation || persisted.CertificateDigest != leafDigest || persisted.PodID != pod || persisted.ExpiresMillis != issued.ExpiresAt.UnixMilli() || !persisted.ModelPin().Valid() {
		t.Fatal("issued material not pinned before delivery")
	}
	secrets := runtimegrant.RuntimeGrantSecrets{LocalCapability: issued.Material.LocalCapability, ServerPassword: issued.Material.NativePassword, InteractiveBearer: issued.Material.Bearer}
	// The phase remains synthetic. Actual worker-role journal transitions
	// are used for its one-time Secret request and observed receipt, but
	// no installed interactive Pod is being claimed.
	binding := runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope{SessionID: ref.SessionID, ExecutionID: ref.ExecutionID, OwnerID: f.f.alice.Owner, TeamID: f.f.alice.Team, Fence: ref.Fence}, HolderID: ref.HolderID, PodID: pod, Installation: ref.Binding, InputDigest: input.Pin.Digest, PhasePlanDigest: planDigest, CertificateDigest: leafDigest, AccessEpoch: w.AccessRevision, Mode: env.WorkspaceInteractiveV1}
	authBefore := func() error {
		_, e := workspace.New(controlDB).AuthorizeInteractiveRuntime(ctx, ref, keys, func(*gorm.DB) (runtimegrant.RuntimeBinding, time.Time, error) { return binding, certificateExpiry, nil }, secrets.InteractiveBearer)
		return e
	}
	var ownerActive atomic.Bool
	ownerActive.Store(true)
	ownerProof := interactiveOwnerProof{scope: binding.Scope, check: func(*gorm.DB) error {
		if !ownerActive.Load() {
			return ErrDenied
		}
		return nil
	}}
	if result, err := b.authorizeInteractiveOwnerSource(ctx, keys, ownerProof); err == nil {
		result.clear()
		t.Fatal("owner accepted unobserved interactive Secret")
	}
	if e = authBefore(); e == nil {
		t.Fatal("unobserved interactive Secret accepted")
	}
	must(workspace.New(workerDB).RequestPhaseSecret(ctx, ref, id))
	if e = authBefore(); e == nil {
		t.Fatal("mere Secret intent accepted")
	}
	agentSecret := kube.WorkspacePhaseSecretReceipt{Name: name + "-agent", UID: types.UID(uuid.NewString()), CertificateDigest: leafDigest, DataDigest: strings.Repeat("a", 64)}
	must(workspace.New(workerDB).ObservePhaseSecret(ctx, ref, id, agentSecret))
	verifier, e := newInteractiveWorkloadVerifier(interactiveCA.cert, controllerCA.cert, legacyCA.cert, ref.Binding)
	must(e)
	journalKeys, e := interactive.NewKeyring(artifact.ResultKeyring{Active: "result", Keys: map[string][]byte{"result": bytes.Repeat([]byte{39}, 32)}})
	must(e)
	journal, e := interactive.NewJournal(controlDB, journalKeys)
	must(e)
	var invalidateBeforeAppend atomic.Bool
	var originalSource model.SourceStageReceipt
	must(admin.Take(&originalSource, "execution_id = ?", ref.ExecutionID).Error)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		proof, e := verifier.authenticate(r)
		if e != nil {
			rw.WriteHeader(401)
			return
		}
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		authorized, e := b.authorizeInteractiveSource(r.Context(), keys, proof, bearer)
		if e != nil {
			rw.WriteHeader(403)
			return
		}
		defer authorized.clear()
		if invalidateBeforeAppend.Swap(false) {
			// Synthetic admin mutation after actual upstream authorization
			// but before the encrypted journal transaction.
			if e = admin.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", ref.ExecutionID).Update("policy_digest", strings.Repeat("0", 64)).Error; e != nil {
				rw.WriteHeader(500)
				return
			}
		}
		// Check the source guard transactionally without fabricating a
		// native event before the durable native runtime is established.
		e = b.trustedTx(r.Context(), func(tx *gorm.DB) error {
			_, e := b.interactiveJournalGuard(authorized.auth, keys, proof, bearer)(tx)
			return e
		})
		if e != nil {
			rw.WriteHeader(403)
			return
		}
		rw.WriteHeader(204)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: interactiveCA.pool}
	server.StartTLS()
	defer server.Close()
	client := inferenceClient(t, server, credential)
	call := func(c *http.Client, token string, want int) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, "POST", server.URL, nil)
		must(e)
		req.Header.Set("Authorization", "Bearer "+token)
		res, e := c.Do(req)
		must(e)
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("private source fixture status=%d want %d", res.StatusCode, want)
		}
	}
	before := f.reads.Load()
	call(client, secrets.LocalCapability, 403)
	replacement, _ := makeCredential()
	call(inferenceClient(t, server, replacement), secrets.InteractiveBearer, 403)
	if f.reads.Load() != before {
		t.Fatal("invalid bridge touched upstream")
	}
	call(client, secrets.InteractiveBearer, 204)
	call(client, secrets.InteractiveBearer, 204)
	if f.reads.Load() <= before {
		t.Fatal("upstream not verified")
	}
	f.mode.Store("revoked")
	call(client, secrets.InteractiveBearer, 403)
	f.mode.Store("")
	invalidateBeforeAppend.Store(true)
	call(client, secrets.InteractiveBearer, 403)
	must(admin.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", ref.ExecutionID).Update("policy_digest", originalSource.PolicyDigest).Error)
	// A mismatched stage tree must fail after the actual native source
	// check, even with the otherwise correct app/repository identity.
	must(admin.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", ref.ExecutionID).Update("git_tree", strings.Repeat("0", 40)).Error)
	call(client, secrets.InteractiveBearer, 403)
	must(admin.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", ref.ExecutionID).Update("git_tree", originalSource.GitTree).Error)

	if binary == "" {
		// This is a trusted synthetic owner proof, not an actual OIDC or
		// management certificate. No runtime bearer is passed on this path.
		before := f.reads.Load()
		bad := ownerProof
		bad.scope.OwnerID = f.f.bob.Owner
		if result, err := b.authorizeInteractiveOwnerSource(ctx, keys, bad); !errors.Is(err, ErrDenied) {
			result.clear()
			t.Fatal("foreign owner accepted", err)
		}
		bad = ownerProof
		bad.scope.TeamID = f.f.bob.Team
		if result, err := b.authorizeInteractiveOwnerSource(ctx, keys, bad); !errors.Is(err, ErrDenied) {
			result.clear()
			t.Fatal("foreign team accepted", err)
		}
		bad = ownerProof
		bad.scope.Fence++
		if result, err := b.authorizeInteractiveOwnerSource(ctx, keys, bad); !errors.Is(err, ErrDenied) {
			result.clear()
			t.Fatal("stale fence accepted", err)
		}
		bad = ownerProof
		bad.check = nil
		if result, err := b.authorizeInteractiveOwnerSource(ctx, keys, bad); !errors.Is(err, ErrDenied) {
			result.clear()
			t.Fatal("unverified owner accepted", err)
		}
		if f.reads.Load() != before {
			t.Fatal("foreign owner proof touched upstream")
		}
		result, err := b.authorizeInteractiveOwnerSource(ctx, keys, ownerProof)
		must(err)
		defer result.clear()
		if result.auth.pin.Generation != issued.Generation || result.auth.pin.Binding.Scope != binding.Scope || f.reads.Load() <= before {
			t.Fatal("exact owner source evidence absent")
		}
		guard := b.interactiveOwnerJournalGuard(result.auth, keys, ownerProof)
		must(b.trustedTx(ctx, func(tx *gorm.DB) error {
			actualScope, err := guard(tx)
			if err != nil || actualScope.OwnerID != binding.Scope.OwnerID || actualScope.ExecutionID != binding.Scope.ExecutionID {
				return ErrDenied
			}
			return nil
		}))
		commandGuard := b.interactiveOwnerCommandGuard(result.auth, keys, ownerProof)
		if _, err := journal.AdmitMessage(ctx, commandGuard, uuid.New(), "too early"); !errors.Is(err, interactive.ErrDenied) {
			t.Fatal("owner follow-up inserted before initial acknowledgement", err)
		}
		ownerActive.Store(false)
		if err = b.trustedTx(ctx, func(tx *gorm.DB) error { _, e := guard(tx); return e }); !errors.Is(err, ErrDenied) {
			t.Fatal("stale owner callback accepted in transaction", err)
		}
		ownerActive.Store(true)
		f.mode.Store("revoked")
		if result, err := b.authorizeInteractiveOwnerSource(ctx, keys, ownerProof); !errors.Is(err, ErrDenied) {
			result.clear()
			t.Fatal("revoked owner source accepted", err)
		}
		f.mode.Store("")
		// An authorization obtained before policy/receipt changes cannot
		// be used in the journal even with a still-valid owner proof.
		must(admin.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", ref.ExecutionID).Update("policy_digest", strings.Repeat("0", 64)).Error)
		if err = b.trustedTx(ctx, func(tx *gorm.DB) error { _, e := guard(tx); return e }); !errors.Is(err, ErrDenied) {
			t.Fatal("stale source accepted in owner transaction", err)
		}
		must(admin.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", ref.ExecutionID).Update("policy_digest", originalSource.PolicyDigest).Error)
	}

	// Exercise the real typed private handler and outbound bridge client,
	// not a test replica of their protocol. Both use the same verified
	// reserved interactive runtime, source identity and restricted DB.
	actual, e := b.newInteractiveWorkloadHandler(verifier, keys, journalKeys)
	must(e)
	if binary == "" && !suspendCase {
		cipher, e := artifact.NewWorkspaceCheckpointCipher(artifact.ResultKeyring{Active: "result", Keys: map[string][]byte{"result": bytes.Repeat([]byte{39}, 32)}})
		must(e)
		actual, e = b.newResumeCapableInteractiveRuntimeHandler(verifier, &resumeStageKeys{runtime: keys, native: journalKeys, workspace: cipher})
		must(e)
	}
	// Synthetic one-response loss hooks. Real typed handler is otherwise
	// used unchanged. A lost receipt may be retried, never the native action.
	var dropMessageReceipt, dropPermissionReceipt, dropCompletedReceipt, dropAdvanceReceipt, dropFinishReceipt, dropSuspendReceipt atomic.Bool
	typedServer := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == wire.MessageReceiptPath && dropMessageReceipt.Swap(false) {
			privateInteractiveFailure(rw, 503, "unavailable")
			return
		}
		if r.URL.Path == wire.PermissionReceiptPath && dropPermissionReceipt.Swap(false) ||
			r.URL.Path == wire.CompletedPath && dropCompletedReceipt.Swap(false) || r.URL.Path == wire.NativeAdvancePath && dropAdvanceReceipt.Swap(false) || r.URL.Path == wire.FinishAcceptPath && dropFinishReceipt.Swap(false) || (r.URL.Path == wire.SuspendCapturePath || r.URL.Path == wire.SuspendStopPath) && dropSuspendReceipt.Swap(false) {
			// Commit the actual journal write, but lose only its response.
			rec := httptest.NewRecorder()
			actual.ServeHTTP(rec, r)
			if rec.Code != 200 {
				rw.WriteHeader(500)
				return
			}
			privateInteractiveFailure(rw, 503, "unavailable")
			return
		}
		actual.ServeHTTP(rw, r)
	}))
	typedServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: interactiveCA.pool}
	typedServer.StartTLS()
	defer typedServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(typedServer.Certificate())
	bridge, e := wire.NewClient(typedServer.URL, roots, credential, secrets.InteractiveBearer)
	must(e)
	defer bridge.Close()
	if _, e = wire.NewClient("https://outside.example.test:443", roots, credential, secrets.InteractiveBearer); e == nil {
		t.Fatal("unapproved bridge destination")
	}
	if _, e = b.newInteractiveWorkloadServer("0.0.0.0:8443", typedServer.TLS.Certificates[0], verifier, keys, journalKeys); e == nil {
		t.Fatal("unspecified private listener accepted")
	}
	if _, e = b.newInteractiveWorkloadServer("127.0.0.1:0", typedServer.TLS.Certificates[0], verifier, keys, journalKeys); e != nil {
		t.Fatal("qualified private listener refused", e)
	}
	// Reject malformed protocol and wrong purpose before upstream.
	before = f.reads.Load()
	rawClient := inferenceClient(t, typedServer, credential)
	for _, tc := range []struct {
		path, body, contentType string
		want                    int
	}{
		{"/v1/models", "{}", "application/json", 404},
		{wire.CompletedPath + "?scope=foreign", "{}", "application/json", 400},
		{wire.ClaimPath, `{"sessionId":"foreign"}`, "application/json", 400},
		{wire.CompletedPath, `{"messageId":"msg_fixture2","parts":["x"],"parts":["y"]}`, "application/json", 400},
		{wire.ClaimPath, "{} ", "application/json", 400},
		{wire.ClaimPath, "{}", "text/plain", 415},
		{wire.ClaimPath, strings.Repeat("x", wire.MaxBody+1), "application/json", 413},
	} {
		req, e := http.NewRequestWithContext(ctx, "POST", typedServer.URL+tc.path, strings.NewReader(tc.body))
		must(e)
		req.Header.Set("Authorization", "Bearer "+secrets.InteractiveBearer)
		req.Header.Set("Content-Type", tc.contentType)
		response, e := rawClient.Do(req)
		must(e)
		response.Body.Close()
		if response.StatusCode != tc.want {
			t.Fatalf("invalid wire request %s status=%d want %d", tc.path, response.StatusCode, tc.want)
		}
	}
	wrongBridge, e := wire.NewClient(typedServer.URL, roots, credential, secrets.LocalCapability)
	must(e)
	defer wrongBridge.Close()
	if _, e = wrongBridge.ReadNative(ctx); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("local capability accepted", e)
	}
	if f.reads.Load() != before {
		t.Fatal("invalid typed requests touched upstream")
	}
	scope := interactive.Scope{SessionID: ref.SessionID, ExecutionID: ref.ExecutionID, OwnerID: f.f.alice.Owner, TeamID: f.f.alice.Team, Fence: ref.Fence}
	ownerGuard := fixtureMessageOwner(scope)
	if suspendCase {
		var lifecycle *managementNativeFixture
		if (opts.managementCase || opts.abandonCase) && controlRole != "" {
			lifecycle = setupManagementNativeFixture(t, admin, b, controlRole, ref.Binding, scope, f.f.bob, controllerCA, legacyCA, phaseCA, interactiveCA, keys, journalKeys)
			if _, e := lifecycle.client.Resume(ctx, lifecycle.login, lifecycle.scope, uuid.New()); !errors.Is(e, interactive.ErrDenied) {
				t.Fatal("live root resumed", e)
			}
		}
		testTypedSuspendCapture(t, bridge, journal, b, keys, ownerProof, scope, f, admin, &dropSuspendReceipt, lifecycle)
		// The provider receipt below is explicitly synthetic. All native
		// proof persistence, source handoff, restricted worker and
		// collector TLS roles are real; no Pod is claimed to have stopped.
		var suspendProof model.InteractiveSuspendStopProof
		must(admin.Take(&suspendProof, "execution_id = ?", ref.ExecutionID).Error)
		terminal := time.UnixMilli(suspendProof.AuthorizedMillis + 1).UTC()
		stop := kube.WorkspacePhaseStopReceipt{Handle: kube.Handle{Name: name, UID: types.UID(pod.String())}, PlanDigest: planDigest, Kind: kube.WorkspacePhaseTerminated, NodeName: "fixture-node", ContainerID: "synthetic-suspended-agent", SidecarDigest: strings.Repeat("b", 64), StartedAt: prior, FinishedAt: terminal, Phase: "Succeeded", Reason: "Completed"}
		raw, _ := json.Marshal(stop)
		sum := sha256.Sum256(raw)
		stop.Digest = hex.EncodeToString(sum[:])
		workerJournal := workspace.New(workerDB)
		stopDigest, e := workerJournal.ObserveProviderStop(ctx, ref, id, stop)
		must(e)
		var lease model.WorkerLease
		must(admin.Take(&lease, "execution_id = ?", ref.ExecutionID).Error)
		if lease.Phase != workspace.Cleaning || lease.Result != model.Suspended || lease.EndReason != model.UsageSuspended {
			t.Fatal("suspend did not enter separate cleaning state")
		}
		must(workerJournal.RequestPhaseSecretRemoval(ctx, ref, id, stop, agentSecret))
		must(workerJournal.ObservePhaseSecretRemoved(ctx, ref, id, stop, agentSecret))
		must(workerJournal.ObserveAbsent(ctx, ref, id, stopDigest))
		testSuspendedFullTreeCollector(t, b, admin, workerJournal, ref, stage, stageBytes, transfer, phaseCA, phaseAuthority, controllerCA, keys, journalKeys, secrets, f, x, opts, lifecycle)
		return
	}
	var management *managementNativeFixture
	if processCase && controlRole != "" {
		management = setupManagementNativeFixture(t, admin, b, controlRole, ref.Binding, scope, f.f.bob, controllerCA, legacyCA, phaseCA, interactiveCA, keys, journalKeys)
	}
	if binary != "" {
		actualInput, e := runner.DecodeWorkspaceAgentInput(input.Data, input.Pin.Digest)
		must(e)
		nativeInference, e := b.newInteractiveInferenceHandler(verifier, keys)
		must(e)
		inferenceServer := httptest.NewUnstartedServer(nativeInference)
		inferenceServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: interactiveCA.pool}
		inferenceServer.StartTLS()
		defer inferenceServer.Close()
		inferenceRoots := x509.NewCertPool()
		inferenceRoots.AddCert(inferenceServer.Certificate())
		tr, e := runner.InteractiveInferenceTransport(inferenceRoots, credential)
		must(e)
		defer tr.CloseIdleConnections()
		localInference, e := runner.InteractiveInferenceBridge(inferenceServer.URL, tr, secrets.LocalCapability, secrets.InteractiveBearer)
		must(e)
		if opts.cancelToolCase {
			testActualInteractiveToolCancellation(t, binary, actualInput, bridge, scope, secrets, x, localInference, management, workspace.New(workerDB), ref)
			return
		}
		if processCase {
			testActualInteractiveProcessLoop(t, binary, actualInput, bridge, journal, scope, secrets, x, localInference, b, keys, ownerProof, management)
		} else {
			loopback := httptest.NewServer(localInference)
			defer loopback.Close()
			testActualTypedNativeBridge(t, binary, actualInput, bridge, journal, scope, secrets, &dropMessageReceipt, &dropPermissionReceipt, &dropCompletedReceipt, &dropAdvanceReceipt, &dropFinishReceipt, lostCreate, finishCase, x, loopback.URL)
		}
		if finishCase {
			var finished model.InteractiveFinish
			must(admin.Take(&finished, "execution_id = ?", ref.ExecutionID).Error)
			var proof model.InteractiveFinishProof
			must(admin.Take(&proof, "execution_id = ?", ref.ExecutionID).Error)
			if finished.State != "accepted" || finished.AcceptDigest == "" || proof.Digest != finished.AcceptDigest || proof.AcceptedMillis != finished.AcceptedMillis {
				t.Fatal("owner finish proof was not committed to scoped workspace")
			}
			if processCase {
				r, err := b.authorizeInteractiveOwnerSource(ctx, keys, ownerProof)
				must(err)
				defer r.clear()
				guard := b.interactiveOwnerCommandGuard(r.auth, keys, ownerProof)
				must(b.trustedTx(ctx, func(tx *gorm.DB) error {
					got, e := guard(tx)
					if e != nil || got != scope {
						return ErrDenied
					}
					return nil
				}))
			}
			terminalNow := time.Now().UTC().Truncate(time.Microsecond)
			stop := kube.WorkspacePhaseStopReceipt{Handle: kube.Handle{Name: name, UID: types.UID(pod.String())}, PlanDigest: planDigest, Kind: kube.WorkspacePhaseTerminated, NodeName: "fixture-node", ContainerID: "synthetic-agent", SidecarDigest: strings.Repeat("b", 64), StartedAt: prior, FinishedAt: terminalNow, Phase: "Succeeded", Reason: "Completed"}
			raw, _ := json.Marshal(stop)
			sum := sha256.Sum256(raw)
			stop.Digest = hex.EncodeToString(sum[:])
			stopDigest, e := workspace.New(workerDB).ObserveProviderStop(ctx, ref, id, stop)
			must(e)
			var lease model.WorkerLease
			must(admin.Take(&lease, "execution_id = ?", ref.ExecutionID).Error)
			if lease.Result != model.Succeeded || lease.Phase != workspace.Cleaning {
				t.Fatal("explicit owner finish refused positive stopped evidence")
			}
			if processCase {
				workerJournal := workspace.New(workerDB)
				must(workerJournal.RequestPhaseSecretRemoval(ctx, ref, id, stop, agentSecret))
				must(workerJournal.ObservePhaseSecretRemoved(ctx, ref, id, stop, agentSecret))
				must(workerJournal.ObserveAbsent(ctx, ref, id, stopDigest))
				testInteractiveStoppedCollector(t, b, admin, workerJournal, ref, stage, stageBytes, transfer, phaseCA, phaseAuthority, keys, issued.Material.LocalCapability, issued.Material.NativePassword, issued.Material.Bearer, f.f.alice, f.f.bob)
				if management != nil {
					management.verifyRetained(t, ctx, admin, f)
				}

				// The runtime has stopped and its credentials are gone.
				// Live owner writes must fail, but exact retained replay
				// still requires current owner and source entitlement.
				if r, err := b.authorizeInteractiveOwnerSource(ctx, keys, ownerProof); !errors.Is(err, ErrDenied) {
					r.clear()
					t.Fatal("stopped runtime accepted live owner command", err)
				}
				r, err := b.authorizeInteractiveOwnerReplay(ctx, ownerProof)
				must(err)
				defer r.clear()
				replayGuard := b.interactiveOwnerReplayGuard(r.auth, ownerProof)
				page, err := journal.Replay(ctx, scope, 0, replayGuard)
				must(err)
				if page.Gap || len(page.Items) != 2 || page.Items[0].Event.Text != interactivePilotEdited || page.Items[1].Event.Text != interactivePilotFinished {
					t.Fatal("retained owner replay not exact")
				}
				page, err = b.replayInteractiveOwner(ctx, journal, ownerProof, 1)
				must(err)
				if page.Gap || len(page.Items) != 1 || page.Items[0].Event.Text != interactivePilotFinished {
					t.Fatal("owner bounded replay cursor incorrect")
				}
				var rechecks atomic.Int32
				revokeDuringDelivery := func(path string) {
					if path == "/user" && rechecks.Add(1) == 2 {
						f.mode.Store("revoked")
					}
				}
				f.onPath.Store(&revokeDuringDelivery)
				if page, err = b.replayInteractiveOwner(ctx, journal, ownerProof, 0); !errors.Is(err, interactive.ErrDenied) || len(page.Items) != 0 {
					t.Fatal("revocation during retained replay exposed plaintext", err)
				}
				f.onPath.Store(nil)
				f.mode.Store("")
				foreignOwner := scope
				foreignOwner.OwnerID, foreignOwner.TeamID = f.f.bob.Owner, f.f.bob.Team
				if page, err = journal.Replay(ctx, foreignOwner, 0, replayGuard); !errors.Is(err, interactive.ErrDenied) || len(page.Items) != 0 {
					t.Fatal("foreign owner retained replay", err)
				}
				ownerActive.Store(false)
				if page, err = journal.Replay(ctx, scope, 0, replayGuard); !errors.Is(err, interactive.ErrDenied) || len(page.Items) != 0 {
					t.Fatal("stale owner replay guard", err)
				}
				ownerActive.Store(true)
				f.mode.Store("revoked")
				if r, err := b.authorizeInteractiveOwnerReplay(ctx, ownerProof); !errors.Is(err, ErrDenied) {
					r.clear()
					t.Fatal("revoked source retained replay", err)
				}
				f.mode.Store("")

			}

		}
		if !lostCreate {
			var attempts int64
			minAttempts := int64(2)
			if processCase {
				minAttempts = 4
			}
			if e = admin.Model(&model.InferenceAttempt{}).Where("execution_id = ? AND state = ? AND generation_id = ?", ref.ExecutionID, "completed", persisted.ModelGenerationID).Count(&attempts).Error; e != nil || attempts < minAttempts {
				t.Fatal("actual native model calls not attributed", e)
			}
		}
		return
	}
	testPrivateInteractiveInference(t, b, admin, x, verifier, keys, interactiveCA, credential, secrets, persisted, false)
	unbound, e := bridge.ForNativeSession("ses_fixture")
	must(e)
	if _, e = unbound.Claim(ctx); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("unbound claim", e)
	}
	intent, e := bridge.BeginNative(ctx)
	must(e)
	if _, e = bridge.BeginNative(ctx); !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("duplicate create", e)
	}
	if _, e = bridge.ReadNative(ctx); !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("unwitnessed creation", e)
	}
	view, e := bridge.BindNative(ctx, wire.Binding{ID: intent, SessionID: "ses_fixture"})
	must(e)
	if view.Revision != 1 || view.Anchor != "" {
		t.Fatal("unexpected initial binding")
	}
	if _, e = bridge.BindNative(ctx, wire.Binding{ID: intent, SessionID: "ses_other"}); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("replacement bound", e)
	}
	foreign, e := bridge.ForNativeSession("ses_other")
	must(e)
	if _, e = foreign.Claim(ctx); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign native claim", e)
	}
	bridge = unbound
	if _, e = bridge.Append(ctx, wire.Completed{MessageID: "msg_before", Parts: []string{"invalid"}}); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("unanchored append", e)
	}
	messageID := uuid.New()
	_, e = journal.AdmitMessage(ctx, ownerGuard, messageID, "synthetic exact input")
	must(e)
	d, e := bridge.Claim(ctx)
	must(e)
	if d == nil || d.Message == nil || d.Permission != nil || d.Message.ID != messageID || d.Message.Text != "synthetic exact input" {
		t.Fatal("claim wrong message")
	}
	must(bridge.CheckClaim(ctx, wire.ClaimCheck{ID: messageID, Kind: "message"}))
	if e = bridge.CheckClaim(ctx, wire.ClaimCheck{ID: messageID, Kind: "permission"}); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("wrong kind check", e)
	}
	if _, e = bridge.Claim(ctx); !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("duplicate claim", e)
	}
	claimed, e := bridge.ClaimedMessage(ctx)
	must(e)
	if claimed == nil || claimed.ID != messageID || claimed.RuntimeMessageID != d.Message.RuntimeMessageID {
		t.Fatal("read-only ambiguity ref")
	}
	if _, e = bridge.ObserveMessage(ctx, wire.MessageReceipt{ID: messageID, RuntimeMessageID: d.Message.RuntimeMessageID, Text: "wrong"}); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("wrong message receipt accepted", e)
	}
	_, e = bridge.ObserveMessage(ctx, wire.MessageReceipt{ID: messageID, RuntimeMessageID: d.Message.RuntimeMessageID, Text: d.Message.Text})
	must(e)
	if e = bridge.CheckClaim(ctx, wire.ClaimCheck{ID: messageID, Kind: "message"}); e == nil {
		t.Fatal("acknowledged message redispatch check succeeded")
	}
	part := wire.Completed{MessageID: "msg_fixture2", Parts: []string{"typed result ", githubAliceToken}}
	added, e := bridge.Append(ctx, part)
	must(e)
	repeated, e := bridge.Append(ctx, part)
	must(e)
	if added.Sequence != 1 || added.Duplicate || repeated.Sequence != 1 || !repeated.Duplicate {
		t.Fatal("typed dedupe mismatch")
	}
	anchored, e := bridge.EnsureAnchor(ctx)
	must(e)
	if anchored.Anchor != claimed.RuntimeMessageID || anchored.Revision != 2 || anchored.LastEventSequence != 0 {
		t.Fatal("initial anchor not atomic with append")
	}
	replay, e := journal.Replay(ctx, scope, 0, func(*gorm.DB, model.Scope, uuid.UUID) error { return nil })
	must(e)
	if len(replay.Items) != 1 || strings.Contains(replay.Items[0].Event.Text, githubAliceToken) || !replay.Items[0].Event.Redacted {
		t.Fatal("exact encrypted dedupe/redaction not proved")
	}
	// A mismatched native session may not append, acknowledge, advance,
	// inspect pending messages or check a claim under the valid TLS grant.
	if _, e = foreign.Append(ctx, part); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign append", e)
	}
	if _, e = foreign.ClaimedMessage(ctx); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign claimed message", e)
	}
	if _, e = foreign.ObserveMessage(ctx, wire.MessageReceipt{ID: messageID, RuntimeMessageID: claimed.RuntimeMessageID, Text: "synthetic exact input"}); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign acknowledgement", e)
	}
	advance := wire.Advance{Revision: anchored.Revision, OldAnchor: anchored.Anchor, NewAnchor: "msg_idle", Receipts: []wire.EventReceipt{{MessageID: part.MessageID, Sequence: added.Sequence}}}
	if _, e = foreign.AdvanceAnchor(ctx, advance); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign advance", e)
	}
	advanced, e := bridge.AdvanceAnchor(ctx, advance)
	must(e)
	again, e := bridge.AdvanceAnchor(ctx, advance)
	must(e)
	if advanced != again || advanced.LastEventSequence != 1 {
		t.Fatal("lost anchor ack advanced twice")
	}
	// Qualified pending read, one durable owner decision and native
	// observation through the typed transport. No alternate permission
	// action or broad grant is representable.
	syntheticRead := wire.ReadRequest{RuntimeID: "per_fixture", Action: "read", Resources: []string{"marker.txt"}}
	pending, e := bridge.RegisterPermission(ctx, syntheticRead)
	must(e)
	decision, e := journal.AdmitPermissionDecision(ctx, ownerGuard, pending.ID, uuid.New(), "once", [][]byte{[]byte(secrets.ServerPassword), []byte(secrets.LocalCapability)})
	must(e)
	d, e = bridge.Claim(ctx)
	must(e)
	if d == nil || d.Permission == nil || d.Message != nil || d.Permission.ID != decision.ID || d.Permission.PermissionID != pending.ID || d.Permission.Decision != "once" {
		t.Fatal("wrong typed permission claim")
	}
	must(bridge.CheckClaim(ctx, wire.ClaimCheck{ID: decision.ID, Kind: "permission"}))
	_, e = bridge.ObservePermission(ctx, wire.PermissionReceipt{ID: decision.ID, PermissionID: pending.ID, Request: syntheticRead, Decision: "once"})
	must(e)
	if d, e = bridge.Claim(ctx); e != nil || d != nil {
		t.Fatal("unexpected pending command", e)
	}
	testPrivateInteractiveInference(t, b, admin, x, verifier, keys, interactiveCA, credential, secrets, persisted, true)
	// Revoke upstream access AFTER one durable claim but before response.
	// The second source proof fails; no plaintext is delivered and the
	// claimed command remains explicitly ambiguous after restoring access.
	lost := uuid.New()
	_, e = journal.AdmitMessage(ctx, ownerGuard, lost, "do not deliver after revocation")
	must(e)
	var userChecks atomic.Int32
	hook := func(path string) {
		if path == "/user" && userChecks.Add(1) == 2 {
			f.mode.Store("revoked")
		}
	}
	f.onPath.Store(&hook)
	if d, e = bridge.Claim(ctx); d != nil || !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("revocation after claim delivered plaintext", e)
	}
	f.onPath.Store(nil)
	f.mode.Store("")
	claimed, e = bridge.ClaimedMessage(ctx)
	must(e)
	if claimed == nil || claimed.ID != lost {
		t.Fatal("durable lost claim not reconcilable", claimed)
	}
	if _, e = bridge.Claim(ctx); !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("lost response redelivered", e)
	}
	// Physical zero exit alone is not interactive success. Preserve
	// positive stop proof for cleanup but mark lease failed.
	terminalNow := time.Now().UTC().Truncate(time.Microsecond)
	terminal := kube.WorkspacePhaseStopReceipt{Handle: kube.Handle{Name: name, UID: types.UID(pod.String())}, PlanDigest: planDigest, Kind: kube.WorkspacePhaseTerminated, NodeName: "fixture-node", ContainerID: "synthetic-agent", SidecarDigest: strings.Repeat("b", 64), StartedAt: prior, FinishedAt: terminalNow, Phase: "Succeeded", Reason: "Completed"}
	raw, _ = json.Marshal(terminal)
	sum = sha256.Sum256(raw)
	terminal.Digest = hex.EncodeToString(sum[:])
	_, e = workspace.New(workerDB).ObserveProviderStop(ctx, ref, id, terminal)
	must(e)
	var lease model.WorkerLease
	must(admin.Take(&lease, "execution_id = ?", ref.ExecutionID).Error)
	if lease.Result != model.Failed || lease.Phase != workspace.Cleaning {
		t.Fatal("unwitnessed native idle/zero exit released successful result")
	}

}
