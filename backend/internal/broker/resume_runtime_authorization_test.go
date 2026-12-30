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
	goruntime "runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	node "k8s.io/api/node/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// The migration owner simulates a distinct new active phase and immutable
// grant in the legacy disposable fixtures. The typed restored fixture uses
// the actual separate mTLS issuer, restricted journal and current source
// qualification. No production issuer is installed.
func testResumeLiveRuntime(t *testing.T, b *Broker, admin *gorm.DB, worker *workspace.Journal, f *githubBrokerFixture, ref workspace.Ref, keys *resumeStageKeys, modelPin model.InteractiveModelPin, oldStageCA workloadCA, oldStageLeaf tls.Certificate, expected completedResumeQualification, input, stageBytes []byte, stageProof artifact.TransferProof, x *inferenceFixture, interruptTransfer, typedRestore, denyDelivery bool) {
	t.Helper()
	ctx := t.Context()
	must := func(e error) {
		t.Helper()
		if e != nil {
			_, _, line, _ := goruntime.Caller(1)
			t.Fatalf("resume_runtime_authorization_test.go fixture operation at line %d failed: %v", line, e)
		}
	}
	var w model.ExecutionWorkspace
	must(admin.Take(&w, "execution_id = ?", ref.ExecutionID).Error)
	var lease model.WorkerLease
	must(admin.Take(&lease, "execution_id = ?", ref.ExecutionID).Error)
	var allocation kube.WorkspacePlan
	must(json.Unmarshal([]byte(w.PlanJSON), &allocation))
	now := time.Now().UTC().Truncate(time.Microsecond)
	prior := now.Add(-time.Millisecond)
	// Only the synthetic migration-owner fixture has this four-minute
	// lifetime. The race run exhausted its old two-minute grant at the
	// native advance; use a valid longer test allocation, not relaxed
	// production expiry checks or provider reauthorization deadlines.
	expiry := minTime(now.Add(4*time.Minute), lease.Deadline).UTC().Truncate(time.Second)
	// Non-secret timing witness distinguishes fixture deadline exhaustion
	// from a current authorization regression, including under -race.
	defer func() {
		t.Logf("restored synthetic grant elapsed=%s remaining=%s", time.Since(now).Round(time.Millisecond), time.Until(expiry).Round(time.Millisecond))
	}()

	pod := uuid.New()
	activeCA, controllerCA := makeWorkloadCA(t), makeWorkloadCA(t)
	verifier, e := newInteractiveWorkloadVerifier(activeCA.cert, controllerCA.cert, oldStageCA.cert, ref.Binding)
	must(e)
	leafFor := func(podID uuid.UUID) (tls.Certificate, string) {
		t.Helper()
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(e)
		serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
		must(e)
		uri, e := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(ref.Binding, "sha256:") + "/pod/" + podID.String() + "/execution/" + ref.ExecutionID.String() + "/interactive/v1")
		must(e)
		leaf := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: expiry, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri}}
		der, e := x509.CreateCertificate(rand.Reader, leaf, activeCA.cert, &key.PublicKey, activeCA.key)
		must(e)
		fingerprint := sha256.Sum256(der)
		return tls.Certificate{Certificate: [][]byte{der, activeCA.cert.Raw}, PrivateKey: key}, hex.EncodeToString(fingerprint[:])
	}
	cert, fingerprint := leafFor(pod)
	name := workspace.ExpectedPhaseName(ref.ExecutionID, ref.Fence, workspace.Agent)
	planDigest := strings.Repeat("e", 64)
	issuerHash := sha256.Sum256(activeCA.cert.Raw)
	policy := kube.WorkspaceInteractivePolicy{WorkspaceAgentPolicy: kube.WorkspaceAgentPolicy{
		Sandbox:    kube.Policy{Namespace: allocation.Namespace, RuntimeClass: "runsc", Handler: "runsc", Pool: "fixture", ProbeImage: "registry.example.test/probe@sha256:" + strings.Repeat("a", 64), PIDLimit: 16, Routes: []kube.Route{{Name: "broker", Namespace: "delegrove-control", Port: 8443}}},
		AgentImage: w.AgentImage, BridgeImage: "registry.example.test/bridge@sha256:" + strings.Repeat("e", 64), BrokerOrigin: "https://10.42.0.4:8443", ModelAlias: w.AgentModelAlias, ManifestDigest: w.EnvironmentDigest, InputDigest: w.AgentInputDigest, RunMode: w.AgentRunMode},
		Installation: ref.Binding, InteractiveIssuerDigest: hex.EncodeToString(issuerHash[:])}
	phase := model.WorkspacePhase{ExecutionID: ref.ExecutionID, Phase: workspace.Agent, LaunchFence: ref.Fence, NamespaceUID: w.NamespaceUID, PodName: name, PlanDigest: planDigest, RunSeconds: 240, PodUID: pod.String(), CreateRequestedAt: &prior, BoundAt: &prior, ActivationRequestedAt: &prior, ActivatedAt: &prior, AgentCredentialRequestedAt: &prior, CredentialIssuedAt: &now, CredentialExpiresAt: &expiry, CredentialDigest: fingerprint}
	receipt := model.ExternalWorkload{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, Binding: ref.Binding, LaunchFence: ref.Fence, Namespace: allocation.Namespace, NamespaceUID: w.NamespaceUID, Name: name, PlanDigest: planDigest, RunSeconds: 240, PodUID: pod.String(), PlannedAt: prior, CreateRequestedAt: &prior, BoundAt: &prior, ActivationRequestedAt: &prior, ActivatedAt: &prior}
	if typedRestore {
		rc := &node.RuntimeClass{ObjectMeta: meta.ObjectMeta{Name: "runsc", UID: types.UID(uuid.NewString())}, Handler: "runsc", Scheduling: &node.Scheduling{NodeSelector: map[string]string{kube.PoolLabel: "fixture"}}}
		if _, e = worker.PlanInteractiveAgentPhase(ctx, ref, policy, rc, 240); e == nil {
			t.Fatal("ordinary planner accepted successor")
		}
		badPolicy := policy
		badPolicy.InputDigest = strings.Repeat("0", 64)
		if _, e = worker.PlanRestoredInteractiveAgentPhase(ctx, ref, badPolicy, rc, 240); e == nil {
			t.Fatal("wrong input planned restored pod")
		}
		exact, e := worker.PlanRestoredInteractiveAgentPhase(ctx, ref, policy, rc, 240)
		must(e)
		if exact.Phase.Name != name || exact.Phase.Digest == planDigest || exact.Phase.RunSeconds != 240 {
			t.Fatal("restored plan was not derived")
		}
		repeat, e := worker.PlanRestoredInteractiveAgentPhase(ctx, ref, policy, rc, 240)
		must(e)
		if repeat != exact {
			t.Fatal("restored plan changed on retry")
		}
		if _, e = worker.RequestInteractiveAgentCreate(ctx, ref, policy, rc, 240); e == nil {
			t.Fatal("ordinary create accepted restored plan")
		}
		badPolicy = policy
		badPolicy.InteractiveIssuerDigest = strings.Repeat("0", 64)
		if _, e = worker.RequestRestoredInteractiveAgentCreate(ctx, ref, badPolicy, rc, 240); e == nil {
			t.Fatal("different restored plan accepted")
		}
		created, e := worker.RequestRestoredInteractiveAgentCreate(ctx, ref, policy, rc, 240)
		must(e)
		if created != exact {
			t.Fatal("restored create changed plan")
		}
		if _, e = worker.RequestRestoredInteractiveAgentCreate(ctx, ref, policy, rc, 240); e == nil {
			t.Fatal("restored create repeated")
		}
		planDigest = exact.Phase.Digest
		id := workspace.PhaseIdentity{ExecutionID: ref.ExecutionID, Binding: ref.Binding, LaunchFence: ref.Fence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID, VolumeDigest: w.VolumeDigest, Phase: workspace.Agent, Name: name, PlanDigest: planDigest, PodUID: pod.String()}
		// Positive provider observation remains synthetic in this isolated
		// fixture; the actual restricted journal operations are not.
		must(worker.ObservePod(ctx, ref, id))
		must(worker.RequestActivate(ctx, ref, id))
		must(worker.ConfirmActivation(ctx, ref, id))
		must(admin.Take(&phase, "execution_id = ? AND phase = ?", ref.ExecutionID, workspace.Agent).Error)
		must(admin.Take(&receipt, "execution_id = ?", ref.ExecutionID).Error)
		if phase.PlanDigest != planDigest || receipt.PlanDigest != planDigest || phase.ActivatedAt == nil || receipt.ActivatedAt == nil {
			t.Fatal("missing exact restored phase/activation receipt")
		}
	} else {
		must(admin.Create(&phase).Error)
		must(admin.Create(&receipt).Error)
		must(admin.Model(&model.WorkerLease{}).Where("execution_id = ?", ref.ExecutionID).Updates(map[string]any{"phase": workspace.Executing, "work_started_at": prior}).Error)
	}

	bind := runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope{SessionID: ref.SessionID, ExecutionID: ref.ExecutionID, OwnerID: w.OwnerID, TeamID: w.TeamID, Fence: ref.Fence}, HolderID: ref.HolderID, PodID: pod, Installation: ref.Binding, InputDigest: w.AgentInputDigest, PhasePlanDigest: planDigest, CertificateDigest: fingerprint, AccessEpoch: w.AccessRevision, Mode: env.WorkspaceInteractiveV1}
	id := workspace.PhaseIdentity{ExecutionID: ref.ExecutionID, Binding: ref.Binding, LaunchFence: ref.Fence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID, VolumeDigest: w.VolumeDigest, Phase: workspace.Agent, Name: name, PlanDigest: planDigest, PodUID: pod.String()}
	var pin runtimegrant.RuntimeGrantPin
	var secret runtimegrant.RuntimeGrantSecrets
	var grant model.InteractiveRuntimeGrant
	if typedRestore {
		// In this disposable fixture, provider activation is synthetic but
		// the restricted worker request and control's grant+leaf issue are
		// now real journal transactions rather than migration-owner inserts.
		signer := workspace.New(b.db)
		bound := expected.binding
		badBound := bound
		badBound.CheckpointID = uuid.New()
		if _, e = b.qualifyResumeIssuance(ctx, ref, keys, pod, nil); e == nil {
			t.Fatal("unrequested restored issuer authorized")
		}
		if e = worker.RequestInteractiveCredential(ctx, ref, id); e == nil {
			t.Fatal("ordinary request accepted restored input")
		}
		if e = worker.RequestRestoredInteractiveCredential(ctx, ref, id, badBound); e == nil {
			t.Fatal("foreign restore input requested credential")
		}
		if e = signer.RequestRestoredInteractiveCredential(ctx, ref, id, bound); e == nil {
			t.Fatal("signer wrote coordinator intent")
		}
		must(worker.RequestRestoredInteractiveCredential(ctx, ref, id, bound))
		if e = worker.RequestRestoredInteractiveCredential(ctx, ref, id, bound); e == nil {
			t.Fatal("repeated restored issuance intent")
		}
		// The separate issuer proof verifies the real current approved
		// source, historical native checkpoint and exact activated Pod
		// before entering the signing transaction.
		if _, e = b.qualifyResumeIssuance(ctx, ref, keys, uuid.New(), nil); e == nil {
			t.Fatal("foreign restored Pod authorized issuance")
		}
		f.mode.Store("revoked")
		if _, e = b.qualifyResumeIssuance(ctx, ref, keys, pod, nil); e == nil {
			t.Fatal("revoked source authorized restored issuance")
		}
		f.mode.Store("")
		preIssue, e := b.qualifyResumeIssuance(ctx, ref, keys, pod, nil)
		must(e)
		if preIssue != expected {
			t.Fatal("restored issuance qualification changed exact source")
		}
		token, e := b.GitHubCredentials().Read(ctx, preIssue.destination.scope, preIssue.destination.github.credential)
		must(e)
		var issuedPin *runtimegrant.RuntimeGrantPin
		authorizeResume := func(tx *gorm.DB) (env.WorkspaceResumeBinding, error) {
			current, err := b.resumeIssuanceQualificationLocked(tx, ref, keys, pod, issuedPin, token)
			if err != nil || current != preIssue {
				return env.WorkspaceResumeBinding{}, ErrDenied
			}
			return current.binding, nil
		}
		authorizeModel := b.interactiveModelAuthorizer("litellm-personal")
		var signs int
		sign := func(binding runtimegrant.RuntimeBinding, issued, expires time.Time) (string, error) {
			if binding.Scope != bind.Scope || binding.HolderID != bind.HolderID || binding.PodID != bind.PodID || binding.InputDigest != bind.InputDigest || binding.PhasePlanDigest != bind.PhasePlanDigest || binding.Installation != bind.Installation {
				return "", ErrDenied
			}
			signs++
			now, expiry = issued, expires
			cert, fingerprint = leafFor(pod)
			return fingerprint, nil
		}
		if _, _, e = signer.IssueInteractiveCredential(ctx, ref, id, keys.runtime, expiry, authorizeModel, sign); e == nil {
			t.Fatal("ordinary issue accepted restored input")
		}
		if _, _, e = signer.IssueRestoredInteractiveCredential(ctx, ref, id, keys.runtime, expiry, nil, authorizeModel, sign); e == nil {
			t.Fatal("restored issuance without trusted source guard")
		}
		if _, _, e = signer.IssueRestoredInteractiveCredential(ctx, ref, id, keys.runtime, expiry, func(*gorm.DB) (env.WorkspaceResumeBinding, error) { return badBound, nil }, authorizeModel, sign); e == nil {
			t.Fatal("wrong keyed source binding issued credential")
		}
		badModel := func(tx *gorm.DB, scope model.Scope, alias string) (model.InteractiveModelPin, error) {
			p, e := authorizeModel(tx, scope, alias)
			p.GenerationID = uuid.New()
			return p, e
		}
		if _, _, e = signer.IssueRestoredInteractiveCredential(ctx, ref, id, keys.runtime, expiry, authorizeResume, badModel, sign); e == nil {
			t.Fatal("different model generation issued")
		}
		if signs != 0 {
			t.Fatal("denied restored issuance called signer")
		}
		legacyCA := makeWorkloadCA(t)
		authority, e := newInteractiveWorkloadAuthority(activeCA.cert, controllerCA.cert, legacyCA.cert, oldStageCA.cert, activeCA.key, ref.Binding)
		must(e)
		restoredHandler, e := authority.restoredHandler(b, "litellm-personal", keys)
		must(e)
		ordinaryHandler, e := authority.handler(b, "litellm-personal", keys.runtime)
		must(e)
		issuerServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == privateRestoredInteractiveIssuePath {
				restoredHandler.ServeHTTP(w, r)
				return
			}
			ordinaryHandler.ServeHTTP(w, r)
		}))
		issuerServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: controllerCA.pool}
		issuerServer.StartTLS()
		defer issuerServer.Close()
		serverRoots := x509.NewCertPool()
		serverRoots.AddCert(issuerServer.Certificate())
		controller := controllerCredential(t, controllerCA, ref.Binding, ref.HolderID)
		provisioner, e := NewInteractiveIssuerClient(issuerServer.URL, serverRoots, controller, controllerCA.cert, activeCA.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerServer.Certificate().Raw}))
		must(e)
		defer provisioner.Close()
		refClient := ExecutionRef{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, HolderID: ref.HolderID, Fence: ref.Fence, PodUID: pod.String(), Binding: ref.Binding}
		deny := func(c *InteractiveIssuerClient, r ExecutionRef, p kube.WorkspaceInteractivePolicy, data []byte) {
			t.Helper()
			got, err := c.ProvisionRestored(ctx, r, p, data, lease.Deadline)
			if err == nil || got.Generation != uuid.Nil || len(got.Material.Certificate) != 0 {
				t.Fatal("denied restored issuer returned credential")
			}
		}
		wrongRef := refClient
		wrongRef.PodUID = uuid.NewString()
		deny(provisioner, wrongRef, policy, input)
		wrongRef = refClient
		wrongRef.HolderID = uuid.New()
		deny(provisioner, wrongRef, policy, input)
		wrongPolicy := policy
		wrongPolicy.InteractiveIssuerDigest = strings.Repeat("0", 64)
		deny(provisioner, refClient, wrongPolicy, input)
		deny(provisioner, refClient, policy, []byte("wrong input"))
		foreignController := controllerCredential(t, controllerCA, ref.Binding, wrongRef.HolderID)
		foreignClient, e := NewInteractiveIssuerClient(issuerServer.URL, serverRoots, foreignController, controllerCA.cert, activeCA.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerServer.Certificate().Raw}))
		must(e)
		defer foreignClient.Close()
		deny(foreignClient, wrongRef, policy, input)
		if _, e = provisioner.Provision(ctx, refClient, policy, input, lease.Deadline); e == nil {
			t.Fatal("ordinary mTLS issuer accepted restored input")
		}
		f.mode.Store("revoked")
		deny(provisioner, refClient, policy, input)
		f.mode.Store("")
		var before int64
		must(admin.Model(&model.InteractiveRuntimeGrant{}).Where("execution_id = ?", ref.ExecutionID).Count(&before).Error)
		if before != 0 {
			t.Fatal("denied mTLS requests persisted a grant")
		}
		if denyDelivery {
			// The upstream fixture revokes installation access only after
			// the actual restricted issuer committed its immutable grant.
			// Every real upstream request runs this independent witness.
			var observed, failed atomic.Bool
			hook := func(path string) {
				if path != "/user/installations" {
					return
				}
				var n int64
				if admin.Model(&model.InteractiveRuntimeGrant{}).Where("execution_id = ?", ref.ExecutionID).Count(&n).Error != nil {
					failed.Store(true)
					return
				}
				if n == 1 {
					observed.Store(true)
					f.mode.Store("revoked")
				}
			}
			f.onPath.Store(&hook)
			deny(provisioner, refClient, policy, input)
			f.onPath.Store(nil)
			f.mode.Store("")
			if failed.Load() || !observed.Load() {
				t.Fatal("did not witness post-commit upstream revocation")
			}
			must(admin.Take(&grant, "execution_id = ?", ref.ExecutionID).Error)
			must(admin.Take(&phase, "execution_id = ? AND phase = ?", ref.ExecutionID, workspace.Agent).Error)
			if grant.Generation == uuid.Nil || phase.CredentialIssuedAt == nil || grant.CertificateDigest != phase.CredentialDigest || phase.SecretCreateRequestedAt != nil || phase.SecretObservedAt != nil {
				t.Fatal("failed delivery did not retain only issued evidence")
			}
			deny(provisioner, refClient, policy, input)
			var retained model.InteractiveRuntimeGrant
			must(admin.Take(&retained, "execution_id = ?", ref.ExecutionID).Error)
			if retained.Generation != grant.Generation || retained.CertificateDigest != grant.CertificateDigest {
				t.Fatal("retry replaced ambiguous grant")
			}
			for _, table := range []any{&model.InteractiveNativeSession{}, &model.InteractiveCursor{}, &model.InteractiveResumeActivationProof{}} {
				var n int64
				must(admin.Model(table).Where("execution_id = ?", ref.ExecutionID).Count(&n).Error)
				if n != 0 {
					t.Fatal("denied delivery created native activity")
				}
			}
			return
		}
		issued, e := provisioner.ProvisionRestored(ctx, refClient, policy, input, lease.Deadline)
		must(e)
		cert, e = tls.X509KeyPair(issued.Material.Certificate, issued.Material.PrivateKey)
		must(e)
		leaf, e := x509.ParseCertificate(cert.Certificate[0])
		must(e)
		leafHash := sha256.Sum256(leaf.Raw)
		fingerprint = hex.EncodeToString(leafHash[:])
		must(admin.Take(&grant, "execution_id = ?", ref.ExecutionID).Error)
		bind.CertificateDigest = fingerprint
		pin = runtimegrant.RuntimeGrantPin{Binding: bind, Generation: grant.Generation, KeyID: grant.KeyID, IssuedMillis: grant.IssuedMillis, ExpiresMillis: grant.ExpiresMillis}
		now = time.UnixMilli(pin.IssuedMillis).UTC()
		expiry = time.UnixMilli(pin.ExpiresMillis).UTC()
		secret, e = keys.runtime.SecretsForPin(pin, bind, time.Now())
		must(e)
		if issued.Generation != pin.Generation || issued.Fingerprint != fingerprint || issued.ExpiresAt != expiry || leaf.CheckSignatureFrom(activeCA.cert) != nil || !bytes.Equal(cert.Certificate[1], activeCA.cert.Raw) || !bytes.Equal(issued.Material.Input, input) || grant.CertificateDigest != fingerprint || grant.PodID != pod || secret.InteractiveBearer != issued.Material.Bearer || secret.LocalCapability != issued.Material.LocalCapability || secret.ServerPassword != issued.Material.NativePassword {
			t.Fatal("restored issuer mTLS delivery disagrees with durable grant")
		}
		deny(provisioner, refClient, policy, input)

		issuedPin = &pin
		if _, e = b.qualifyResumeIssuance(ctx, ref, keys, pod, nil); e == nil {
			t.Fatal("issued restored grant remained pre-issuance eligible")
		}
		f.mode.Store("revoked")
		if _, e = b.qualifyResumeIssuance(ctx, ref, keys, pod, issuedPin); e == nil {
			t.Fatal("revoked source authorized restored grant delivery")
		}
		f.mode.Store("")
		postIssue, e := b.qualifyResumeIssuance(ctx, ref, keys, pod, issuedPin)
		must(e)
		if postIssue != preIssue {
			t.Fatal("issued restored source changed")
		}
		must(admin.Take(&grant, "execution_id = ?", ref.ExecutionID).Error)
		if grant.Generation != pin.Generation || grant.ModelPin() != modelPin {
			t.Fatal("wrong frozen restored model pin")
		}
		must(signer.VerifyIssuedRestoredInteractiveGrant(ctx, ref, pin, authorizeResume, authorizeModel))
		if e = signer.VerifyIssuedInteractiveGrant(ctx, ref, pin, authorizeModel); e == nil {
			t.Fatal("ordinary verified a restored issue")
		}
		if e = signer.VerifyIssuedRestoredInteractiveGrant(ctx, ref, pin, authorizeResume, badModel); e == nil {
			t.Fatal("changed model after restored issue verified")
		}
		if _, _, e = signer.IssueRestoredInteractiveCredential(ctx, ref, id, keys.runtime, expiry, authorizeResume, authorizeModel, sign); e == nil || signs != 0 {
			t.Fatal("restored grant reissued")
		}
	} else {
		pin, e = keys.runtime.NewPin(bind, now, expiry)
		must(e)
		secret, e = keys.runtime.SecretsForPin(pin, bind, now)
		must(e)
		grant = model.InteractiveRuntimeGrant{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, OwnerID: w.OwnerID, TeamID: w.TeamID, Fence: ref.Fence, HolderID: ref.HolderID, PodID: pod, Installation: ref.Binding, InputDigest: bind.InputDigest, PhasePlanDigest: planDigest, CertificateDigest: fingerprint, AccessEpoch: w.AccessRevision, Mode: bind.Mode, Generation: pin.Generation, KeyID: pin.KeyID, IssuedMillis: pin.IssuedMillis, ExpiresMillis: pin.ExpiresMillis}
		grant.BindModel(modelPin)
		must(admin.Create(&grant).Error)
	}
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(activeCA.cert)
	clientCAs.AddCert(oldStageCA.cert)
	followupID := uuid.New()
	followupText := "synthetic resumed owner follow-up"
	followupNativeID := "msg_dg_" + strings.ReplaceAll(followupID.String(), "-", "")
	permissionOnceID, permissionRejectID := uuid.New(), uuid.New()
	newOnce := interactive.ReadPermission{RuntimeID: "per_resume_once", Resources: []string{"nested/source.txt"}}
	newReject := interactive.ReadPermission{RuntimeID: "per_resume_reject", Resources: []string{"second.txt"}}
	var claimedPermission atomic.Value

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proof, e := verifier.authenticate(r)
		if e != nil {
			w.WriteHeader(401)
			return
		}
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if strings.HasPrefix(r.URL.Path, "/fixture-runtime-message/") {
			if r.Method != http.MethodPost || r.ContentLength != 0 {
				w.WriteHeader(400)
				return
			}
			err := b.withActivatedResumeRuntimeNative(r.Context(), keys, proof, bearer, func(j activatedResumeRuntimeNative, ng interactive.NativeGuard, canaries [][]byte) error {
				view, err := j.NativeSession(r.Context(), ng)
				if err != nil || view == nil || view.Anchor == "" {
					return ErrDenied
				}
				guard := j.BoundNativeGuard(ng, view.RuntimeID)
				switch r.URL.Path {
				case "/fixture-runtime-message/claim":
					row, err := j.ClaimMessage(r.Context(), guard)
					if err != nil || row == nil || row.ID != followupID || row.Sequence != expected.intent.CommandSequence+1 || row.RuntimeMessageID != followupNativeID || row.Text != followupText {
						return ErrDenied
					}
				case "/fixture-runtime-message/check":
					return j.CheckMessageClaim(r.Context(), guard, followupID)
				case "/fixture-runtime-message/ack":
					// Synthetic source observation of the exact native
					// response; no real user prompt/provider invocation.
					row, err := j.ObserveMessageAdmission(r.Context(), guard, followupID, followupNativeID, followupText)
					if err != nil || row.ID != followupID || row.State != "acknowledged" {
						return ErrDenied
					}
				case "/fixture-runtime-message/append":
					event, err := j.AppendCompleted(r.Context(), guard, "assistant-message:msg_fixture_runtime_followup", []string{"synthetic verified runtime result"}, canaries)
					if err != nil || event.Sequence != expected.intent.EventSequence+2 {
						return ErrDenied
					}
				case "/fixture-runtime-message/origin-idle":
					witness := interactive.NativeOriginIdleWitness{Revision: 2, EventSequence: expected.intent.EventSequence, CommandSequence: expected.intent.CommandSequence, Anchor: view.Anchor}
					settled, err := j.ConfirmActivatedOriginIdle(r.Context(), ng, view.RuntimeID, witness)
					if err != nil || settled.Revision != 3 || settled.Anchor != view.Anchor || settled.LastEventSequence != expected.intent.EventSequence {
						return ErrDenied
					}
					probe, err := j.ProbeFinish(r.Context(), ng, view.RuntimeID)
					if err != nil || probe == nil || probe.Challenge.NativeRevision != 3 || probe.Challenge.EventSequence != expected.intent.EventSequence || probe.Challenge.CommandSequence != expected.intent.CommandSequence {
						return ErrDenied
					}
				case "/fixture-runtime-message/permission-register-old":
					_, err := j.RegisterReadPermission(r.Context(), guard, interactive.ReadPermission{RuntimeID: "per_fixture", Resources: []string{"marker.txt"}}, canaries)
					return err
				case "/fixture-runtime-message/permission-register-canary":
					// The resource is syntactically valid but equals a
					// disposable trusted current bearer. Canaries must
					// prevent disclosure, not just validate the path.
					_, err := j.RegisterReadPermission(r.Context(), guard, interactive.ReadPermission{RuntimeID: "per_resume_secret", Resources: []string{secret.InteractiveBearer}}, canaries)
					return err
				case "/fixture-runtime-message/permission-register-once", "/fixture-runtime-message/permission-register-reject":
					request := newOnce
					if strings.HasSuffix(r.URL.Path, "reject") {
						request = newReject
					}
					if len(canaries) != 9 {
						return ErrDenied
					}
					hasToken, hasCurrent := false, false
					for _, c := range canaries {
						hasToken = hasToken || bytes.Equal(c, []byte(githubAliceToken))
						hasCurrent = hasCurrent || bytes.Equal(c, []byte(secret.InteractiveBearer))
					}
					if !hasToken || !hasCurrent {
						return ErrDenied
					}
					p, err := j.RegisterReadPermission(r.Context(), guard, request, canaries)
					if err != nil || p.State != "pending" || p.ID == uuid.Nil {
						return ErrDenied
					}
				case "/fixture-runtime-message/permission-claim-once", "/fixture-runtime-message/permission-claim-reject":
					request, id, action, seq := newOnce, permissionOnceID, "once", expected.intent.CommandSequence+2
					if strings.HasSuffix(r.URL.Path, "reject") {
						request, id, action, seq = newReject, permissionRejectID, "reject", expected.intent.CommandSequence+3
					}
					claim, err := j.ClaimCommand(r.Context(), guard, canaries)
					if err != nil || claim == nil || claim.Permission == nil || claim.Message != nil || claim.Permission.ID != id || claim.Permission.Sequence != seq || claim.Permission.Request.RuntimeID != request.RuntimeID || claim.Permission.Decision != action {
						return ErrDenied
					}
					claimedPermission.Store(*claim.Permission)
				case "/fixture-runtime-message/permission-check":
					claim, ok := claimedPermission.Load().(interactive.PermissionDelivery)
					if !ok {
						return ErrDenied
					}
					return j.CheckPermissionClaim(r.Context(), guard, claim.ID)
				case "/fixture-runtime-message/permission-ack":
					claim, ok := claimedPermission.Load().(interactive.PermissionDelivery)
					if !ok {
						return ErrDenied
					}
					observed, err := j.ObservePermissionAdmission(r.Context(), guard, claim.ID, claim.PermissionID, claim.Request, claim.Decision)
					if err != nil || observed.State != "acknowledged" || observed.ID != claim.ID {
						return ErrDenied
					}
				case "/fixture-runtime-message/advance":
					advance := interactive.NativeAdvance{Revision: view.Revision, OldAnchor: view.Anchor, NewAnchor: "msg_fixture_resume_idle", Receipts: []interactive.NativeEventReceipt{{MessageID: "msg_fixture_after_resume", Sequence: expected.intent.EventSequence + 1}, {MessageID: "msg_fixture_runtime_followup", Sequence: expected.intent.EventSequence + 2}}}
					advanced, err := j.AdvanceBoundNativeAnchor(r.Context(), ng, view.RuntimeID, advance)
					if err != nil || advanced.Anchor != advance.NewAnchor || advanced.LastEventSequence != expected.intent.EventSequence+2 {
						return ErrDenied
					}
				case "/fixture-runtime-message/ready":
					probe, err := j.ProbeFinish(r.Context(), ng, view.RuntimeID)
					if err != nil || probe == nil || probe.Challenge.EventSequence != expected.intent.EventSequence+2 {
						return ErrDenied
					}
					status, err := j.ObserveIdle(r.Context(), ng, view.RuntimeID, probe.Challenge)
					if err != nil || status.State != "ready" {
						return ErrDenied
					}
				case "/fixture-runtime-message/accept-finish":
					probe, err := j.ProbeFinish(r.Context(), ng, view.RuntimeID)
					if err != nil || probe == nil || probe.Status == nil || probe.Status.State != "requested" || probe.Status.RequestID == nil {
						return ErrDenied
					}
					status, err := j.AcceptFinish(r.Context(), ng, view.RuntimeID, probe.Challenge, probe.Status.ReadyID, *probe.Status.RequestID)
					if err != nil || status.State != "accepted" {
						return ErrDenied
					}
				default:
					return ErrDenied
				}
				return nil
			})
			if err != nil {
				w.WriteHeader(403)
				return
			}
			w.WriteHeader(204)
			return
		}
		if r.URL.Path == "/fixture-activated" {
			q, err := b.qualifyActivatedResumeRuntime(r.Context(), keys, proof, bearer)
			if err != nil {
				w.WriteHeader(403)
				return
			}
			if q.pin != pin || q.modelPin != modelPin || q.binding != expected.binding || q.predecessor.native != expected.predecessor.native {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
			return
		}
		if r.URL.Path == "/fixture-activation" || r.URL.Path == "/fixture-activation-rollback" {
			if r.Method != http.MethodPost || r.ContentLength != 0 {
				w.WriteHeader(400)
				return
			}
			if r.URL.Path == "/fixture-activation-rollback" {
				qualified, err := b.qualifyInitializedResumeRuntime(r.Context(), keys, proof, bearer)
				if err != nil {
					w.WriteHeader(403)
					return
				}
				var proofWritten bool
				err = b.trustedTx(r.Context(), func(tx *gorm.DB) error {
					got, err := b.recordInitializedResumeActivationLocked(tx, keys, proof, bearer, qualified)
					if err != nil {
						return err
					}
					proofWritten = got.ExecutionID == ref.ExecutionID && got.Ordinal == 2 && got.ActivationTag != ""
					return errors.New("synthetic activation rollback")
				})
				if !proofWritten || err == nil {
					w.WriteHeader(500)
					return
				}
				w.WriteHeader(204)
				return
			}
			got, err := b.recordInitializedResumeActivation(r.Context(), keys, proof, bearer)
			if err != nil {
				w.WriteHeader(403)
				return
			}
			if got.ExecutionID != ref.ExecutionID || got.PredecessorExecutionID != expected.intent.PredecessorExecutionID || got.CheckpointID != expected.intent.CheckpointID || got.OriginSequence != expected.intent.EventSequence || got.OriginCommandSequence != expected.intent.CommandSequence || got.GrantGeneration != pin.Generation || got.ActivationTag == "" {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
			return
		}
		if r.URL.Path == "/fixture-initialized" {
			q, err := b.qualifyInitializedResumeRuntime(r.Context(), keys, proof, bearer)
			if err != nil {
				w.WriteHeader(403)
				return
			}
			if q.pin != pin || q.modelPin != modelPin || q.binding != expected.binding || q.predecessor.native != expected.predecessor.native {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
			return
		}
		if r.URL.Path == "/fixture-history" || r.URL.Path == "/fixture-history-rollback" {
			var receipt wire.NativeResumeAckReceipt
			if r.Method != http.MethodPost || wire.DecodeCanonical(http.MaxBytesReader(w, r.Body, 1024), &receipt) != nil {
				w.WriteHeader(400)
				return
			}
			if r.URL.Path == "/fixture-history-rollback" {
				qualified, e := b.qualifyResumeRuntime(r.Context(), keys, proof, bearer)
				if e != nil {
					w.WriteHeader(403)
					return
				}
				initialized := false
				e = b.trustedTx(r.Context(), func(tx *gorm.DB) error {
					got, err := b.initializeResumeHistoryLocked(tx, keys, proof, bearer, qualified, receipt)
					if err != nil {
						return err
					}
					initialized = got.ExecutionID == ref.ExecutionID && got.OriginSequence == expected.intent.EventSequence
					return errors.New("synthetic rollback")
				})
				if !initialized || e == nil {
					w.WriteHeader(500)
					return
				}
				w.WriteHeader(204)
				return
			}
			initialized, e := b.initializeResumeHistory(r.Context(), keys, proof, bearer, receipt)
			if e != nil {
				w.WriteHeader(403)
				return
			}
			if initialized.ExecutionID != ref.ExecutionID || initialized.PredecessorExecutionID != expected.intent.PredecessorExecutionID || initialized.CheckpointID != expected.intent.CheckpointID || initialized.Ordinal != expected.intent.SegmentOrdinal+1 || initialized.OriginSequence != expected.intent.EventSequence || initialized.OriginCommandSequence != expected.intent.CommandSequence {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
			return
		}

		if r.URL.Path == "/fixture-reserve" {
			candidate, reservation, e := b.reserveResumeNativeDelivery(r.Context(), keys, proof, bearer)
			if e != nil {
				w.WriteHeader(403)
				return
			}
			defer candidate.clear()
			if reservation.ExecutionID != ref.ExecutionID || reservation.PredecessorExecutionID != expected.binding.PredecessorExecutionID || reservation.CheckpointID != expected.binding.CheckpointID || reservation.GrantGeneration != pin.Generation || reservation.InputDigest != bind.InputDigest || reservation.StageDigest != expected.binding.StageDigest || reservation.WireSHA256 != candidate.sha256 || reservation.WireBytes != int64(len(candidate.raw)) || reservation.DeliveryTag == "" {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
			return
		}
		if r.URL.Path == "/fixture-candidate" {
			// The test route never sends plaintext. It proves the actual
			// credential-gated local opening and explicit clearing only.
			candidate, e := b.openResumeNativeCandidate(r.Context(), keys, proof, bearer)
			if e != nil {
				w.WriteHeader(403)
				return
			}
			defer candidate.clear()
			sum := sha256.Sum256(candidate.raw)
			if candidate.qualification.pin != pin || candidate.qualification.binding != expected.binding || candidate.qualification.predecessor.native != expected.predecessor.native || candidate.sha256 != hex.EncodeToString(sum[:]) || len(candidate.raw) == 0 || bytes.Contains(candidate.raw, []byte(secret.InteractiveBearer)) || bytes.Contains(candidate.raw, []byte(githubAliceToken)) {
				w.WriteHeader(500)
				return
			}
			localBody, e := interactive.PrepareNativeImportBody(candidate.raw, candidate.runtimeID, candidate.anchor, modelPin.Alias, "/workspace/source")
			if e != nil {
				w.WriteHeader(500)
				return
			}
			clear(localBody)
			alias := candidate.raw
			candidate.clear()
			if candidate.raw != nil || bytes.Count(alias, []byte{0}) != len(alias) {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
			return
		}

		qualified, e := b.qualifyResumeRuntime(r.Context(), keys, proof, bearer)
		if e != nil {
			w.WriteHeader(403)
			return
		}
		if qualified.pin != pin || qualified.modelPin != modelPin || qualified.binding != expected.binding || qualified.predecessor.native != expected.predecessor.native {
			w.WriteHeader(500)
			return
		}
		// The ordinary source/journal/inference path still fails closed.
		if ordinary, e := b.authorizeInteractiveSource(r.Context(), keys.runtime, proof, bearer); e == nil {
			ordinary.clear()
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(204)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
	srv.StartTLS()
	defer srv.Close()
	call := func(client *http.Client, token string, want int) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		must(e)
		req.Header.Set("Authorization", "Bearer "+token)
		response, e := client.Do(req)
		must(e)
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("restored runtime qualification %d want %d", response.StatusCode, want)
		}
	}
	client := inferenceClient(t, srv, cert)
	candidateCall := func(path, token string, want int) {

		t.Helper()
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
		must(e)
		req.Header.Set("Authorization", "Bearer "+token)
		response, e := client.Do(req)
		must(e)
		data, e := io.ReadAll(response.Body)
		response.Body.Close()
		must(e)
		if response.StatusCode != want || len(data) != 0 {
			t.Fatalf("private candidate status %d want %d", response.StatusCode, want)
		}
	}

	openCall := func(token string, want int) { candidateCall("/fixture-candidate", token, want) }
	reserveCall := func(token string, want int) { candidateCall("/fixture-reserve", token, want) }
	call(client, secret.InteractiveBearer, 403)
	// The actual restricted worker records projection evidence only after
	// the synthetic migration owner inserted the fixture credential.
	must(worker.RequestPhaseSecret(ctx, ref, id))
	must(worker.ObservePhaseSecret(ctx, ref, id, kube.WorkspacePhaseSecretReceipt{Name: name + "-agent", UID: types.UID(uuid.NewString()), CertificateDigest: fingerprint, DataDigest: strings.Repeat("a", 64)}))
	if typedRestore {
		if _, e = b.qualifyResumeIssuance(ctx, ref, keys, pod, &pin); e == nil {
			t.Fatal("already projected restored grant eligible for first issuer delivery")
		}
	}

	call(client, secret.LocalCapability, 403)
	openCall(secret.LocalCapability, 403)
	wrongLeaf, _ := leafFor(pod)
	call(inferenceClient(t, srv, wrongLeaf), secret.InteractiveBearer, 403)
	call(inferenceClient(t, srv, oldStageLeaf), secret.InteractiveBearer, 401)
	call(client, secret.InteractiveBearer, 204)
	f.mode.Store("revoked")
	call(client, secret.InteractiveBearer, 403)
	openCall(secret.InteractiveBearer, 403)
	f.mode.Store("")
	must(admin.Model(&model.Connection{}).Where("id = ?", modelPin.ConnectionID).Update("revision", modelPin.ConnectionRevision+1).Error)
	call(client, secret.InteractiveBearer, 403)
	must(admin.Model(&model.Connection{}).Where("id = ?", modelPin.ConnectionID).Update("revision", modelPin.ConnectionRevision).Error)
	must(admin.Model(&model.ExecutionWorkspace{}).Where("execution_id = ?", ref.ExecutionID).Update("agent_input_digest", strings.Repeat("0", 64)).Error)
	call(client, secret.InteractiveBearer, 403)
	must(admin.Model(&model.ExecutionWorkspace{}).Where("execution_id = ?", ref.ExecutionID).Update("agent_input_digest", w.AgentInputDigest).Error)
	call(client, secret.InteractiveBearer, 204)
	// An unexpected native creation even without content is enough to
	// disqualify the pre-import state. Only the migration fixture can
	// inject this inconsistent row.
	unexpectedNative := model.InteractiveNativeSession{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, OwnerID: w.OwnerID, TeamID: w.TeamID, Fence: ref.Fence, GrantGeneration: pin.Generation, CreationID: uuid.New(), State: "creating", CreatedMillis: now.UnixMilli(), RetainUntilMillis: now.Add(time.Hour).UnixMilli()}
	must(admin.Create(&unexpectedNative).Error)
	call(client, secret.InteractiveBearer, 403)
	openCall(secret.InteractiveBearer, 403)
	must(admin.Delete(&unexpectedNative).Error)
	call(client, secret.InteractiveBearer, 204)
	openCall(secret.InteractiveBearer, 204)
	restoredHandler, e := b.newRestoredInteractiveRuntimeHandler(verifier, keys)
	must(e)
	if typedRestore {
		restoredHandler, e = b.newResumeCapableInteractiveRuntimeHandler(verifier, keys)
		must(e)
	}
	var interrupted atomic.Bool
	transferServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if interruptTransfer && r.URL.Path == wire.NativeResumeTransferPath && r.Method == http.MethodPost {
			restoredHandler.ServeHTTP(&resumeTransferInterruptWriter{ResponseWriter: w, interrupt: func() { interrupted.Store(true); f.mode.Store("revoked") }}, r)
			return
		}
		restoredHandler.ServeHTTP(w, r)
	}))
	transferServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
	transferServer.StartTLS()
	defer transferServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(transferServer.Certificate())
	connect := func(leaf tls.Certificate, token string) *wire.Client {
		t.Helper()
		c, e := wire.NewClient(transferServer.URL, roots, leaf, token)
		must(e)
		t.Cleanup(c.Close)
		return c
	}
	denyTransfer := func(c *wire.Client) {
		t.Helper()
		res, e := c.DownloadNativeResume(ctx, expected.binding, bind.InputDigest)
		if e == nil || len(res.Export) != 0 {
			res.Clear()
			t.Fatal("denied transfer returned native bytes")
		}
	}
	// A valid leaf/bearer alone is insufficient on malformed requests.
	rawClient := inferenceClient(t, transferServer, cert)
	if typedRestore {
		// A contradictory durable lineage must be rejected before
		// selecting either protocol, including the discovery endpoint.
		must(admin.Model(&model.InteractiveResumeIntent{}).Where("successor_execution_id = ?", ref.ExecutionID).Update("owner_id", uuid.New()).Error)
		badRes, badErr := proxyRequest(t, rawClient, transferServer.URL, secret.InteractiveBearer, "GET", "/v1/models", "")
		readProxy(t, badRes, badErr, 403)
		must(admin.Model(&model.InteractiveResumeIntent{}).Where("successor_execution_id = ?", ref.ExecutionID).Update("owner_id", w.OwnerID).Error)
		beforeChat, beforeKey, beforeModels := x.chatCalls.Load(), x.keyInfoCalls.Load(), x.modelListCalls.Load()
		res, e := proxyRequest(t, rawClient, transferServer.URL, secret.InteractiveBearer, "GET", "/v1/models", "")
		raw := readProxy(t, res, e, 200)
		if !strings.Contains(raw, `"small"`) || strings.Contains(raw, "gateway-small") || strings.Contains(raw, "forbidden") {
			t.Fatal("restored discovery exposed an unapproved model")
		}
		res, e = proxyRequest(t, rawClient, transferServer.URL, secret.InteractiveBearer, "POST", "/v1/chat/completions", chatBody)
		readProxy(t, res, e, 403)
		res, e = proxyRequest(t, rawClient, transferServer.URL, secret.LocalCapability, "GET", "/v1/models", "")
		readProxy(t, res, e, 403)
		if x.chatCalls.Load() != beforeChat || x.keyInfoCalls.Load() != beforeKey || x.modelListCalls.Load() != beforeModels {
			t.Fatal("restored discovery or pre-import denial contacted the model gateway")
		}
		var attempts int64
		must(admin.Model(&model.InferenceAttempt{}).Where("execution_id = ?", ref.ExecutionID).Count(&attempts).Error)
		if attempts != 0 {
			t.Fatal("pre-import inference attempt created")
		}
	}

	for _, bad := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", wire.NativeResumeTransferPath, "", 404},
		{"POST", wire.NativeResumeTransferPath + "?scope=old", "{}", 400},
		{"POST", wire.NativeResumeTransferPath, `{"executionId":"foreign"}`, 400},
		{"POST", wire.NativeResumeTransferPath, "{ }", 400},
	} {
		req, e := http.NewRequestWithContext(ctx, bad.method, transferServer.URL+bad.path, strings.NewReader(bad.body))
		must(e)
		req.Header.Set("Authorization", "Bearer "+secret.InteractiveBearer)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", wire.NativeResumeMediaType)
		res, e := rawClient.Do(req)
		must(e)
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode != bad.status {
			t.Fatalf("invalid transfer request status %d want %d", res.StatusCode, bad.status)
		}
	}
	denyTransfer(connect(cert, secret.LocalCapability))
	denyTransfer(connect(oldStageLeaf, secret.InteractiveBearer))
	f.mode.Store("revoked")
	denyTransfer(connect(cert, secret.InteractiveBearer))
	f.mode.Store("")
	var count int64
	must(admin.Model(&model.InteractiveResumeDelivery{}).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("denied transfer spent reservation")
	}
	transferClient := connect(cert, secret.InteractiveBearer)
	received, e := transferClient.DownloadNativeResume(ctx, expected.binding, bind.InputDigest)
	defer received.Clear()
	if interruptTransfer {
		if e == nil || len(received.Export) != 0 || !interrupted.Load() {
			t.Fatal("revoked transfer returned a complete frame or did not reach actual body")
		}
		f.mode.Store("")
	} else {
		must(e)
		if len(received.Export) == 0 || received.Header.Binding != expected.binding || received.Header.InputDigest != bind.InputDigest || bytes.Contains(received.Export, []byte(secret.InteractiveBearer)) || bytes.Contains(received.Export, []byte(githubAliceToken)) {
			t.Fatal("native transfer had wrong provenance or credential canary")
		}
		localBody, e := interactive.PrepareNativeImportBody(received.Export, received.Header.RuntimeID, received.Header.Anchor, modelPin.Alias, "/workspace/source")
		must(e)
		clear(localBody)
	}
	var delivery model.InteractiveResumeDelivery
	must(admin.Take(&delivery, "execution_id = ?", ref.ExecutionID).Error)
	if delivery.DeliveryID == uuid.Nil || delivery.WireBytes <= 0 || delivery.ExpiresMillis-delivery.ReservedMillis > 30000 {
		t.Fatal("wrong durable delivery reservation")
	}
	checkDelivery := func() error {
		return b.trustedTx(ctx, func(tx *gorm.DB) error {
			return keys.native.CheckNativeResumeDeliveryInTransaction(tx, delivery, pin, modelPin)
		})
	}
	must(checkDelivery())
	must(admin.Model(&model.InteractiveResumeDelivery{}).Where("execution_id = ?", ref.ExecutionID).Update("delivery_tag", strings.Repeat("0", 64)).Error)
	if checkDelivery() == nil {
		t.Fatal("changed delivery tag qualified")
	}
	must(admin.Model(&model.InteractiveResumeDelivery{}).Where("execution_id = ?", ref.ExecutionID).Update("delivery_tag", delivery.DeliveryTag).Error)
	must(checkDelivery())
	var ackReceipt wire.NativeResumeAckReceipt
	if interruptTransfer {
		must(admin.Model(&model.InteractiveResumeDeliverySent{}).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
		if count != 0 {
			t.Fatal("interrupted transfer recorded positive sender proof")
		}
		must(admin.Model(&model.InteractiveResumeImportProof{}).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
		if count != 0 {
			t.Fatal("interrupted transfer created import proof")
		}

	} else {
		var sent model.InteractiveResumeDeliverySent
		must(admin.Take(&sent, "execution_id = ?", ref.ExecutionID).Error)
		prefix, digest, _, e := wire.EncodeNativeResumePrefix(received.Header)
		must(e)
		clear(prefix)
		if sent.HeaderSHA256 != digest || sent.SentTag != received.Footer.SentTag || sent.ConfirmByMillis != received.Footer.ConfirmByMillis || sent.DeliveryTag != delivery.DeliveryTag || received.Header.DeliveryID != delivery.DeliveryID || received.Header.DeliveryTag != delivery.DeliveryTag || received.Header.ExportSHA256 != delivery.WireSHA256 || received.Header.ExportBytes != delivery.WireBytes {
			t.Fatal("positive sent receipt did not bind exact authenticated wire")
		}
		checkSent := func() error {
			return b.trustedTx(ctx, func(tx *gorm.DB) error {
				return keys.native.CheckNativeResumeDeliverySentInTransaction(tx, delivery, sent, pin, modelPin)
			})
		}
		must(checkSent())
		if e = b.trustedTx(ctx, func(tx *gorm.DB) error {
			_, err := keys.native.MarkNativeResumeDeliverySentInTransaction(tx, delivery, pin, modelPin, digest)
			return err
		}); e == nil {
			t.Fatal("sender proof recreated")
		}
		must(admin.Model(&model.InteractiveResumeDeliverySent{}).Where("execution_id = ?", ref.ExecutionID).Update("sent_tag", strings.Repeat("0", 64)).Error)
		if checkSent() == nil {
			t.Fatal("changed sender tag qualified")
		}
		must(admin.Model(&model.InteractiveResumeDeliverySent{}).Where("execution_id = ?", ref.ExecutionID).Update("sent_tag", sent.SentTag).Error)
		must(checkSent())
		// The broker fixture uses a synthetic previous native checkpoint.
		// Generate the pinned allowed monotonic timestamp change; the
		// real OpenCode launcher/import/ACK witness is exercised by the
		// separate actual pinned runner fixture. No native model called.
		var doc map[string]any
		dec := json.NewDecoder(bytes.NewReader(received.Export))
		dec.UseNumber()
		must(dec.Decode(&doc))
		times := doc["info"].(map[string]any)["time"].(map[string]any)
		oldUpdate, e := times["updated"].(json.Number).Int64()
		must(e)
		times["updated"] = json.Number(strconv.FormatInt(oldUpdate+1, 10))
		reExport, e := json.Marshal(doc)
		must(e)
		defer clear(reExport)
		ack := wire.NativeResumeAck{Header: received.Header, Footer: received.Footer, ReExport: reExport}
		directAck := func(client *http.Client, token string, a wire.NativeResumeAck, want int) {
			t.Helper()
			body, e := json.Marshal(a)
			must(e)
			defer clear(body)
			req, e := http.NewRequestWithContext(ctx, http.MethodPost, transferServer.URL+wire.NativeResumeAckPath, bytes.NewReader(body))
			must(e)
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			response, e := client.Do(req)
			must(e)
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			if response.StatusCode != want {
				t.Fatalf("native import ACK status %d want %d", response.StatusCode, want)
			}
		}
		directAck(inferenceClient(t, transferServer, oldStageLeaf), secret.InteractiveBearer, ack, 401)
		directAck(rawClient, secret.LocalCapability, ack, 403)
		forged := ack
		forged.Footer.SentTag = strings.Repeat("0", 64)
		directAck(rawClient, secret.InteractiveBearer, forged, 403)
		forged = ack
		forged.Header.RuntimeID = "ses_foreign"
		directAck(rawClient, secret.InteractiveBearer, forged, 403)
		doc["info"].(map[string]any)["title"] = "Altered synthetic title"
		forged = ack
		forged.ReExport, e = json.Marshal(doc)
		must(e)
		directAck(rawClient, secret.InteractiveBearer, forged, 403)
		clear(forged.ReExport)
		f.mode.Store("revoked")
		directAck(rawClient, secret.InteractiveBearer, ack, 403)
		f.mode.Store("")
		must(admin.Model(&model.InteractiveResumeImportProof{}).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
		if count != 0 {
			t.Fatal("denied ACK created import proof")
		}
		imported, e := transferClient.AcknowledgeNativeResume(ctx, ack)
		must(e)
		ackReceipt = imported
		var row model.InteractiveResumeImportProof
		must(admin.Take(&row, "execution_id = ?", ref.ExecutionID).Error)
		exportSum := sha256.Sum256(reExport)
		if row.ImportTag != imported.ImportTag || row.DeliveryID != delivery.DeliveryID || row.SentTag != sent.SentTag || row.HeaderSHA256 != digest || row.ReExportSHA256 != hex.EncodeToString(exportSum[:]) || row.ReExportBytes != int64(len(reExport)) || row.GrantGeneration != pin.Generation {
			t.Fatal("import proof did not bind exact independently re-exported prior history")
		}
		checkImport := func() error {
			return b.trustedTx(ctx, func(tx *gorm.DB) error {
				return keys.native.CheckNativeResumeImportProofInTransaction(tx, delivery, sent, row, pin, modelPin)
			})
		}
		must(checkImport())
		must(admin.Model(&model.InteractiveResumeImportProof{}).Where("execution_id = ?", ref.ExecutionID).Update("import_tag", strings.Repeat("0", 64)).Error)
		if checkImport() == nil {
			t.Fatal("tampered import proof accepted")
		}
		must(admin.Model(&model.InteractiveResumeImportProof{}).Where("execution_id = ?", ref.ExecutionID).Update("import_tag", row.ImportTag).Error)
		must(checkImport())
		if _, e = transferClient.AcknowledgeNativeResume(ctx, ack); e == nil {
			t.Fatal("client retried import ACK")
		}
		directAck(rawClient, secret.InteractiveBearer, ack, 403)
	}
	// A repeat is denied locally and independently by the durable server,
	// including after a revoked or incomplete body transfer.
	denyTransfer(transferClient)
	denyTransfer(connect(cert, secret.InteractiveBearer))
	reserveCall(secret.InteractiveBearer, 403)
	openCall(secret.InteractiveBearer, 403)
	if admin.Dialector.Name() == "postgres" {
		if e = b.db.Exec("UPDATE interactive_resume_deliveries SET delivery_tag='' WHERE FALSE").Error; e == nil {
			t.Fatal("control can alter delivery receipt")
		}
		if e = b.db.Exec("DELETE FROM interactive_resume_deliveries WHERE FALSE").Error; e == nil {
			t.Fatal("control can erase spent delivery")
		}
		if e = b.db.Exec("UPDATE interactive_resume_delivery_sents SET sent_tag='' WHERE FALSE").Error; e == nil {
			t.Fatal("control can alter positive sender proof")
		}
		if e = b.db.Exec("DELETE FROM interactive_resume_delivery_sents WHERE FALSE").Error; e == nil {
			t.Fatal("control can erase positive sender proof")
		}
		if e = b.db.Exec("UPDATE interactive_resume_import_proofs SET import_tag='' WHERE FALSE").Error; e == nil {
			t.Fatal("control can alter import proof")
		}
		if e = b.db.Exec("DELETE FROM interactive_resume_import_proofs WHERE FALSE").Error; e == nil {
			t.Fatal("control can erase import proof")
		}

	}

	if _, e = b.qualifyCompletedResumeStage(ctx, ref, keys); e == nil {
		t.Fatal("starting stage authorization accepted live runtime")
	}
	// Actual ordinary inference endpoint remains closed even for model
	// discovery until a separate pre-import readiness path is installed.
	handler, e := b.newInteractiveInferenceHandler(verifier, keys.runtime)
	must(e)
	infer := httptest.NewUnstartedServer(handler)
	infer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
	infer.StartTLS()
	defer infer.Close()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, infer.URL+"/v1/models", nil)
	must(e)
	req.Header.Set("Authorization", "Bearer "+secret.InteractiveBearer)
	response, e := inferenceClient(t, infer, cert).Do(req)
	must(e)
	response.Body.Close()
	if response.StatusCode != 403 {
		t.Fatalf("ordinary inference admitted resume %d", response.StatusCode)
	}
	for _, table := range []any{&model.InteractiveCursor{}, &model.InteractiveNativeSession{}, &model.InteractiveCommand{}, &model.InteractiveEvent{}, &model.InteractivePermission{}, &model.InferenceAttempt{}} {
		var n int64
		must(admin.Model(table).Where("execution_id = ?", ref.ExecutionID).Count(&n).Error)
		if n != 0 {
			t.Fatal("qualification created new activity")
		}
	}
	if typedRestore {
		if interruptTransfer || !ackReceipt.Valid() {
			t.Fatal("typed restore fixture requires complete acknowledged transfer")
		}
		testRestoredTypedProtocol(t, b, admin, keys, transferClient, transferServer, cert, wrongLeaf, secret, ackReceipt, expected, pin, controllerCA, oldStageCA, activeCA, f, x)
		return
	}
	initializeCall := func(path, token string, receipt wire.NativeResumeAckReceipt, want int) {
		t.Helper()
		data, e := json.Marshal(receipt)
		must(e)
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+path, bytes.NewReader(data))
		must(e)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response, e := client.Do(req)
		must(e)
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("private history initialization %d want %d", response.StatusCode, want)
		}
	}
	initializedCall := func(c *http.Client, token string, want int) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/fixture-initialized", nil)
		must(e)
		req.Header.Set("Authorization", "Bearer "+token)
		response, e := c.Do(req)
		must(e)
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("initialized resume qualification %d want %d", response.StatusCode, want)
		}
	}
	activationCall := func(c *http.Client, path, token string, want int) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+path, nil)
		must(e)
		req.Header.Set("Authorization", "Bearer "+token)
		response, e := c.Do(req)
		must(e)
		body, e := io.ReadAll(response.Body)
		response.Body.Close()
		must(e)
		if response.StatusCode != want || len(body) != 0 {
			t.Fatalf("private resume activation %d want %d", response.StatusCode, want)
		}
	}
	activatedCall := func(c *http.Client, token string, want int) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/fixture-activated", nil)
		must(e)
		req.Header.Set("Authorization", "Bearer "+token)
		response, e := c.Do(req)
		must(e)
		body, e := io.ReadAll(response.Body)
		response.Body.Close()
		must(e)
		if response.StatusCode != want || len(body) != 0 {
			t.Fatalf("private activated runtime %d want %d", response.StatusCode, want)
		}
	}
	activatedCall(client, secret.InteractiveBearer, 403)
	activationCall(client, "/fixture-activation", secret.InteractiveBearer, 403)
	initializedCall(client, secret.InteractiveBearer, 403)
	if interruptTransfer {
		var n int64
		must(admin.Model(&model.InteractiveResumeActivationProof{}).Where("execution_id = ?", ref.ExecutionID).Count(&n).Error)
		if n != 0 {
			t.Fatal("interrupted transfer has activation proof")
		}
		initializeCall("/fixture-history", secret.InteractiveBearer, wire.NativeResumeAckReceipt{DeliveryID: delivery.DeliveryID, ImportTag: strings.Repeat("a", 64), ImportedMillis: now.UnixMilli()}, 403)
		return
	}
	var oldCursor model.InteractiveCursor
	must(admin.Take(&oldCursor, "execution_id = ?", expected.intent.PredecessorExecutionID).Error)
	forgedReceipt := ackReceipt
	forgedReceipt.ImportTag = strings.Repeat("0", 64)
	initializeCall("/fixture-history", secret.InteractiveBearer, forgedReceipt, 403)
	initializeCall("/fixture-history", secret.LocalCapability, ackReceipt, 403)
	f.mode.Store("revoked")
	initializeCall("/fixture-history", secret.InteractiveBearer, ackReceipt, 403)
	f.mode.Store("")
	initializeCall("/fixture-history-rollback", secret.InteractiveBearer, ackReceipt, 204)
	for _, table := range []any{&model.InteractiveCursor{}, &model.InteractiveNativeSession{}} {
		var n int64
		must(admin.Model(table).Where("execution_id = ?", ref.ExecutionID).Count(&n).Error)
		if n != 0 {
			t.Fatal("rollback left partial initialization")
		}
	}
	initializeCall("/fixture-history", secret.InteractiveBearer, ackReceipt, 204)
	activationCall(client, "/fixture-activation", secret.LocalCapability, 403)
	activationCall(inferenceClient(t, srv, wrongLeaf), "/fixture-activation", secret.InteractiveBearer, 403)
	f.mode.Store("revoked")
	activationCall(client, "/fixture-activation", secret.InteractiveBearer, 403)
	f.mode.Store("")
	activationCall(client, "/fixture-activation-rollback", secret.InteractiveBearer, 204)
	var activatedCount int64
	must(admin.Model(&model.InteractiveResumeActivationProof{}).Where("execution_id = ?", ref.ExecutionID).Count(&activatedCount).Error)
	if activatedCount != 0 {
		t.Fatal("rollback retained activation proof")
	}
	activationCall(client, "/fixture-activation", secret.InteractiveBearer, 204)
	activatedCall(client, secret.InteractiveBearer, 204)
	activatedCall(client, secret.LocalCapability, 403)
	activatedCall(inferenceClient(t, srv, wrongLeaf), secret.InteractiveBearer, 403)
	f.mode.Store("revoked")
	activatedCall(client, secret.InteractiveBearer, 403)
	f.mode.Store("")
	activationCall(client, "/fixture-activation", secret.InteractiveBearer, 403)
	var activation model.InteractiveResumeActivationProof
	must(admin.Take(&activation, "execution_id = ?", ref.ExecutionID).Error)
	checkActivation := func() error {
		return b.trustedTx(ctx, func(tx *gorm.DB) error {
			got, e := keys.native.CheckNativeResumeActivationProofInTransaction(tx, pin, modelPin)
			if e != nil || got != activation {
				return ErrDenied
			}
			return nil
		})
	}
	must(checkActivation())
	if activation.ImportTag != ackReceipt.ImportTag || activation.ActivatedMillis < ackReceipt.ImportedMillis || activation.KeyID == "" || activation.InitialNativeTag == "" {
		t.Fatal("activation did not bind verified import and initial native state")
	}
	must(admin.Model(&model.InteractiveResumeActivationProof{}).Where("execution_id = ?", ref.ExecutionID).Update("activation_tag", strings.Repeat("0", 64)).Error)
	if checkActivation() == nil {
		t.Fatal("forged activation accepted")
	}
	must(admin.Model(&model.InteractiveResumeActivationProof{}).Where("execution_id = ?", ref.ExecutionID).Update("activation_tag", activation.ActivationTag).Error)
	must(checkActivation())
	if e = b.db.Exec("UPDATE interactive_resume_activation_proofs SET activation_tag='' WHERE FALSE").Error; e == nil {
		t.Fatal("control can update immutable activation")
	}
	if e = b.db.Exec("DELETE FROM interactive_resume_activation_proofs WHERE FALSE").Error; e == nil {
		t.Fatal("control can delete immutable activation")
	}
	initializedCall(client, secret.InteractiveBearer, 204)
	initializedCall(client, secret.LocalCapability, 403)
	f.mode.Store("revoked")
	initializedCall(client, secret.InteractiveBearer, 403)
	f.mode.Store("")
	initializeCall("/fixture-history", secret.InteractiveBearer, ackReceipt, 403)
	var newCursor, preserved model.InteractiveCursor
	must(admin.Take(&newCursor, "execution_id = ?", ref.ExecutionID).Error)
	must(admin.Take(&preserved, "execution_id = ?", expected.intent.PredecessorExecutionID).Error)
	if newCursor.Ordinal != 2 || newCursor.OriginSequence != oldCursor.LastSequence || newCursor.ReplayFloor != oldCursor.LastSequence || newCursor.LastSequence != oldCursor.LastSequence || newCursor.OriginCommandSequence != oldCursor.LastCommandSequence || newCursor.LastCommandSequence != oldCursor.LastCommandSequence || preserved.LastSequence != oldCursor.LastSequence || preserved.LastCommandSequence != oldCursor.LastCommandSequence || preserved.ReplayFloor != oldCursor.ReplayFloor {
		t.Fatal("initialization altered prior history or reset watermark")
	}
	var sent model.InteractiveResumeDeliverySent
	var imported model.InteractiveResumeImportProof
	must(admin.Take(&sent, "execution_id = ?", ref.ExecutionID).Error)
	must(admin.Take(&imported, "execution_id = ?", ref.ExecutionID).Error)
	inspect := func() error {
		return b.trustedTx(ctx, func(tx *gorm.DB) error {
			init, e := keys.native.InspectNativeResumeInitializationInTransaction(tx, delivery, sent, imported, pin, modelPin)
			if e != nil {
				return e
			}
			if init.ExecutionID != ref.ExecutionID || init.Ordinal != 2 || init.ImportTag != ackReceipt.ImportTag {
				return ErrDenied
			}
			return nil
		})
	}
	must(inspect())
	must(admin.Model(&model.InteractiveCursor{}).Where("execution_id = ?", ref.ExecutionID).Update("checkpoint_id", uuid.New()).Error)
	if inspect() == nil {
		t.Fatal("tampered immutable segment lineage accepted")
	}
	initializedCall(client, secret.InteractiveBearer, 403)
	must(admin.Model(&model.InteractiveCursor{}).Where("execution_id = ?", ref.ExecutionID).Update("checkpoint_id", expected.intent.CheckpointID).Error)
	must(inspect())
	must(admin.Model(&model.InteractiveResumeImportProof{}).Where("execution_id = ?", ref.ExecutionID).Update("import_tag", strings.Repeat("0", 64)).Error)
	initializedCall(client, secret.InteractiveBearer, 403)
	must(admin.Model(&model.InteractiveResumeImportProof{}).Where("execution_id = ?", ref.ExecutionID).Update("import_tag", imported.ImportTag).Error)
	var oldNative model.InteractiveNativeCheckpoint
	must(admin.Take(&oldNative, "execution_id = ?", expected.intent.PredecessorExecutionID).Error)
	changed := append([]byte(nil), oldNative.Ciphertext...)
	changed[0] ^= 1
	must(admin.Model(&model.InteractiveNativeCheckpoint{}).Where("execution_id = ?", expected.intent.PredecessorExecutionID).Update("ciphertext", changed).Error)
	initializedCall(client, secret.InteractiveBearer, 403)
	must(admin.Model(&model.InteractiveNativeCheckpoint{}).Where("execution_id = ?", expected.intent.PredecessorExecutionID).Update("ciphertext", oldNative.Ciphertext).Error)
	initializedCall(client, secret.InteractiveBearer, 204)
	call(client, secret.InteractiveBearer, 403)
	// The existing ordinary journal still deliberately rejects mixed
	// history and must not replay the initial prompt on the new execution.
	journal, e := interactive.NewJournal(b.db, keys.native)
	must(e)
	scope := interactive.Scope(pin.Binding.Scope)
	if _, e = journal.AdmitInitialMessage(ctx, func(*gorm.DB) (interactive.Scope, string, error) { return scope, "must not replay initial prompt", nil }); e == nil {
		t.Fatal("ordinary initial prompt replay admitted")
	}
	for _, sc := range []interactive.Scope{scope, expected.predecessor.native.Scope.Scope} {
		page, e := journal.Replay(ctx, sc, 0, func(*gorm.DB, model.Scope, uuid.UUID) error { return nil })
		if e == nil || len(page.Items) != 0 {
			t.Fatal("ordinary mixed replay exposed history")
		}
	}
	if v, e := journal.NativeSession(ctx, func(*gorm.DB) (interactive.NativeScope, error) {
		return interactive.NativeScope{Scope: scope, Generation: pin.Generation}, nil
	}); e == nil || v != nil {
		t.Fatal("ordinary native binding exposed initialized history")
	}
	for _, table := range []any{&model.InteractiveCommand{}, &model.InteractiveEvent{}, &model.InteractivePermission{}, &model.InferenceAttempt{}} {
		var n int64
		must(admin.Model(table).Where("execution_id = ?", ref.ExecutionID).Count(&n).Error)
		if n != 0 {
			t.Fatal("initialization admitted activity")
		}
	}
	// Positively observed synthetic idle at the original imported
	// origin, before any successor command, permission, event or model
	// action. No new anchor or event is fabricated. A lost response
	// may return exactly the same revision, never increment again.
	originCall := func(want int) {
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/fixture-runtime-message/origin-idle", nil)
		must(e)
		req.Header.Set("Authorization", "Bearer "+secret.InteractiveBearer)
		res, e := client.Do(req)
		must(e)
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("activated origin idle %d want %d", res.StatusCode, want)
		}
	}
	originCall(204)
	originCall(204)
	// The initial proof guard must no longer accept this promoted
	// state; the durable activated mode remains valid.
	initializedCall(client, secret.InteractiveBearer, 403)
	// A synthetic, independently sealed successor event witnesses the
	// new interval without invoking any installed activity API or a
	// real model. Old native checkpoint qualification must use only
	// its explicitly authenticated root rows, never this event.
	eventNow := time.Now().UTC()
	event, e := keys.native.SealCompletedText(scope, newCursor.LastSequence+1, "assistant-message:msg_fixture_after_resume", eventNow, eventNow.Add(time.Hour), []string{"synthetic successor event"}, [][]byte{[]byte(secret.InteractiveBearer)})
	must(e)
	newEvent := model.InteractiveEvent{SessionID: event.Scope.SessionID, Sequence: event.Sequence, ExecutionID: event.Scope.ExecutionID, OwnerID: event.Scope.OwnerID, TeamID: event.Scope.TeamID, Fence: event.Scope.Fence, KeyID: event.Source.KeyID, SourceTag: event.Source.Value, ContentTag: event.ContentTag, CreatedMillis: event.CreatedMillis, ExpiresMillis: event.ExpiresMillis, CipherBytes: int64(len(event.Ciphertext)), Ciphertext: event.Ciphertext}
	must(admin.Create(&newEvent).Error)
	must(admin.Model(&model.InteractiveCursor{}).Where("execution_id = ?", ref.ExecutionID).Update("last_sequence", newEvent.Sequence).Error)
	activatedCall(client, secret.InteractiveBearer, 204)
	initializedCall(client, secret.InteractiveBearer, 403)
	must(admin.Model(&model.InteractiveEvent{}).Where("session_id = ? AND sequence = ?", newEvent.SessionID, newEvent.Sequence).Update("fence", newEvent.Fence+1).Error)
	activatedCall(client, secret.InteractiveBearer, 403)
	must(admin.Model(&model.InteractiveEvent{}).Where("session_id = ? AND sequence = ?", newEvent.SessionID, newEvent.Sequence).Update("fence", newEvent.Fence).Error)
	activatedCall(client, secret.InteractiveBearer, 204)
	// The separate actual management mTLS listener signs every
	// operation with the disposable current browser login and exact
	// owner/team/session/successor scope. No workload bearer is used
	// to submit the follow-up or replay owner output.
	var role string
	must(b.db.Raw("SELECT current_user").Scan(&role).Error)
	if !strings.HasPrefix(role, "workspace_control_fixture_") {
		t.Fatal("management proof test must use disposable role")
	}
	must(admin.Exec("GRANT SELECT ON management_login_sessions TO " + role).Error)
	mgmtCA, phaseCA := makeWorkloadCA(t), makeWorkloadCA(t)
	mgmtVerifier, e := mw.NewVerifier(ref.Binding, mgmtCA.cert, controllerCA.cert, oldStageCA.cert, phaseCA.cert, activeCA.cert)
	must(e)
	mgmtHandler, e := b.newActivatedResumeOwnerHandler(role, mgmtVerifier, keys)
	must(e)
	if typedRestore {
		mgmtHandler, e = b.newResumeCapableManagementOwnerHandler(role, mgmtVerifier, keys, t.TempDir())
		must(e)
	}
	mgmtServer := httptest.NewUnstartedServer(mgmtHandler)
	mgmtServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: mgmtCA.pool}
	mgmtServer.StartTLS()
	defer mgmtServer.Close()
	mgmtRoots := x509.NewCertPool()
	mgmtRoots.AddCert(mgmtServer.Certificate())
	mgmtCred := managementTestIdentity(t, mgmtCA, ref.Binding)
	mgmtClient, e := mw.NewClient(mgmtServer.URL, ref.Binding, mgmtRoots, mgmtCred)
	must(e)
	defer mgmtClient.Close()
	loginFor := func(userID uuid.UUID) model.ManagementLogin {
		var u model.User
		must(admin.Take(&u, "id = ?", userID).Error)
		id := uuid.New()
		exp := time.Now().Add(time.Hour)
		must(admin.Create(&model.BrowserSession{TokenDigest: "resume-fixture-" + uuid.NewString(), ManagementID: &id, UserID: userID, SessionVersion: u.SessionVersion, ExpiresAt: exp}).Error)
		return model.ManagementLogin{ID: id, UserID: userID, SessionVersion: u.SessionVersion, ExpiresAt: exp}
	}
	mScope := mw.Scope{SessionID: scope.SessionID, ExecutionID: scope.ExecutionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: scope.Fence}
	login := loginFor(scope.OwnerID)
	foreign := f.f.bob
	otherLogin := loginFor(foreign.Owner)
	bad := mScope
	bad.OwnerID, bad.TeamID = foreign.Owner, foreign.Team
	if _, e = mgmtClient.Message(ctx, otherLogin, bad, followupID, followupText); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign owner resumed message accepted", e)
	}
	if _, e = mgmtClient.Replay(ctx, otherLogin, bad, 0); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign owner resumed replay accepted", e)
	}
	oldOwnerScope := mScope
	oldOwnerScope.ExecutionID, oldOwnerScope.Fence = expected.intent.PredecessorExecutionID, expected.intent.PredecessorFence
	if _, e = mgmtClient.Message(ctx, login, oldOwnerScope, followupID, followupText); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("old execution received resumed owner message", e)
	}
	page, e := mgmtClient.Replay(ctx, login, mScope, 0)
	must(e)
	if page.Gap || len(page.Items) != int(expected.intent.EventSequence+1) || page.Items[len(page.Items)-1].Text != "synthetic successor event" {
		t.Fatal("wrong owner global replay across root and successor")
	}
	status, e := mgmtClient.Message(ctx, login, mScope, followupID, followupText)
	must(e)
	if status.Sequence != expected.intent.CommandSequence+1 {
		t.Fatal("resumed message reset old sequence")
	}
	runtimeCall := func(c *http.Client, path, token string, want int) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/fixture-runtime-message/"+path, nil)
		must(e)
		req.Header.Set("Authorization", "Bearer "+token)
		res, e := c.Do(req)
		must(e)
		body, e := io.ReadAll(res.Body)
		res.Body.Close()
		must(e)
		if res.StatusCode != want || len(body) != 0 {
			t.Fatalf("private resumed runtime %s: %d want %d", path, res.StatusCode, want)
		}
	}
	runtimeCall(client, "claim", secret.LocalCapability, 403)
	runtimeCall(inferenceClient(t, srv, wrongLeaf), "claim", secret.InteractiveBearer, 403)
	runtimeCall(client, "claim", secret.InteractiveBearer, 204)
	runtimeCall(client, "claim", secret.InteractiveBearer, 403)
	runtimeCall(client, "check", secret.InteractiveBearer, 204)
	runtimeCall(client, "ack", secret.InteractiveBearer, 204)
	runtimeCall(client, "append", secret.InteractiveBearer, 204)
	runtimeCall(client, "append", secret.InteractiveBearer, 204)
	f.mode.Store("revoked")
	runtimeCall(client, "append", secret.InteractiveBearer, 403)
	f.mode.Store("")
	status, e = mgmtClient.MessageStatus(ctx, login, mScope, followupID)
	must(e)
	if status.State != "acknowledged" {
		t.Fatal("resumed claim was not acknowledged")
	}
	var successorEvents int64
	must(admin.Model(&model.InteractiveEvent{}).Where("execution_id = ?", ref.ExecutionID).Count(&successorEvents).Error)
	if successorEvents != 2 {
		t.Fatal("resumed event duplicate or missing")
	}
	page, e = mgmtClient.Replay(ctx, login, mScope, expected.intent.EventSequence)
	must(e)
	if page.Gap || len(page.Items) != 2 || page.Items[1].Text != "synthetic verified runtime result" {
		t.Fatal("wrong resumed global last-ID replay")
	}
	// Actual separate management/runtime mTLS read permission workflow:
	// the imported old identity and owner-visible ID remain frozen.
	var priorPermission model.InteractivePermission
	must(admin.Take(&priorPermission, "execution_id = ?", expected.intent.PredecessorExecutionID).Error)
	if _, e = mgmtClient.Permission(ctx, login, mScope, priorPermission.ID); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("old imported permission disclosed", e)
	}
	if _, e = mgmtClient.DecidePermission(ctx, login, mScope, priorPermission.ID, permissionOnceID, "once"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("old imported permission reopened", e)
	}
	runtimeCall(client, "permission-register-old", secret.InteractiveBearer, 403)
	runtimeCall(client, "permission-register-canary", secret.InteractiveBearer, 403)
	runtimeCall(client, "permission-register-once", secret.LocalCapability, 403)
	runtimeCall(client, "permission-register-once", secret.InteractiveBearer, 204)
	pending, e := mgmtClient.PendingPermissions(ctx, login, mScope)
	must(e)
	if len(pending.Items) != 1 || len(pending.Items[0].Resources) != 1 || pending.Items[0].Resources[0] != "nested/source.txt" || pending.Items[0].ID == priorPermission.ID {
		t.Fatal("wrong resumed permission projection")
	}
	if _, e = mgmtClient.PendingPermissions(ctx, otherLogin, bad); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign owner permission list disclosed", e)
	}
	if _, e = mgmtClient.Permission(ctx, login, mScope, pending.Items[0].ID); e != nil {
		must(e)
	}
	if _, e = mgmtClient.DecidePermission(ctx, login, mScope, pending.Items[0].ID, interactive.InitialMessageID(scope), "once"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("reserved successor initial ID used as permission decision", e)
	}
	decision, e := mgmtClient.DecidePermission(ctx, login, mScope, pending.Items[0].ID, permissionOnceID, "once")
	must(e)
	if decision.Sequence != expected.intent.CommandSequence+2 {
		t.Fatal("resumed once decision reset history")
	}
	runtimeCall(client, "permission-claim-once", secret.InteractiveBearer, 204)
	runtimeCall(client, "permission-claim-once", secret.InteractiveBearer, 403)
	runtimeCall(client, "permission-check", secret.InteractiveBearer, 204)
	runtimeCall(client, "permission-ack", secret.InteractiveBearer, 204)
	runtimeCall(client, "permission-register-reject", secret.InteractiveBearer, 204)
	pending, e = mgmtClient.PendingPermissions(ctx, login, mScope)
	must(e)
	if len(pending.Items) != 1 || len(pending.Items[0].Resources) != 1 || pending.Items[0].Resources[0] != "second.txt" {
		t.Fatal("new reject request missing")
	}
	decision, e = mgmtClient.DecidePermission(ctx, login, mScope, pending.Items[0].ID, permissionRejectID, "reject")
	must(e)
	if decision.Sequence != expected.intent.CommandSequence+3 {
		t.Fatal("resumed reject decision sequence wrong")
	}
	runtimeCall(client, "permission-claim-reject", secret.InteractiveBearer, 204)
	runtimeCall(client, "permission-check", secret.InteractiveBearer, 204)
	runtimeCall(client, "permission-ack", secret.InteractiveBearer, 204)
	pending, e = mgmtClient.PendingPermissions(ctx, login, mScope)
	must(e)
	if len(pending.Items) != 0 {
		t.Fatal("resolved resumed permission remained pending")
	}
	// Exact synthetic native settled observation and actual signed
	// owner Finish. No actual provider execution or workload stop.
	originCall(403)
	runtimeCall(client, "advance", secret.InteractiveBearer, 204)
	runtimeCall(client, "ready", secret.InteractiveBearer, 204)
	ready, e := mgmtClient.FinishStatus(ctx, login, mScope)
	must(e)
	if ready.Status == nil || ready.Status.State != "ready" {
		t.Fatal("resumed owner finish readiness missing")
	}
	finishID := uuid.New()
	requested, e := mgmtClient.Finish(ctx, login, mScope, ready.Status.ReadyID, finishID)
	must(e)
	if requested.State != "requested" {
		t.Fatal("resumed owner finish not requested")
	}
	runtimeCall(client, "accept-finish", secret.InteractiveBearer, 204)
	final, e := mgmtClient.FinishStatus(ctx, login, mScope)
	must(e)
	if final.Status == nil || final.Status.State != "accepted" {
		t.Fatal("resumed finish acceptance missing")
	}
	var finishProof model.InteractiveFinishProof
	must(admin.Take(&finishProof, "execution_id = ?", ref.ExecutionID).Error)
	if finishProof.GrantGeneration != pin.Generation {
		t.Fatal("resumed finish proof wrong grant")
	}
	f.mode.Store("revoked")
	if _, e := mgmtClient.Replay(ctx, login, mScope, 0); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("revoked source retained owner replay", e)
	}
	f.mode.Store("")
	must(admin.Where("management_id = ?", login.ID).Delete(&model.BrowserSession{}).Error)
	if _, e := mgmtClient.Replay(ctx, login, mScope, 0); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("logout retained resumed owner replay", e)
	}
	// Ordinary inference is still closed, even after the synthetic
	// ongoing lineage has been separately qualified.
	req, e = http.NewRequestWithContext(ctx, http.MethodGet, infer.URL+"/v1/models", nil)
	must(e)
	req.Header.Set("Authorization", "Bearer "+secret.InteractiveBearer)
	response, e = inferenceClient(t, infer, cert).Do(req)
	must(e)
	response.Body.Close()
	if response.StatusCode != 403 {
		t.Fatal("activated qualification admitted ordinary inference")
	}

	if typedRestore {
		checkStopped := func(want bool) {
			t.Helper()
			e := b.trustedTx(ctx, func(tx *gorm.DB) error {
				lineage, e := keys.native.InspectStoppedResumeLineageInTransaction(tx, pin, modelPin)
				if e != nil {
					return e
				}
				if lineage.ExecutionID != ref.ExecutionID || lineage.PredecessorExecutionID != expected.intent.PredecessorExecutionID || lineage.OriginSequence != expected.intent.EventSequence {
					return ErrDenied
				}
				return nil
			})
			if (e == nil) != want {
				t.Fatalf("stopped successor lineage success=%t want=%t", e == nil, want)
			}
		}
		checkStopped(false)
		must(admin.Take(&phase, "execution_id = ? AND phase = ?", ref.ExecutionID, workspace.Agent).Error)
		// The actual restricted worker records exact positive provider
		// stop and cleanup; the Pod observation is synthetic here.
		finished := time.Now().UTC().Truncate(time.Microsecond)
		if finished.UnixMilli() < finishProof.AcceptedMillis {
			t.Fatal("fixture finish timestamp")
		}
		stop := kube.WorkspacePhaseStopReceipt{Handle: kube.Handle{Name: name, UID: types.UID(pod.String())}, PlanDigest: planDigest, Kind: kube.WorkspacePhaseTerminated, NodeName: "fixture-node", ContainerID: "synthetic-finished-restore", SidecarDigest: strings.Repeat("b", 64), StartedAt: *phase.ActivatedAt, FinishedAt: finished, Phase: "Succeeded", Reason: "Completed"}
		raw, _ := json.Marshal(stop)
		sum := sha256.Sum256(raw)
		stop.Digest = hex.EncodeToString(sum[:])
		stopDigest, e := worker.ObserveProviderStop(ctx, ref, id, stop)
		must(e)
		checkStopped(false)
		agentSecret := kube.WorkspacePhaseSecretReceipt{Name: name + "-agent", UID: types.UID(phase.SecretUID), CertificateDigest: phase.CredentialDigest, DataDigest: phase.SecretDataDigest}
		must(worker.RequestPhaseSecretRemoval(ctx, ref, id, stop, agentSecret))
		must(worker.ObservePhaseSecretRemoved(ctx, ref, id, stop, agentSecret))
		must(worker.ObserveAbsent(ctx, ref, id, stopDigest))
		verifyOld := func(want bool) {
			t.Helper()
			e := b.trustedTx(ctx, func(tx *gorm.DB) error {
				old := expected.predecessor.source.pin.Binding.Scope
				source, e := b.interactiveStoppedRootSourceLocked(tx, old, keys.native, pin, modelPin)
				defer source.clear()
				if e != nil || source.auth.pin != expected.predecessor.source.pin || source.auth.proof != expected.predecessor.source.proof {
					return ErrDenied
				}
				priorCanaries, e := keys.runtime.StoppedArtifactCanaries(source.auth.pin)
				if e != nil {
					return e
				}
				nextCanaries, e := keys.runtime.StoppedArtifactCanaries(pin)
				if e != nil {
					return e
				}
				canaries := append(priorCanaries, nextCanaries...)
				defer clearResumeCanaries(canaries)
				oldNative := interactive.NativeScope{Scope: interactive.Scope(old), Generation: source.auth.pin.Generation}
				proof, e := keys.native.VerifyRetainedSuspendForStoppedSuccessorInTransaction(tx, func(*gorm.DB) (interactive.NativeScope, error) { return oldNative, nil }, pin, modelPin, canaries)
				if e != nil || proof != expected.predecessor.native {
					return ErrDenied
				}
				return nil
			})
			if (e == nil) != want {
				t.Fatalf("stopped historical root succeeded=%t want=%t", e == nil, want)
			}
		}
		verifyOld(true)

		checkStopped(true)
		if e = b.trustedTx(ctx, func(tx *gorm.DB) error {
			_, e := keys.native.InspectActivatedResumeLineageInTransaction(tx, pin, modelPin)
			return e
		}); e == nil {
			t.Fatal("stopped successor retained live lineage authority")
		}
		must(admin.Model(&model.InteractiveFinishProof{}).Where("execution_id = ?", ref.ExecutionID).Update("digest", strings.Repeat("0", 64)).Error)
		checkStopped(false)
		verifyOld(false)
		must(admin.Model(&model.InteractiveFinishProof{}).Where("execution_id = ?", ref.ExecutionID).Update("digest", finishProof.Digest).Error)
		checkStopped(true)
		retainedLogin := loginFor(scope.OwnerID)
		retainedReplay := func() {
			t.Helper()
			page, e := mgmtClient.Replay(ctx, retainedLogin, mScope, 0)
			must(e)
			if page.Gap || page.LastSequence <= expected.intent.EventSequence || len(page.Items) < 2 {
				t.Fatal("retained signed owner replay missing")
			}
			finish, e := mgmtClient.FinishStatus(ctx, retainedLogin, mScope)
			must(e)
			if finish.Status == nil || finish.Status.State != "accepted" {
				t.Fatal("retained finish status missing")
			}
			permissions, e := mgmtClient.PendingPermissions(ctx, retainedLogin, mScope)
			must(e)
			if len(permissions.Items) != 0 {
				t.Fatal("historical permissions not settled")
			}
			message, e := mgmtClient.MessageStatus(ctx, retainedLogin, mScope, followupID)
			must(e)
			if message.State != "acknowledged" {
				t.Fatal("retained message state missing")
			}
			if _, e = mgmtClient.Message(ctx, retainedLogin, mScope, uuid.New(), "not live"); !errors.Is(e, interactive.ErrDenied) {
				t.Fatal("historical owner admitted new activity", e)
			}
			if _, e = mgmtClient.Replay(ctx, otherLogin, bad, 0); !errors.Is(e, interactive.ErrDenied) {
				t.Fatal("foreign historical owner read", e)
			}
		}
		retainedReplay()

		testRestoredFinishedCollector(t, b, admin, worker, f, ref, keys, oldStageCA, expected, pin, stageBytes, stageProof)
		e = b.trustedTx(ctx, func(tx *gorm.DB) error {
			lineage, e := keys.native.InspectFinalizedResumeLineageInTransaction(tx, pin, modelPin)
			if e != nil || lineage.ExecutionID != ref.ExecutionID || lineage.PredecessorExecutionID != expected.intent.PredecessorExecutionID {
				return ErrDenied
			}
			return nil
		})
		must(e)
		if e = b.trustedTx(ctx, func(tx *gorm.DB) error {
			_, e := keys.native.InspectStoppedResumeLineageInTransaction(tx, pin, modelPin)
			return e
		}); e == nil {
			t.Fatal("finalized successor retained cleaning authority")
		}
		journal, e := interactive.NewJournal(b.db, keys.native)
		must(e)
		replay, e := journal.ReplayRetainedResume(ctx, interactive.Scope(pin.Binding.Scope), 0, true, func(_ *gorm.DB, owner model.Scope, session uuid.UUID) error {
			if owner != f.f.alice || session != ref.SessionID {
				return ErrDenied
			}
			return nil
		}, func(*gorm.DB) (runtimegrant.RuntimeGrantPin, model.InteractiveModelPin, error) {
			return pin, modelPin, nil
		})
		must(e)
		if replay.Gap || len(replay.Items) < 2 || replay.LastSequence <= expected.intent.EventSequence {
			t.Fatal("finalized exact two-segment history not readable")
		}
		retainedReplay()
		f.mode.Store("revoked")
		if _, e = mgmtClient.Replay(ctx, retainedLogin, mScope, 0); !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("revoked historical source replay", e)
		}
		f.mode.Store("")
		must(admin.Where("management_id = ?", retainedLogin.ID).Delete(&model.BrowserSession{}).Error)
		if _, e = mgmtClient.Replay(ctx, retainedLogin, mScope, 0); !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("logged out historical owner replay", e)
		}

	}

}

// Test-only actual response writer witness. The first write is the
// canonical prefix; revocation is flipped on the first payload write,
// before the sender can reauthorize and commit its final footer.
type resumeTransferInterruptWriter struct {
	http.ResponseWriter
	writes    int
	interrupt func()
}

func (w *resumeTransferInterruptWriter) Write(p []byte) (int, error) {
	n, e := w.ResponseWriter.Write(p)
	w.writes++
	if w.writes == 2 && n > 0 {
		w.interrupt()
	}
	return n, e
}
func (w *resumeTransferInterruptWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
