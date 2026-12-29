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
	"gorm.io/gorm"
	"k8s.io/apimachinery/pkg/types"
)

// This test-only HTTPS endpoint joins actual dedicated TLS, real restricted
// grant persistence, real native GitHub fixture and encrypted journal. Its
// synthetic reserved agent receipt is NOT an installed runtime attestation.
func TestPrivateInteractiveSourceAuthorization(t *testing.T) {
	f := makeGitHubBrokerFixture(t)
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
	_, e = io.Copy(io.Discard, response.Body)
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
	input, e := j.PrepareInteractiveAgentInput(ctx, ref, func(frozen env.Resolution, prompt string) ([]byte, string, error) {
		return runner.EncodeWorkspaceAgentInput(runner.WorkspaceAgentInput{Resolution: frozen, Prompt: prompt, RunMode: env.WorkspaceInteractiveV1})
	}, func(*gorm.DB, model.Scope, env.Resolution) error { return nil })
	must(e)
	// Reserved mode is intentionally not dispatchable. Only test admin
	// creates the synthetic active receipt for authentication qualification.
	interactiveCA, legacyCA, controllerCA := makeWorkloadCA(t), makeWorkloadCA(t), makeWorkloadCA(t)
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
	credential, leafDigest := makeCredential()
	var w model.ExecutionWorkspace
	must(admin.Take(&w, "execution_id = ?", ref.ExecutionID).Error)
	var allocation kube.WorkspacePlan
	must(json.Unmarshal([]byte(w.PlanJSON), &allocation))
	now = time.Now().UTC().Truncate(time.Microsecond)
	prior := now.Add(-time.Millisecond)
	name := workspace.ExpectedPhaseName(ref.ExecutionID, ref.Fence, workspace.Agent)
	planDigest := strings.Repeat("e", 64)
	phase := model.WorkspacePhase{ExecutionID: ref.ExecutionID, Phase: workspace.Agent, LaunchFence: ref.Fence, NamespaceUID: w.NamespaceUID, PodName: name, PlanDigest: planDigest, RunSeconds: 60, PodUID: pod.String(), CreateRequestedAt: &prior, BoundAt: &prior, ActivationRequestedAt: &prior, ActivatedAt: &prior, AgentCredentialRequestedAt: &prior, CredentialIssuedAt: &prior, CredentialDigest: leafDigest, CredentialExpiresAt: &certificateExpiry}
	receipt := model.ExternalWorkload{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, Binding: ref.Binding, LaunchFence: ref.Fence, Namespace: allocation.Namespace, NamespaceUID: w.NamespaceUID, Name: name, PlanDigest: planDigest, RunSeconds: 60, PodUID: pod.String(), PlannedAt: prior, CreateRequestedAt: &prior, BoundAt: &prior, ActivationRequestedAt: &prior, ActivatedAt: &prior}
	must(admin.Create(&phase).Error)
	must(admin.Create(&receipt).Error)
	must(admin.Model(&model.WorkerLease{}).Where("execution_id = ?", ref.ExecutionID).Updates(map[string]any{"phase": workspace.Executing, "work_started_at": prior}).Error)
	controlDB := admin
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		controlDB, _ = processControlDB(t, admin)
		private, e := newBroker(controlDB, b.vault, b.policy, b.http.Transport)
		must(e)
		private.github = b.github
		b = private
	}
	binding := runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope{SessionID: ref.SessionID, ExecutionID: ref.ExecutionID, OwnerID: f.f.alice.Owner, TeamID: f.f.alice.Team, Fence: ref.Fence}, HolderID: ref.HolderID, PodID: pod, Installation: ref.Binding, InputDigest: input.Pin.Digest, PhasePlanDigest: planDigest, CertificateDigest: leafDigest, AccessEpoch: w.AccessRevision, Mode: env.WorkspaceInteractiveV1}
	keys, e := runtimegrant.NewRuntimeCapabilityKeyring("control", map[string][]byte{"control": bytes.Repeat([]byte{92}, 32)})
	must(e)
	_, secrets, e := workspace.New(controlDB).MintInteractiveRuntimeGrant(ctx, ref, keys, func(*gorm.DB) (runtimegrant.RuntimeBinding, time.Time, error) { return binding, certificateExpiry, nil })
	must(e)
	must(admin.Model(&model.WorkspacePhase{}).Where("execution_id = ? AND phase = ?", ref.ExecutionID, workspace.Agent).Updates(map[string]any{"secret_create_requested_at": now, "secret_observed_at": now, "secret_uid": uuid.NewString(), "secret_data_digest": strings.Repeat("a", 64)}).Error)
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
		_, e = journal.AppendCompleted(r.Context(), b.interactiveJournalGuard(authorized.auth, keys, proof, bearer), "assistant-message:msg_fixture", []string{"synthetic reply " + githubAliceToken}, authorized.canaries)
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
	replay, e := journal.Replay(ctx, f.f.alice, ref.SessionID, 0, func(*gorm.DB, model.Scope, uuid.UUID) error { return nil })
	must(e)
	if len(replay.Items) != 1 || strings.Contains(replay.Items[0].Event.Text, githubAliceToken) || !replay.Items[0].Event.Redacted {
		t.Fatal("exact encrypted dedupe/redaction not proved")
	}

	// Exercise the real typed private handler and outbound bridge client,
	// not a test replica of their protocol. Both use the same verified
	// reserved interactive runtime, source identity and restricted DB.
	actual, e := b.newInteractiveWorkloadHandler(verifier, keys, journalKeys)
	must(e)
	// Synthetic one-response loss hooks. Real typed handler is otherwise
	// used unchanged. A lost receipt may be retried, never the native action.
	var dropMessageReceipt, dropPermissionReceipt, dropCompletedReceipt atomic.Bool
	typedServer := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == wire.MessageReceiptPath && dropMessageReceipt.Swap(false) {
			privateInteractiveFailure(rw, 503, "unavailable")
			return
		}
		if r.URL.Path == wire.PermissionReceiptPath && dropPermissionReceipt.Swap(false) ||
			r.URL.Path == wire.CompletedPath && dropCompletedReceipt.Swap(false) {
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
	if _, e = wrongBridge.Claim(ctx); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("local capability accepted", e)
	}
	if f.reads.Load() != before {
		t.Fatal("invalid typed requests touched upstream")
	}
	// Typed completed message append and exact duplicate return one
	// retained event. The source ID is never a user-supplied scope.
	part := wire.Completed{MessageID: "msg_fixture2", Parts: []string{"typed result ", githubAliceToken}}
	added, e := bridge.Append(ctx, part)
	must(e)
	repeated, e := bridge.Append(ctx, part)
	must(e)
	if added.Sequence != 2 || added.Duplicate || repeated.Sequence != 2 || !repeated.Duplicate {
		t.Fatal("typed dedupe mismatch")
	}
	scope := interactive.Scope{SessionID: ref.SessionID, ExecutionID: ref.ExecutionID, OwnerID: f.f.alice.Owner, TeamID: f.f.alice.Team, Fence: ref.Fence}
	ownerGuard := fixtureMessageOwner(scope)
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
	if binary := os.Getenv("DELEGROVE_TEST_OPENCODE"); binary != "" {
		actualInput, e := runner.DecodeWorkspaceAgentInput(input.Data, input.Pin.Digest)
		must(e)
		testActualTypedNativeBridge(t, binary, actualInput, bridge, journal, scope, secrets, &dropMessageReceipt, &dropPermissionReceipt, &dropCompletedReceipt)
	}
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
}
