package broker

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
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

func testResumeSourceDestination(t *testing.T, b *Broker, admin *gorm.DB, authority *workspace.PhaseAuthority, ca workloadCA, keys *runtimegrant.RuntimeCapabilityKeyring, nativeKeys *interactive.Keyring, cipher *artifact.WorkspaceCheckpointCipher, f *githubBrokerFixture, old workspace.Ref, successor uuid.UUID, intentTag string, modelPin model.InteractiveModelPin, foreignLeaf tls.Certificate, x *inferenceFixture, interruptTransfer, typedRestore, denyDelivery bool) {
	t.Helper()
	ctx := t.Context()
	must := func(e error) {
		t.Helper()
		if e != nil {
			_, _, line, _ := goruntime.Caller(1)
			t.Fatalf("resume_source_authorization_test.go fixture operation at line %d failed: %v", line, e)
		}
	}
	var session model.Session
	must(admin.Take(&session, "id = ?", old.SessionID).Error)
	if session.OwnerID == nil || session.TeamID == nil || session.Status != model.Queued {
		t.Fatal("wrong admitted fixture")
	}
	now := time.Now().UTC()
	ref := SourceStageRef{ExecutionID: successor, SessionID: old.SessionID, HolderID: uuid.New(), Fence: 1, Binding: old.Binding}
	// Only the isolated fixture migration owner writes these synthetic claim
	// state rows, after the real restricted control admission transaction.
	// Separate scheduler tests cover real restricted quota/lease claim.
	must(admin.Model(&model.Session{}).Where("id = ?", old.SessionID).Update("status", model.Running).Error)
	must(admin.Model(&model.Execution{}).Where("id = ?", successor).Updates(map[string]any{"status": model.Running, "started_at": now}).Error)
	// This disposable fixture runs the full successor stage and dozens of
	// positive and negative reauthorizations in one lease. Respect the
	// production maximum, but leave enough test-only time for -race.
	must(admin.Create(&model.WorkerLease{ExecutionID: successor, SessionID: ref.SessionID, OwnerID: session.OwnerID, TeamID: session.TeamID, HolderID: ref.HolderID, Fence: ref.Fence, Adapter: model.WorkspaceAdapter, Binding: ref.Binding, Phase: "starting", ExpiresAt: now.Add(6 * time.Minute), Deadline: now.Add(6 * time.Minute), ReservedSize: session.RunnerSize, ReservedCPUMilli: session.CPUMilli, ReservedMemoryMiB: session.MemoryMiB}).Error)
	worker, newRef, id, cert := prepareWorkspaceStage(t, f, ref, authority)
	// The test migration owner deliberately creates the prospective lease
	// and initial synthetic stage. Every subsequent coordinator operation
	// uses the actual separately granted worker login, not the owner.
	workerDB, e := gorm.Open(postgres.Open(processRole(t, admin)), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	must(e)
	pool, e := workerDB.DB()
	must(e)
	t.Cleanup(func() { _ = pool.Close() })
	worker = workspace.New(workerDB)

	verify := authority.Verifier()
	resumeKeys := &resumeStageKeys{runtime: keys, native: nativeKeys, workspace: cipher}
	// Actual synthetic TLS leaf authentication; no raw provider or user
	// credentials. This isolated handler intentionally returns no data.
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cred, e := verify.Authenticate(r)
		if e != nil {
			w.WriteHeader(401)
			return
		}
		current := ref
		current.phaseCredential = cred
		var q resumeSourceQualification
		e = b.trustedTx(r.Context(), func(tx *gorm.DB) error {
			var err error
			q, err = b.resumeSourceLocked(tx, current, resumeKeys, "")
			return err
		})
		if e != nil {
			w.WriteHeader(403)
			return
		}
		if q.destination.resume.Predecessor != old.ExecutionID || q.destination.resume.IntentTag != intentTag || q.destination.ref.ExecutionID != successor || q.predecessor.native.Scope.Scope.ExecutionID != old.ExecutionID || q.intent.SuccessorExecutionID != successor || q.predecessor.partial.Result != (artifact.TransferProof{}) {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(204)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
	server.StartTLS()
	defer server.Close()
	stageClient := inferenceClient(t, server, cert)
	// The previous collector leaf must never authorize the new stage,
	// even from the same user/team and logical session.
	do := func(client *http.Client, want int) {
		t.Helper()
		res, e := client.Get(server.URL)
		must(e)
		_, e = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		must(e)
		if res.StatusCode != want {
			t.Fatalf("resume stage auth %d want %d", res.StatusCode, want)
		}
	}
	do(stageClient, 403)
	must(worker.RequestActivate(ctx, newRef, id))
	must(worker.ConfirmActivation(ctx, newRef, id))
	must(worker.RequestPhaseSecret(ctx, newRef, id))
	fp := sha256.Sum256(cert.Certificate[0])
	stageSecret := kube.WorkspacePhaseSecretReceipt{Name: id.Name + "-transfer", UID: types.UID(uuid.NewString()), CertificateDigest: hex.EncodeToString(fp[:]), DataDigest: strings.Repeat("d", 64)}
	must(worker.ObservePhaseSecret(ctx, newRef, id, stageSecret))
	// The old leaf is valid TLS but cannot authorize the distinct new stage.
	do(inferenceClient(t, server, foreignLeaf), 403)
	do(stageClient, 204)
	var admission model.WorkspaceResumeAdmission
	must(admin.Take(&admission, "execution_id=?", successor).Error)
	must(admin.Delete(&admission).Error)
	do(stageClient, 403)
	must(admin.Create(&admission).Error)
	must(admin.Model(&model.WorkspaceResumeAdmission{}).Where("execution_id=?", successor).Update("checkpoint_id", uuid.New()).Error)
	do(stageClient, 403)
	must(admin.Model(&model.WorkspaceResumeAdmission{}).Where("execution_id=?", successor).Update("checkpoint_id", admission.CheckpointID).Error)
	do(stageClient, 204)

	must(admin.Model(&model.InteractiveResumeIntent{}).Where("predecessor_execution_id = ?", old.ExecutionID).Update("intent_tag", strings.Repeat("0", 64)).Error)
	do(stageClient, 403)
	must(admin.Model(&model.InteractiveResumeIntent{}).Where("predecessor_execution_id = ?", old.ExecutionID).Update("intent_tag", intentTag).Error)
	must(admin.Model(&model.Connection{}).Where("id = ?", modelPin.ConnectionID).Update("revision", modelPin.ConnectionRevision+1).Error)
	do(stageClient, 403)
	must(admin.Model(&model.Connection{}).Where("id = ?", modelPin.ConnectionID).Update("revision", modelPin.ConnectionRevision).Error)
	do(stageClient, 204)
	// No new grant, cursor or usage was admitted by historical proof.
	for _, table := range []any{&model.InteractiveRuntimeGrant{}, &model.InteractiveCursor{}, &model.ExecutionUsage{}} {
		var n int64
		must(admin.Model(table).Where("session_id = ?", ref.SessionID).Count(&n).Error)
		if n != 1 {
			t.Fatal("qualification created new live/history authority")
		}
	}
	// The actual private restored stage sender and receiver share the
	// existing framed transfer protocol, but the original Git proof and
	// restored snapshot proof remain distinct throughout the durable ACK.
	parent := t.TempDir()
	must(os.Chmod(parent, 0700))
	ordinary, e := b.WorkspaceStageHandler(verify, parent)
	must(e)
	ordinaryServer := httptest.NewUnstartedServer(ordinary)
	ordinaryServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
	ordinaryServer.StartTLS()
	defer ordinaryServer.Close()
	res, e := inferenceClient(t, ordinaryServer, cert).Get(ordinaryServer.URL + workspaceStagePath)
	must(e)
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatal("ordinary handler admitted restored destination")
	}
	h, e := b.workspaceStageHandler(verify, parent, resumeKeys)
	must(e)
	var revokeOnWrite atomic.Bool
	restoreServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if revokeOnWrite.Load() && r.Method == http.MethodGet && r.URL.Path == workspaceStagePath {
			h.ServeHTTP(&resumeRevokingWriter{ResponseWriter: w, revoke: func() {
				if revokeOnWrite.Swap(false) {
					f.mode.Store("revoked")
				}
			}}, r)
			return
		}
		h.ServeHTTP(w, r)
	}))
	restoreServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
	restoreServer.StartTLS()
	defer restoreServer.Close()
	client := inferenceClient(t, restoreServer, cert)
	get := func(want int) []byte {
		t.Helper()
		r, e := client.Get(restoreServer.URL + workspaceStagePath)
		must(e)
		defer r.Body.Close()
		raw, e := io.ReadAll(r.Body)
		must(e)
		if r.StatusCode != want {
			t.Fatalf("restore GET %d want %d", r.StatusCode, want)
		}
		return raw
	}
	f.mode.Store("revoked")
	if raw := get(403); len(raw) != 0 {
		t.Fatal("revoked upstream received restored bytes")
	}
	f.mode.Store("")
	// Revoke actual synthetic upstream access during the body write.
	// A completed-looking frame is not authority: the sender must abort
	// and leave no positive source handoff or stage sender proof.
	revokeOnWrite.Store(true)
	// Use a fresh connection for the deliberately interrupted GET.
	// The default HTTP client may transparently retry a GET if a reused
	// connection is closed before headers arrive; any such retry must
	// remain denied and consume, rather than reset, the durable attempt.
	interruptedClient := inferenceClient(t, restoreServer, cert)
	r, e := interruptedClient.Get(restoreServer.URL + workspaceStagePath)
	status, bodySize := 0, 0
	if e == nil {
		status = r.StatusCode
		var received []byte
		received, e = io.ReadAll(r.Body)
		bodySize = len(received)
		clear(received)
		r.Body.Close()
	}
	f.mode.Store("")
	var failed model.SourceStageReceipt
	must(admin.Take(&failed, "execution_id = ?", successor).Error)
	if revokeOnWrite.Load() || (e == nil && status == http.StatusOK) || failed.State != sourceFailed || failed.HandedOffAt != nil || failed.Attempts < 2 || failed.Attempts >= maximumSourceStageAttempts {
		t.Fatalf("revoked in-flight restore flag=%v status=%d bytes=%d readErr=%v state=%s attempts=%d handedOff=%v", revokeOnWrite.Load(), status, bodySize, e, failed.State, failed.Attempts, failed.HandedOffAt != nil)
	}
	var wrow model.ExecutionWorkspace
	must(admin.Take(&wrow, "execution_id = ?", successor).Error)
	if wrow.StageSenderDigest != "" {
		t.Fatal("revoked restore recorded sender proof")
	}
	r, e = client.Get(restoreServer.URL + workspaceStagePath)
	must(e)
	if r.StatusCode != 200 {
		r.Body.Close()
		t.Fatalf("restored source status %d", r.StatusCode)
	}
	actualProof, e := decodeWorkspaceStageProof(r.Header.Values(workspaceProofHeader))
	must(e)
	data, e := io.ReadAll(r.Body)
	r.Body.Close()
	must(e)
	defer clear(data)
	var before model.SourceStageReceipt
	must(admin.Take(&before, "execution_id = ?", old.ExecutionID).Error)
	baseProof := receiptBaseProof(before)
	if actualProof == baseProof || bytes.Contains(data, []byte(githubAliceToken)) {
		t.Fatal("restore confused base or leaked source token")
	}
	dest, e := artifact.MaterializeSnapshotTransfer(ctx, t.TempDir(), bytes.NewReader(data), actualProof, artifact.DefaultLimits(), nil)
	must(e)
	raw, e := os.ReadFile(filepath.Join(dest, "nested", "source.txt"))
	must(e)
	if string(raw) != "safe fixture edit\n" {
		t.Fatal("restore returned original rather than pre-suspension edit")
	}
	var received model.SourceStageReceipt
	must(admin.Take(&received, "execution_id = ?", successor).Error)
	if receiptBaseProof(received) != baseProof || receiptDeliveredProof(received) != actualProof || received.ResumePredecessorExecutionID == nil || *received.ResumePredecessorExecutionID != old.ExecutionID || received.ResumeIntentTag != intentTag || received.State != sourceHandedOff || received.Attempts != failed.Attempts+1 {
		t.Fatal("restored receipt did not bind base, frame and exact lineage")
	}
	ack := func(proof artifact.TransferProof, want int) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, restoreServer.URL+workspaceStageAckPath, nil)
		must(e)
		req.Header.Set(workspaceProofHeader, encodeWorkspaceStageProof(proof))
		r, e := client.Do(req)
		must(e)
		r.Body.Close()
		if r.StatusCode != want {
			t.Fatalf("restored ACK %d want %d", r.StatusCode, want)
		}
	}
	ack(baseProof, 403)
	f.mode.Store("revoked")
	ack(actualProof, 403)
	f.mode.Store("")
	ack(actualProof, 204)
	ack(actualProof, 204)
	must(admin.Take(&wrow, "execution_id = ?", successor).Error)
	if wrow.StageSenderDigest == "" || wrow.StageSenderDigest != wrow.StageReceiverDigest {
		t.Fatal("restored stage sender/receiver did not agree")
	}
	get(409)
	if _, e = b.qualifyCompletedResumeStage(ctx, newRef, resumeKeys); e == nil {
		t.Fatal("unobserved stage terminal qualified")
	}
	finished := time.Now().UTC().Truncate(time.Microsecond)
	stop := kube.WorkspacePhaseStopReceipt{Handle: kube.Handle{Name: id.Name, UID: types.UID(id.PodUID)}, PlanDigest: id.PlanDigest, Kind: kube.WorkspacePhaseTerminated, NodeName: "fixture-node", ContainerID: "synthetic-resume-stage", StartedAt: finished.Add(-time.Second), FinishedAt: finished, Phase: "Succeeded", Reason: "Completed"}
	stopRaw, _ := json.Marshal(stop)
	sum := sha256.Sum256(stopRaw)
	stop.Digest = hex.EncodeToString(sum[:])
	digest, e := worker.ObserveProviderStop(ctx, newRef, id, stop)
	must(e)
	if _, e = b.qualifyCompletedResumeStage(ctx, newRef, resumeKeys); e == nil {
		t.Fatal("unremoved stage qualified")
	}
	must(worker.RequestPhaseSecretRemoval(ctx, newRef, id, stop, stageSecret))
	must(worker.ObservePhaseSecretRemoved(ctx, newRef, id, stop, stageSecret))
	must(worker.ObserveAbsent(ctx, newRef, id, digest))
	var stoppedStage model.WorkspacePhase
	must(admin.Take(&stoppedStage, "execution_id = ? AND phase = ?", successor, workspace.Stage).Error)
	must(admin.Model(&model.WorkspacePhase{}).Where("execution_id = ? AND phase = ?", successor, workspace.Stage).Update("provider_stop_json", "{}").Error)
	if _, e = b.qualifyCompletedResumeStage(ctx, newRef, resumeKeys); e == nil {
		t.Fatal("altered provider terminal receipt qualified")
	}
	must(admin.Model(&model.WorkspacePhase{}).Where("execution_id = ? AND phase = ?", successor, workspace.Stage).Update("provider_stop_json", stoppedStage.ProviderStopJSON).Error)
	q, e := b.qualifyCompletedResumeStage(ctx, newRef, resumeKeys)
	must(e)
	if q.destination.resume.Predecessor != old.ExecutionID || q.destination.ref.ExecutionID != successor || q.predecessor.partial.Base != baseProof {
		t.Fatal("wrong completed successor provenance")
	}
	f.mode.Store("revoked")
	if _, e = b.qualifyCompletedResumeStage(ctx, newRef, resumeKeys); e == nil {
		t.Fatal("revoked upstream qualified completed stage")
	}
	f.mode.Store("")
	must(admin.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", successor).Update("restored_wire_sha256", strings.Repeat("0", 64)).Error)
	if _, e = b.qualifyCompletedResumeStage(ctx, newRef, resumeKeys); e == nil {
		t.Fatal("tampered restored proof qualified")
	}
	must(admin.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", successor).Update("restored_wire_sha256", received.RestoredWireSHA256).Error)
	wrong := newRef
	wrong.HolderID = uuid.New()
	if _, e = b.qualifyCompletedResumeStage(ctx, wrong, resumeKeys); e == nil {
		t.Fatal("foreign holder qualified")
	}
	_, e = b.qualifyCompletedResumeStage(ctx, newRef, resumeKeys)
	must(e)
	// A restored stage is not authority to encode the original prompt
	// through the existing one-shot or interactive input paths.
	encoder := func(_ env.Resolution, _ string) ([]byte, string, error) {
		t.Fatal("ordinary encoder saw original prompt of restored successor")
		return nil, "", ErrDenied
	}
	ordinaryJournal := workspace.New(b.db)
	if _, e = ordinaryJournal.PrepareAgentInput(ctx, newRef, encoder); e == nil {
		t.Fatal("ordinary input accepted successor")
	}
	if _, e = ordinaryJournal.PrepareInteractiveAgentInput(ctx, newRef, encoder, func(*gorm.DB, model.Scope, env.Resolution) error { return nil }); e == nil {
		t.Fatal("ordinary interactive input accepted successor")
	}
	must(admin.Take(&wrow, "execution_id = ?", successor).Error)
	if wrow.AgentInputDigest != "" || wrow.AgentRunMode != "" {
		t.Fatal("ordinary input left successor pin")
	}

	// Exercise the new, unmounted controller-only route over real mutual
	// TLS. It pins a canonical input with no original prompt or history.
	controllerCA := makeWorkloadCA(t)
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(controllerCA.cert)
	clientCAs.AddCert(ca.cert)
	resumeHandler, e := b.privateResumeInputHandler(controllerCA.cert, newRef.Binding, resumeKeys)
	must(e)
	inputServer := httptest.NewUnstartedServer(resumeHandler)
	inputServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
	inputServer.StartTLS()
	defer inputServer.Close()
	controllerIdentity := controllerCredential(t, controllerCA, newRef.Binding, newRef.HolderID)
	controllerClient := inferenceClient(t, inputServer, controllerIdentity)
	request, e := json.Marshal(workspaceResultRequest{ExecutionID: newRef.ExecutionID, SessionID: newRef.SessionID, Fence: newRef.Fence})
	must(e)
	inputCall := func(client *http.Client, raw []byte, want int) ([]byte, string) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, inputServer.URL+privateResumeInputPath, bytes.NewReader(raw))
		must(e)
		req.Header.Set("Content-Type", "application/json")
		resp, e := client.Do(req)
		must(e)
		defer resp.Body.Close()
		data, e := io.ReadAll(resp.Body)
		must(e)
		if resp.StatusCode != want {
			t.Fatalf("resume input status %d want %d", resp.StatusCode, want)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("resume input cacheability")
		}
		return data, resp.Header.Get(workspaceInputDigestHeader)
	}
	wrongController := inferenceClient(t, inputServer, controllerCredential(t, controllerCA, newRef.Binding, uuid.New()))
	inputCall(wrongController, request, 403)
	inputCall(inferenceClient(t, inputServer, cert), request, 401)
	invalid := bytes.Replace(request, []byte("}"), []byte(`,"prompt":"forbidden"}`), 1)
	inputCall(controllerClient, invalid, 400)
	f.mode.Store("revoked")
	inputCall(controllerClient, request, 403)
	f.mode.Store("")
	must(admin.Take(&wrow, "execution_id = ?", successor).Error)
	if wrow.AgentInputDigest != "" {
		t.Fatal("denied input left pin")
	}
	inputBytes, inputDigest := inputCall(controllerClient, request, 200)
	defer clear(inputBytes)
	decoded, e := env.DecodeWorkspaceResumeInput(inputBytes, inputDigest)
	must(e)
	if decoded.Binding != q.binding || decoded.Binding.RestoredTree != actualProof.GitTree || decoded.Binding.RestoredWireSHA256 != actualProof.WireSHA256 || decoded.Binding.BaseTree != baseProof.GitTree || decoded.Resolution.ManifestDigest != wrow.EnvironmentDigest || bytes.Contains(inputBytes, []byte(`"prompt"`)) || bytes.Contains(inputBytes, []byte(githubAliceToken)) || (session.Prompt != "" && bytes.Contains(inputBytes, []byte(session.Prompt))) {
		t.Fatal("wrong canonical input or exposed original prompt/credential")
	}
	if _, e = runner.DecodeWorkspaceAgentInput(inputBytes, inputDigest); e == nil {
		t.Fatal("resume input accepted by ordinary launcher decoder")
	}
	// The actual typed controller client must select the distinct route,
	// validate the digest and exact requested scope, and reject ordinary
	// fallback or a foreign holder. This remains a synthetic input route.
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(inputServer.Certificate())
	issuerCA := makeWorkloadCA(t)
	issuerClient, e := NewInteractiveIssuerClient(inputServer.URL, serverRoots, controllerIdentity, controllerCA.cert, issuerCA.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inputServer.Certificate().Raw}))
	must(e)
	defer issuerClient.Close()
	repeat, e := issuerClient.WorkspaceRestoredInteractiveInput(ctx, newRef)
	must(e)
	defer clear(repeat)
	if !bytes.Equal(inputBytes, repeat) {
		t.Fatal("typed resume input retry changed exact canonical bytes")
	}
	badRef := newRef
	badRef.HolderID = uuid.New()
	if data, e := issuerClient.WorkspaceRestoredInteractiveInput(ctx, badRef); e == nil || len(data) != 0 {
		clear(data)
		t.Fatal("typed restored client accepted wrong holder")
	}
	if data, e := issuerClient.WorkspaceInteractiveInput(ctx, newRef); e == nil || len(data) != 0 {
		clear(data)
		t.Fatal("ordinary input client accepted restored route")
	}
	must(admin.Take(&wrow, "execution_id = ?", successor).Error)
	if wrow.AgentInputDigest != inputDigest || wrow.AgentRunMode != env.WorkspaceInteractiveV1 {
		t.Fatal("missing exact durable pin")
	}
	f.mode.Store("revoked")
	inputCall(controllerClient, request, 403)
	if data, e := issuerClient.WorkspaceRestoredInteractiveInput(ctx, newRef); e == nil || len(data) != 0 {
		clear(data)
		t.Fatal("typed input returned revoked source")
	}
	f.mode.Store("")
	binding, e := worker.RestoredPlanBinding(ctx, newRef)
	must(e)
	if binding != q.binding {
		t.Fatal("worker read different resume plan binding")
	}
	badPlanRef := newRef
	badPlanRef.HolderID = uuid.New()
	if _, e = worker.RestoredPlanBinding(ctx, badPlanRef); e == nil {
		t.Fatal("foreign holder read restored plan")
	}
	var planPin model.WorkspaceResumePlanPin
	must(admin.Take(&planPin, "execution_id = ?", successor).Error)
	if planPin.InputDigest != inputDigest || planPin.BindingJSON == "" || strings.Contains(planPin.BindingJSON, githubAliceToken) {
		t.Fatal("invalid persisted plan metadata")
	}
	must(admin.Model(&model.WorkspaceResumePlanPin{}).Where("execution_id = ?", successor).Update("binding_json", "{}").Error)
	if _, e = worker.RestoredPlanBinding(ctx, newRef); e == nil {
		t.Fatal("malformed persisted plan binding accepted")
	}
	must(admin.Model(&model.WorkspaceResumePlanPin{}).Where("execution_id = ?", successor).Update("binding_json", planPin.BindingJSON).Error)
	f.mode.Store("revoked")
	// Cleanup metadata remains readable without network authorization.
	// The actual restored input endpoint continues to deny new launch.
	binding, e = worker.RestoredPlanBinding(ctx, newRef)
	must(e)
	if binding != q.binding {
		t.Fatal("cleanup reconstructed different plan after revocation")
	}
	inputCall(controllerClient, request, 403)
	f.mode.Store("")
	for _, table := range []any{&model.InteractiveRuntimeGrant{}, &model.InteractiveCursor{}, &model.ExecutionUsage{}, &model.ExternalWorkload{}} {
		var n int64
		must(admin.Model(table).Where("execution_id = ?", successor).Count(&n).Error)
		if n != 0 {
			t.Fatal("completed stage qualification created new authority")
		}
	}
	testResumeLiveRuntime(t, b, admin, worker, f, newRef, resumeKeys, modelPin, ca, cert, q, inputBytes, data, actualProof, x, interruptTransfer, typedRestore, denyDelivery)
	if entries, e := os.ReadDir(parent); e != nil || len(entries) != 0 {
		t.Fatal("restore left private staging directory", e)
	}

}

// Actual response writer witness, not a bypass: flip synthetic upstream
// authorization at the first returned body bytes, forcing final recheck.
type resumeRevokingWriter struct {
	http.ResponseWriter
	revoke func()
}

func (w *resumeRevokingWriter) Write(p []byte) (int, error) {
	w.revoke()
	return w.ResponseWriter.Write(p)
}
func (w *resumeRevokingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
