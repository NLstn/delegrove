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
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	"k8s.io/apimachinery/pkg/types"
)

// The actual restored checkpoint bytes are those independently delivered
// and acknowledged in the previous stage over mTLS. Only provider terminal
// and reclaim observations remain synthetic, not source, journal, crypto,
// current control or collector authentication, or result retrieval.
func testRestoredFinishedCollector(t *testing.T, b *Broker, admin *gorm.DB, worker *workspace.Journal, f *githubBrokerFixture, ref workspace.Ref, keys *resumeStageKeys, ca workloadCA, expected completedResumeQualification, current runtimegrant.RuntimeGrantPin, stageBytes []byte, stageProof artifact.TransferProof) {
	t.Helper()
	ctx := t.Context()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	var w model.ExecutionWorkspace
	must(admin.Take(&w, "execution_id = ?", ref.ExecutionID).Error)
	authority, e := workspace.NewPhaseAuthority(ca.cert, ca.key)
	must(e)
	collector := workspace.PhaseIdentity{ExecutionID: ref.ExecutionID, Binding: ref.Binding, LaunchFence: ref.Fence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID, VolumeDigest: w.VolumeDigest, Phase: workspace.Collector, Name: workspace.ExpectedPhaseName(ref.ExecutionID, ref.Fence, workspace.Collector), PlanDigest: strings.Repeat("1", 64), PodUID: uuid.NewString()}
	plan := workspace.PhasePlan{Phase: workspace.Collector, Name: collector.Name, Digest: collector.PlanDigest, RunSeconds: 60}
	must(worker.PlanPhase(ctx, ref, plan))
	must(worker.RequestPhaseCreate(ctx, ref, plan))
	must(worker.ObservePod(ctx, ref, collector))
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(e)
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	must(e)
	cert, e := authority.Issue(ctx, workspace.New(b.db), ref, collector, csr, time.Now().Add(2*time.Minute))
	must(e)
	must(worker.RequestActivate(ctx, ref, collector))
	must(worker.ConfirmActivation(ctx, ref, collector))
	must(worker.RequestPhaseSecret(ctx, ref, collector))
	fp := sha256.Sum256(cert.DER)
	secret := kube.WorkspacePhaseSecretReceipt{Name: collector.Name + "-transfer", UID: types.UID(uuid.NewString()), CertificateDigest: hex.EncodeToString(fp[:]), DataDigest: strings.Repeat("a", 64)}
	must(worker.ObservePhaseSecret(ctx, ref, collector, secret))
	store, e := artifact.NewResultStore(b.db, artifact.ResultKeyring{Active: "result", Keys: map[string][]byte{"result": bytes.Repeat([]byte{39}, 32)}}, b.github, b.GitHubCredentials(), artifact.DefaultResultConfig())
	must(e)
	parent := t.TempDir()
	must(os.Chmod(parent, 0700))
	suspended := &suspendedCollectionKeys{native: keys.native, workspace: keys.workspace}
	h, e := b.workspaceCollectorHandlerWithResume(authority.Verifier(), parent, store, keys.runtime, keys, suspended)
	must(e)
	ordinary, e := b.workspaceCollectorHandler(authority.Verifier(), parent, store, keys.runtime, suspended)
	must(e)
	var selected atomic.Pointer[http.Handler]
	selected.Store(&h)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*selected.Load()).ServeHTTP(w, r) }))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
	server.StartTLS()
	defer server.Close()
	client := inferenceClient(t, server, tls.Certificate{Certificate: [][]byte{cert.DER}, PrivateKey: key})
	mount := t.TempDir()
	dest, e := artifact.MaterializeSnapshotTransfer(ctx, mount, bytes.NewReader(stageBytes), stageProof, artifact.DefaultLimits(), nil)
	must(e)
	source := filepath.Join(mount, "source")
	must(os.Rename(dest, source))
	pre, e := os.ReadFile(filepath.Join(source, "nested", "source.txt"))
	must(e)
	if string(pre) != "safe fixture edit\n" {
		t.Fatal("pre-suspension edit missing")
	}
	must(os.WriteFile(filepath.Join(source, "resumed.txt"), []byte("safe resumed edit\n"), 0600))
	root, e := os.OpenRoot(mount)
	must(e)
	defer root.Close()
	oldCanaries, e := keys.runtime.StoppedArtifactCanaries(expected.predecessor.source.pin)
	must(e)
	defer clearResumeCanaries(oldCanaries)
	newCanaries, e := keys.runtime.StoppedArtifactCanaries(current)
	must(e)
	defer clearResumeCanaries(newCanaries)
	output := "synthetic result " + string(oldCanaries[0]) + " " + string(newCanaries[0]) + " " + githubAliceToken
	send := func(want int) artifact.TransferProof {
		t.Helper()
		snap, proof, e := artifact.CaptureWorkspaceTransfer(ctx, root, artifact.DefaultLimits(), nil)
		must(e)
		var body bytes.Buffer
		_, e = artifact.EncodeWorkspaceCollectorTransfer(ctx, &body, snap, proof.GitTree, []byte(output), artifact.DefaultLimits(), nil)
		must(e)
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+workspaceCollectorPath, &body)
		must(e)
		req.Header.Set("Content-Type", workspaceMediaType)
		req.Header.Set(workspaceProofHeader, encodeWorkspaceStageProof(proof))
		response, e := client.Do(req)
		must(e)
		_, e = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		must(e)
		if response.StatusCode != want {
			t.Fatalf("restored collector status=%d want=%d", response.StatusCode, want)
		}
		return proof
	}
	selected.Store(&ordinary)
	send(403)
	selected.Store(&h)
	for _, canary := range [][]byte{oldCanaries[0], newCanaries[0]} {
		bad := filepath.Join(source, "fixture-leak.txt")
		must(os.WriteFile(bad, canary, 0600))
		send(400)
		must(os.Remove(bad))
	}
	f.mode.Store("revoked")
	send(403)
	f.mode.Store("")
	var grant model.InteractiveRuntimeGrant
	must(admin.Take(&grant, "execution_id = ?", ref.ExecutionID).Error)
	pin := grant.ModelPin()
	must(admin.Model(&model.Connection{}).Where("id = ?", pin.ConnectionID).Update("revision", pin.ConnectionRevision+1).Error)
	send(403)
	must(admin.Model(&model.Connection{}).Where("id = ?", pin.ConnectionID).Update("revision", pin.ConnectionRevision).Error)
	var count int64
	must(admin.Model(&model.ExecutionArtifact{}).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("rejected restored candidate persisted")
	}
	proof := send(204)
	var row model.ExecutionArtifact
	must(admin.Take(&row, "execution_id = ?", ref.ExecutionID).Error)
	first := artifact.ArtifactDigest(row)
	send(204)
	must(admin.Take(&row, "execution_id = ?", ref.ExecutionID).Error)
	if artifact.ArtifactDigest(row) != first || bytes.Contains(row.Ciphertext, oldCanaries[0]) || bytes.Contains(row.Ciphertext, newCanaries[0]) {
		t.Fatal("restored candidate overwritten or plaintext")
	}
	if _, e = store.Get(ctx, f.f.alice, ref.ExecutionID); e == nil {
		t.Fatal("prefinal restored artifact readable")
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	stop := kube.WorkspacePhaseStopReceipt{Handle: kube.Handle{Name: collector.Name, UID: types.UID(collector.PodUID)}, PlanDigest: collector.PlanDigest, Kind: kube.WorkspacePhaseTerminated, NodeName: "fixture-node", ContainerID: "synthetic-restored-collector", StartedAt: now.Add(-time.Second), FinishedAt: now, Phase: "Succeeded", Reason: "Completed"}
	raw, _ := json.Marshal(stop)
	sum := sha256.Sum256(raw)
	stop.Digest = hex.EncodeToString(sum[:])
	digest, e := worker.ObserveProviderStop(ctx, ref, collector, stop)
	must(e)
	must(worker.RequestPhaseSecretRemoval(ctx, ref, collector, stop, secret))
	must(worker.ObservePhaseSecretRemoved(ctx, ref, collector, stop, secret))
	must(worker.ObserveAbsent(ctx, ref, collector, digest))
	must(store.ObserveWorkspaceResult(ctx, ref))
	var allocation kube.WorkspacePlan
	must(json.Unmarshal([]byte(w.PlanJSON), &allocation))
	bound := kube.BoundWorkspace{Claim: kube.ClaimReceipt{Name: w.ClaimName, UID: types.UID(w.ClaimUID), PlanDigest: w.PlanDigest}, PVName: w.PVName, PVUID: types.UID(w.PVUID), VolumeDigest: w.VolumeDigest}
	reclaimDigest, e := kube.ReclaimDigest(allocation, bound)
	must(e)
	reclaim := kube.ReclaimProof{Bound: bound, Digest: reclaimDigest}
	must(worker.RequestReclaim(ctx, ref, reclaim))
	must(worker.ObserveReclaimed(ctx, ref, reclaim))
	must(store.FinishWorkspace(ctx, ref))
	got, e := store.Get(ctx, f.f.alice, ref.ExecutionID)
	must(e)
	if got.BaseTree != expected.binding.BaseTree || got.ResultTree != proof.GitTree || !bytes.Contains(got.Patch, []byte("safe fixture edit")) || !bytes.Contains(got.Patch, []byte("safe resumed edit")) ||
		!got.TestOutputRedacted || !strings.Contains(got.TestOutput, "synthetic result") || strings.Contains(got.TestOutput, string(oldCanaries[0])) || strings.Contains(got.TestOutput, string(newCanaries[0])) || strings.Contains(got.TestOutput, githubAliceToken) {
		t.Fatal("restored artifact failed original-base or redaction proof")
	}
	if _, e = store.Get(ctx, f.f.bob, ref.ExecutionID); e == nil {
		t.Fatal("foreign owner retained restored result")
	}
	var receipt model.SourceStageReceipt
	must(admin.Take(&receipt, "execution_id = ?", ref.ExecutionID).Error)
	// The delivered snapshot proof does not bind the original base.
	// The authenticated result lineage must independently detect tamper.
	must(admin.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", ref.ExecutionID).Update("wire_sha256", strings.Repeat("0", 64)).Error)
	if _, e = store.Get(ctx, f.f.alice, ref.ExecutionID); e == nil {
		t.Fatal("tampered original base retained restored result")
	}
	must(admin.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", ref.ExecutionID).Update("wire_sha256", receipt.WireSHA256).Error)
	must(admin.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", ref.ExecutionID).Update("resume_intent_tag", strings.Repeat("0", 64)).Error)
	if _, e = store.Get(ctx, f.f.alice, ref.ExecutionID); e == nil {
		t.Fatal("tampered resume intent retained result")
	}
	must(admin.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", ref.ExecutionID).Update("resume_intent_tag", receipt.ResumeIntentTag).Error)
	_, e = store.Get(ctx, f.f.alice, ref.ExecutionID)
	must(e)
	f.mode.Store("revoked")
	if _, e = store.Get(ctx, f.f.alice, ref.ExecutionID); e == nil {
		t.Fatal("revoked source retained restored result")
	}
	f.mode.Store("")
	if entries, e := os.ReadDir(parent); e != nil || len(entries) != 0 {
		t.Fatal("restore collector leaked scratch", e)
	}
	t.Log("actual restored collector mTLS, original-base combined patch, restricted finalization, two-generation redaction, and revoked/tampered/foreign result denials passed")
}
