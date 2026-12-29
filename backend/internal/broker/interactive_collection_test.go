package broker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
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

// The synthetic provider receipt is not a real installed Kubernetes Pod.
// The original source, encrypted journal, native CLI, finish, current
// collector TLS, secret redaction, result candidate and scoped DB roles are
// real. Only synthetic provider stop/reclaim witnesses are supplied here.
func testInteractiveStoppedCollector(t *testing.T, b *Broker, admin *gorm.DB, worker *workspace.Journal, ref workspace.Ref, stage workspace.PhaseIdentity, stageBytes []byte, stageProof artifact.TransferProof, ca workloadCA, authority *workspace.PhaseAuthority, keys *runtimegrant.RuntimeCapabilityKeyring, local, password, bearer string, alice, bob model.Scope) {
	t.Helper()
	ctx := t.Context()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	var workspaceRow model.ExecutionWorkspace
	must(admin.Take(&workspaceRow, "execution_id = ?", ref.ExecutionID).Error)
	collector := stage
	collector.Phase = workspace.Collector
	collector.Name = workspace.ExpectedPhaseName(ref.ExecutionID, ref.Fence, workspace.Collector)
	collector.PodUID = uuid.NewString()
	collector.PlanDigest = strings.Repeat("1", 64)
	plan := workspace.PhasePlan{Phase: workspace.Collector, Name: collector.Name, Digest: collector.PlanDigest, RunSeconds: 30}
	must(worker.PlanPhase(ctx, ref, plan))
	must(worker.RequestPhaseCreate(ctx, ref, plan))
	must(worker.ObservePod(ctx, ref, collector))
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(e)
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	must(e)
	certificate, e := authority.Issue(ctx, workspace.New(b.db), ref, collector, csr, time.Now().Add(time.Minute))
	must(e)
	must(worker.RequestActivate(ctx, ref, collector))
	must(worker.ConfirmActivation(ctx, ref, collector))
	must(worker.RequestPhaseSecret(ctx, ref, collector))
	fp := sha256.Sum256(certificate.DER)
	secret := kube.WorkspacePhaseSecretReceipt{Name: collector.Name + "-transfer", UID: types.UID(uuid.NewString()), CertificateDigest: hex.EncodeToString(fp[:]), DataDigest: strings.Repeat("a", 64)}
	must(worker.ObservePhaseSecret(ctx, ref, collector, secret))
	store, e := artifact.NewResultStore(b.db, artifact.ResultKeyring{Active: "result", Keys: map[string][]byte{"result": bytes.Repeat([]byte{39}, 32)}}, b.github, b.GitHubCredentials(), artifact.DefaultResultConfig())
	must(e)
	parent := t.TempDir()
	must(os.Chmod(parent, 0700))
	h, e := b.workspaceCollectorHandler(authority.Verifier(), parent, store, keys)
	must(e)
	legacy, e := b.WorkspaceCollectorHandler(authority.Verifier(), parent, store)
	must(e)
	var current atomic.Pointer[http.Handler]
	current.Store(&h)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*current.Load()).ServeHTTP(w, r) }))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
	server.StartTLS()
	defer server.Close()
	client := inferenceClient(t, server, tls.Certificate{Certificate: [][]byte{certificate.DER}, PrivateKey: key})
	mount := t.TempDir()
	dest, e := artifact.MaterializeSnapshotTransfer(ctx, mount, bytes.NewReader(stageBytes), stageProof, artifact.DefaultLimits(), nil)
	must(e)
	must(os.Rename(dest, filepath.Join(mount, "source")))
	file := filepath.Join(mount, "source", "nested", "source.txt")
	root, e := os.OpenRoot(mount)
	must(e)
	defer root.Close()
	send := func(content, output string, want int) {
		t.Helper()
		must(os.WriteFile(file, []byte(content), 0600))
		snap, proof, e := artifact.CaptureWorkspaceTransfer(ctx, root, artifact.DefaultLimits(), nil)
		must(e)
		var body bytes.Buffer
		_, e = artifact.EncodeWorkspaceCollectorTransfer(ctx, &body, snap, proof.GitTree, []byte(output), artifact.DefaultLimits(), nil)
		must(e)
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+workspaceCollectorPath, &body)
		must(e)
		req.Header.Set("Content-Type", workspaceMediaType)
		req.Header.Set(workspaceProofHeader, encodeWorkspaceStageProof(proof))
		res, e := client.Do(req)
		must(e)
		_, e = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		must(e)
		if res.StatusCode != want {
			t.Fatalf("private collector status=%d want=%d", res.StatusCode, want)
		}
	}
	// Old collector and a retired keyring cannot collect the reserved mode.
	current.Store(&legacy)
	send("safe fixture edit\n", "safe output", 403)
	retired, e := runtimegrant.NewRuntimeCapabilityKeyring("other", map[string][]byte{"other": bytes.Repeat([]byte{11}, 32)})
	must(e)
	retiredHandler, e := b.workspaceCollectorHandler(authority.Verifier(), parent, store, retired)
	must(e)
	current.Store(&retiredHandler)
	send("safe fixture edit\n", "safe output", 403)
	current.Store(&h)
	for _, material := range []string{local, password, bearer, base64.StdEncoding.EncodeToString([]byte("opencode:" + password))} {
		send(material, "safe output", 400)
	}
	var count int64
	must(admin.Model(&model.ExecutionArtifact{}).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("credential-containing candidate persisted")
	}
	output := "synthetic result " + local + " " + password + " " + bearer + " " + base64.StdEncoding.EncodeToString([]byte("opencode:"+password))
	send("safe fixture edit\n", output, 204)
	var row model.ExecutionArtifact
	must(admin.Take(&row, "execution_id = ?", ref.ExecutionID).Error)
	if bytes.Contains(row.Ciphertext, []byte(local)) || bytes.Contains(row.Ciphertext, []byte("safe fixture edit")) {
		t.Fatal("retained artifact plaintext")
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	stopped := kube.WorkspacePhaseStopReceipt{Handle: kube.Handle{Name: collector.Name, UID: types.UID(collector.PodUID)}, PlanDigest: collector.PlanDigest, Kind: kube.WorkspacePhaseTerminated, NodeName: "fixture-node", ContainerID: "synthetic-collector", StartedAt: now.Add(-time.Second), FinishedAt: now, Phase: "Succeeded", Reason: "Completed"}
	raw, _ := json.Marshal(stopped)
	sum := sha256.Sum256(raw)
	stopped.Digest = hex.EncodeToString(sum[:])
	digest, e := worker.ObserveProviderStop(ctx, ref, collector, stopped)
	must(e)
	must(worker.RequestPhaseSecretRemoval(ctx, ref, collector, stopped, secret))
	must(worker.ObservePhaseSecretRemoved(ctx, ref, collector, stopped, secret))
	must(worker.ObserveAbsent(ctx, ref, collector, digest))
	must(store.ObserveWorkspaceResult(ctx, ref))
	var allocation kube.WorkspacePlan
	must(json.Unmarshal([]byte(workspaceRow.PlanJSON), &allocation))
	bound := kube.BoundWorkspace{Claim: kube.ClaimReceipt{Name: workspaceRow.ClaimName, UID: types.UID(workspaceRow.ClaimUID), PlanDigest: workspaceRow.PlanDigest}, PVName: workspaceRow.PVName, PVUID: types.UID(workspaceRow.PVUID), VolumeDigest: workspaceRow.VolumeDigest}
	reclaimDigest, e := kube.ReclaimDigest(allocation, bound)
	must(e)
	reclaim := kube.ReclaimProof{Bound: bound, Digest: reclaimDigest}
	must(worker.RequestReclaim(ctx, ref, reclaim))
	must(worker.ObserveReclaimed(ctx, ref, reclaim))
	must(store.FinishWorkspace(ctx, ref))
	got, e := store.Get(ctx, alice, ref.ExecutionID)
	must(e)
	if !got.TestOutputRedacted || !strings.Contains(got.TestOutput, "synthetic result") || !bytes.Contains(got.Patch, []byte("safe fixture edit")) {
		t.Fatal("missing private result")
	}
	for _, v := range []string{local, password, bearer, base64.StdEncoding.EncodeToString([]byte("opencode:" + password))} {
		if strings.Contains(got.TestOutput, v) {
			t.Fatal("retained local capability")
		}
	}
	if _, e = store.Get(ctx, bob, ref.ExecutionID); e == nil {
		t.Fatal("foreign owner result")
	}
}
