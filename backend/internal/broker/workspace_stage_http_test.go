package broker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	"k8s.io/apimachinery/pkg/types"
)

func prepareWorkspaceStage(t *testing.T, f *githubBrokerFixture, ref SourceStageRef, authority *workspace.PhaseAuthority) (*workspace.Journal, workspace.Ref, workspace.PhaseIdentity, tls.Certificate) {
	t.Helper()
	var session model.Session
	if e := f.f.db.Take(&session, "id = ?", ref.SessionID).Error; e != nil {
		t.Fatal(e)
	}
	for _, op := range []func() error{
		func() error { return f.f.db.Model(&session).Update("execution_adapter", model.WorkspaceAdapter).Error },
		func() error {
			return f.f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", ref.ExecutionID).Updates(map[string]any{"adapter": model.WorkspaceAdapter, "reserved_size": session.RunnerSize, "reserved_cpu_milli": session.CPUMilli, "reserved_memory_mib": session.MemoryMiB}).Error
		},
	} {
		if e := op(); e != nil {
			t.Fatal(e)
		}
	}
	j := workspace.New(f.f.db)
	r := workspace.Ref{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, HolderID: ref.HolderID, Fence: ref.Fence, Binding: ref.Binding}
	plan := kube.WorkspacePlan{Namespace: "delegrove-sandbox-stage-fixture", NamespaceUID: types.UID(uuid.NewString()), ExecutionID: r.ExecutionID, LaunchFence: r.Fence, SizeMiB: min(session.ScratchMiB/2, 64), Storage: kube.WorkspaceStorage{ClassName: "fixture-csi", ClassUID: types.UID(uuid.NewString()), ClassDigest: strings.Repeat("a", 64), DriverName: "fixture.csi.example", DriverUID: types.UID(uuid.NewString()), DriverDigest: strings.Repeat("b", 64), Filesystem: "ext4", MaxMiB: 4096}}
	d, e := plan.Digest()
	if e != nil {
		t.Fatal(e)
	}
	bound := kube.BoundWorkspace{Claim: kube.ClaimReceipt{Name: plan.ClaimName(), UID: types.UID(uuid.NewString()), PlanDigest: d}, PVName: "fixture-pv", PVUID: types.UID(uuid.NewString()), VolumeDigest: strings.Repeat("c", 64)}
	p := workspace.PhasePlan{Phase: workspace.Stage, Name: workspace.ExpectedPhaseName(r.ExecutionID, r.Fence, workspace.Stage), Digest: strings.Repeat("d", 64), RunSeconds: 60}
	id := workspace.PhaseIdentity{ExecutionID: r.ExecutionID, Binding: r.Binding, LaunchFence: r.Fence, NamespaceUID: string(plan.NamespaceUID), ClaimUID: string(bound.Claim.UID), PVUID: string(bound.PVUID), VolumeDigest: bound.VolumeDigest, Phase: p.Phase, Name: p.Name, PlanDigest: p.Digest, PodUID: uuid.NewString()}
	ctx := t.Context()
	for _, op := range []func() error{
		func() error { return j.PlanAllocation(ctx, r, plan) },
		func() error { return j.RequestClaimCreate(ctx, r) },
		func() error { return j.ObserveClaim(ctx, r, bound.Claim) },
		func() error { return j.ObserveBound(ctx, r, bound) },
		func() error { return j.PlanPhase(ctx, r, p) },
		func() error { return j.RequestPhaseCreate(ctx, r, p) },
		func() error { return j.ObservePod(ctx, r, id) },
	} {
		if e := op(); e != nil {
			t.Fatal(e)
		}
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := authority.Issue(ctx, j, r, id, csr, time.Now().Add(2*time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	return j, r, id, tls.Certificate{Certificate: [][]byte{cert.DER}, PrivateKey: key}
}

func TestBrokerGitHubWorkspaceStageMTLSHandoff(t *testing.T) {
	f := makeGitHubBrokerFixture(t)
	b := f.f.b
	f.put(t, f.f.alice, 0, githubAliceToken)
	f.put(t, f.f.bob, 0, githubBobToken)
	ca := makeWorkloadCA(t)
	a, e := workspace.NewPhaseAuthority(ca.cert, ca.key)
	if e != nil {
		t.Fatal(e)
	}
	ref := f.claim(t, f.f.alice, f.a, f.a.commit)
	j, r, id, credential := prepareWorkspaceStage(t, f, ref, a)
	parent := t.TempDir()
	if e := os.Chmod(parent, 0700); e != nil {
		t.Fatal(e)
	}
	h, e := b.WorkspaceStageHandler(a.Verifier(), parent)
	if e != nil {
		t.Fatal(e)
	}
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
	s.StartTLS()
	defer s.Close()
	client := inferenceClient(t, s, credential)
	do := func(c *http.Client, method, path, proof string, want int) []byte {
		t.Helper()
		req, e := http.NewRequestWithContext(t.Context(), method, s.URL+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		if proof != "" {
			req.Header.Set(workspaceProofHeader, proof)
		}
		res, e := c.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		data, e := io.ReadAll(res.Body)
		if e != nil {
			t.Fatal(e)
		}
		if res.StatusCode != want {
			t.Fatalf("%s status %d want %d", path, res.StatusCode, want)
		}
		return data
	}
	if _, e := b.StageGitHubSource(t.Context(), ref, parent, artifact.DefaultLimits(), nil); e == nil {
		t.Fatal("private workspace source without phase certificate accepted")
	}
	before := f.reads.Load()
	do(client, "GET", workspaceStagePath, "", 403)
	if f.reads.Load() != before {
		t.Fatal("gated phase accessed provider")
	}
	if e = j.RequestActivate(t.Context(), r, id); e != nil {
		t.Fatal(e)
	}
	if e = j.ConfirmActivation(t.Context(), r, id); e != nil {
		t.Fatal(e)
	}
	do(client, "GET", workspaceStagePath, "", 403)
	if e = j.RequestPhaseSecret(t.Context(), r, id); e != nil {
		t.Fatal(e)
	}
	inference := inferenceClient(t, s, ca.credential(t, ExecutionRef{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, HolderID: ref.HolderID, Fence: ref.Fence, PodUID: id.PodUID, Binding: ref.Binding}))
	do(inference, "GET", workspaceStagePath, "", 401)
	do(client, "POST", workspaceStageAckPath, "bad", 400)
	do(client, "GET", workspaceStagePath+"?repository=wrong", "", 400)
	do(client, "GET", "/v1/models", "", 404)
	if f.reads.Load() != before {
		t.Fatal("unauthorized requests accessed provider")
	}
	// Disposable migration-owner fixture simulates a mistakenly admitted
	// ordinary stage for a later execution. It must not read Git source
	// or fall back to the original tree until resume is qualified.
	predecessor := model.Execution{ID: uuid.New(), SessionID: ref.SessionID, OwnerID: &f.f.alice.Owner, TeamID: &f.f.alice.Team, Status: model.Suspended}
	f.mutate(t, func(tx *gorm.DB) error { return tx.Create(&predecessor).Error })
	do(client, "GET", workspaceStagePath, "", 403)
	if f.reads.Load() != before {
		t.Fatal("unqualified resume read upstream source")
	}
	f.mutate(t, func(tx *gorm.DB) error { return tx.Delete(&predecessor).Error })
	res, e := client.Get(s.URL + workspaceStagePath)
	if e != nil {
		t.Fatal(e)
	}
	if res.StatusCode != 200 {
		data, _ := io.ReadAll(res.Body)
		res.Body.Close()
		t.Fatalf("stage status %d %q", res.StatusCode, data)
	}
	proof, e := decodeWorkspaceStageProof(res.Header.Values(workspaceProofHeader))
	if e != nil || proof.GitTree != f.a.tree {
		t.Fatal("incorrect source proof", e)
	}
	data, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil {
		t.Fatal("stream incomplete", e)
	}
	if bytes.Contains(data, []byte(githubAliceToken)) || bytes.Contains(data, []byte(githubBobToken)) {
		t.Fatal("provider token entered transfer")
	}
	if _, e = artifact.DecodeSnapshotTransfer(t.Context(), bytes.NewReader(data), proof, artifact.DefaultLimits(), nil); e != nil {
		t.Fatal("bad stage wire", e)
	}
	dest, e := artifact.MaterializeSnapshotTransfer(t.Context(), t.TempDir(), bytes.NewReader(data), proof, artifact.DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	got, e := os.ReadFile(filepath.Join(dest, "nested", "source.txt"))
	if e != nil || !strings.Contains(string(got), "alice") {
		t.Fatal("wrong staged bytes", e)
	}
	var receipt model.ExecutionWorkspace
	if e = f.f.db.Take(&receipt, "execution_id = ?", ref.ExecutionID).Error; e != nil || receipt.StageSenderDigest == "" || receipt.StageReceiverDigest != "" {
		t.Fatal("sender evidence not committed exactly once", e)
	}
	bad := proof
	bad.WireSHA256 = strings.Repeat("0", 64)
	do(client, "POST", workspaceStageAckPath, encodeWorkspaceStageProof(bad), 403)
	f.mode.Store("revoked")
	do(client, "POST", workspaceStageAckPath, encodeWorkspaceStageProof(proof), 403)
	f.mode.Store("")
	do(client, "POST", workspaceStageAckPath, encodeWorkspaceStageProof(proof), 204)
	do(client, "POST", workspaceStageAckPath, encodeWorkspaceStageProof(proof), 204)
	if e = f.f.db.Take(&receipt, "execution_id = ?", ref.ExecutionID).Error; e != nil || receipt.StageSenderDigest != receipt.StageReceiverDigest {
		t.Fatal("receipt mismatch", e)
	}
	do(client, "GET", workspaceStagePath, "", 409)
	if entries, e := os.ReadDir(parent); e != nil || len(entries) != 0 {
		t.Fatal("staging directory leaked", e)
	}
	// Revocation is enforced before receipt write and on duplicate GET,
	// not only by the TLS leaf's still-valid signature.
	f.mutate(t, func(tx *gorm.DB) error {
		return tx.Model(&model.Session{}).Where("id = ?", ref.SessionID).Update("status", model.CancelRequested).Error
	})
	do(client, "POST", workspaceStageAckPath, encodeWorkspaceStageProof(proof), 403)
	do(client, "GET", workspaceStagePath, "", 403)
}
