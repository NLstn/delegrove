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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/api"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	"k8s.io/apimachinery/pkg/types"
)

type dropSuspendedAck struct{ http.ResponseWriter }

func (w dropSuspendedAck) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w dropSuspendedAck) WriteHeader(status int) {
	if status == http.StatusNoContent {
		status = http.StatusServiceUnavailable
	}
	w.ResponseWriter.WriteHeader(status)
}

// The provider is synthetic; the complete current collector mTLS, fresh
// upstream source, exact native proof, restricted DB roles and encrypted
// tree/manifest/receipt persistence are real.
func testSuspendedFullTreeCollector(t *testing.T, b *Broker, admin *gorm.DB, worker *workspace.Journal, ref workspace.Ref, stage workspace.PhaseIdentity, stageBytes []byte, stageProof artifact.TransferProof, ca workloadCA, authority *workspace.PhaseAuthority, controllerCA workloadCA, keys *runtimegrant.RuntimeCapabilityKeyring, nativeKeys *interactive.Keyring, secrets runtimegrant.RuntimeGrantSecrets, f *githubBrokerFixture, inference *inferenceFixture, opts privateInteractiveFixtureOptions, lifecycle *managementNativeFixture) {
	interruptTransfer, typedRestore, denyDelivery, admissionCase := opts.interruptTransfer, opts.typedRestore, opts.denyDelivery, opts.admissionCase
	t.Helper()
	ctx := t.Context()
	must := func(e error) {
		t.Helper()
		if e != nil {
			_, _, line, _ := runtime.Caller(1)
			t.Fatalf("suspended collector fixture line %d: %v", line, e)
		}
	}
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
	rootKeys := artifact.ResultKeyring{Active: "result", Keys: map[string][]byte{"result": bytes.Repeat([]byte{39}, 32)}}
	store, e := artifact.NewResultStore(b.db, rootKeys, b.github, b.GitHubCredentials(), artifact.DefaultResultConfig())
	must(e)
	cipher, e := artifact.NewWorkspaceCheckpointCipher(rootKeys)
	must(e)
	parent := t.TempDir()
	must(os.Chmod(parent, 0700))
	h, e := b.workspaceCollectorHandler(authority.Verifier(), parent, store, keys, &suspendedCollectionKeys{native: nativeKeys, workspace: cipher})
	must(e)
	legacy, e := b.workspaceCollectorHandler(authority.Verifier(), parent, store, keys)
	must(e)
	var current atomic.Pointer[http.Handler]
	current.Store(&h)
	var drop atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if drop.Swap(false) {
			(*current.Load()).ServeHTTP(dropSuspendedAck{w}, r)
			return
		}
		(*current.Load()).ServeHTTP(w, r)
	}))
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
	send := func(content, output string, want int) artifact.TransferProof {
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
			t.Fatalf("suspended collector status=%d want %d", res.StatusCode, want)
		}
		return proof
	}
	current.Store(&legacy)
	send("safe fixture edit\n", artifact.WorkspaceSuspendedOutput, 403)
	current.Store(&h)
	send("safe fixture edit\n", "ordinary completion marker", 403)
	send(secrets.LocalCapability, artifact.WorkspaceSuspendedOutput, 400)
	f.mode.Store("revoked")
	send("safe fixture edit\n", artifact.WorkspaceSuspendedOutput, 403)
	f.mode.Store("")
	// A stale local model entitlement blocks collection even though the
	// source connection and old encrypted checkpoint still match.
	var grant model.InteractiveRuntimeGrant
	must(admin.Take(&grant, "execution_id = ?", ref.ExecutionID).Error)
	pin := grant.ModelPin()
	must(admin.Model(&model.Connection{}).Where("id = ?", pin.ConnectionID).Update("revision", pin.ConnectionRevision+1).Error)
	send("safe fixture edit\n", artifact.WorkspaceSuspendedOutput, 403)
	must(admin.Model(&model.Connection{}).Where("id = ?", pin.ConnectionID).Update("revision", pin.ConnectionRevision).Error)
	var count int64
	must(admin.Model(&model.InteractiveWorkspaceCheckpoint{}).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("rejected collector persisted checkpoint")
	}
	drop.Store(true)
	exact := send("safe fixture edit\n", artifact.WorkspaceSuspendedOutput, 503)
	var receipt model.InteractiveWorkspaceCheckpointProof
	must(admin.Take(&receipt, "execution_id = ?", ref.ExecutionID).Error)
	send("safe fixture edit\n", artifact.WorkspaceSuspendedOutput, 204)
	var retry model.InteractiveWorkspaceCheckpointProof
	must(admin.Take(&retry, "execution_id = ?", ref.ExecutionID).Error)
	if retry != receipt {
		t.Fatal("exact collection retry changed immutable proof")
	}
	send("different fixture edit\n", artifact.WorkspaceSuspendedOutput, 403)
	must(admin.Model(&model.ExecutionArtifact{}).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("suspend created ordinary review artifact")
	}
	var wr model.ExecutionWorkspace
	must(admin.Take(&wr, "execution_id = ?", ref.ExecutionID).Error)
	if wr.CollectorDigest != receipt.CollectorDigest || wr.ArtifactID != nil || wr.ReclaimRequestedAt != nil {
		t.Fatal("incorrect collection receipt or premature reclaim")
	}
	// Re-open with a fresh actual approved source and no externally
	// supplied result proof. The exact expected fields are independently
	// recovered from the private source/stop/collection records.
	var sourceRow model.SourceStageReceipt
	must(admin.Take(&sourceRow, "execution_id = ?", ref.ExecutionID).Error)
	var stop model.InteractiveSuspendStopProof
	must(admin.Take(&stop, "execution_id = ?", ref.ExecutionID).Error)
	var phase model.WorkspacePhase
	must(admin.Take(&phase, "execution_id = ? AND phase = ?", ref.ExecutionID, workspace.Agent).Error)
	base, e := b.github.Stage(ctx, parent, f.a.binding, f.a.commit, githubAliceToken, artifact.DefaultLimits(), nil)
	must(e)
	defer base.Close()
	partial := artifact.WorkspaceCheckpointExpectation{Scope: artifact.WorkspaceCheckpointScope{SessionID: ref.SessionID, ExecutionID: ref.ExecutionID, OwnerID: f.f.alice.Owner, TeamID: f.f.alice.Team, Fence: ref.Fence, GrantGeneration: stop.GrantGeneration, CheckpointID: stop.CheckpointID}, Installation: ref.Binding, Source: f.a.binding, BaseCommit: f.a.commit, Base: stageProof, StageID: sourceRow.StageID, TerminalDigest: phase.TerminalDigest, CollectorDigest: wr.CollectorDigest, ReservationTag: stop.IntentTag, NativeContentTag: stop.NativeTag}
	canaries := append(secrets.Canaries(), []byte(githubAliceToken))
	recovered, e := cipher.RecoverProvenWorkspaceExpectation(ctx, b.db, base, partial, time.Now(), artifact.DefaultLimits(), canaries)
	must(e)
	if recovered.Result != exact {
		t.Fatal("recovered tree proof differed from exact actual transfer")
	}
	frame, e := cipher.OpenProvenWorkspaceCheckpoint(ctx, b.db, base, recovered, time.Now(), artifact.DefaultLimits(), canaries)
	must(e)
	defer clear(frame)
	fresh := t.TempDir()
	recoveredDir, e := artifact.MaterializeSnapshotTransfer(ctx, fresh, bytes.NewReader(frame), exact, artifact.DefaultLimits(), canaries)
	must(e)
	got, e := os.ReadFile(filepath.Join(recoveredDir, "nested", "source.txt"))
	must(e)
	if string(got) != "safe fixture edit\n" {
		t.Fatal("wrong encrypted full tree recovered")
	}
	// The receipt alone never releases capacity or authorizes storage
	// deletion. Require all positive provider terminal/absence receipts.
	var allocation kube.WorkspacePlan
	must(json.Unmarshal([]byte(wr.PlanJSON), &allocation))
	bound := kube.BoundWorkspace{Claim: kube.ClaimReceipt{Name: wr.ClaimName, UID: types.UID(wr.ClaimUID), PlanDigest: wr.PlanDigest}, PVName: wr.PVName, PVUID: types.UID(wr.PVUID), VolumeDigest: wr.VolumeDigest}
	if e = worker.CanReclaim(ctx, ref, bound); e == nil {
		t.Fatal("collection receipt permitted reclaim before collector stop")
	}
	finished := time.Now().UTC().Truncate(time.Microsecond)
	provider := kube.WorkspacePhaseStopReceipt{Handle: kube.Handle{Name: collector.Name, UID: types.UID(collector.PodUID)}, PlanDigest: collector.PlanDigest, Kind: kube.WorkspacePhaseTerminated, NodeName: "fixture-node", ContainerID: "synthetic-suspended-collector", StartedAt: finished.Add(-time.Second), FinishedAt: finished, Phase: "Succeeded", Reason: "Completed"}
	raw, _ := json.Marshal(provider)
	sum := sha256.Sum256(raw)
	provider.Digest = hex.EncodeToString(sum[:])
	digest, e := worker.ObserveProviderStop(ctx, ref, collector, provider)
	must(e)
	must(worker.RequestPhaseSecretRemoval(ctx, ref, collector, provider, secret))
	must(worker.ObservePhaseSecretRemoved(ctx, ref, collector, provider, secret))
	must(worker.ObserveAbsent(ctx, ref, collector, digest))
	// The worker cannot alter the receipt; simulate corruption solely
	// with the synthetic migration owner to exercise fail-closed checks.
	must(admin.Model(&model.InteractiveWorkspaceCheckpointProof{}).Where("execution_id = ?", ref.ExecutionID).Update("collector_digest", strings.Repeat("0", 64)).Error)
	if e = worker.CanReclaim(ctx, ref, bound); e == nil {
		t.Fatal("wrong durable collection proof allowed reclaim")
	}
	must(admin.Model(&model.InteractiveWorkspaceCheckpointProof{}).Where("execution_id = ?", ref.ExecutionID).Update("collector_digest", receipt.CollectorDigest).Error)
	// The collection proof alone is not enough: control must actually
	// reopen both encrypted candidates under fresh source entitlement.
	if e = worker.CanReclaim(ctx, ref, bound); e == nil {
		t.Fatal("unverified ciphertext allowed reclaim")
	}
	settlement := &suspensionSettlement{broker: b, parent: parent, keys: keys, checkpoints: &suspendedCollectionKeys{native: nativeKeys, workspace: cipher}}
	handler, e := workspaceResultControllerHandler(controllerCA.cert, store, settlement)
	must(e)
	controlServer := httptest.NewUnstartedServer(handler)
	controlServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: controllerCA.pool}
	controlServer.StartTLS()
	defer controlServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(controlServer.Certificate())
	ctl, e := NewControllerClient(controlServer.URL, roots, controllerCA.pool, controllerCredential(t, controllerCA, ref.Binding, ref.HolderID))
	must(e)
	defer ctl.Close()
	wrong, e := NewControllerClient(controlServer.URL, roots, controllerCA.pool, controllerCredential(t, controllerCA, ref.Binding, uuid.New()))
	must(e)
	defer wrong.Close()
	if e = wrong.ObserveWorkspaceSuspension(ctx, ref); e == nil {
		t.Fatal("foreign controller verified checkpoint")
	}
	f.mode.Store("revoked")
	if e = ctl.ObserveWorkspaceSuspension(ctx, ref); e == nil {
		t.Fatal("revoked source verified checkpoint")
	}
	f.mode.Store("")
	must(ctl.ObserveWorkspaceSuspension(ctx, ref))
	var verified model.ExecutionWorkspace
	must(admin.Take(&verified, "execution_id = ?", ref.ExecutionID).Error)
	if verified.SuspendVerifiedAt == nil || verified.SuspendReceiptTag != receipt.ReceiptTag {
		t.Fatal("missing durable authenticated marker")
	}
	must(ctl.ObserveWorkspaceSuspension(ctx, ref))
	var markerRetry model.ExecutionWorkspace
	must(admin.Take(&markerRetry, "execution_id = ?", ref.ExecutionID).Error)
	if markerRetry.SuspendVerifiedAt == nil || !markerRetry.SuspendVerifiedAt.Equal(*verified.SuspendVerifiedAt) {
		t.Fatal("verification retry renewed marker")
	}
	must(worker.CanReclaim(ctx, ref, bound))
	reclaimDigest, e := kube.ReclaimDigest(allocation, bound)
	must(e)
	reclaim := kube.ReclaimProof{Bound: bound, Digest: reclaimDigest}
	must(worker.RequestReclaim(ctx, ref, reclaim))
	must(worker.ObserveReclaimed(ctx, ref, reclaim))
	must(workspace.New(b.db).FinalizationReady(ctx, ref))
	// The ordinary result finalizer must still refuse suspension; the
	// dedicated encrypted-candidate settlement is a subsequent step.
	if e = store.FinishWorkspace(ctx, ref); e == nil {
		t.Fatal("ordinary finalizer settled suspension")
	}
	var lease model.WorkerLease
	must(admin.Take(&lease, "execution_id = ?", ref.ExecutionID).Error)
	if lease.Phase != workspace.Cleaning || lease.Result != model.Suspended {
		t.Fatal("premature allocation release")
	}
	must(admin.Model(&model.ExecutionUsage{}).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("premature usage settlement")
	}
	must(ctl.FinishWorkspaceSuspension(ctx, ref))
	must(admin.Take(&lease, "execution_id = ?", ref.ExecutionID).Error)
	var session model.Session
	var execution model.Execution
	var usage model.ExecutionUsage
	must(admin.Take(&session, "id = ?", ref.SessionID).Error)
	must(admin.Take(&execution, "id = ?", ref.ExecutionID).Error)
	must(admin.Take(&usage, "execution_id = ?", ref.ExecutionID).Error)
	if lease.Phase != "terminal" || lease.Result != model.Suspended || session.Status != model.Suspended || execution.Status != model.Suspended || execution.FinishedAt == nil || usage.Outcome != model.Suspended || usage.EndReason != model.UsageSuspended || usage.AllocatedMicros == nil {
		t.Fatal("suspended settlement not exactly recorded")
	}
	_ = ctl.FinishWorkspaceSuspension(ctx, ref)
	must(admin.Model(&model.ExecutionUsage{}).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
	if count != 1 {
		t.Fatal("suspension usage settled twice")
	}
	// A later independently authenticated owner can qualify the exact
	// retained suspension without reviving the old terminal lease.
	scopePin := runtimegrant.Scope{SessionID: ref.SessionID, ExecutionID: ref.ExecutionID, OwnerID: f.f.alice.Owner, TeamID: f.f.alice.Team, Fence: ref.Fence}
	owner := interactiveOwnerProof{scope: scopePin, check: func(*gorm.DB) error { return nil }}
	retained, e := b.verifyRetainedSuspension(ctx, owner, keys, nativeKeys, cipher, parent)
	must(e)
	if retained.proof.ReceiptTag != receipt.ReceiptTag || retained.native.CheckpointID != stop.CheckpointID || retained.partial.Result != (artifact.TransferProof{}) {
		t.Fatal("retained checkpoint evidence changed or leaked result proof")
	}
	foreign := owner
	foreign.scope.OwnerID = f.f.bob.Owner
	foreign.scope.TeamID = f.f.bob.Team
	if _, e = b.verifyRetainedSuspension(ctx, foreign, keys, nativeKeys, cipher, parent); e == nil {
		t.Fatal("foreign owner qualified retained suspension")
	}
	f.mode.Store("revoked")
	if _, e = b.verifyRetainedSuspension(ctx, owner, keys, nativeKeys, cipher, parent); e == nil {
		t.Fatal("revoked source reopened retained suspension")
	}
	f.mode.Store("")
	must(admin.Model(&model.Connection{}).Where("id = ?", pin.ConnectionID).Update("revision", pin.ConnectionRevision+1).Error)
	if _, e = b.verifyRetainedSuspension(ctx, owner, keys, nativeKeys, cipher, parent); e == nil {
		t.Fatal("stale model generation qualified retained suspension")
	}
	must(admin.Model(&model.Connection{}).Where("id = ?", pin.ConnectionID).Update("revision", pin.ConnectionRevision).Error)
	// Old or corrupt receipt must not become authority for a new
	// execution. This fixture uses the migration owner for corruption.
	must(admin.Model(&model.InteractiveWorkspaceCheckpointProof{}).Where("execution_id = ?", ref.ExecutionID).Update("receipt_tag", strings.Repeat("0", 64)).Error)
	if _, e = b.verifyRetainedSuspension(ctx, owner, keys, nativeKeys, cipher, parent); e == nil {
		t.Fatal("tampered retained receipt qualified")
	}
	must(admin.Model(&model.InteractiveWorkspaceCheckpointProof{}).Where("execution_id = ?", ref.ExecutionID).Update("receipt_tag", receipt.ReceiptTag).Error)
	must(admin.Model(&model.Execution{}).Where("session_id = ?", ref.SessionID).Count(&count).Error)
	if count != 1 {
		t.Fatal("read-only retained proof admitted replacement execution")
	}
	if lifecycle != nil && opts.abandonCase {
		// Public OData Cancel is owner-scoped and uses the same policy lock as
		// the actual signed private resume route. No lifecycle rows are forged.
		gateway, e := api.NewShared(admin)
		must(e)
		path := "/odata/Sessions(" + ref.SessionID.String() + ")/Delegrove.Cancel"
		cancel := func(owner model.Scope, want int) {
			t.Helper()
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
			req = req.WithContext(model.WithScope(req.Context(), owner))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			gateway.ServeHTTP(w, req)
			if w.Code != want {
				t.Fatalf("suspended cancellation status %d want %d", w.Code, want)
			}
		}
		cancel(f.f.bob, 404)
		cancel(f.f.alice, 204)
		cancel(f.f.alice, 204)
		if _, e := lifecycle.client.Resume(ctx, lifecycle.login, lifecycle.scope, uuid.New()); !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("cancelled suspended session resumed", e)
		}
		page, e := lifecycle.client.Replay(ctx, lifecycle.login, lifecycle.scope, 0)
		must(e)
		if len(page.Items) == 0 {
			t.Fatal("cancelled retained history lost")
		}
		var logical model.Session
		var historic model.Execution
		var after model.ExecutionUsage
		must(admin.Take(&logical, "id=?", ref.SessionID).Error)
		must(admin.Take(&historic, "id=?", ref.ExecutionID).Error)
		must(admin.Take(&after, "execution_id=?", ref.ExecutionID).Error)
		if logical.Status != model.Cancelled || historic.Status != model.Suspended || after.Outcome != usage.Outcome || after.EndReason != usage.EndReason || after.AllocatedMicros == nil || *after.AllocatedMicros != *usage.AllocatedMicros {
			t.Fatal("cancellation rewrote old settlement")
		}
		must(admin.Model(&model.InteractiveResumeIntent{}).Where("session_id=?", ref.SessionID).Count(&count).Error)
		if count != 0 {
			t.Fatal("cancelled session retained new resume intent")
		}
		return
	}
	if lifecycle != nil {
		m := lifecycle
		req := uuid.New()
		if _, e := m.client.Resume(ctx, m.foreignLogin, m.foreignScope, req); !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("foreign owner queued resume", e)
		}
		f.mode.Store("revoked")
		if _, e := m.client.Resume(ctx, m.login, m.scope, req); !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("revoked source queued resume", e)
		}
		f.mode.Store("")
		original := model.PlatformQuota{ID: 1, Config: access.DefaultPlatformQuota()}
		if e := admin.Take(&original, "id=1").Error; e != nil && !errors.Is(e, gorm.ErrRecordNotFound) {
			t.Fatal(e)
		}
		disabled := original
		zero := int64(0)
		disabled.Config.UserCeiling.Queued = &zero
		must(admin.Save(&disabled).Error)
		var blocked *mw.ResumeBlock
		if _, e := m.client.Resume(ctx, m.login, m.scope, req); !errors.As(e, &blocked) || blocked.Code() != mw.ResumePolicyDisabled || !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("wrong safe quota-disabled resume explanation", e)
		}
		must(admin.Save(&original).Error)
		must(admin.Model(&model.InteractiveResumeIntent{}).Where("session_id=?", ref.SessionID).Count(&count).Error)
		if count != 0 {
			t.Fatal("failed atomic resume retained an intent")
		}
		if opts.disconnectCase {
			// Revoke the actual synthetic model connection through the owner
			// broker, not by tampering with checkpoint ciphertext or forging
			// the retained grant. A disconnected model cannot be silently
			// replaced when resuming the exact immutable environment.
			view, err := f.f.b.Disconnect(ctx, f.f.alice, "litellm-personal", pin.ConnectionRevision)
			must(err)
			if view.State != "disconnected" || view.Revision != pin.ConnectionRevision+1 {
				t.Fatal("synthetic model connection did not disconnect")
			}
			if _, err = m.client.Resume(ctx, m.login, m.scope, req); !errors.Is(err, interactive.ErrDenied) {
				t.Fatal("disconnected model connection admitted resume", err)
			}
			for _, table := range []any{&model.Execution{}, &model.WorkerLease{}, &model.InteractiveRuntimeGrant{}, &model.ExecutionUsage{}} {
				must(admin.Model(table).Where("session_id=?", ref.SessionID).Count(&count).Error)
				if count != 1 {
					t.Fatalf("disconnected resume changed historical rows for %T", table)
				}
			}
			must(admin.Model(&model.InteractiveResumeIntent{}).Where("session_id=?", ref.SessionID).Count(&count).Error)
			if count != 0 {
				t.Fatal("disconnected resume created an intent")
			}
			var logical model.Session
			must(admin.Take(&logical, "id=?", ref.SessionID).Error)
			if logical.Status != model.Suspended {
				t.Fatal("denied resume changed suspended lifecycle")
			}
			return
		}
		type reply struct {
			v mw.ResumeAccepted
			e error
		}
		ch := make(chan reply, 2)
		for range 2 {
			go func() { v, e := m.client.Resume(ctx, m.login, m.scope, req); ch <- reply{v, e} }()
		}
		accepted := 0
		var admitted uuid.UUID
		for range 2 {
			r := <-ch
			if r.e == nil {
				if !r.v.Valid(req, ref.ExecutionID) {
					t.Fatal("invalid typed accepted successor")
				}
				admitted = r.v.ExecutionID
				accepted++
			} else if !errors.Is(r.e, interactive.ErrDenied) && !errors.Is(r.e, interactive.ErrConflict) {
				t.Fatal(r.e)
			}
		}
		if accepted != 1 {
			t.Fatal("concurrent typed admission count", accepted)
		}
		var queued model.Session
		var successor model.Execution
		var admission model.WorkspaceResumeAdmission
		must(admin.Take(&queued, "id=?", ref.SessionID).Error)
		must(admin.Take(&successor, "id=?", admitted).Error)
		must(admin.Take(&admission, "execution_id=?", admitted).Error)
		if queued.Status != model.Queued || successor.Status != model.Queued || successor.StartedAt != nil || admission.PredecessorExecutionID != ref.ExecutionID {
			t.Fatal("typed resume not atomically queued")
		}
		must(admin.Model(&model.WorkerLease{}).Where("session_id=?", ref.SessionID).Count(&count).Error)
		if count != 1 {
			t.Fatal("typed resume reserved compute")
		}
		must(admin.Model(&model.InteractiveRuntimeGrant{}).Where("session_id=?", ref.SessionID).Count(&count).Error)
		if count != 1 {
			t.Fatal("typed resume minted live grant")
		}
		if _, e := m.client.Resume(ctx, m.login, m.scope, uuid.New()); e == nil {
			t.Fatal("second successor admitted")
		}
		return
	}
	// Resume intent only: every request reopens both actual retained
	// candidates under current owner/source/model authorization. This
	// must not yet create a new execution or grant a live capability.
	requestID := uuid.New()
	if _, e := b.reserveRetainedResume(ctx, foreign, keys, nativeKeys, cipher, parent, requestID); e == nil {
		t.Fatal("foreign owner reserved resume")
	}
	if _, e := b.reserveRetainedResume(ctx, owner, keys, nativeKeys, cipher, parent, uuid.Nil); e == nil {
		t.Fatal("empty resume request accepted")
	}
	type reserved struct {
		r interactive.ResumeReservation
		e error
	}
	results := make(chan reserved, 2)
	for range 2 {
		go func() {
			r, e := b.reserveRetainedResume(ctx, owner, keys, nativeKeys, cipher, parent, requestID)
			results <- reserved{r, e}
		}()
	}
	first, second := <-results, <-results
	must(first.e)
	must(second.e)
	if first.r != second.r || first.r.RequestID != requestID || first.r.SuccessorExecutionID == uuid.Nil || first.r.SuccessorExecutionID == ref.ExecutionID || first.r.ExpiresMillis != min(retained.native.RetainUntilMillis, receipt.ExpiresMillis) {
		t.Fatal("resume retries did not recover exact immutable intent")
	}
	if _, e := b.reserveRetainedResume(ctx, owner, keys, nativeKeys, cipher, parent, uuid.New()); e == nil {
		t.Fatal("conflicting request reserved a second successor")
	}
	f.mode.Store("revoked")
	if _, e := b.reserveRetainedResume(ctx, owner, keys, nativeKeys, cipher, parent, requestID); e == nil {
		t.Fatal("revoked source replayed resume intent")
	}
	f.mode.Store("")
	must(admin.Model(&model.Connection{}).Where("id = ?", pin.ConnectionID).Update("revision", pin.ConnectionRevision+1).Error)
	if _, e := b.reserveRetainedResume(ctx, owner, keys, nativeKeys, cipher, parent, requestID); e == nil {
		t.Fatal("changed model pin replayed resume intent")
	}
	must(admin.Model(&model.Connection{}).Where("id = ?", pin.ConnectionID).Update("revision", pin.ConnectionRevision).Error)
	var intent model.InteractiveResumeIntent
	must(admin.Take(&intent, "predecessor_execution_id = ?", ref.ExecutionID).Error)
	originalIntentTag := intent.IntentTag
	must(admin.Model(&model.InteractiveResumeIntent{}).Where("predecessor_execution_id = ?", ref.ExecutionID).Update("intent_tag", strings.Repeat("0", 64)).Error)
	if _, e := b.reserveRetainedResume(ctx, owner, keys, nativeKeys, cipher, parent, requestID); e == nil {
		t.Fatal("tampered intent was recovered")
	}
	must(admin.Model(&model.InteractiveResumeIntent{}).Where("predecessor_execution_id = ?", ref.ExecutionID).Update("intent_tag", originalIntentTag).Error)
	actual, e := b.reserveRetainedResume(ctx, owner, keys, nativeKeys, cipher, parent, requestID)
	must(e)
	if actual != first.r {
		t.Fatal("retry changed reservation")
	}
	for _, table := range []any{&model.Execution{}, &model.WorkerLease{}, &model.InteractiveCursor{}, &model.InteractiveRuntimeGrant{}, &model.InteractiveResumeIntent{}, &model.ExecutionUsage{}} {
		must(admin.Model(table).Where("session_id = ?", ref.SessionID).Count(&count).Error)
		if count != 1 {
			t.Fatalf("reservation created or lost a row for %T", table)
		}
	}

	if admin.Dialector.Name() == "postgres" {
		// The actual independent database role still cannot insert an
		// arbitrary execution. Only the exact existing intent may create
		// its predetermined, idle, non-claimable pending successor.
		var wrong uuid.UUID
		if e := b.db.Raw("SELECT prepare_interactive_resume_execution(?,?,?)", ref.ExecutionID, requestID, strings.Repeat("0", 64)).Scan(&wrong).Error; e == nil {
			t.Fatal("wrong intent tag prepared an execution")
		}
		if _, e := b.prepareRetainedResumeExecution(ctx, foreign, keys, nativeKeys, cipher, parent, requestID); e == nil {
			t.Fatal("foreign owner prepared resume")
		}
		if _, e := b.prepareRetainedResumeExecution(ctx, owner, keys, nativeKeys, cipher, parent, uuid.New()); e == nil {
			t.Fatal("different request prepared resume")
		}
		f.mode.Store("revoked")
		if _, e := b.prepareRetainedResumeExecution(ctx, owner, keys, nativeKeys, cipher, parent, requestID); e == nil {
			t.Fatal("revoked source prepared resume")
		}
		f.mode.Store("")
		prepared, e := b.prepareRetainedResumeExecution(ctx, owner, keys, nativeKeys, cipher, parent, requestID)
		must(e)
		if prepared != first.r.SuccessorExecutionID {
			t.Fatal("preparation assigned another execution")
		}
		preparedAgain, e := b.prepareRetainedResumeExecution(ctx, owner, keys, nativeKeys, cipher, parent, requestID)
		must(e)
		if preparedAgain != prepared {
			t.Fatal("preparation created another execution")
		}
		var x model.Execution
		must(admin.Take(&x, "id = ?", prepared).Error)
		if x.Status != model.ResumePending || x.StartedAt != nil || x.FinishedAt != nil || x.SessionID != ref.SessionID || x.OwnerID == nil || *x.OwnerID != scopePin.OwnerID || x.TeamID == nil || *x.TeamID != scopePin.TeamID {
			t.Fatal("successor became claimable or changed owner")
		}
		var logical model.Session
		must(admin.Take(&logical, "id = ?", ref.SessionID).Error)
		if logical.Status != model.Suspended {
			t.Fatal("preparation queued the logical session")
		}
		must(admin.Model(&model.Execution{}).Where("session_id = ?", ref.SessionID).Count(&count).Error)
		if count != 2 {
			t.Fatal("preparation did not insert exactly one successor")
		}
		for _, table := range []any{&model.WorkerLease{}, &model.InteractiveCursor{}, &model.InteractiveRuntimeGrant{}, &model.ExecutionUsage{}} {
			must(admin.Model(table).Where("session_id = ?", ref.SessionID).Count(&count).Error)
			if count != 1 {
				t.Fatalf("preparation admitted live capability or capacity for %T", table)
			}
		}
		// The role still denied arbitrary inserts, even with valid-looking IDs.
		a := scopePin.OwnerID
		team := scopePin.TeamID
		if e := b.db.Create(&model.Execution{ID: uuid.New(), SessionID: ref.SessionID, OwnerID: &a, TeamID: &team, Status: model.Queued}).Error; e == nil {
			t.Fatal("control gained arbitrary execution insert")
		}
		if admissionCase {
			// Actual restricted control may queue only after exact retained
			// qualification. A competing call cannot admit another attempt.
			if _, e := b.admitRetainedResumeExecution(ctx, foreign, keys, nativeKeys, cipher, parent, requestID); e == nil {
				t.Fatal("foreign admission")
			}
			if _, e := b.admitRetainedResumeExecution(ctx, owner, keys, nativeKeys, cipher, parent, uuid.New()); e == nil {
				t.Fatal("different request admitted")
			}
			f.mode.Store("revoked")
			if _, e := b.admitRetainedResumeExecution(ctx, owner, keys, nativeKeys, cipher, parent, requestID); e == nil {
				t.Fatal("revoked source admitted")
			}
			f.mode.Store("")
			if e := b.db.Raw("SELECT admit_interactive_resume_execution(?,?,?)", ref.ExecutionID, requestID, strings.Repeat("0", 64)).Scan(&wrong).Error; e == nil {
				t.Fatal("wrong intent admitted")
			}
			// Admission uses current queue/rate and immutable runner policy,
			// without charging the prepared but not accepted successor.
			original := model.PlatformQuota{ID: 1, Config: access.DefaultPlatformQuota()}
			if e := admin.Take(&original, "id=1").Error; e != nil && !errors.Is(e, gorm.ErrRecordNotFound) {
				t.Fatal(e)
			}
			disabled := original
			zero := int64(0)
			disabled.Config.UserCeiling.Queued = &zero
			must(admin.Save(&disabled).Error)
			var rejection *capacity.Rejection
			if _, e := b.admitRetainedResumeExecution(ctx, owner, keys, nativeKeys, cipher, parent, requestID); !errors.As(e, &rejection) || rejection.Code != "SubmissionDisabled" {
				t.Fatalf("quota-disabled resume admission: %v", e)
			}
			must(admin.Take(&logical, "id = ?", ref.SessionID).Error)
			must(admin.Take(&x, "id = ?", prepared).Error)
			if logical.Status != model.Suspended || x.Status != model.ResumePending {
				t.Fatal("quota failure changed lifecycle")
			}
			must(admin.Save(&original).Error)
			type result struct {
				id  uuid.UUID
				err error
			}
			ch := make(chan result, 2)
			for range 2 {
				go func() {
					id, e := b.admitRetainedResumeExecution(ctx, owner, keys, nativeKeys, cipher, parent, requestID)
					ch <- result{id, e}
				}()
			}
			a, both := <-ch, <-ch
			successes := 0
			for _, v := range []result{a, both} {
				if v.err == nil {
					if v.id != prepared {
						t.Fatal("another admitted successor")
					}
					successes++
				}
			}
			if successes != 1 {
				t.Fatalf("admission count %d: %v / %v", successes, a.err, both.err)
			}
			var admission model.WorkspaceResumeAdmission
			must(admin.Take(&admission, "execution_id = ?", prepared).Error)
			if admission.PredecessorExecutionID != ref.ExecutionID || admission.SessionID != ref.SessionID || admission.OwnerID != scopePin.OwnerID || admission.TeamID != scopePin.TeamID || admission.PredecessorFence != ref.Fence || admission.Installation != ref.Binding || admission.CheckpointID != receipt.CheckpointID || admission.ExpiresMillis != first.r.ExpiresMillis || admission.AccessEpoch != intent.AccessEpoch {
				t.Fatal("admission pin mismatch")
			}
			must(admin.Take(&logical, "id = ?", ref.SessionID).Error)
			must(admin.Take(&x, "id = ?", prepared).Error)
			if logical.Status != model.Queued || x.Status != model.Queued || x.StartedAt != nil || x.FinishedAt != nil {
				t.Fatal("not atomically queued")
			}
			for _, table := range []any{&model.WorkerLease{}, &model.InteractiveRuntimeGrant{}, &model.ExecutionUsage{}} {
				must(admin.Model(table).Where("session_id = ?", ref.SessionID).Count(&count).Error)
				if count != 1 {
					t.Fatalf("admission allocated capability or capacity for %T", table)
				}
			}
			must(admin.Model(&model.WorkspaceResumeAdmission{}).Where("session_id = ?", ref.SessionID).Count(&count).Error)
			if count != 1 {
				t.Fatal("multiple admission records")
			}
			if e := b.db.Model(&model.WorkspaceResumeAdmission{}).Where("execution_id = ?", prepared).Update("expires_millis", admission.ExpiresMillis+1).Error; e == nil {
				t.Fatal("control amended admission")
			}
			return
		}
		admitted, e := b.admitRetainedResumeExecution(ctx, owner, keys, nativeKeys, cipher, parent, requestID)
		must(e)
		if admitted != prepared {
			t.Fatal("wrong admitted successor")
		}
		// A migration-owner fixture can simulate the exact successor's
		// claimed starting lease and positively admitted synthetic stage
		// Pod, without enabling real dispatch or bypassing the worker's
		// production fail-closed resume guard.
		testResumeSourceDestination(t, b, admin, authority, ca, keys, nativeKeys, cipher, f, ref, prepared, originalIntentTag, pin, tls.Certificate{Certificate: [][]byte{certificate.DER}, PrivateKey: key}, inference, interruptTransfer, typedRestore, denyDelivery)
	}

}
