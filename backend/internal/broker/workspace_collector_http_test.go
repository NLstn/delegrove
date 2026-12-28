//go:build linux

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
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	"k8s.io/apimachinery/pkg/types"
)

func TestWorkspaceCollectorEncryptedCommitAndFinalization(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "cancel-after-upload"}[cancelled], func(t *testing.T) {
			f := makeGitHubBrokerFixture(t)
			b := f.f.b
			f.put(t, f.f.alice, 0, githubAliceToken)
			f.put(t, f.f.bob, 0, githubBobToken)
			ca := makeWorkloadCA(t)
			a, e := workspace.NewPhaseAuthority(ca.cert, ca.key)
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			must(e)
			small := "small"
			platform := env.PlatformPolicy{ID: "platform", Version: 2, Image: "registry.example.test/runner@sha256:" + strings.Repeat("c", 64), CLI: env.OpenCodeVersion, AllowedModels: []string{small}, Defaults: env.Preferences{Model: &small}}
			must(model.InstallEnvironmentBundle(f.f.db, model.EnvironmentBundle{Platform: &platform, Teams: []model.TeamEnvironment{{TeamID: f.f.alice.Team, Version: 2, AllowedModels: []string{small}}, {TeamID: f.f.bob.Team, Version: 2, AllowedModels: []string{small}}}}))
			ref := f.claimPrompt(t, f.f.alice, f.a, f.a.commit, "synthetic input boundary")
			j, r, stage, stageTLS := prepareWorkspaceStage(t, f, ref, a)
			ctx := t.Context()
			parent := t.TempDir()
			must(os.Chmod(parent, 0700))
			var key [32]byte
			_, e = rand.Read(key[:])
			must(e)
			store, e := artifact.NewResultStore(f.f.db, artifact.ResultKeyring{Active: "result", Keys: map[string][]byte{"result": key[:]}}, b.github, b.GitHubCredentials(), artifact.DefaultResultConfig())
			must(e)
			sh, e := b.WorkspaceStageHandler(a.Verifier(), parent)
			must(e)
			ch, e := b.WorkspaceCollectorHandler(a.Verifier(), parent, store)
			must(e)
			mux := http.NewServeMux()
			mux.Handle(workspaceStagePath, sh)
			mux.Handle(workspaceStageAckPath, sh)
			mux.Handle(workspaceCollectorPath, ch)
			server := httptest.NewUnstartedServer(mux)
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
			server.StartTLS()
			defer server.Close()
			stageClient := inferenceClient(t, server, stageTLS)
			// The result controller has a separate pinned issuer. Even a
			// synthetically forged controller URI from the phase CA is denied.
			controllerCA := makeWorkloadCA(t)
			resultHandler, e := WorkspaceResultControllerHandler(controllerCA.cert, store)
			must(e)
			inputHandler, e := b.WorkspaceAgentInputControllerHandler(controllerCA.cert)
			must(e)
			phaseIssuer, e := WorkspacePhaseIssuerHandler(controllerCA.cert, a, j)
			must(e)
			if _, e = WorkspacePhaseIssuerHandler(ca.cert, a, j); e == nil {
				t.Fatal("phase CA accepted as controller CA")
			}
			controllerMux := http.NewServeMux()
			controllerMux.Handle(workspacePhaseIssuePath, phaseIssuer)
			controllerMux.Handle(workspaceAgentInputPath, inputHandler)
			controllerMux.Handle("/internal/workspaces/", resultHandler)
			rs := httptest.NewUnstartedServer(controllerMux)
			combined := controllerCA.pool.Clone()
			combined.AddCert(ca.cert)
			rs.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: combined}
			rs.StartTLS()
			defer rs.Close()
			roots := x509.NewCertPool()
			roots.AddCert(rs.Certificate())
			controller := func(issuer workloadCA, holder uuid.UUID) *ControllerClient {
				client, e := NewControllerClient(rs.URL, roots, ca.pool, controllerCredential(t, issuer, r.Binding, holder))
				must(e)
				t.Cleanup(client.Close)
				return client
			}
			trusted := controller(controllerCA, r.HolderID)
			wrongHolder := controller(controllerCA, uuid.New())
			wrongIssuer := controller(ca, r.HolderID)
			phaseClient, e := NewWorkspacePhaseClient(trusted, ca.cert)
			must(e)
			phaseWrongHolder, e := NewWorkspacePhaseClient(wrongHolder, ca.cert)
			must(e)
			phaseWrongIssuer, e := NewWorkspacePhaseClient(wrongIssuer, ca.cert)
			must(e)

			do := func(client *http.Client, method, path string, body []byte, proof string, want int) ([]byte, string) {
				t.Helper()
				var rd io.Reader
				if body != nil {
					rd = bytes.NewReader(body)
				}
				req, e := http.NewRequestWithContext(ctx, method, server.URL+path, rd)
				must(e)
				if body != nil {
					req.Header.Set("Content-Type", workspaceMediaType)
				}
				if proof != "" {
					req.Header.Set(workspaceProofHeader, proof)
				}
				response, e := client.Do(req)
				must(e)
				defer response.Body.Close()
				got, e := io.ReadAll(response.Body)
				must(e)
				if response.StatusCode != want {
					t.Fatalf("%s: status=%d want=%d body=%q", path, response.StatusCode, want, got)
				}
				return got, response.Header.Get(workspaceProofHeader)
			}
			secret := func(id workspace.PhaseIdentity) kube.WorkspacePhaseSecretReceipt {
				t.Helper()
				must(j.RequestPhaseSecret(ctx, r, id))
				_, rows, e := j.Inspect(ctx, r)
				must(e)
				for _, p := range rows {
					if p.Phase == id.Phase {
						name := id.Name + "-transfer"
						if id.Phase == workspace.Agent {
							name = id.Name + "-agent"
						}
						v := kube.WorkspacePhaseSecretReceipt{Name: name, UID: types.UID(uuid.NewString()), CertificateDigest: p.CredentialDigest, DataDigest: strings.Repeat("a", 64)}
						must(j.ObservePhaseSecret(ctx, r, id, v))
						return v
					}
				}
				t.Fatal("missing phase")
				return kube.WorkspacePhaseSecretReceipt{}
			}
			stop := func(id workspace.PhaseIdentity, sec kube.WorkspacePhaseSecretReceipt) {
				t.Helper()
				now := time.Now().UTC().Truncate(time.Microsecond)
				s := kube.WorkspacePhaseStopReceipt{Handle: kube.Handle{Name: id.Name, UID: types.UID(id.PodUID)}, PlanDigest: id.PlanDigest, Kind: kube.WorkspacePhaseTerminated, NodeName: "fixture-node", ContainerID: "fixture://" + uuid.NewString(), StartedAt: now.Add(-time.Second), FinishedAt: now, Phase: "Succeeded", Reason: "Completed"}
				if id.Phase == workspace.Agent {
					s.SidecarDigest = strings.Repeat("b", 64)
				}
				raw, e := json.Marshal(s)
				must(e)
				d := sha256.Sum256(raw)
				s.Digest = hex.EncodeToString(d[:])
				digest, e := j.ObserveProviderStop(ctx, r, id, s)
				must(e)
				must(j.RequestPhaseSecretRemoval(ctx, r, id, s, sec))
				must(j.ObservePhaseSecretRemoved(ctx, r, id, s, sec))
				must(j.ObserveAbsent(ctx, r, id, digest))
			}
			start := func(phase string) (workspace.PhaseIdentity, tls.Certificate, kube.WorkspacePhaseSecretReceipt) {
				t.Helper()
				id := stage
				id.Phase = phase
				id.Name = workspace.ExpectedPhaseName(r.ExecutionID, r.Fence, phase)
				id.PodUID = uuid.NewString()
				plan := workspace.PhasePlan{Phase: phase, Name: id.Name, Digest: id.PlanDigest, RunSeconds: 60}
				must(j.PlanPhase(ctx, r, plan))
				must(j.RequestPhaseCreate(ctx, r, plan))
				must(j.ObservePod(ctx, r, id))
				var cred tls.Certificate
				if phase != workspace.Agent {
					key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
					must(e)
					csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
					must(e)
					deadline := time.Now().Add(10 * time.Minute)
					for _, bad := range []*WorkspacePhaseClient{phaseWrongHolder, phaseWrongIssuer} {
						if _, e = bad.IssueWorkspacePhase(ctx, r, id, csr, deadline); e == nil {
							t.Fatal("untrusted controller issued phase certificate")
						}
					}
					badID := id
					badID.PodUID = uuid.NewString()
					if _, e = phaseClient.IssueWorkspacePhase(ctx, r, badID, csr, deadline); e == nil {
						t.Fatal("foreign pod issued phase certificate")
					}
					cert, e := phaseClient.IssueWorkspacePhase(ctx, r, id, csr, deadline)
					must(e)
					if _, e = phaseClient.IssueWorkspacePhase(ctx, r, id, csr, deadline); e == nil {
						t.Fatal("phase credential reissued")
					}
					if _, e = a.Verifier().VerifyIssued(r, badID, csr, cert.DER, deadline); e == nil {
						t.Fatal("foreign pod certificate accepted")
					}
					wrongCA, e := workspace.NewPhaseVerifier(controllerCA.cert)
					must(e)
					if _, e = wrongCA.VerifyIssued(r, id, csr, cert.DER, deadline); e == nil {
						t.Fatal("wrong issuer certificate accepted")
					}
					wrongKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
					must(e)
					wrongCSR, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, wrongKey)
					must(e)
					if _, e = a.Verifier().VerifyIssued(r, id, wrongCSR, cert.DER, deadline); e == nil {
						t.Fatal("wrong CSR key accepted")
					}
					if _, e = a.Verifier().VerifyIssued(r, id, csr, cert.DER, time.Now().Add(-time.Minute)); e == nil {
						t.Fatal("expired deadline accepted")
					}
					cred = tls.Certificate{Certificate: [][]byte{cert.DER}, PrivateKey: key}
				}
				must(j.RequestActivate(ctx, r, id))
				must(j.ConfirmActivation(ctx, r, id))
				if phase == workspace.Agent {
					must(j.RequestAgentCredential(ctx, r, id.PodUID))
					must(j.RecordAgentCredential(ctx, r, id.PodUID, strings.Repeat("c", 64), time.Now().Add(time.Minute).UTC()))
				}
				return id, cred, secret(id)
			}
			stageKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			must(e)
			stageCSR, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, stageKey)
			must(e)
			if _, e = phaseClient.IssueWorkspacePhase(ctx, r, stage, stageCSR, time.Now().Add(time.Minute)); e == nil {
				t.Fatal("existing credential reissued")
			}
			must(j.RequestActivate(ctx, r, stage))
			must(j.ConfirmActivation(ctx, r, stage))
			stageSecret := secret(stage)
			data, header := do(stageClient, "GET", workspaceStagePath, nil, "", 200)
			stageProof, e := decodeWorkspaceStageProof([]string{header})
			must(e)
			do(stageClient, "POST", workspaceStageAckPath, nil, header, 204)
			mount := t.TempDir()
			dest, e := artifact.MaterializeSnapshotTransfer(ctx, mount, bytes.NewReader(data), stageProof, artifact.DefaultLimits(), nil)
			must(e)
			must(os.Rename(dest, filepath.Join(mount, "source")))
			if _, e = trusted.WorkspaceAgentInput(ctx, r); e == nil {
				t.Fatal("input before stage stop")
			}
			stop(stage, stageSecret)
			stale := r
			stale.Fence++
			for _, denied := range []struct {
				c   *ControllerClient
				ref workspace.Ref
			}{{wrongHolder, r}, {wrongIssuer, r}, {trusted, stale}} {
				if _, e = denied.c.WorkspaceAgentInput(ctx, denied.ref); e == nil {
					t.Fatal("input authorized for invalid controller")
				}
			}
			rawInput, e := trusted.WorkspaceAgentInput(ctx, r)
			must(e)
			defer clear(rawInput)
			w, _, e := j.Inspect(ctx, r)
			must(e)
			pin, e := workspace.PinnedAgentInput(w)
			must(e)
			decoded, e := runner.DecodeWorkspaceAgentInput(rawInput, pin.Digest)
			must(e)
			if decoded.Prompt != "synthetic input boundary" || pin.Image != platform.Image || pin.ModelAlias != small {
				t.Fatal("incorrect pinned input")
			}
			replay, e := trusted.WorkspaceAgentInput(ctx, r)
			must(e)
			if !bytes.Equal(rawInput, replay) {
				t.Fatal("changed replay")
			}
			clear(replay)
			f.mutate(t, func(tx *gorm.DB) error {
				return tx.Model(&model.User{}).Where("id = ?", f.f.alice.Owner).Update("suspended", true).Error
			})
			if _, e = trusted.WorkspaceAgentInput(ctx, r); e == nil {
				t.Fatal("suspended owner still authorized to read input")
			}
			f.mutate(t, func(tx *gorm.DB) error {
				return tx.Model(&model.User{}).Where("id = ?", f.f.alice.Owner).Update("suspended", false).Error
			})
			f.mutate(t, func(tx *gorm.DB) error {
				return tx.Model(&model.Session{}).Where("id = ?", r.SessionID).Update("prompt", "changed synthetic input").Error
			})
			if _, e = trusted.WorkspaceAgentInput(ctx, r); e == nil {
				t.Fatal("mutated prompt accepted")
			}
			f.mutate(t, func(tx *gorm.DB) error {
				return tx.Model(&model.Session{}).Where("id = ?", r.SessionID).Update("prompt", "synthetic input boundary").Error
			})
			agent, _, agentSecret := start(workspace.Agent)
			if _, e = trusted.WorkspaceAgentInput(ctx, r); e == nil {
				t.Fatal("input available after activation")
			}
			must(os.WriteFile(filepath.Join(mount, "source", "nested", "source.txt"), []byte("synthetic reviewed edit\n"), 0600))
			stop(agent, agentSecret)
			collector, collectorTLS, collectorSecret := start(workspace.Collector)
			collectorClient := inferenceClient(t, server, collectorTLS)
			osroot, e := os.OpenRoot(mount)
			must(e)
			defer osroot.Close()
			snap, proof, e := artifact.CaptureWorkspaceTransfer(ctx, osroot, artifact.DefaultLimits(), nil)
			must(e)
			var body bytes.Buffer
			rawOutput := []byte("synthetic tests passed: " + githubAliceToken + "\n")
			_, e = artifact.EncodeWorkspaceCollectorTransfer(ctx, &body, snap, proof.GitTree, rawOutput, artifact.DefaultLimits(), nil)
			must(e)
			h := encodeWorkspaceStageProof(proof)
			do(stageClient, "POST", workspaceCollectorPath, body.Bytes(), h, 403)
			do(collectorClient, "POST", workspaceCollectorPath, append(append([]byte(nil), body.Bytes()...), 0), h, 400)
			f.mode.Store("revoked")
			do(collectorClient, "POST", workspaceCollectorPath, body.Bytes(), h, 403)
			f.mode.Store("")
			var count int64
			must(f.f.db.Model(&model.ExecutionArtifact{}).Where("execution_id = ?", r.ExecutionID).Count(&count).Error)
			if count != 0 {
				t.Fatal("unverified candidate persisted")
			}
			// The original source proof is a mandatory part of the
			// candidate, even if the pinned GitHub tree still agrees.
			f.mutate(t, func(tx *gorm.DB) error {
				return tx.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", r.ExecutionID).Update("wire_sha256", strings.Repeat("0", 64)).Error
			})
			do(collectorClient, "POST", workspaceCollectorPath, body.Bytes(), h, 403)
			f.mutate(t, func(tx *gorm.DB) error {
				return tx.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", r.ExecutionID).Update("wire_sha256", stageProof.WireSHA256).Error
			})
			do(collectorClient, "POST", workspaceCollectorPath, body.Bytes(), h, 204)
			var row model.ExecutionArtifact
			must(f.f.db.Take(&row, "execution_id = ?", r.ExecutionID).Error)
			first := artifact.ArtifactDigest(row)
			if bytes.Contains(row.Ciphertext, []byte("synthetic reviewed edit")) || bytes.Contains(row.Ciphertext, []byte(githubAliceToken)) {
				t.Fatal("plaintext candidate")
			}
			var otherLog bytes.Buffer
			_, e = artifact.EncodeWorkspaceCollectorTransfer(ctx, &otherLog, snap, proof.GitTree, []byte("different output"), artifact.DefaultLimits(), nil)
			must(e)
			do(collectorClient, "POST", workspaceCollectorPath, otherLog.Bytes(), h, 403)
			do(collectorClient, "POST", workspaceCollectorPath, body.Bytes(), h, 204)
			must(f.f.db.Take(&row, "execution_id = ?", r.ExecutionID).Error)
			if artifact.ArtifactDigest(row) != first {
				t.Fatal("replay overwrote ciphertext")
			}
			must(os.WriteFile(filepath.Join(mount, "source", "nested", "source.txt"), []byte("different replay\n"), 0600))
			different, otherProof, e := artifact.CaptureWorkspaceTransfer(ctx, osroot, artifact.DefaultLimits(), nil)
			must(e)
			var otherBody bytes.Buffer
			_, e = artifact.EncodeWorkspaceCollectorTransfer(ctx, &otherBody, different, otherProof.GitTree, rawOutput, artifact.DefaultLimits(), nil)
			must(e)
			do(collectorClient, "POST", workspaceCollectorPath, otherBody.Bytes(), encodeWorkspaceStageProof(otherProof), 403)

			if _, e = store.Get(ctx, f.f.alice, r.ExecutionID); e == nil {
				t.Fatal("prefinal candidate readable")
			}
			if e = store.ObserveWorkspaceResult(ctx, r); e == nil {
				t.Fatal("live collector accepted")
			}
			stop(collector, collectorSecret)
			do(collectorClient, "POST", workspaceCollectorPath, body.Bytes(), h, 403)
			if e = wrongHolder.ObserveWorkspaceResult(ctx, r); e == nil {
				t.Fatal("other controller holder attached result")
			}
			if e = wrongIssuer.ObserveWorkspaceResult(ctx, r); e == nil {
				t.Fatal("other issuer attached result")
			}
			stale = r
			stale.Fence++
			if e = trusted.ObserveWorkspaceResult(ctx, stale); e == nil {
				t.Fatal("stale fence attached result")
			}
			must(trusted.ObserveWorkspaceResult(ctx, r))
			must(trusted.ObserveWorkspaceResult(ctx, r))

			if _, e = store.Get(ctx, f.f.alice, r.ExecutionID); e == nil {
				t.Fatal("unreclaimed candidate readable")
			}
			w, _, e = j.Inspect(ctx, r)
			must(e)
			var plan kube.WorkspacePlan
			must(json.Unmarshal([]byte(w.PlanJSON), &plan))
			bound := kube.BoundWorkspace{Claim: kube.ClaimReceipt{Name: w.ClaimName, UID: types.UID(w.ClaimUID), PlanDigest: w.PlanDigest}, PVName: w.PVName, PVUID: types.UID(w.PVUID), VolumeDigest: w.VolumeDigest}
			digest, e := kube.ReclaimDigest(plan, bound)
			must(e)
			reclaim := kube.ReclaimProof{Bound: bound, Digest: digest}
			must(j.RequestReclaim(ctx, r, reclaim))
			must(j.ObserveReclaimed(ctx, r, reclaim))
			if cancelled {
				f.mutate(t, func(tx *gorm.DB) error {
					return tx.Model(&model.Session{}).Where("id = ?", r.SessionID).Update("status", model.CancelRequested).Error
				})
			} else {
				// A candidate changed or lost after attachment cannot finalize success.
				f.mutate(t, func(tx *gorm.DB) error {
					return tx.Model(&model.ExecutionArtifact{}).Where("execution_id = ?", r.ExecutionID).Update("ciphertext", []byte("corrupt")).Error
				})
				if e = trusted.FinishWorkspace(ctx, r); e == nil {
					t.Fatal("corrupted candidate finalized")
				}
				f.mutate(t, func(tx *gorm.DB) error {
					return tx.Model(&model.ExecutionArtifact{}).Where("execution_id = ?", r.ExecutionID).Update("ciphertext", row.Ciphertext).Error
				})
				if e = j.Finish(ctx, r); e == nil {
					t.Fatal("finalization without verifier")
				}
			}
			if e = wrongHolder.FinishWorkspace(ctx, r); e == nil {
				t.Fatal("other controller finalized result")
			}
			if e = wrongIssuer.FinishWorkspace(ctx, r); e == nil {
				t.Fatal("wrong issuer finalized result")
			}
			must(trusted.FinishWorkspace(ctx, r))
			if cancelled {
				must(f.f.db.Model(&model.ExecutionArtifact{}).Where("execution_id = ?", r.ExecutionID).Count(&count).Error)
				if count != 0 {
					t.Fatal("cancelled candidate retained")
				}
				if _, e = store.Get(ctx, f.f.alice, r.ExecutionID); e == nil {
					t.Fatal("cancelled candidate readable")
				}
			} else {
				got, e := store.Get(ctx, f.f.alice, r.ExecutionID)
				must(e)
				if !strings.Contains(got.TestOutput, "synthetic tests passed") || strings.Contains(got.TestOutput, githubAliceToken) || !got.TestOutputRedacted {
					t.Fatal("missing or unredacted retained output")
				}
				if !bytes.Contains(got.Patch, []byte("synthetic reviewed edit")) || got.BaseTree != stageProof.GitTree || got.ResultTree != proof.GitTree {
					t.Fatal("wrong result patch")
				}
				if _, e = store.Get(ctx, f.f.bob, r.ExecutionID); e == nil {
					t.Fatal("other owner read candidate")
				}
				f.mode.Store("revoked")
				if _, e = store.Get(ctx, f.f.alice, r.ExecutionID); e == nil {
					t.Fatal("revoked repository result readable")
				}
			}
			if entries, e := os.ReadDir(parent); e != nil || len(entries) != 0 {
				t.Fatal("trusted scratch not cleared", e)
			}
		})
	}
}
