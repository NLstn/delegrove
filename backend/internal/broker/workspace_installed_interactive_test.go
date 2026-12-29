package broker

// Disposable hosted CI ONLY. Native owner operations use an explicit
// test-only trusted owner guard until the separate authenticated management
// API is qualified. The chart-installed worker, private control, OpenCode
// server, gVisor Pods, scoped K8s service accounts, TLS providers, actual
// OpenBao and DB roles are real; no real user data/provider or paid model.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

type installedInteractiveQualification struct {
	issuer      workloadCA
	runtimeRoot []byte
	controlDB   *gorm.DB
	firstModel  *interactivePilotModel
	beforeChat  int64
}

func (q *installedInteractiveQualification) issuerDigest() string {
	d := sha256.Sum256(q.issuer.cert.Raw)
	return hex.EncodeToString(d[:])
}

func installedGrantCanaries(t *testing.T, keys *runtimegrant.RuntimeCapabilityKeyring, row model.InteractiveRuntimeGrant) [][]byte {
	t.Helper()
	pin := runtimegrant.RuntimeGrantPin{Binding: runtimegrant.RuntimeBinding{
		Scope:    runtimegrant.Scope{SessionID: row.SessionID, ExecutionID: row.ExecutionID, OwnerID: row.OwnerID, TeamID: row.TeamID, Fence: row.Fence},
		HolderID: row.HolderID, PodID: row.PodID, Installation: row.Installation, InputDigest: row.InputDigest, PhasePlanDigest: row.PhasePlanDigest, CertificateDigest: row.CertificateDigest, AccessEpoch: row.AccessEpoch, Mode: row.Mode},
		Generation: row.Generation, KeyID: row.KeyID, IssuedMillis: row.IssuedMillis, ExpiresMillis: row.ExpiresMillis}
	values, e := keys.StoppedArtifactCanaries(pin)
	combinedMust(t, e)
	return values
}

func verifyInstalledInteractivePilot(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, node string, f *githubBrokerFixture, m *mcpFixture, results *artifact.ResultStore, receiptsPath string, first, second liveTeamCase, browserAPI *installedAPI, reserved *installedInteractiveQualification, resultKey []byte, ready func()) {
	t.Helper()
	if reserved == nil || reserved.controlDB == nil || os.Getenv("DELEGROVE_WORKSPACE_LIVE_INTERACTIVE") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Fatal("not approved synthetic interactive fixture")
	}
	db := f.f.db
	x := m.inferenceFixture
	keys, e := runtimegrant.NewRuntimeCapabilityKeyring("interactive-fixture", map[string][]byte{"interactive-fixture": reserved.runtimeRoot})
	combinedMust(t, e)
	eventKeys, e := interactive.NewKeyring(artifact.ResultKeyring{Active: "combined-fixture", Keys: map[string][]byte{"combined-fixture": resultKey}})
	combinedMust(t, e)
	journal := interactiveJournal(t, reserved.controlDB, eventKeys)
	admit := func(c liveTeamCase, body []byte) []byte { return browserAPI.admit(t, c, body) }
	run := func(c liveTeamCase, foreign liveTeamCase, queue bool) (liveTeamCase, []string) {
		t.Helper()
		// Set a fresh synthetic model hook before the worker can claim the next
		// fixture. It validates the exact owner prompt and private source marker.
		var fixture *interactivePilotModel
		var before int64
		if queue {
			fixture = &interactivePilotModel{initial: interactiveLivePrompt(c), path: "/workspace/source/nested/source.txt", source: "private synthetic source " + c.Repo.binding.Owner, edit: c.Edit}
			hook := fixture.hook
			before = x.chatCalls.Load()
			x.interactiveChat.Store(&hook)
		} else {
			fixture = reserved.firstModel
			before = reserved.beforeChat
			if fixture == nil {
				t.Fatal("initial synthetic model not installed before worker")
			}
		}
		defer x.interactiveChat.Store(nil)
		if queue {
			c = queueInteractiveLiveTeamCase(t, f, c, first.Ref.Binding, first.Ref.HolderID, admit)
		}
		if c.Prompt != fixture.initial {
			t.Fatal("queued interactive prompt differed from provider fixture")
		}
		ref := c.Ref
		scope := interactive.Scope{SessionID: ref.SessionID, ExecutionID: ref.ExecutionID, OwnerID: c.Scope.Owner, TeamID: c.Scope.Team, Fence: ref.Fence}
		ownerDrive := interactiveFixtureOwnerDrive{}
		var bridgeID string
		var canaries [][]byte
		defer func() {
			for _, v := range canaries {
				clear(v)
			}
		}()
		lastPhase := ""
		for {
			ready()
			if ctx.Err() != nil {
				t.Fatal("installed interactive worker timed out")
			}
			pod, e := admin.CoreV1().Pods(policy.Namespace).Get(ctx, workspace.ExpectedPhaseName(ref.ExecutionID, ref.Fence, workspace.Agent), meta.GetOptions{})
			if e == nil {
				if pod.Annotations["delegrove.io/agent-run-mode"] != env.WorkspaceInteractiveV1 || pod.Annotations["delegrove.io/interactive-issuer-digest"] != reserved.issuerDigest() || pod.Annotations["delegrove.io/interactive-installation"] != ref.Binding {
					t.Fatal("actual reserved Pod mode/issuer pin not exact")
				}
				if len(pod.Spec.Containers) != 1 || len(pod.Spec.InitContainers) != 1 || pod.Spec.Containers[0].Command[0] != "/interactive-agent" || pod.Spec.InitContainers[0].Command[0] != "/interactive-bridge" {
					t.Fatal("wrong installed agent commands")
				}
				for _, s := range pod.Status.InitContainerStatuses {
					if s.Name == "inference-bridge" && s.ContainerID != "" {
						bridgeID = strings.TrimPrefix(s.ContainerID, "containerd://")
					}
				}
			} else if !apierrors.IsNotFound(e) {
				combinedMust(t, e)
			}
			var lease model.WorkerLease
			e = db.Take(&lease, "execution_id = ?", ref.ExecutionID).Error
			if e == nil {
				if lease.HolderID != ref.HolderID || lease.Fence != ref.Fence || lease.Binding != ref.Binding || lease.OwnerID == nil || *lease.OwnerID != c.Scope.Owner || lease.TeamID == nil || *lease.TeamID != c.Scope.Team {
					t.Fatal("wrong installed interactive lease")
				}
				if lease.Phase != lastPhase {
					t.Logf("Installed interactive %s lease phase %s", c.GatewayTeam, lease.Phase)
					lastPhase = lease.Phase
				}
				if lease.Phase == "terminal" {
					if lease.Result != model.Succeeded || ownerDrive.finish == uuid.Nil {
						// Only nonsecret lifecycle fields: distinguish a missing
						// finish request/proof, early native exit, and collector
						// failure rather than relying on Pod logs after reclaim.
						var finish model.InteractiveFinish
						finishErr := db.Take(&finish, "execution_id = ?", ref.ExecutionID).Error
						var proof model.InteractiveFinishProof
						proofErr := db.Take(&proof, "execution_id = ?", ref.ExecutionID).Error
						var agent model.WorkspacePhase
						agentErr := db.Take(&agent, "execution_id = ? AND phase = ?", ref.ExecutionID, workspace.Agent).Error
						var journal model.ExecutionWorkspace
						journalErr := db.Take(&journal, "execution_id = ?", ref.ExecutionID).Error
						var stop kube.WorkspacePhaseStopReceipt
						stopOK := json.Unmarshal([]byte(agent.ProviderStopJSON), &stop) == nil
						t.Logf("installed terminal evidence: ownerFinish=%t finishPresent=%t state=%s proofPresent=%t acceptedMs=%d agentPresent=%t terminalSuccess=%t finishedAt=%v stopReceipt=%t podPhase=%s exit=%d journalPresent=%t staged=%t collected=%t artifact=%t reclaimed=%t",
							ownerDrive.finish != uuid.Nil, finishErr == nil, finish.State, proofErr == nil, proof.AcceptedMillis, agentErr == nil, agent.TerminalSuccess, agent.TerminalFinishedAt, stopOK, stop.Phase, stop.ExitCode, journalErr == nil, journal.StageSenderDigest != "" && journal.StageSenderDigest == journal.StageReceiverDigest, journal.CollectorDigest != "", journal.ArtifactID != nil, journal.ReclaimedAt != nil)
						t.Fatalf("installed interactive failed: %s / %s, model steps=%d/%d/%d/%d, denied=%d", lease.Result, lease.EndReason, fixture.initialCalls.Load(), fixture.reads.Load(), fixture.writes.Load(), fixture.followups.Load(), fixture.failures.Load())
					}
					break
				}
				if lease.Phase == "executing" {
					if canaries == nil {
						var grant model.InteractiveRuntimeGrant
						e = db.Take(&grant, "execution_id = ?", ref.ExecutionID).Error
						if e == nil {
							canaries = installedGrantCanaries(t, keys, grant)
						} else if !errors.Is(e, gorm.ErrRecordNotFound) {
							combinedMust(t, e)
						}
					}
					if canaries != nil {
						ownerDrive.step(t, ctx, db, journal, scope, canaries, foreign.Scope)
					}
				}
			} else if !errors.Is(e, gorm.ErrRecordNotFound) {
				combinedMust(t, e)
			}
			time.Sleep(250 * time.Millisecond)
		}
		if fixture.initialCalls.Load() != 1 || fixture.reads.Load() != 1 || fixture.writes.Load() != 1 || fixture.followups.Load() != 1 || fixture.failures.Load() != 0 || x.chatCalls.Load()-before != 4 {
			t.Fatalf("installed native model/tool steps not exactly once: initial=%d read=%d write=%d followup=%d failures=%d total=%d", fixture.initialCalls.Load(), fixture.reads.Load(), fixture.writes.Load(), fixture.followups.Load(), fixture.failures.Load(), x.chatCalls.Load()-before)
		}
		if ownerDrive.decision == uuid.Nil || ownerDrive.followup == uuid.Nil || ownerDrive.finish == uuid.Nil {
			t.Fatal("missing explicit owner operations")
		}
		var finish model.InteractiveFinishProof
		combinedMust(t, db.Take(&finish, "execution_id = ?", ref.ExecutionID).Error)
		var grant model.InteractiveRuntimeGrant
		combinedMust(t, db.Take(&grant, "execution_id = ?", ref.ExecutionID).Error)
		if finish.GrantGeneration != grant.Generation || finish.OwnerID != c.Scope.Owner || finish.TeamID != c.Scope.Team || finish.SessionID != ref.SessionID || finish.Fence != ref.Fence || finish.Installation != ref.Binding {
			t.Fatal("wrong accepted interactive finish proof")
		}
		replay, e := journal.Replay(ctx, c.Scope, ref.SessionID, 0, fixtureOwner)
		combinedMust(t, e)
		if replay.Gap || len(replay.Items) != 2 || replay.Items[0].Event.Text != interactivePilotEdited || replay.Items[1].Event.Text != interactivePilotFinished {
			t.Fatal("wrong completed native journal")
		}
		if page, e := journal.Replay(ctx, foreign.Scope, ref.SessionID, 0, fixtureOwner); !errors.Is(e, interactive.ErrDenied) || len(page.Items) != 0 {
			t.Fatal("foreign owner retained interactive output")
		}
		var commands []model.InteractiveCommand
		combinedMust(t, db.Where("execution_id = ?", ref.ExecutionID).Order("sequence").Find(&commands).Error)
		if len(commands) != 3 || commands[0].ID != interactive.InitialMessageID(scope) || commands[1].ID != ownerDrive.decision || commands[2].ID != ownerDrive.followup {
			t.Fatal("incorrect initial/permission/follow-up commands")
		}
		for _, cmd := range commands {
			if cmd.State != "acknowledged" || cmd.OwnerID != c.Scope.Owner || cmd.TeamID != c.Scope.Team {
				t.Fatal("command lacked native receipt")
			}
		}
		ids := verifyInteractiveInstalledResult(t, ctx, admin, policy, node, f, results, c, foreign.Scope, bridgeID, grant)
		return c, ids
	}
	first, idsA := run(first, second, false)
	second, idsB := run(second, first, true)
	browserAPI.verifyCompleted(t, first, second, results, ctx)
	// Active revocation during a synthetic gateway stream is a separate
	// installed execution; never replace the exact runtime or collect it.
	revoked := queueInteractiveLiveTeamCase(t, f, first, first.Ref.Binding, first.Ref.HolderID, admit)
	hold := newHeldInferenceFixture(revoked.Ref.ExecutionID)
	x.hold.Store(hold)
	joined := false
	idsRevoked := verifyRevokedLiveCase(t, ctx, admin, policy, node, f, results, first, second, revoked, hold, nil, &joined, func() string { return "installed interactive chart worker" })
	browserAPI.verifyRevoked(t, first, second)
	browserAPI.logout(t, second)
	ready()
	var count int64
	combinedMust(t, db.Model(&model.WorkerLease{}).Where("phase <> ?", "terminal").Count(&count).Error)
	if count != 0 {
		t.Fatal("interactive reservation retained")
	}
	combinedMust(t, db.Model(&model.ExecutionUsage{}).Count(&count).Error)
	if count != 3 {
		t.Fatal("incorrect usage receipts")
	}
	combinedMust(t, db.Model(&model.ExecutionArtifact{}).Count(&count).Error)
	if count != 2 {
		t.Fatal("incorrect artifact count")
	}
	pods, e := admin.CoreV1().Pods(policy.Namespace).List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	secrets, e := admin.CoreV1().Secrets(policy.Namespace).List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	if len(pods.Items) != 0 || len(secrets.Items) != 0 || f.unexpected.Load() != 0 || m.aliceCalls.Load() != 0 || m.bobCalls.Load() != 0 || m.unexpected.Load() != 0 {
		t.Fatal("interactive fixture retained provider state or unexpected upstream calls")
	}
	ids := append(append(idsA, idsB...), idsRevoked...)
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatal("runtime identity reused")
		}
		seen[id] = true
	}
	if len(ids) != 11 {
		t.Fatal("incorrect actual runsc witness count")
	}
	combinedMust(t, os.WriteFile(receiptsPath, []byte(strings.Join(ids, "\n")+"\n"), 0600))
	logLivePilotMeasurements(t, db, []struct {
		label     string
		execution uuid.UUID
	}{{"interactive-alpha", first.Ref.ExecutionID}, {"interactive-beta", second.Ref.ExecutionID}, {"interactive-active-revoke", revoked.Ref.ExecutionID}})
	t.Log("Installed interactive worker completed two isolated native read/approved edit/follow-up/finish sessions and aborted an actively revoked model stream; exact cleanup and OIDC owner patches verified")
}

func verifyInteractiveInstalledResult(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, node string, f *githubBrokerFixture, results *artifact.ResultStore, c liveTeamCase, foreign model.Scope, bridgeID string, grant model.InteractiveRuntimeGrant) []string {
	t.Helper()
	db := f.f.db
	ref := c.Ref
	var row model.ExecutionWorkspace
	combinedMust(t, db.Take(&row, "execution_id = ?", ref.ExecutionID).Error)
	if row.AgentRunMode != env.WorkspaceInteractiveV1 || row.AgentJiraEnabled || row.FinalizedAt == nil || row.ReclaimedAt == nil || row.ArtifactID == nil || row.ClaimUID == "" || row.PVUID == "" || row.OwnerID != c.Scope.Owner || row.TeamID != c.Scope.Team || row.AgentModelAlias != c.ModelAlias {
		t.Fatal("missing exact interactive final evidence")
	}
	var phases []model.WorkspacePhase
	combinedMust(t, db.Where("execution_id = ?", ref.ExecutionID).Find(&phases).Error)
	if len(phases) != 3 {
		t.Fatal("missing stage/agent/collector")
	}
	ids := []string{bridgeID}
	for _, p := range phases {
		var stop kube.WorkspacePhaseStopReceipt
		combinedMust(t, json.Unmarshal([]byte(p.ProviderStopJSON), &stop))
		if p.AbsentAt == nil || p.SecretRemovedAt == nil || p.TerminalObservedAt == nil || !p.TerminalSuccess || stop.NodeName != node || (p.Phase == workspace.Agent && (stop.SidecarDigest == "" || p.PodUID != grant.PodID.String() || p.CredentialDigest != grant.CertificateDigest)) {
			t.Fatal("missing exact stopped interactive receipt")
		}
		ids = append(ids, strings.TrimPrefix(stop.ContainerID, "containerd://"))
	}
	for _, id := range ids {
		if !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(id) {
			t.Fatal("invalid container witness")
		}
	}
	var grants []model.WorkspaceCapabilityGrant
	combinedMust(t, db.Where("execution_id = ?", ref.ExecutionID).Find(&grants).Error)
	if len(grants) != 7 {
		t.Fatalf("expected seven scoped grants, got %d", len(grants))
	}
	for _, g := range grants {
		if g.RevokedAt == nil || g.RevocationDigest == "" || g.TokenExpiresAt == nil {
			t.Fatal("result published before exact capability revocation")
		}
	}
	got, e := results.Get(ctx, c.Scope, ref.ExecutionID)
	combinedMust(t, e)
	expectedKey := aliceKey
	otherSource := f.b.binding.Owner
	if c.Scope == f.f.bob {
		expectedKey = bobKey
		otherSource = f.a.binding.Owner
	}
	if got.BaseCommit != c.Repo.commit || got.BaseTree != c.Repo.tree || got.ResultTree == c.Repo.tree || !bytes.Contains(got.Patch, []byte(c.Edit)) || !bytes.Contains(got.Patch, []byte("private synthetic source "+c.Repo.binding.Owner)) || bytes.Contains(got.Patch, []byte("private synthetic source "+otherSource)) || len(got.Changes) != 1 || got.Changes[0].Path != "nested/source.txt" || got.TestOutput != "Interactive session completion was requested.\n" || strings.Contains(got.TestOutput, expectedKey) {
		t.Fatal("incorrect or unsafe interactive patch")
	}
	if _, e = results.Get(ctx, foreign, ref.ExecutionID); !errors.Is(e, artifact.ErrArtifactDenied) {
		t.Fatal("foreign owner read collected result")
	}
	patchFile := filepath.Join(t.TempDir(), "interactive.patch")
	combinedMust(t, os.WriteFile(patchFile, got.Patch, 0600))
	fixtureGit(t, c.Repo.root, "apply", "--index", patchFile)
	edited, e := os.ReadFile(filepath.Join(c.Repo.root, "nested", "source.txt"))
	combinedMust(t, e)
	if string(edited) != c.Edit {
		t.Fatal("patch did not apply to pinned base")
	}
	var attempts []model.InferenceAttempt
	combinedMust(t, db.Where("execution_id = ?", ref.ExecutionID).Find(&attempts).Error)
	if len(attempts) != 4 {
		t.Fatalf("expected 4 attributed native model attempts, got %d", len(attempts))
	}
	for _, a := range attempts {
		if a.OwnerID != c.Scope.Owner || a.TeamID != c.Scope.Team || a.SessionID != ref.SessionID || a.GatewayUser != c.GatewayUser || a.GatewayTeam != c.GatewayTeam || a.ModelAlias != c.ModelAlias || a.GatewayTarget != c.GatewayTarget || a.GatewayKeyDigest != digestKey(expectedKey) || a.State != "completed" || a.GatewayCallID == nil || a.GenerationID == nil || grant.ModelGenerationID == nil || *a.GenerationID != *grant.ModelGenerationID {
			t.Fatal("incorrect reserved inference attribution")
		}
	}
	for _, table := range []any{&model.InferenceTicket{}, &model.MCPInvocation{}} {
		var count int64
		combinedMust(t, db.Model(table).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
		if count != 0 {
			t.Fatal("interactive mode used one-shot ticket or MCP")
		}
	}
	var usage model.ExecutionUsage
	combinedMust(t, db.Take(&usage, "execution_id = ?", ref.ExecutionID).Error)
	if usage.Outcome != model.Succeeded || usage.EndReason != model.UsageCompleted || usage.OwnerID != c.Scope.Owner || usage.TeamID != c.Scope.Team || usage.SessionID != ref.SessionID || usage.AllocatedMicros == nil || *usage.AllocatedMicros <= 0 {
		t.Fatal("incorrect interactive compute receipt")
	}
	if _, e = admin.CoreV1().PersistentVolumeClaims(policy.Namespace).Get(ctx, row.ClaimName, meta.GetOptions{}); !apierrors.IsNotFound(e) {
		t.Fatal("interactive PVC retained")
	}
	if _, e = admin.CoreV1().PersistentVolumes().Get(ctx, row.PVName, meta.GetOptions{}); !apierrors.IsNotFound(e) {
		t.Fatal("interactive PV retained")
	}
	return ids
}
