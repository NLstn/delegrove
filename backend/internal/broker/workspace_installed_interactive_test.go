package broker

// Disposable hosted CI ONLY. Native owner operations travel through actual
// OIDC browser cookies, the separate chart-installed API and dedicated
// private management mTLS listener. The chart-installed worker, OpenCode
// server, gVisor Pods, scoped K8s service accounts, TLS providers, actual
// OpenBao and DB roles are real; no real user data/provider or paid model.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/testbrowser"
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
	restorable  bool
}

func (q *installedInteractiveQualification) issuerDigest() string {
	d := sha256.Sum256(q.issuer.cert.Raw)
	return hex.EncodeToString(d[:])
}

func verifyInstalledInteractivePilot(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, node string, f *githubBrokerFixture, m *mcpFixture, results *artifact.ResultStore, receiptsPath string, first, second liveTeamCase, browserAPI *installedAPI, reserved *installedInteractiveQualification, ready func()) {
	t.Helper()
	if reserved == nil || reserved.controlDB == nil || os.Getenv("DELEGROVE_WORKSPACE_LIVE_INTERACTIVE") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Fatal("not approved synthetic interactive fixture")
	}
	db := f.f.db
	x := m.inferenceFixture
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
					ownerDrive.stepInstalledManagement(t, ctx, db, browserAPI, c, foreign)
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
		browserAPI.verifyInstalledManagementRetained(t, c, foreign, ownerDrive.followup)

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
	var paused *installedSuspendedCase
	if reserved.restorable {
		paused = runInstalledSuspend(t, ctx, admin, policy, node, f, m, first, second, browserAPI, reserved, ready)
	}
	second, idsB := run(second, first, true)
	var resumedCase liveTeamCase
	var resumeIDs []string
	if paused != nil {
		resumedCase, resumeIDs = runInstalledResume(t, ctx, admin, policy, node, f, m, results, *paused, second, browserAPI, reserved, ready)
	}
	browserAPI.verifyCompleted(t, first, second, results, ctx)
	// Both separate synthetic browser profiles render the actual installed
	// compiled application through its real OIDC cookie and scoped API.
	// The loopback TLS gateway forwards only to the fixture port-forward.
	chrome := os.Getenv("DELEGROVE_WORKSPACE_LIVE_CHROME")
	if !filepath.IsAbs(chrome) {
		t.Fatal("missing pinned synthetic Chromium binary")
	}
	upstream, e := url.Parse(browserAPI.base)
	if e != nil || !browserAPI.directTLS || upstream.String() != installedPublicOrigin || upstream.Scheme != "https" || browserAPI.client.Transport == nil {
		t.Fatal("browser fixture upstream must be exact installed direct TLS origin")
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	// No network DNS lookup or TLS bypass: this transport pins the
	// disposable API's CA and maps only its exact origin to port-forward.
	proxy.Transport = browserAPI.client.Transport
	// Qualify the exact current discovery and replay endpoints immediately
	// before Chromium. This distinguishes a server regression/expiry from
	// a browser state or transport problem without printing private content.
	browserReplay := func(c liveTeamCase, expected []string) {
		t.Helper()
		raw, _ := browserAPI.request(t, http.MethodGet, "/interactive/sessions/"+c.Ref.SessionID.String()+"/availability", browserAPI.ownerCookie(c), c.Scope.Team, 200)
		var a struct {
			Available bool      `json:"available"`
			Execution uuid.UUID `json:"executionId"`
		}
		combinedMust(t, json.Unmarshal(raw, &a))
		if !a.Available || a.Execution != c.Ref.ExecutionID {
			t.Fatal("installed browser preflight selected the wrong execution")
		}
		page := browserAPI.installedManagementReplay(t, c, 0)
		if page.Gap || len(page.Items) != len(expected) {
			t.Fatal("installed browser preflight replay count or gap changed")
		}
		for i, text := range expected {
			if page.Items[i].Text != text {
				t.Fatal("installed browser preflight replay content changed")
			}
		}
		t.Log("Installed browser preflight exact owner discovery and replay passed")
		testbrowser.Run(t, ctx, proxy, chrome, browserAPI.ownerCookie(c), c.Scope.Team, c.Ref.SessionID, expected, "retained")
	}
	for _, c := range []liveTeamCase{first, second} {
		browserReplay(c, []string{interactivePilotEdited, interactivePilotFinished})
	}
	if paused != nil {
		browserReplay(resumedCase, []string{interactivePilotEdited, interactivePilotResumed})
	}
	browserAPI.verifyInstalledDesktop(t, ctx, db, f, first, second)
	// Current upstream repository entitlement is checked for retained
	// plaintext, not just for active model requests. Revoke synthetic
	// source access, restore it, then prove a freshly authorized replay.
	streamPath := managementBrowserPath(first) + "/stream"
	browserAPI.request(t, http.MethodGet, streamPath, browserAPI.bob, second.Scope.Team, 403)
	firstPage, firstStream, closeFirst := browserAPI.openInstalledManagementStream(t, ctx, first, 0)
	if len(firstPage.Items) != 2 || firstPage.Items[0].Text != interactivePilotEdited || firstPage.Items[1].Text != interactivePilotFinished {
		closeFirst()
		t.Fatal("wrong installed SSE output")
	}
	f.mode.Store("revoked")
	if tail, err := io.ReadAll(firstStream); err != nil || len(tail) != 0 {
		closeFirst()
		t.Fatal("revoked source delivered another SSE frame", err)
	}
	closeFirst()
	raw, _ := browserAPI.request(t, http.MethodGet, managementBrowserPath(first)+"/replay", browserAPI.alice, first.Scope.Team, 403)
	if bytes.Contains(raw, []byte(interactivePilotEdited)) {
		t.Fatal("revoked source exposed browser output")
	}
	f.mode.Store("")
	if page := browserAPI.installedManagementReplay(t, first, 0); len(page.Items) != 2 {
		t.Fatal("fresh reauthorized browser replay missing")
	}
	resumed, _, closeResume := browserAPI.openInstalledManagementStream(t, ctx, first, 1)
	if len(resumed.Items) != 1 || resumed.Items[0].Sequence != 2 || resumed.Items[0].Text != interactivePilotFinished {
		closeResume()
		t.Fatal("installed SSE reconnect duplicated or skipped output")
	}
	closeResume()
	t.Log("Actual installed OIDC SSE source revocation and last-ID replay verified")

	// Active revocation during a synthetic gateway stream is a separate
	// installed execution; never replace the exact runtime or collect it.
	revoked := queueInteractiveLiveTeamCase(t, f, first, first.Ref.Binding, first.Ref.HolderID, admit)
	hold := newHeldInferenceFixture(revoked.Ref.ExecutionID)
	x.hold.Store(hold)
	joined := false
	// Mutate a third synthetic identity in Bob's team, not Bob's exact
	// access epoch: retained replay intentionally refuses stale personal
	// permission generations even if an old grant remains.
	third := model.User{ID: uuid.New(), Issuer: "https://identity.example.test", Subject: "interactive-unrelated-fixture", Email: "interactive-unrelated@example.test"}
	combinedMust(t, db.Create(&third).Error)
	idsRevoked := verifyRevokedLiveCase(t, ctx, admin, policy, node, f, results, first, second, revoked, hold, nil, &joined, func() string { return "installed interactive chart worker" }, model.Scope{Owner: third.ID, Team: second.Scope.Team})
	browserAPI.verifyRevoked(t, first, second)
	browserAPI.request(t, http.MethodGet, managementBrowserPath(first)+"/replay", browserAPI.alice, first.Scope.Team, 403)
	if page := browserAPI.installedManagementReplay(t, second, 0); len(page.Items) != 2 || page.Items[1].Text != interactivePilotFinished {
		t.Fatal("other authorized browser lost retained output")
	}
	// Actual OIDC logout as the private control reauthorizes before output
	// delivery. No journal/DB write by the test creates or revokes the login.
	var calls atomic.Int32
	var logoutOK atomic.Bool
	hook := func(path string) {
		if path != "/user" || calls.Add(1) != 2 {
			return
		}
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, browserAPI.base+"/auth/logout", nil)
		if e != nil {
			return
		}
		req.AddCookie(browserAPI.bob)
		req.Header.Set("Origin", installedPublicOrigin)
		resp, e := browserAPI.client.Do(req)
		if e != nil {
			return
		}
		resp.Body.Close()
		logoutOK.Store(resp.StatusCode == 303)
	}
	beforeLogout, logoutStream, closeLogout := browserAPI.openInstalledManagementStream(t, ctx, second, 0)
	if len(beforeLogout.Items) != 2 {
		closeLogout()
		t.Fatal("missing authorized stream before logout")
	}
	f.onPath.Store(&hook)
	tail, err := io.ReadAll(logoutStream)
	f.onPath.Store(nil)
	closeLogout()
	if !logoutOK.Load() || err != nil || len(tail) != 0 {
		t.Fatal("actual logout during SSE delivery did not fail closed", err)
	}
	browserAPI.request(t, http.MethodGet, managementBrowserPath(second)+"/replay", browserAPI.bob, second.Scope.Team, 401)
	browserAPI.request(t, http.MethodGet, "/artifacts/"+second.Ref.ExecutionID.String()+"/patch", browserAPI.bob, second.Scope.Team, 401)
	t.Log("Actual installed OIDC owner replay, SSE source revocation, reconnect and logout during open stream verified")

	ready()
	var count int64
	combinedMust(t, db.Model(&model.WorkerLease{}).Where("phase <> ?", "terminal").Count(&count).Error)
	if count != 0 {
		t.Fatal("interactive reservation retained")
	}
	combinedMust(t, db.Model(&model.ExecutionUsage{}).Count(&count).Error)
	wantUsage, wantArtifacts, wantIDs := int64(3), int64(2), 11
	if paused != nil {
		wantUsage += 2
		wantArtifacts++
		wantIDs += 8
	}
	if count != wantUsage {
		t.Fatal("incorrect usage receipts")
	}
	combinedMust(t, db.Model(&model.ExecutionArtifact{}).Count(&count).Error)
	if count != wantArtifacts {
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
	ids = append(ids, resumeIDs...)
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatal("runtime identity reused")
		}
		seen[id] = true
	}
	if len(ids) != wantIDs {
		t.Fatal("incorrect actual runsc witness count")
	}
	combinedMust(t, os.WriteFile(receiptsPath, []byte(strings.Join(ids, "\n")+"\n"), 0600))
	logLivePilotMeasurements(t, db, []struct {
		label     string
		execution uuid.UUID
	}{{"interactive-alpha", first.Ref.ExecutionID}, {"interactive-beta", second.Ref.ExecutionID}, {"interactive-active-revoke", revoked.Ref.ExecutionID}})
	t.Log("Installed interactive worker completed two isolated OIDC-authorized native read/approved edit/follow-up/finish sessions and aborted an actively revoked model stream; exact cleanup and OIDC owner patches verified")
}

func verifyInteractiveInstalledResult(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, node string, f *githubBrokerFixture, results *artifact.ResultStore, c liveTeamCase, foreign model.Scope, bridgeID string, grant model.InteractiveRuntimeGrant, expectedAttempts ...int) []string {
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
	if got.BaseCommit != c.Repo.commit || got.BaseTree != c.Repo.tree || got.ResultTree == c.Repo.tree || !interactivePatchAdds(got.Patch, c.Edit) || !bytes.Contains(got.Patch, []byte("private synthetic source "+c.Repo.binding.Owner)) || bytes.Contains(got.Patch, []byte("private synthetic source "+otherSource)) || len(got.Changes) != 1 || got.Changes[0].Path != "nested/source.txt" || got.TestOutput != "Interactive session completion was requested.\n" || strings.Contains(got.TestOutput, expectedKey) {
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
	want := 4
	if len(expectedAttempts) == 1 {
		want = expectedAttempts[0]
	}
	if len(attempts) != want {
		t.Fatalf("expected %d attributed native model attempts, got %d", want, len(attempts))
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

func interactivePatchAdds(patch []byte, edit string) bool {
	for _, line := range strings.Split(strings.TrimSuffix(edit, "\n"), "\n") {
		if !bytes.Contains(patch, []byte("+"+line+"\n")) {
			return false
		}
	}
	return true
}
