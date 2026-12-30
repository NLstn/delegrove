package broker

// Hosted disposable qualification using only real installed OIDC owner
// operations and synthetic providers. Database reads are readiness and
// receipt witnesses; none of these helpers manufacture lifecycle evidence.
import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

type installedSuspendedCase struct {
	root       liveTeamCase
	fixture    *interactivePilotModel
	ids        []string
	checkpoint model.InteractiveWorkspaceCheckpointProof
	oldGrant   model.InteractiveRuntimeGrant
	rootCursor model.InteractiveCursor
	workspace  model.ExecutionWorkspace
}

func installedLifecyclePost(t *testing.T, api *installedAPI, c liveTeamCase, suffix string, body any, cookie *http.Cookie, team uuid.UUID) ([]byte, *http.Response) {
	t.Helper()
	raw, e := json.Marshal(body)
	combinedMust(t, e)
	return api.requestRaw(t, http.MethodPost, managementBrowserPath(c)+suffix, cookie, team, raw)
}
func installedLifecycleReady(t *testing.T, db *gorm.DB, id uuid.UUID) bool {
	t.Helper()
	var n int64
	combinedMust(t, db.Model(&model.InteractiveFinish{}).Where("execution_id=? AND state=?", id, "ready").Count(&n).Error)
	return n == 1
}
func installedLifecycleSession(t *testing.T, api *installedAPI, c liveTeamCase, want string) {
	t.Helper()
	raw, _ := api.request(t, http.MethodGet, "/odata/Sessions("+c.Ref.SessionID.String()+")", api.ownerCookie(c), c.Scope.Team, 200)
	var s model.Session
	combinedMust(t, json.Unmarshal(raw, &s))
	if s.ID != c.Ref.SessionID || s.Status != want {
		t.Fatalf("expected installed session status %s got %s", want, s.Status)
	}
}
func installedLifecycleBridge(t *testing.T, ctx context.Context, db *gorm.DB, admin *kubernetes.Clientset, policy kube.Policy, c liveTeamCase, q *installedInteractiveQualification, restored bool, prior string) string {
	t.Helper()
	pod, e := admin.CoreV1().Pods(policy.Namespace).Get(ctx, workspace.ExpectedPhaseName(c.Ref.ExecutionID, c.Ref.Fence, workspace.Agent), meta.GetOptions{})
	if apierrors.IsNotFound(e) {
		return prior
	}
	combinedMust(t, e)
	if pod.Annotations["delegrove.io/agent-run-mode"] != env.WorkspaceInteractiveV1 || pod.Annotations["delegrove.io/interactive-installation"] != c.Ref.Binding || pod.Annotations["delegrove.io/interactive-issuer-digest"] != q.issuerDigest() || len(pod.Spec.Containers) != 1 || len(pod.Spec.InitContainers) != 1 || len(pod.Spec.Containers[0].Command) != 1 || len(pod.Spec.InitContainers[0].Command) != 1 {
		t.Fatal("wrong installed lifecycle Pod identity")
	}
	a, b, kind := "/interactive-agent", "/interactive-bridge", ""
	if restored {
		a, b, kind = "/restored-interactive-agent", "/restored-interactive-bridge", env.WorkspaceResumeInputKind
	}
	if pod.Spec.Containers[0].Command[0] != a || pod.Spec.InitContainers[0].Command[0] != b || pod.Annotations["delegrove.io/agent-input-kind"] != kind {
		t.Fatal("incorrect ordinary/restored installed Pod shape")
	}
	for _, s := range pod.Status.InitContainerStatuses {
		if s.Name == "inference-bridge" && s.ContainerID != "" {
			id := strings.TrimPrefix(s.ContainerID, "containerd://")
			if prior != "" && id != prior {
				installedRestoreFailureDiagnostics(t, ctx, db, admin, pod, c)
				t.Fatal("lifecycle bridge replaced")
			}
			return id
		}
	}
	return prior
}

// Only fixed wrapper stage/status codes and boolean/count witnesses are
// logged. The actual native output, credentials and history stay private.
func installedRestoreFailureDiagnostics(t *testing.T, ctx context.Context, db *gorm.DB, admin *kubernetes.Clientset, pod *core.Pod, c liveTeamCase) {
	t.Helper()
	names := []struct {
		name   string
		table  any
		column string
	}{{"delivery", &model.InteractiveResumeDelivery{}, "execution_id"}, {"sent", &model.InteractiveResumeDeliverySent{}, "execution_id"}, {"import", &model.InteractiveResumeImportProof{}, "execution_id"}, {"activation", &model.InteractiveResumeActivationProof{}, "execution_id"}, {"native", &model.InteractiveNativeSession{}, "execution_id"}, {"cursor", &model.InteractiveCursor{}, "execution_id"}}
	for _, item := range names {
		var count int64
		if db.Model(item.table).Where(item.column+"=?", c.Ref.ExecutionID).Count(&count).Error == nil {
			t.Logf("restore evidence %s count=%d", item.name, count)
		}
	}
	// The binary emits a fixed lowercase stage and category, never error
	// strings from the provider. Retain only the exact allowlisted syntax.
	pattern := regexp.MustCompile(`private restored interactive (bridge|agent) failed code=((agent-(input|local-gate|native-start|context|native-exit|fresh-paths|config|environment|launch|model-readiness)|bridge-(input|native-client|prepare|import|activate|bind|list|history|permissions|confirm-idle|local-ready|start|loop-denied|loop)|resume-(input|download|native-import|ack)|import-(binding|digest|prepare|fresh-list|request|post|http-response|decode|identity|list|pending|history|export)|configuration)-(failed|deadline|cancelled|denied|unavailable|ambiguous|invalid))$`)
	for _, s := range append(pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses...) {
		if s.Name != "inference-bridge" && s.Name != "opencode" {
			continue
		}
		t.Logf("restore container %s restarts=%d terminated=%t", s.Name, s.RestartCount, s.State.Terminated != nil)
		for _, previous := range []bool{false, true} {
			if previous && s.RestartCount == 0 {
				continue
			}
			logs, e := admin.CoreV1().Pods(pod.Namespace).GetLogs(pod.Name, &core.PodLogOptions{Container: s.Name, Previous: previous, TailLines: combinedPtr(int64(10)), LimitBytes: combinedPtr(int64(2048))}).DoRaw(ctx)
			if e != nil {
				continue
			}
			for _, line := range strings.Split(string(logs), "\n") {
				if match := pattern.FindStringSubmatch(line); len(match) > 2 {
					t.Logf("restore diagnostic %s %s previous=%t", match[1], match[2], previous)
				}
			}
		}
	}
}
func installedLifecycleLease(t *testing.T, db *gorm.DB, c liveTeamCase) (model.WorkerLease, bool) {
	t.Helper()
	var l model.WorkerLease
	e := db.Take(&l, "execution_id=?", c.Ref.ExecutionID).Error
	if errors.Is(e, gorm.ErrRecordNotFound) {
		return l, false
	}
	combinedMust(t, e)
	if l.SessionID != c.Ref.SessionID || l.HolderID != c.Ref.HolderID || l.Fence != c.Ref.Fence || l.Binding != c.Ref.Binding || l.OwnerID == nil || *l.OwnerID != c.Scope.Owner || l.TeamID == nil || *l.TeamID != c.Scope.Team {
		t.Fatal("unexpected lifecycle lease scope")
	}
	return l, true
}
func installedLifecycleDiagnostics(t *testing.T, db *gorm.DB, c liveTeamCase, l model.WorkerLease) {
	t.Helper()
	var phases []model.WorkspacePhase
	_ = db.Where("execution_id=?", c.Ref.ExecutionID).Find(&phases).Error
	for _, p := range phases {
		t.Logf("lifecycle phase %s issued=%t activated=%t terminal=%t success=%t absent=%t secretRemoved=%t", p.Phase, p.CredentialIssuedAt != nil, p.ActivatedAt != nil, p.TerminalObservedAt != nil, p.TerminalSuccess, p.AbsentAt != nil, p.SecretRemovedAt != nil)
	}
	var w model.ExecutionWorkspace
	_ = db.Take(&w, "execution_id=?", c.Ref.ExecutionID).Error
	t.Logf("lifecycle allocation staged=%t collected=%t suspendedProof=%t reclaimed=%t finalized=%t result=%s endReason=%s", w.StageSenderDigest != "" && w.StageSenderDigest == w.StageReceiverDigest, w.CollectorDigest != "", w.SuspendVerifiedAt != nil, w.ReclaimedAt != nil, w.FinalizedAt != nil, l.Result, l.EndReason)
}
func runInstalledSuspend(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, node string, f *githubBrokerFixture, m *mcpFixture, template, foreign liveTeamCase, api *installedAPI, q *installedInteractiveQualification, ready func()) *installedSuspendedCase {
	t.Helper()
	db := f.f.db
	x := m.inferenceFixture
	c := template
	c.Edit = "DELEGROVE_BEFORE_SUSPEND\n"
	fixture := &interactivePilotModel{initial: interactiveLivePrompt(c), path: "/workspace/source/nested/source.txt", source: "private synthetic source " + c.Repo.binding.Owner, edit: c.Edit, resumeEdit: c.Edit + "DELEGROVE_AFTER_RESUME\n"}
	hook := fixture.hook
	before := x.chatCalls.Load()
	x.interactiveChat.Store(&hook)
	defer x.interactiveChat.Store(nil)
	c = queueInteractiveLiveTeamCase(t, f, c, template.Ref.Binding, template.Ref.HolderID, func(c liveTeamCase, body []byte) []byte { return api.admit(t, c, body) })
	owner, bad := api.ownerCookie(c), api.ownerCookie(foreign)
	base := managementBrowserPath(c)
	drive := interactiveFixtureOwnerDrive{}
	var suspendID uuid.UUID
	bridgeID := ""
	for {
		ready()
		if ctx.Err() != nil {
			t.Fatal("installed native suspend timed out")
		}
		bridgeID = installedLifecycleBridge(t, ctx, db, admin, policy, c, q, false, bridgeID)
		lease, found := installedLifecycleLease(t, db, c)
		if found && lease.Phase == "terminal" {
			if lease.Result != model.Suspended || suspendID == uuid.Nil {
				installedLifecycleDiagnostics(t, db, c, lease)
				t.Fatal("installed source did not suspend")
			}
			break
		}
		if found && lease.Phase == "executing" && suspendID == uuid.Nil {
			if drive.decision == uuid.Nil {
				drive.stepInstalledManagement(t, ctx, db, api, c, foreign)
			} else if installedLifecycleReady(t, db, c.Ref.ExecutionID) {
				raw, _ := api.request(t, http.MethodGet, base+"/finish", owner, c.Scope.Team, 200)
				var v mw.FinishResponse
				combinedMust(t, json.Unmarshal(raw, &v))
				if v.Status == nil || v.Status.State != "ready" {
					time.Sleep(250 * time.Millisecond)
					continue
				}
				page := api.installedManagementReplay(t, c, 0)
				if len(page.Items) != 1 || page.Items[0].Text != interactivePilotEdited {
					t.Fatal("wrong pre-suspend replay")
				}
				raw, _ = api.request(t, http.MethodGet, "/interactive/sessions/"+c.Ref.SessionID.String()+"/availability", owner, c.Scope.Team, 200)
				if !bytes.Contains(raw, []byte(`"canSuspend":true`)) {
					t.Fatal("missing suspend discovery")
				}
				id := uuid.New()
				p := mw.FinishRequest{ReadyID: v.Status.ReadyID, ID: id}
				if _, r := installedLifecyclePost(t, api, c, "/suspend", p, bad, foreign.Scope.Team); r.StatusCode != 403 {
					t.Fatal("foreign installed suspend allowed")
				}
				if _, r := installedLifecyclePost(t, api, c, "/resume", mw.IDRequest{ID: uuid.New()}, owner, c.Scope.Team); r.StatusCode != 403 {
					t.Fatal("live installed resume allowed")
				}
				raw, r := installedLifecyclePost(t, api, c, "/suspend", p, owner, c.Scope.Team)
				if r.StatusCode == 200 {
					var accepted mw.SuspendAccepted
					combinedMust(t, json.Unmarshal(raw, &accepted))
					if !accepted.Valid(id) {
						t.Fatal("wrong suspend ACK")
					}
				} else if r.StatusCode == 403 {
					// A real positive stop can race the mandatory live postcheck. Only
					// the exact already persisted owner reservation can explain denial.
					var intent model.InteractiveSuspendIntent
					combinedMust(t, db.Take(&intent, "execution_id=?", c.Ref.ExecutionID).Error)
					if intent.ReadyID != p.ReadyID || intent.RequestID != id {
						t.Fatal("suspend denied without matching durable request")
					}
				} else {
					t.Fatalf("installed suspend failed %d", r.StatusCode)
				}
				suspendID = id
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	if fixture.initialCalls.Load() != 1 || fixture.reads.Load() != 1 || fixture.writes.Load() != 1 || fixture.followups.Load() != 0 || fixture.failures.Load() != 0 || x.chatCalls.Load()-before != 3 {
		t.Fatal("unexpected initial model activity in suspend fixture")
	}
	p := &installedSuspendedCase{root: c, fixture: fixture}
	combinedMust(t, db.Take(&p.workspace, "execution_id=?", c.Ref.ExecutionID).Error)
	combinedMust(t, db.Take(&p.oldGrant, "execution_id=?", c.Ref.ExecutionID).Error)
	combinedMust(t, db.Take(&p.checkpoint, "execution_id=?", c.Ref.ExecutionID).Error)
	combinedMust(t, db.Take(&p.rootCursor, "execution_id=?", c.Ref.ExecutionID).Error)
	var proof model.InteractiveSuspendStopProof
	combinedMust(t, db.Take(&proof, "execution_id=?", c.Ref.ExecutionID).Error)
	if proof.RequestID != suspendID || proof.GrantGeneration != p.oldGrant.Generation || proof.CheckpointID != p.checkpoint.CheckpointID || p.workspace.SuspendReceiptTag != p.checkpoint.ReceiptTag || p.workspace.SuspendVerifiedAt == nil || p.workspace.ReclaimedAt == nil || p.workspace.FinalizedAt == nil || p.workspace.ArtifactID != nil || p.rootCursor.LastSequence != 1 || p.rootCursor.LastCommandSequence != 2 {
		t.Fatal("suspend not positively qualified or changed history")
	}
	var usage model.ExecutionUsage
	combinedMust(t, db.Take(&usage, "execution_id=?", c.Ref.ExecutionID).Error)
	if usage.Outcome != model.Suspended || usage.EndReason != model.UsageSuspended || usage.AllocatedMicros == nil || *usage.AllocatedMicros <= 0 {
		t.Fatal("missing suspended usage settlement")
	}
	var count int64
	for _, table := range []any{&model.InteractiveNativeCheckpoint{}, &model.InteractiveWorkspaceCheckpoint{}} {
		combinedMust(t, db.Model(table).Where("execution_id=?", c.Ref.ExecutionID).Count(&count).Error)
		if count != 1 {
			t.Fatalf("missing sealed checkpoint %T", table)
		}
	}
	for _, table := range []any{&model.ExecutionArtifact{}, &model.InteractiveFinishProof{}} {
		combinedMust(t, db.Model(table).Where("execution_id=?", c.Ref.ExecutionID).Count(&count).Error)
		if count != 0 {
			t.Fatalf("suspension created completed artifact/proof %T", table)
		}
	}
	combinedMust(t, db.Model(&model.WorkerLease{}).Where("phase <> ?", "terminal").Count(&count).Error)
	if count != 0 {
		t.Fatal("suspended workspace still reserved compute")
	}
	var phases []model.WorkspacePhase
	combinedMust(t, db.Where("execution_id=?", c.Ref.ExecutionID).Find(&phases).Error)
	if len(phases) != 3 {
		t.Fatal("missing stage, agent or suspended collector")
	}
	p.ids = []string{bridgeID}
	for _, phase := range phases {
		var stop kube.WorkspacePhaseStopReceipt
		combinedMust(t, json.Unmarshal([]byte(phase.ProviderStopJSON), &stop))
		if phase.AbsentAt == nil || phase.SecretRemovedAt == nil || phase.TerminalObservedAt == nil || !phase.TerminalSuccess || stop.NodeName != node || (phase.Phase == workspace.Agent && (stop.SidecarDigest == "" || phase.PodUID != p.oldGrant.PodID.String() || phase.CredentialDigest != p.oldGrant.CertificateDigest)) {
			t.Fatal("missing positive suspended provider stop")
		}
		p.ids = append(p.ids, strings.TrimPrefix(stop.ContainerID, "containerd://"))
	}
	for _, id := range p.ids {
		if !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(id) {
			t.Fatal("invalid suspended runsc witness")
		}
	}
	var grants []model.WorkspaceCapabilityGrant
	combinedMust(t, db.Where("execution_id=?", c.Ref.ExecutionID).Find(&grants).Error)
	if len(grants) != 7 {
		t.Fatalf("expected 7 suspended scoped grants, got %d", len(grants))
	}
	for _, g := range grants {
		if g.RevokedAt == nil || g.RevocationDigest == "" || g.TokenExpiresAt == nil {
			t.Fatal("suspension left scoped grant active")
		}
	}
	if _, e := admin.CoreV1().PersistentVolumeClaims(policy.Namespace).Get(ctx, p.workspace.ClaimName, meta.GetOptions{}); !apierrors.IsNotFound(e) {
		t.Fatal("suspended PVC retained")
	}
	if _, e := admin.CoreV1().PersistentVolumes().Get(ctx, p.workspace.PVName, meta.GetOptions{}); !apierrors.IsNotFound(e) {
		t.Fatal("suspended PV retained")
	}
	installedLifecycleSession(t, api, c, model.Suspended)
	if _, r := api.requestRaw(t, http.MethodGet, "/artifacts/"+c.Ref.ExecutionID.String()+"/patch", owner, c.Scope.Team, nil); r.StatusCode == 200 {
		t.Fatal("suspended execution exposed result")
	}
	if page := api.installedManagementReplay(t, c, 0); len(page.Items) != 1 || page.Items[0].Text != interactivePilotEdited {
		t.Fatal("suspended root replay not retained")
	}
	t.Log("Actual native suspension stopped agent and collector, revoked scoped grants, reclaimed the PVC/PV and released compute before successor queue admission")
	return p
}

func runInstalledResume(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, node string, f *githubBrokerFixture, m *mcpFixture, results *artifact.ResultStore, paused installedSuspendedCase, foreign liveTeamCase, api *installedAPI, q *installedInteractiveQualification, ready func()) (liveTeamCase, []string) {
	t.Helper()
	db := f.f.db
	x := m.inferenceFixture
	old := paused.root
	owner, bad := api.ownerCookie(old), api.ownerCookie(foreign)
	oldBase := managementBrowserPath(old)
	// The other team actually ran to completion while this one remained
	// suspended. No lease/grant or workspace was created for a successor yet.
	installedLifecycleSession(t, api, old, model.Suspended)
	var count int64
	combinedMust(t, db.Model(&model.Execution{}).Where("session_id=?", old.Ref.SessionID).Count(&count).Error)
	if count != 1 {
		t.Fatal("successor existed before explicit installed resume")
	}
	raw, _ := api.request(t, http.MethodGet, "/interactive/sessions/"+old.Ref.SessionID.String()+"/availability", owner, old.Scope.Team, 200)
	if !bytes.Contains(raw, []byte(`"canResume":true`)) {
		t.Fatal("missing suspended owner resume discovery")
	}
	req := uuid.New()
	p := mw.IDRequest{ID: req}
	if _, r := installedLifecyclePost(t, api, old, "/resume", p, bad, foreign.Scope.Team); r.StatusCode != 403 {
		t.Fatal("foreign installed resume allowed")
	}
	f.mode.Store("revoked")
	_, r := installedLifecyclePost(t, api, old, "/resume", p, owner, old.Scope.Team)
	f.mode.Store("")
	if r.StatusCode != 403 {
		t.Fatal("revoked source admitted resume")
	}
	combinedMust(t, db.Model(&model.InteractiveResumeIntent{}).Where("session_id=?", old.Ref.SessionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("denied installed resume created intent")
	}
	hook := paused.fixture.hook
	before := x.chatCalls.Load()
	x.interactiveChat.Store(&hook)
	defer x.interactiveChat.Store(nil)
	raw, r = installedLifecyclePost(t, api, old, "/resume", p, owner, old.Scope.Team)
	if r.StatusCode != 200 {
		t.Fatalf("actual installed resume admission failed %d", r.StatusCode)
	}
	var admitted mw.ResumeAccepted
	combinedMust(t, json.Unmarshal(raw, &admitted))
	if !admitted.Valid(req, old.Ref.ExecutionID) {
		t.Fatal("wrong queued successor ACK")
	}
	if _, r := installedLifecyclePost(t, api, old, "/resume", mw.IDRequest{ID: uuid.New()}, owner, old.Scope.Team); r.StatusCode == 200 {
		t.Fatal("second successor resumed")
	}
	c := old
	c.Ref.ExecutionID = admitted.ExecutionID
	c.Ref.Fence = 1
	c.Edit = paused.fixture.resumeEdit
	var admission model.WorkspaceResumeAdmission
	combinedMust(t, db.Take(&admission, "execution_id=?", c.Ref.ExecutionID).Error)
	if admission.PredecessorExecutionID != old.Ref.ExecutionID || admission.SessionID != old.Ref.SessionID || admission.OwnerID != old.Scope.Owner || admission.TeamID != old.Scope.Team || admission.CheckpointID != paused.checkpoint.CheckpointID || admission.PredecessorFence != old.Ref.Fence || admission.Installation != old.Ref.Binding {
		t.Fatal("wrong admitted resume lineage")
	}
	// The old execution must not accept any activity after durable suspension.
	if _, r := installedLifecyclePost(t, api, old, "/messages", mw.MessageRequest{ID: uuid.New(), Text: "synthetic old history mutation"}, owner, old.Scope.Team); r.StatusCode == 200 {
		t.Fatal("old stopped execution accepted message")
	}
	base := managementBrowserPath(c)
	bridgeID := ""
	var followup, decision, finishID uuid.UUID
	for {
		ready()
		if ctx.Err() != nil {
			t.Fatal("actual installed restored session timed out")
		}
		bridgeID = installedLifecycleBridge(t, ctx, db, admin, policy, c, q, true, bridgeID)
		lease, found := installedLifecycleLease(t, db, c)
		if found && lease.Phase == "terminal" {
			if lease.Result != model.Succeeded || finishID == uuid.Nil {
				installedLifecycleDiagnostics(t, db, c, lease)
				t.Logf("restore activity model=%d/%d/%d failures=%d followup=%t permission=%t", paused.fixture.resumeStarts.Load(), paused.fixture.resumeReads.Load(), paused.fixture.resumeWrites.Load(), paused.fixture.failures.Load(), followup != uuid.Nil, decision != uuid.Nil)
				t.Fatal("actual restored execution did not finish")
			}
			break
		}
		if found && lease.Phase == "executing" {
			if followup == uuid.Nil {
				var activation model.InteractiveResumeActivationProof
				err := db.Take(&activation, "execution_id=?", c.Ref.ExecutionID).Error
				if errors.Is(err, gorm.ErrRecordNotFound) {
					time.Sleep(250 * time.Millisecond)
					continue
				}
				combinedMust(t, err)
				var native model.InteractiveNativeSession
				combinedMust(t, db.Take(&native, "execution_id=?", c.Ref.ExecutionID).Error)
				if native.Revision < 3 {
					time.Sleep(250 * time.Millisecond)
					continue
				}
				var cursor model.InteractiveCursor
				combinedMust(t, db.Take(&cursor, "execution_id=?", c.Ref.ExecutionID).Error)
				if activation.PredecessorExecutionID != old.Ref.ExecutionID || activation.CheckpointID != paused.checkpoint.CheckpointID || cursor.Ordinal != 2 || cursor.OriginSequence != paused.rootCursor.LastSequence || cursor.OriginCommandSequence != paused.rootCursor.LastCommandSequence || cursor.LastSequence != cursor.OriginSequence || cursor.LastCommandSequence != cursor.OriginCommandSequence || native.GrantGeneration == paused.oldGrant.Generation || x.chatCalls.Load() != before {
					t.Fatal("restored origin replayed initial prompt or wrong lineage")
				}
				for _, table := range []any{&model.InteractiveCommand{}, &model.InteractivePermission{}, &model.InteractiveEvent{}, &model.InferenceAttempt{}} {
					combinedMust(t, db.Model(table).Where("execution_id=?", c.Ref.ExecutionID).Count(&count).Error)
					if count != 0 {
						t.Fatalf("restored origin admitted activity %T", table)
					}
				}
				page := api.installedManagementReplay(t, c, 0)
				if len(page.Items) != 1 || page.Items[0].Text != interactivePilotEdited || page.LastSequence != paused.rootCursor.LastSequence {
					t.Fatal("restored owner did not replay exact original segment")
				}
				id := uuid.New()
				msg := mw.MessageRequest{ID: id, Text: interactivePilotResumeFollowUp}
				if _, r := installedLifecyclePost(t, api, c, "/messages", msg, bad, foreign.Scope.Team); r.StatusCode != 403 {
					t.Fatal("foreign restored follow-up allowed")
				}
				raw, r := installedLifecyclePost(t, api, c, "/messages", msg, owner, c.Scope.Team)
				if r.StatusCode != 200 {
					t.Fatalf("restored follow-up failed %d", r.StatusCode)
				}
				var status mw.MessageStatus
				combinedMust(t, json.Unmarshal(raw, &status))
				if !status.Valid(id) || status.Sequence != cursor.OriginCommandSequence+1 {
					t.Fatal("restored command sequence did not continue")
				}
				followup = id
			} else if decision == uuid.Nil {
				combinedMust(t, db.Model(&model.InteractivePermission{}).Where("execution_id=? AND decision_id IS NULL", c.Ref.ExecutionID).Count(&count).Error)
				if count > 0 {
					raw, _ := api.request(t, http.MethodGet, base+"/permissions", owner, c.Scope.Team, 200)
					var list mw.PendingPermissions
					combinedMust(t, json.Unmarshal(raw, &list))
					if !list.Valid() || len(list.Items) != 1 || len(list.Items[0].Resources) != 1 || list.Items[0].Resources[0] != "nested/source.txt" {
						t.Fatal("restored native read did not request fresh exact permission")
					}
					perm := list.Items[0]
					id := uuid.New()
					suffix := "/permissions/" + perm.ID.String() + "/decision"
					body := map[string]any{"id": id, "decision": "once"}
					if _, r := installedLifecyclePost(t, api, c, suffix, body, bad, foreign.Scope.Team); r.StatusCode != 403 {
						t.Fatal("foreign restored permission allowed")
					}
					raw, r := installedLifecyclePost(t, api, c, suffix, body, owner, c.Scope.Team)
					if r.StatusCode != 200 {
						t.Fatalf("restored permission failed %d", r.StatusCode)
					}
					var status mw.MessageStatus
					combinedMust(t, json.Unmarshal(raw, &status))
					if !status.Valid(id) || status.Sequence != paused.rootCursor.LastCommandSequence+2 {
						t.Fatal("wrong restored permission command sequence")
					}
					decision = id
				}
			} else if finishID == uuid.Nil && installedLifecycleReady(t, db, c.Ref.ExecutionID) {
				raw, _ := api.request(t, http.MethodGet, base+"/finish", owner, c.Scope.Team, 200)
				var v mw.FinishResponse
				combinedMust(t, json.Unmarshal(raw, &v))
				if v.Status == nil || v.Status.State != "ready" {
					time.Sleep(250 * time.Millisecond)
					continue
				}
				page := api.installedManagementReplay(t, c, 0)
				if len(page.Items) != 2 || page.Items[0].Text != interactivePilotEdited || page.Items[1].Text != interactivePilotResumed || page.Items[1].Sequence != paused.rootCursor.LastSequence+1 {
					t.Fatal("wrong restored transcript")
				}
				raw, _ = api.request(t, http.MethodGet, base+"/messages/"+followup.String(), owner, c.Scope.Team, 200)
				var status mw.MessageStatus
				combinedMust(t, json.Unmarshal(raw, &status))
				if !status.Valid(followup) || status.State != "acknowledged" {
					t.Fatal("restored follow-up was not acknowledged")
				}
				id := uuid.New()
				p := mw.FinishRequest{ReadyID: v.Status.ReadyID, ID: id}
				raw, r := installedLifecyclePost(t, api, c, "/finish", p, owner, c.Scope.Team)
				if r.StatusCode == 200 {
					var answer mw.FinishStatus
					combinedMust(t, json.Unmarshal(raw, &answer))
					if !answer.Valid() || answer.RequestID == nil || *answer.RequestID != id || answer.State != "requested" {
						t.Fatal("wrong restored finish ACK")
					}
				} else if r.StatusCode == 403 {
					var durable model.InteractiveFinish
					combinedMust(t, db.Take(&durable, "execution_id=?", c.Ref.ExecutionID).Error)
					if durable.RequestID == nil || *durable.RequestID != id || durable.ReadyID != p.ReadyID {
						t.Fatal("restored finish denied without durable request")
					}
				} else {
					t.Fatalf("restored finish failed %d", r.StatusCode)
				}
				finishID = id
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	if followup == uuid.Nil || decision == uuid.Nil || paused.fixture.initialCalls.Load() != 1 || paused.fixture.reads.Load() != 1 || paused.fixture.writes.Load() != 1 || paused.fixture.resumeStarts.Load() != 1 || paused.fixture.resumeReads.Load() != 1 || paused.fixture.resumeWrites.Load() != 1 || paused.fixture.failures.Load() != 0 || x.chatCalls.Load()-before != 3 {
		t.Fatal("restored model did not see original history and previous file, or replayed initial prompt")
	}
	var grant model.InteractiveRuntimeGrant
	combinedMust(t, db.Take(&grant, "execution_id=?", c.Ref.ExecutionID).Error)
	var imp model.InteractiveResumeImportProof
	combinedMust(t, db.Take(&imp, "execution_id=?", c.Ref.ExecutionID).Error)
	var act model.InteractiveResumeActivationProof
	combinedMust(t, db.Take(&act, "execution_id=?", c.Ref.ExecutionID).Error)
	var src model.SourceStageReceipt
	combinedMust(t, db.Take(&src, "execution_id=?", c.Ref.ExecutionID).Error)
	var plan model.WorkspaceResumePlanPin
	combinedMust(t, db.Take(&plan, "execution_id=?", c.Ref.ExecutionID).Error)
	var w model.ExecutionWorkspace
	combinedMust(t, db.Take(&w, "execution_id=?", c.Ref.ExecutionID).Error)
	if grant.Generation == paused.oldGrant.Generation || grant.PodID == paused.oldGrant.PodID || grant.CertificateDigest == paused.oldGrant.CertificateDigest || imp.GrantGeneration != grant.Generation || act.GrantGeneration != grant.Generation || imp.CheckpointID != paused.checkpoint.CheckpointID || act.ImportTag != imp.ImportTag || src.ResumePredecessorExecutionID == nil || *src.ResumePredecessorExecutionID != old.Ref.ExecutionID || src.ResumeCheckpointID == nil || *src.ResumeCheckpointID != paused.checkpoint.CheckpointID || src.BaseCommit != old.Repo.commit || src.GitTree != old.Repo.tree || src.RestoredGitTree == src.GitTree || src.RestoredWireSHA256 == src.WireSHA256 || plan.InputDigest != w.AgentInputDigest || w.ClaimUID == paused.workspace.ClaimUID || w.PVUID == paused.workspace.PVUID {
		t.Fatal("wrong restored source, fresh identity or native import proof")
	}
	var segments []model.InteractiveCursor
	combinedMust(t, db.Where("session_id=?", old.Ref.SessionID).Order("ordinal").Find(&segments).Error)
	if len(segments) != 2 || segments[0].LastSequence != paused.rootCursor.LastSequence || segments[0].LastCommandSequence != paused.rootCursor.LastCommandSequence || segments[1].LastSequence != segments[0].LastSequence+1 || segments[1].LastCommandSequence != segments[0].LastCommandSequence+2 {
		t.Fatal("restored history invalidated old cursor or duplicated activity")
	}
	// The earlier synthetic root patch test modified the fixture's local
	// worktree. Reset only this explicitly disposable repo to the pinned base
	// before independently applying and verifying the final combined patch.
	fixtureGit(t, c.Repo.root, "reset", "--hard", c.Repo.commit)
	ids := verifyInteractiveInstalledResult(t, ctx, admin, policy, node, f, results, c, foreign.Scope, bridgeID, grant, 3)
	installedLifecycleSession(t, api, c, model.Succeeded)
	patch, r := api.request(t, http.MethodGet, "/artifacts/"+c.Ref.ExecutionID.String()+"/patch", owner, c.Scope.Team, 200)
	got, e := results.Get(ctx, c.Scope, c.Ref.ExecutionID)
	combinedMust(t, e)
	if !bytes.Equal(patch, got.Patch) || !interactivePatchAdds(patch, c.Edit) || r.Header.Get("Cache-Control") != "private, no-store" {
		t.Fatal("resumed patch did not include both edits from original base")
	}
	api.request(t, http.MethodGet, "/artifacts/"+c.Ref.ExecutionID.String()+"/patch", bad, foreign.Scope.Team, 404)
	api.request(t, http.MethodGet, oldBase+"/replay", owner, c.Scope.Team, 403)
	page := api.installedManagementReplay(t, c, 0)
	if len(page.Items) != 2 || page.Items[0].Text != interactivePilotEdited || page.Items[1].Text != interactivePilotResumed {
		t.Fatal("final restored owner history absent")
	}
	api.request(t, http.MethodGet, base+"/replay", bad, foreign.Scope.Team, 403)
	f.mode.Store("revoked")
	api.request(t, http.MethodGet, base+"/replay", owner, c.Scope.Team, 403)
	f.mode.Store("")
	if page := api.installedManagementReplay(t, c, 0); len(page.Items) != 2 {
		t.Fatal("fresh reauthorization lost restored history")
	}
	t.Log("Actual installed OIDC resume revalidated source and restored native history and prior file edit on a new runner. Fresh permission, new grant, final combined patch and two distinct usage receipts verified")
	return c, append(paused.ids, ids...)
}
