package artifact

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

func TestRestoredResultSourceProof(t *testing.T) {
	db := resultTestDB(t)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	owner, team, session, execution, prior, checkpoint, stageID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	w := model.ExecutionWorkspace{ExecutionID: execution, SessionID: session, OwnerID: owner, TeamID: team, LaunchFence: 2, Binding: "sha256:" + strings.Repeat("b", 64), NamespaceUID: uuid.NewString(), ClaimUID: uuid.NewString(), PVUID: uuid.NewString(), VolumeDigest: strings.Repeat("c", 64), AgentRunMode: env.WorkspaceInteractiveV1}
	stage := model.WorkspacePhase{ExecutionID: execution, Phase: workspace.Stage, PodName: "fixture-stage", PodUID: uuid.NewString(), PlanDigest: strings.Repeat("d", 64)}
	source := model.SourceStageReceipt{ExecutionID: execution, SessionID: session, StageID: stageID, BaseCommit: strings.Repeat("a", 40), GitTree: strings.Repeat("1", 40), WireSHA256: strings.Repeat("2", 64), Files: 2, ContentBytes: 10}
	evidence := workspace.TransferEvidence{Identity: phaseIdentity(w, stage), TransferID: stageID, GitTree: source.GitTree, WireSHA256: source.WireSHA256, Files: source.Files, ContentBytes: source.ContentBytes}
	base, e := evidence.Digest(256)
	must(e)
	w.StageSenderDigest = base
	binding, d, e := workspaceResultSourceProof(db, w, source, stage)
	must(e)
	if binding.Valid() || d != "" {
		t.Fatal("ordinary stage changed")
	}
	source.ResumePredecessorExecutionID = &prior
	source.ResumeCheckpointID = &checkpoint
	source.ResumeIntentTag = strings.Repeat("3", 64)
	source.RestoredGitTree = strings.Repeat("4", 40)
	source.RestoredWireSHA256 = strings.Repeat("5", 64)
	source.RestoredFiles = 3
	source.RestoredContentBytes = 15
	evidence.GitTree, evidence.WireSHA256, evidence.Files, evidence.ContentBytes = source.RestoredGitTree, source.RestoredWireSHA256, source.RestoredFiles, source.RestoredContentBytes
	w.StageSenderDigest, e = evidence.Digest(256)
	must(e)
	profile := model.Profile{ID: uuid.New(), OwnerID: &owner, Name: "Fixture", Model: "fixture/model", Version: 1}
	must(db.Create(&profile).Error)
	createFixtureRow(t, db, &model.Session{ID: session, OwnerID: &owner, TeamID: &team, ProfileID: profile.ID, Title: "Disposable", Repository: "https://github.com/synthetic/fixture", RepositoryCommit: source.BaseCommit, Prompt: "Fixture", Status: model.Running, RunnerMode: "shared", ExecutionBinding: w.Binding, ExecutionAdapter: model.WorkspaceAdapter})
	oldTime := time.Now().UTC().Add(-time.Minute)
	must(db.Create(&model.Execution{ID: prior, SessionID: session, OwnerID: &owner, TeamID: &team, Status: model.Suspended, StartedAt: &oldTime, FinishedAt: &oldTime}).Error)
	must(db.Create(&model.WorkerLease{ExecutionID: prior, SessionID: session, OwnerID: &owner, TeamID: &team, HolderID: uuid.New(), Fence: 5, Adapter: model.WorkspaceAdapter, Binding: w.Binding, Phase: "terminal", Result: model.Suspended, ExpiresAt: oldTime, Deadline: oldTime}).Error)
	binding, d, e = workspaceResultSourceProof(db, w, source, stage)
	must(e)
	if !binding.Valid() || binding.PredecessorFence != 5 || binding.BaseTree != source.GitTree || binding.RestoredTree != source.RestoredGitTree || !validSHA256Digest(d) {
		t.Fatal("restored stage proof")
	}
	payload := sealedResult{WorkspaceStageID: &stageID, WorkspaceCollectorDigest: strings.Repeat("a", 64), WorkspaceResumeDigest: d}
	finished := completedExecution{workspaceStageID: stageID, workspaceCollectorDigest: payload.WorkspaceCollectorDigest, workspaceResumeDigest: d}
	if !payload.matchesFinished(finished) {
		t.Fatal("exact result did not match")
	}
	for _, change := range []func(*model.SourceStageReceipt){
		func(s *model.SourceStageReceipt) { s.GitTree = strings.Repeat("9", 40) },
		func(s *model.SourceStageReceipt) { s.WireSHA256 = strings.Repeat("9", 64) },
		func(s *model.SourceStageReceipt) { s.ResumeIntentTag = strings.Repeat("9", 64) },
		func(s *model.SourceStageReceipt) { id := uuid.New(); s.ResumeCheckpointID = &id },
	} {
		mutated := source
		change(&mutated)
		_, changed, e := workspaceResultSourceProof(db, w, mutated, stage)
		must(e)
		finished.workspaceResumeDigest = changed
		if changed == d || payload.matchesFinished(finished) {
			t.Fatal("changed lineage matched sealed result")
		}
	}
	bad := source
	bad.RestoredContentBytes++
	if _, _, e = workspaceResultSourceProof(db, w, bad, stage); e == nil {
		t.Fatal("changed delivered bytes accepted")
	}
	bad = source
	bad.ResumeCheckpointID = nil
	if _, _, e = workspaceResultSourceProof(db, w, bad, stage); e == nil {
		t.Fatal("partial lineage accepted")
	}
	must(db.Model(&model.WorkerLease{}).Where("execution_id = ?", prior).Update("result", model.Succeeded).Error)
	if _, _, e = workspaceResultSourceProof(db, w, source, stage); e == nil {
		t.Fatal("non-suspended predecessor accepted")
	}
}

func TestPrepareRestoredResultBothGenerations(t *testing.T) {
	src, stopped, x, _, _ := workspaceCheckpointFixture(t)
	prove := func(s Snapshot) TransferProof {
		t.Helper()
		tree, e := snapshotTreeIDs(s)
		if e != nil {
			t.Fatal(e)
		}
		p, e := EncodeSnapshotTransfer(t.Context(), io.Discard, s, tree[""], DefaultLimits(), nil)
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	// The first edit survives the pre-suspension tree, the next edit is
	// performed after resume; the result must include both against base.
	restoredProof := prove(stopped)
	stopped.files["resumed.txt"] = file{mode: "100644", data: []byte("new resumed edit\n")}
	finalProof := prove(stopped)
	current, previous := uuid.New(), uuid.New()
	bound := env.WorkspaceResumeBinding{SessionID: x.Scope.SessionID, ExecutionID: current, Fence: 1, PredecessorExecutionID: previous, PredecessorFence: 2, CheckpointID: x.Scope.CheckpointID, IntentTag: strings.Repeat("a", 64), StageID: x.StageID, StageDigest: strings.Repeat("b", 64), BaseCommit: x.BaseCommit, BaseTree: x.Base.GitTree, RestoredTree: restoredProof.GitTree, RestoredWireSHA256: restoredProof.WireSHA256}
	keys, e := runtimegrant.NewRuntimeCapabilityKeyring("fixture", map[string][]byte{"fixture": bytes.Repeat([]byte{77}, 32)})
	if e != nil {
		t.Fatal(e)
	}
	pin := func(execution uuid.UUID, fence int64) runtimegrant.RuntimeGrantPin {
		now := time.Now().Add(-time.Minute)
		b := runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope{SessionID: bound.SessionID, ExecutionID: execution, OwnerID: x.Scope.OwnerID, TeamID: x.Scope.TeamID, Fence: fence}, HolderID: uuid.New(), PodID: uuid.New(), Installation: x.Installation, InputDigest: strings.Repeat("a", 64), PhasePlanDigest: strings.Repeat("b", 64), CertificateDigest: strings.Repeat("c", 64), Mode: env.WorkspaceInteractiveV1}
		p, e := keys.NewPin(b, now, now.Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	next, old := pin(current, 1), pin(previous, 2)
	store := &ResultStore{config: DefaultResultConfig()}
	ref := RepositoryCredentialRef{ConnectionID: uuid.New(), GenerationID: uuid.New(), Revision: 1, PolicyDigest: strings.Repeat("f", 64)}
	prepare := func(s Snapshot, p TransferProof) (*WorkspaceCandidate, error) {
		return store.PrepareRestoredInteractiveWorkspaceCandidate(t.Context(), src, s, p, []byte("synthetic finished"), ref, "ghu_synthetic_fixture", bound, next, old, keys)
	}
	c, e := prepare(stopped, finalProof)
	if e != nil || c.resume != bound || c.payload.BaseTree != x.Base.GitTree || c.payload.ResultTree != finalProof.GitTree || c.interactiveGeneration != next.Generation || !bytes.Contains(c.payload.Patch, []byte("changed.txt")) || !bytes.Contains(c.payload.Patch, []byte("resumed.txt")) {
		t.Fatal("complete restored patch was not built", e)
	}
	for _, p := range []runtimegrant.RuntimeGrantPin{old, next} {
		material, e := keys.StoppedArtifactCanaries(p)
		if e != nil || len(material) == 0 {
			t.Fatal("canaries", e)
		}
		stopped.files["leak.txt"] = file{mode: "100644", data: bytes.Clone(material[0])}
		if _, e := prepare(stopped, prove(stopped)); e == nil {
			t.Fatal("runtime canary escaped")
		}
		delete(stopped.files, "leak.txt")
		for _, v := range material {
			clear(v)
		}
	}
}
