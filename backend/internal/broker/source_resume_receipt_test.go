package broker

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

func TestResumeSourceReceiptKeepsBaseAndDeliveredProofSeparate(t *testing.T) {
	db := brokerDB(t)
	a := sourceAuthorization{ref: SourceStageRef{ExecutionID: uuid.New(), SessionID: uuid.New(), HolderID: uuid.New(), Fence: 3, Binding: "sha256:" + strings.Repeat("a", 64)}, scope: model.Scope{Owner: uuid.New(), Team: uuid.New()}, revision: 2}
	base := artifact.TransferProof{GitTree: strings.Repeat("b", 40), WireSHA256: strings.Repeat("c", 64), Files: 2, ContentBytes: 10}
	restored := artifact.TransferProof{GitTree: strings.Repeat("d", 40), WireSHA256: strings.Repeat("e", 64), Files: 3, ContentBytes: 20}
	stage := uuid.New()
	ordinary := sourceReceipt(a, stage, 1, time.Now().Add(time.Minute))
	if e := setSourceReadyProofs(&ordinary, a, base, restored); e == nil {
		t.Fatal("ordinary receipt accepted a different delivered source")
	}
	if e := setSourceReadyProofs(&ordinary, a, base, base); e != nil {
		t.Fatal(e)
	}
	if receiptBaseProof(ordinary) != base || receiptDeliveredProof(ordinary) != base {
		t.Fatal("ordinary proof semantics changed")
	}
	if e := db.Create(&ordinary).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", ordinary.ExecutionID).Update("restored_git_tree", restored.GitTree).Error; e == nil {
		t.Fatal("non-resume receipt accepted restore fields")
	}
	a.ref.ExecutionID = uuid.New()
	a.resume = sourceResumeLink{uuid.New(), uuid.New(), strings.Repeat("f", 64)}
	row := sourceReceipt(a, stage, 1, time.Now().Add(time.Minute))
	if !sourceReceiptMatches(row, a, stage) {
		t.Fatal("valid lineage reservation refused")
	}
	if e := db.Create(&row).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", row.ExecutionID).Update("state", sourceReady).Error; e == nil {
		t.Fatal("resume ready without exact restored proof")
	}
	if e := setSourceReadyProofs(&row, a, base, restored); e != nil {
		t.Fatal(e)
	}
	at := time.Now()
	row.State = sourceHandedOff
	row.HandedOffAt = &at
	if e := db.Save(&row).Error; e != nil {
		t.Fatal(e)
	}
	if receiptBaseProof(row) != base || receiptDeliveredProof(row) != restored || receiptBaseProof(row) == receiptDeliveredProof(row) {
		t.Fatal("base confused with restored frame")
	}
	var persisted model.SourceStageReceipt
	if e := db.Take(&persisted, "execution_id = ?", row.ExecutionID).Error; e != nil || !sourceReceiptMatches(persisted, a, stage) || receiptDeliveredProof(persisted) != restored {
		t.Fatal("persisted proof/link lost", e)
	}
	for _, bad := range []sourceAuthorization{func() sourceAuthorization { v := a; v.resume = sourceResumeLink{}; return v }(), func() sourceAuthorization { v := a; v.resume.IntentTag = strings.Repeat("0", 64); return v }(), func() sourceAuthorization { v := a; v.resume.Checkpoint = uuid.New(); return v }(), func() sourceAuthorization { v := a; v.scope.Owner = uuid.New(); return v }()} {
		if sourceReceiptMatches(persisted, bad, stage) {
			t.Fatal("different restore authority matched")
		}
	}
	// An independent exact stage digest must use the delivered tree, never
	// the original base. The following rows are synthetic provider evidence.
	w := model.ExecutionWorkspace{ExecutionID: row.ExecutionID, SessionID: row.SessionID, OwnerID: row.OwnerID, TeamID: row.TeamID, LaunchFence: row.Fence, Binding: row.Binding, NamespaceUID: uuid.NewString(), ClaimUID: uuid.NewString(), PVUID: uuid.NewString(), VolumeDigest: strings.Repeat("1", 64)}
	phase := model.WorkspacePhase{ExecutionID: row.ExecutionID, Phase: workspace.Stage, LaunchFence: row.Fence, NamespaceUID: w.NamespaceUID, PodName: "fixture-stage", PodUID: uuid.NewString(), PlanDigest: strings.Repeat("2", 64), ActivatedAt: &at, TerminalObservedAt: &at, TerminalSuccess: true, AbsentAt: &at}
	if e := db.Create(&phase).Error; e != nil {
		t.Fatal(e)
	}
	id := workspace.PhaseIdentity{ExecutionID: w.ExecutionID, Binding: w.Binding, LaunchFence: w.LaunchFence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID, VolumeDigest: w.VolumeDigest, Phase: phase.Phase, Name: phase.PodName, PlanDigest: phase.PlanDigest, PodUID: phase.PodUID}
	digest, e := workspaceStageEvidence(id, row.StageID, restored).Digest(256)
	if e != nil {
		t.Fatal(e)
	}
	w.StageSenderDigest, w.StageReceiverDigest = digest, digest
	if !sourceHandoffMatchesWorkspace(db, w, persisted) {
		t.Fatal("restored stage digest not accepted")
	}
	bad := persisted
	bad.RestoredGitTree = base.GitTree
	bad.RestoredWireSHA256 = base.WireSHA256
	bad.RestoredFiles = base.Files
	bad.RestoredContentBytes = base.ContentBytes
	if sourceHandoffMatchesWorkspace(db, w, bad) {
		t.Fatal("base proof used as restored stage digest")
	}
	duplicate := persisted
	duplicate.ExecutionID = uuid.New()
	duplicate.StageID = uuid.New()
	if e := db.Create(&duplicate).Error; e == nil {
		t.Fatal("second successor reused restore checkpoint")
	}
}
