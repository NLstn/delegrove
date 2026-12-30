package interactive

import (
	"crypto/hmac"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// The historical collector qualification requires current authorization
// and lease, but not a still-live stopped bearer. The exact accepted
// Finish had to occur before grant expiry and positive provider stop.
// The caller separately authenticates the collector and upstream source.
func (k *Keyring) checkStoppedResumeFinish(tx *gorm.DB, pin runtimegrant.RuntimeGrantPin, now time.Time, finalized bool) error {
	if tx == nil || !pin.Valid() {
		return ErrDenied
	}
	b := pin.Binding
	scope := Scope(b.Scope)
	owner := model.Scope{Owner: scope.OwnerID, Team: scope.TeamID}
	session, e := scopedSession(tx, scope.SessionID, owner, true)
	if e != nil || session.ExecutionBinding != b.Installation || (!finalized && session.Status != model.Running) || (finalized && session.Status != model.Succeeded) {
		return ErrDenied
	}
	var lease model.WorkerLease
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&lease, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", scope.ExecutionID, scope.SessionID, scope.OwnerID, scope.TeamID).Error != nil ||
		lease.Adapter != model.WorkspaceAdapter || lease.Binding != b.Installation || lease.Result != model.Succeeded || lease.WorkStartedAt == nil ||
		(!finalized && (lease.HolderID != b.HolderID || lease.Fence != scope.Fence || lease.Phase != "cleaning" || !now.Before(lease.ExpiresAt) || !now.Before(lease.Deadline))) ||
		(finalized && (lease.Phase != "terminal" || lease.Fence < scope.Fence || (lease.Fence == scope.Fence && lease.HolderID != b.HolderID))) {
		return ErrDenied
	}
	var x model.Execution
	if tx.Take(&x, "id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", scope.ExecutionID, scope.SessionID, scope.OwnerID, scope.TeamID).Error != nil || x.StartedAt == nil || (!finalized && (x.Status != model.Running || x.FinishedAt != nil)) || (finalized && (x.Status != model.Succeeded || x.FinishedAt == nil)) {
		return ErrDenied
	}
	var w model.ExecutionWorkspace
	if tx.Take(&w, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", scope.ExecutionID, scope.SessionID, scope.OwnerID, scope.TeamID).Error != nil ||
		w.LaunchHolderID != b.HolderID || w.LaunchFence != scope.Fence || w.Binding != b.Installation || w.AccessRevision != b.AccessEpoch || w.AgentInputDigest != b.InputDigest || w.AgentRunMode != env.WorkspaceInteractiveV1 || w.AbortedAt != nil || (!finalized && (w.FinalizedAt != nil || w.ReclaimRequestedAt != nil)) ||
		(finalized && (w.FinalizedAt == nil || w.ReclaimRequestedAt == nil || w.ReclaimedAt == nil || w.ReclaimRequestedAt.After(*w.ReclaimedAt) || w.ReclaimedAt.After(*w.FinalizedAt) || x.FinishedAt.Before(*w.ReclaimedAt) || !validTag(w.ReclaimProofDigest) || !validTag(w.CollectorDigest) || !validTag(w.ArtifactDigest) || w.ArtifactID == nil || *w.ArtifactID != scope.ExecutionID)) {
		return ErrDenied
	}
	var p model.WorkspacePhase
	if tx.Take(&p, "execution_id = ? AND phase = ?", scope.ExecutionID, workspace.Agent).Error != nil || p.PodUID != b.PodID.String() || p.PlanDigest != b.PhasePlanDigest || p.CredentialDigest != b.CertificateDigest || p.CredentialIssuedAt == nil || p.CredentialIssuedAt.UnixMilli() != pin.IssuedMillis || p.CredentialExpiresAt == nil || p.CredentialExpiresAt.UnixMilli() != pin.ExpiresMillis || p.TerminalFinishedAt == nil || p.SecretObservedAt == nil {
		return ErrDenied
	}
	id := workspace.PhaseIdentity{ExecutionID: w.ExecutionID, Binding: w.Binding, LaunchFence: w.LaunchFence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID, VolumeDigest: w.VolumeDigest, Phase: p.Phase, Name: p.PodName, PlanDigest: p.PlanDigest, PodUID: p.PodUID}
	if workspace.VerifyCompletedProviderPhase(id, p, now) != nil {
		return ErrDenied
	}
	if finalized {
		var collector model.WorkspacePhase
		if tx.Take(&collector, "execution_id = ? AND phase = ?", scope.ExecutionID, workspace.Collector).Error != nil {
			return ErrDenied
		}
		id := workspace.PhaseIdentity{ExecutionID: w.ExecutionID, Binding: w.Binding, LaunchFence: w.LaunchFence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID, VolumeDigest: w.VolumeDigest, Phase: collector.Phase, Name: collector.PodName, PlanDigest: collector.PlanDigest, PodUID: collector.PodUID}
		if workspace.VerifyCompletedProviderPhase(id, collector, now) != nil || collector.AbsentAt.After(*w.ReclaimRequestedAt) {
			return ErrDenied
		}
	}

	ns := NativeScope{scope, pin.Generation}
	f, e := finishLookup(tx, ns)
	if e != nil || f.State != "accepted" || f.AcceptedMillis >= pin.ExpiresMillis || f.AcceptedMillis < pin.IssuedMillis || f.AcceptedMillis > p.TerminalFinishedAt.UnixMilli() || verifyAcceptedProof(tx, f) != nil || noOutstandingFinishActivity(tx, scope) != nil {
		return ErrDenied
	}
	native, e := nativeLookup(tx, ns)
	if e != nil || native.State != "bound" || now.UnixMilli() >= native.RetainUntilMillis {
		return ErrDenied
	}
	var cursor model.InteractiveCursor
	if tx.Take(&cursor, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", scope.ExecutionID, scope.SessionID, scope.OwnerID, scope.TeamID, scope.Fence).Error != nil || !matchFinishRecord(f, native, cursor) || cursor.LastSequence != f.EventSequence {
		return ErrDenied
	}
	keys, ok := k.keys[native.KeyID]
	if !ok || f.RequestID == nil {
		return ErrDenied
	}
	expected := keyedTag(keys.nativeContent, struct {
		Format                             string
		Scope                              NativeScope
		Ready, Request                     uuid.UUID
		Checkpoint                         string
		Revision, Event, Command, Accepted int64
	}{"delegrove:interactive-finish:v1", ns, f.ReadyID, *f.RequestID, f.CheckpointTag, f.NativeRevision, f.EventSequence, f.CommandSequence, f.AcceptedMillis})
	if !hmac.Equal([]byte(expected), []byte(f.AcceptDigest)) {
		return ErrDenied
	}
	return nil
}
