package interactive

import (
	"context"
	"crypto/hmac"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// StoppedSuspendGuard must independently validate current source/policy and
// the authenticated collector phase, under the same policy/session/lease
// transaction. It is not a native agent guard: that grant is historical.
// No installed caller is enabled until the stop/collection state machine
// and actual reclamation have been qualified.
type StoppedSuspendGuard func(*gorm.DB) (NativeScope, error)

// StoppedSuspendEvidence is private, non-plaintext provenance for sealing
// a full-tree checkpoint against an independently authorized fresh base.
// It is neither the encrypted workspace candidate nor a reclaim receipt.
type StoppedSuspendEvidence struct {
	Scope                                                          NativeScope
	CheckpointID                                                   uuid.UUID
	Installation, TerminalDigest, ReservationTag, NativeContentTag string
	RetainUntilMillis                                              int64
}

func (StoppedSuspendEvidence) String() string   { return "[private stopped suspend evidence]" }
func (StoppedSuspendEvidence) GoString() string { return "[private stopped suspend evidence]" }

// VerifyStoppedSuspendForCollection validates historical native data only
// after positive durable exact agent terminal and absence evidence. The
// collector must call it within its own locked current source/phase
// authorization and repeat it inside candidate persistence. This wrapper
// is an isolated qualification entrypoint, not an installed API.
func (j *Journal) VerifyStoppedSuspendForCollection(ctx context.Context, guard StoppedSuspendGuard, canaries [][]byte) (StoppedSuspendEvidence, error) {
	var out StoppedSuspendEvidence
	if guard == nil || len(canaries) == 0 {
		return out, ErrDenied
	}
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		var err error
		out, err = j.keys.VerifyStoppedSuspendInTransaction(tx, guard, canaries)
		return err
	})
	if e != nil {
		return StoppedSuspendEvidence{}, e
	}
	return out, nil
}

// VerifyStoppedSuspendInTransaction requires the caller's existing
// policy/session/lease lock. Guard must freshly authorize the non-agent
// collector and source, never trust an old workload bearer or a caller's
// claimed terminal status. Verify every persisted phase and grant binding
// and decrypt/requalify the exact candidate before returning provenance.
func (k *Keyring) VerifyStoppedSuspendInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, canaries [][]byte) (StoppedSuspendEvidence, error) {
	return k.verifyStoppedSuspend(tx, guard, canaries, 0, Scope{}, runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, nil, nil)
}

// VerifyReclaimedSuspendInTransaction additionally requires the durable
// exact reclaim and prior cryptographic verification marker; current
// settlement authentication is mandatory in the caller's guard.
func (k *Keyring) VerifyReclaimedSuspendInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, canaries [][]byte) (StoppedSuspendEvidence, error) {
	return k.verifyStoppedSuspend(tx, guard, canaries, 1, Scope{}, runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, nil, nil)
}

// VerifyRetainedSuspendInTransaction is only for independently authorized
// current owner/source resume qualification. The old lease must already be
// terminal suspended and its storage positively reclaimed and finalized.
// Historical lease expiry is expected; retained ciphertext expiry remains
// strict. This never renews authority or admits a replacement execution.
func (k *Keyring) VerifyRetainedSuspendInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, canaries [][]byte) (StoppedSuspendEvidence, error) {
	return k.verifyStoppedSuspend(tx, guard, canaries, 2, Scope{}, runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, nil, nil)
}

// VerifyRetainedSuspendForSuccessorInTransaction allows historical
// qualification ONLY for the current independently authenticated new
// stage's exact starting execution. The caller must establish the actual
// new stage credential, current source/policy and lease in this transaction.
// This does not open the native plaintext to that stage or create a lease.
func (k *Keyring) VerifyRetainedSuspendForSuccessorInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, successor Scope, canaries [][]byte) (StoppedSuspendEvidence, error) {
	if !successor.valid() {
		return StoppedSuspendEvidence{}, ErrDenied
	}
	return k.verifyStoppedSuspend(tx, guard, canaries, 3, successor, runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, nil, nil)
}

// VerifyRetainedSuspendForLiveSuccessorInTransaction checks the old
// retained proof after independent current successor mTLS and bearer
// authorization has established this exact new runtime pin and model.
// It permits no new history, native bind or inference and cannot issue
// a grant. The caller must separately check current source entitlement.
func (k *Keyring) VerifyRetainedSuspendForLiveSuccessorInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, pin runtimegrant.RuntimeGrantPin, modelPin model.InteractiveModelPin, canaries [][]byte) (StoppedSuspendEvidence, error) {
	if !pin.Valid() || !modelPin.Valid() {
		return StoppedSuspendEvidence{}, ErrDenied
	}
	return k.verifyStoppedSuspend(tx, guard, canaries, 4, Scope(pin.Binding.Scope), pin, modelPin, nil, nil)
}

// RetainedNativeExportVisitor is trusted local control only. It receives
// canonical plaintext only during the fully verified live-successor
// transaction. It may copy for the subsequent independently guarded
// delivery, but must never perform network I/O or log the data here.
// The original buffer is cleared immediately after the visit returns.
type RetainedNativeExportVisitor func(StoppedSuspendEvidence, string, string, []byte) error

// VisitRetainedSuspendForLiveSuccessorInTransaction opens the prior export
// only after the same complete stopped/reclaimed/current successor proof.
// It is not a delivery reservation or permission to expose bytes.
func (k *Keyring) VisitRetainedSuspendForLiveSuccessorInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, pin runtimegrant.RuntimeGrantPin, modelPin model.InteractiveModelPin, canaries [][]byte, visit RetainedNativeExportVisitor) (StoppedSuspendEvidence, error) {
	if !pin.Valid() || !modelPin.Valid() || visit == nil {
		return StoppedSuspendEvidence{}, ErrDenied
	}
	return k.verifyStoppedSuspend(tx, guard, canaries, 4, Scope(pin.Binding.Scope), pin, modelPin, visit, nil)
}

// VerifyRetainedSuspendForLiveImportInTransaction compares the actual
// new native re-export with the previously opened exact qualified native
// history, allowing only the pinned monotonic metadata change. The local
// visitor can check the original transport header without disclosing it.
func (k *Keyring) VerifyRetainedSuspendForLiveImportInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, pin runtimegrant.RuntimeGrantPin, modelPin model.InteractiveModelPin, canaries [][]byte, reExport []byte, visit RetainedNativeExportVisitor) (StoppedSuspendEvidence, error) {
	if !pin.Valid() || !modelPin.Valid() || visit == nil || len(reExport) == 0 || len(reExport) > NativeCheckpointLimit {
		return StoppedSuspendEvidence{}, ErrDenied
	}
	return k.verifyStoppedSuspend(tx, guard, canaries, 4, Scope(pin.Binding.Scope), pin, modelPin, visit, reExport)
}

// VerifyRetainedSuspendForInitializedSuccessorInTransaction is distinct
// from pre-import qualification. It requires the complete exact initialized
// root and successor history plus the current independently authenticated
// live grant. It never visits or releases the native plaintext and cannot
// admit new activity. The short import deadline is still enforced here.
func (k *Keyring) VerifyRetainedSuspendForInitializedSuccessorInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, pin runtimegrant.RuntimeGrantPin, modelPin model.InteractiveModelPin, canaries [][]byte) (StoppedSuspendEvidence, error) {
	if !pin.Valid() || !modelPin.Valid() {
		return StoppedSuspendEvidence{}, ErrDenied
	}
	return k.verifyStoppedSuspend(tx, guard, canaries, 5, Scope(pin.Binding.Scope), pin, modelPin, nil, nil)
}

// VerifyRetainedSuspendForActivatedSuccessorInTransaction is only for
// independently authenticated ongoing live restore authority. It uses
// the immutable timely activation witness (not the expired ACK window),
// qualifies both exact cursors, and reconstructs just the old root
// under the same lock. No retained native export can be visited.
func (k *Keyring) VerifyRetainedSuspendForActivatedSuccessorInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, pin runtimegrant.RuntimeGrantPin, modelPin model.InteractiveModelPin, canaries [][]byte) (StoppedSuspendEvidence, error) {
	if !pin.Valid() || !modelPin.Valid() {
		return StoppedSuspendEvidence{}, ErrDenied
	}
	return k.verifyStoppedSuspend(tx, guard, canaries, 6, Scope(pin.Binding.Scope), pin, modelPin, nil, nil)
}

// VerifyRetainedSuspendForIssuingSuccessorInTransaction proves the
// reclaimed predecessor while the exact successor's active Pod awaits
// its one grant. Its private caller must independently verify controller,
// active Pod and issuance intent. No native export is returned.
func (k *Keyring) VerifyRetainedSuspendForIssuingSuccessorInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, successor Scope, canaries [][]byte) (StoppedSuspendEvidence, error) {
	if !successor.valid() {
		return StoppedSuspendEvidence{}, ErrDenied
	}
	return k.verifyStoppedSuspend(tx, guard, canaries, 7, successor, runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, nil, nil)
}

// VerifyRetainedSuspendForIssuedSuccessorInTransaction is only for
// verifying the exact newly issued generation before its first Secret
// projection. It is not a live runtime or import authorization.
func (k *Keyring) VerifyRetainedSuspendForIssuedSuccessorInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, pin runtimegrant.RuntimeGrantPin, modelPin model.InteractiveModelPin, canaries [][]byte) (StoppedSuspendEvidence, error) {
	if !pin.Valid() || !modelPin.Valid() {
		return StoppedSuspendEvidence{}, ErrDenied
	}
	return k.verifyStoppedSuspend(tx, guard, canaries, 8, Scope(pin.Binding.Scope), pin, modelPin, nil, nil)
}

// VerifyRetainedSuspendForStoppedSuccessorInTransaction proves only the
// historical root checkpoint for an independently authenticated current
// collector. The successor must have an exact timely activation and a
// positively accepted Finish with completed agent stop and no Secret.
// No old or new runtime capability, native export or live read is returned.
func (k *Keyring) VerifyRetainedSuspendForStoppedSuccessorInTransaction(tx *gorm.DB, guard StoppedSuspendGuard, pin runtimegrant.RuntimeGrantPin, modelPin model.InteractiveModelPin, canaries [][]byte) (StoppedSuspendEvidence, error) {
	if !pin.Valid() || !modelPin.Valid() {
		return StoppedSuspendEvidence{}, ErrDenied
	}
	return k.verifyStoppedSuspend(tx, guard, canaries, 9, Scope(pin.Binding.Scope), pin, modelPin, nil, nil)
}

func (k *Keyring) verifyStoppedSuspend(tx *gorm.DB, guard StoppedSuspendGuard, canaries [][]byte, mode int, successor Scope, livePin runtimegrant.RuntimeGrantPin, liveModel model.InteractiveModelPin, visit RetainedNativeExportVisitor, imported []byte) (StoppedSuspendEvidence, error) {
	retained := mode >= 2
	reclaimed := mode >= 1
	stoppedSuccessor := mode == 9
	forSuccessor := mode == 3 || mode == 4 || mode == 5 || mode == 6 || mode == 7 || mode == 8 || stoppedSuccessor
	liveSuccessor := mode == 4 || mode == 5 || mode == 6
	issuing := mode == 7
	issued := mode == 8
	activeSuccessor := liveSuccessor || issuing || issued
	grantSuccessor := liveSuccessor || issued || stoppedSuccessor
	initialized := mode == 5
	activated := mode == 6 || stoppedSuccessor
	var out StoppedSuspendEvidence
	if tx == nil || k == nil || guard == nil || len(canaries) == 0 {
		return out, ErrDenied
	}
	s, e := guard(tx)
	if e != nil || !s.valid() {
		return out, ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil {
		return out, ErrUnavailable
	}
	nowMS := now.UnixMilli()
	owner := model.Scope{Owner: s.Scope.OwnerID, Team: s.Scope.TeamID}
	session, e := scopedSession(tx, s.Scope.SessionID, owner, true)
	if e != nil || (retained && !forSuccessor && session.Status != model.Suspended) || ((!retained || forSuccessor) && session.Status != model.Running) {
		return out, ErrDenied
	}
	if forSuccessor {
		if successor.SessionID != s.Scope.SessionID || successor.OwnerID != s.Scope.OwnerID || successor.TeamID != s.Scope.TeamID || successor.ExecutionID == s.Scope.ExecutionID {
			return out, ErrDenied
		}
		var dest model.WorkerLease
		if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&dest, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", successor.ExecutionID, successor.SessionID, successor.OwnerID, successor.TeamID, successor.Fence).Error != nil || dest.HolderID == uuid.Nil || dest.Binding != session.ExecutionBinding || dest.Adapter != session.ExecutionAdapter || (!activeSuccessor && !stoppedSuccessor && (dest.Phase != "starting" || dest.WorkStartedAt != nil)) || (activeSuccessor && (dest.Phase != "executing" || dest.WorkStartedAt == nil)) ||
			(stoppedSuccessor && (dest.Phase != "cleaning" || dest.WorkStartedAt == nil || dest.Result != model.Succeeded)) ||
			(grantSuccessor && ((!stoppedSuccessor && !livePin.Live(now)) || livePin.Binding.HolderID != dest.HolderID || livePin.Binding.Installation != dest.Binding)) || (!stoppedSuccessor && dest.Result != "") || !now.Before(dest.ExpiresAt) || !now.Before(dest.Deadline) {
			return out, ErrDenied
		}
		var next model.Execution
		if tx.Take(&next, "id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", successor.ExecutionID, successor.SessionID, successor.OwnerID, successor.TeamID).Error != nil || next.Status != model.Running || next.StartedAt == nil || next.FinishedAt != nil {
			return out, ErrDenied
		}
		var n int64
		if tx.Model(&model.Execution{}).Where("session_id = ? AND id NOT IN ?", s.Scope.SessionID, []uuid.UUID{s.Scope.ExecutionID, successor.ExecutionID}).Count(&n).Error != nil || n != 0 {
			return out, ErrDenied
		}
		if tx.Model(&model.WorkerLease{}).Where("session_id = ? AND execution_id <> ? AND phase <> ?", s.Scope.SessionID, successor.ExecutionID, "terminal").Count(&n).Error != nil || n != 0 {
			return out, ErrDenied
		}
		if grantSuccessor {
			var g model.InteractiveRuntimeGrant
			if tx.Take(&g, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", successor.ExecutionID, successor.SessionID, successor.OwnerID, successor.TeamID, successor.Fence).Error != nil {
				return out, ErrDenied
			}
			b := livePin.Binding
			if g.Generation != livePin.Generation || g.KeyID != livePin.KeyID || g.IssuedMillis != livePin.IssuedMillis || g.ExpiresMillis != livePin.ExpiresMillis || g.HolderID != b.HolderID || g.PodID != b.PodID || g.Installation != b.Installation || g.InputDigest != b.InputDigest || g.PhasePlanDigest != b.PhasePlanDigest || g.CertificateDigest != b.CertificateDigest || g.AccessEpoch != b.AccessEpoch || g.Mode != b.Mode || g.ModelPin() != liveModel {
				return out, ErrDenied
			}
			var p model.WorkspacePhase
			if tx.Take(&p, "execution_id = ? AND phase = ?", successor.ExecutionID, "agent").Error != nil || p.PodUID != b.PodID.String() || p.PlanDigest != b.PhasePlanDigest || p.CredentialDigest != b.CertificateDigest || p.ActivatedAt == nil || p.CredentialIssuedAt == nil || p.CredentialExpiresAt == nil || p.CredentialExpiresAt.UnixMilli() != livePin.ExpiresMillis || (liveSuccessor && p.SecretObservedAt == nil) || (issued && (p.AgentCredentialRequestedAt == nil || p.SecretCreateRequestedAt != nil || p.SecretObservedAt != nil || p.SecretUID != "" || p.SecretDataDigest != "")) || (!stoppedSuccessor && (p.SecretDeleteRequestedAt != nil || p.SecretRemovedAt != nil || p.TerminalObservedAt != nil || p.AbsentAt != nil)) ||
				(stoppedSuccessor && (p.SecretObservedAt == nil || p.SecretDeleteRequestedAt == nil || p.SecretRemovedAt == nil || p.TerminalObservedAt == nil || p.AbsentAt == nil || !p.TerminalSuccess)) {
				return out, ErrDenied
			}
		} else if tx.Model(&model.InteractiveRuntimeGrant{}).Where("execution_id = ?", successor.ExecutionID).Count(&n).Error != nil || n != 0 {
			return out, ErrDenied
		}
		if issuing || issued {
			// A not-yet-projected issuer is a different state from a
			// live bridge. No successor transport/import or history may
			// already be present, even if an old proof is still valid.
			var p model.WorkspacePhase
			if tx.Take(&p, "execution_id = ? AND phase = ?", successor.ExecutionID, "agent").Error != nil || p.LaunchFence != successor.Fence || p.ActivatedAt == nil || p.AgentCredentialRequestedAt == nil || p.SecretCreateRequestedAt != nil || p.SecretObservedAt != nil || p.SecretDeleteRequestedAt != nil || p.SecretRemovedAt != nil || p.TerminalObservedAt != nil || p.NeverActivatedAt != nil || p.AbsentAt != nil ||
				(issuing && (p.CredentialIssuedAt != nil || p.CredentialExpiresAt != nil || p.CredentialDigest != "")) {
				return out, ErrDenied
			}
			for _, table := range []any{&model.InteractiveCursor{}, &model.InteractiveResumeDelivery{}, &model.InteractiveResumeDeliverySent{}, &model.InteractiveResumeImportProof{}, &model.InteractiveResumeActivationProof{}} {
				if tx.Model(table).Where("execution_id = ?", successor.ExecutionID).Count(&n).Error != nil || n != 0 {
					return out, ErrDenied
				}
			}
		}
		if activated {
			var lineage ActivatedResumeLineage
			var e error
			if stoppedSuccessor {
				lineage, e = k.InspectStoppedResumeLineageInTransaction(tx, livePin, liveModel)
			} else {
				lineage, e = k.InspectActivatedResumeLineageInTransaction(tx, livePin, liveModel)
			}
			if e != nil || lineage.ExecutionID != successor.ExecutionID || lineage.PredecessorExecutionID != s.Scope.ExecutionID || lineage.SessionID != s.Scope.SessionID {
				return out, ErrDenied
			}
		} else if initialized {
			var delivery model.InteractiveResumeDelivery
			var sent model.InteractiveResumeDeliverySent
			var imported model.InteractiveResumeImportProof
			if tx.Take(&delivery, "execution_id = ?", successor.ExecutionID).Error != nil || tx.Take(&sent, "execution_id = ?", successor.ExecutionID).Error != nil || tx.Take(&imported, "execution_id = ?", successor.ExecutionID).Error != nil {
				return out, ErrDenied
			}
			init, err := k.InspectNativeResumeInitializationInTransaction(tx, delivery, sent, imported, livePin, liveModel)
			if err != nil || init.ExecutionID != successor.ExecutionID || init.PredecessorExecutionID != s.Scope.ExecutionID || init.SessionID != s.Scope.SessionID {
				return out, ErrDenied
			}
		} else {
			for _, table := range []any{&model.InteractiveCommand{}, &model.InteractiveEvent{}, &model.InteractivePermission{}, &model.InteractiveNativeSession{}, &model.InferenceAttempt{}} {
				if tx.Model(table).Where("execution_id = ?", successor.ExecutionID).Count(&n).Error != nil || n != 0 {
					return out, ErrDenied
				}
			}
		}
	}
	var lease model.WorkerLease
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&lease, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID).Error != nil ||
		lease.Fence != s.Scope.Fence || lease.Adapter != session.ExecutionAdapter || lease.Binding != session.ExecutionBinding ||
		lease.Result != model.Suspended || (retained && lease.Phase != "terminal") || (!retained && (lease.Phase != "cleaning" || !now.Before(lease.ExpiresAt) || !now.Before(lease.Deadline))) {
		return out, ErrDenied
	}
	var execution model.Execution
	if tx.Select("id", "status", "finished_at").Take(&execution, "id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID).Error != nil ||
		(retained && (execution.Status != model.Suspended || execution.FinishedAt == nil)) || (!retained && (execution.Status != model.Running || execution.FinishedAt != nil)) {
		return out, ErrDenied
	}
	epoch, e := owner.AccessEpoch(tx)
	if e != nil {
		return out, ErrDenied
	}
	var w model.ExecutionWorkspace
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&w, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID).Error != nil ||
		w.AgentRunMode != env.WorkspaceInteractiveV1 || w.Binding != lease.Binding || !model.ValidExecutionBinding(w.Binding) || w.LaunchFence != s.Scope.Fence || w.LaunchHolderID != lease.HolderID || w.AccessRevision != epoch ||
		w.AbortedAt != nil || (retained != (w.FinalizedAt != nil)) || w.ArtifactID != nil || w.ArtifactDigest != "" ||
		!validTag(w.StageSenderDigest) || w.StageSenderDigest != w.StageReceiverDigest {
		return out, ErrDenied
	}
	if reclaimed {
		if w.ReclaimRequestedAt == nil || w.ReclaimedAt == nil || w.SuspendVerifiedAt == nil || !validTag(w.SuspendReceiptTag) || !validTag(w.ReclaimProofDigest) ||
			w.SuspendVerifiedAt.After(*w.ReclaimRequestedAt) || w.ReclaimRequestedAt.After(*w.ReclaimedAt) {
			return out, ErrDenied
		}
		if retained && (execution.FinishedAt.Before(*w.ReclaimedAt) || w.FinalizedAt.Before(*w.ReclaimedAt)) {
			return out, ErrDenied
		}
	} else if w.ReclaimRequestedAt != nil || w.ReclaimedAt != nil {
		return out, ErrDenied
	}
	var phase model.WorkspacePhase
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&phase, "execution_id = ? AND phase = ?", s.Scope.ExecutionID, "agent").Error != nil ||
		phase.LaunchFence != s.Scope.Fence || phase.NamespaceUID != w.NamespaceUID || phase.CreateRequestedAt == nil || phase.BoundAt == nil || phase.ActivationRequestedAt == nil || phase.ActivatedAt == nil ||
		phase.TerminalObservedAt == nil || phase.TerminalFinishedAt == nil || phase.AbsentAt == nil || !phase.TerminalSuccess || !validTag(phase.TerminalDigest) ||
		phase.SecretObservedAt == nil || phase.SecretRemovedAt == nil || phase.CredentialIssuedAt == nil || phase.CredentialExpiresAt == nil ||
		phase.AbsentAt.Before(*phase.TerminalObservedAt) || phase.TerminalFinishedAt.After(now.Add(5*time.Second)) {
		return out, ErrConflict
	}
	pod, e := uuid.Parse(phase.PodUID)
	if e != nil || pod == uuid.Nil || pod.String() != phase.PodUID {
		return out, ErrConflict
	}
	var grant model.InteractiveRuntimeGrant
	if tx.Take(&grant, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND generation = ?", s.Scope.ExecutionID, s.Scope.SessionID, s.Scope.OwnerID, s.Scope.TeamID, s.Scope.Fence, s.Generation).Error != nil ||
		grant.Mode != env.WorkspaceInteractiveV1 || grant.Installation != w.Binding || grant.HolderID != w.LaunchHolderID || grant.PodID != pod ||
		grant.InputDigest != w.AgentInputDigest || grant.PhasePlanDigest != phase.PlanDigest || grant.CertificateDigest != phase.CredentialDigest ||
		!validTag(grant.InputDigest) || !validTag(grant.PhasePlanDigest) || !validTag(grant.CertificateDigest) ||
		grant.AccessEpoch != w.AccessRevision || grant.KeyID == "" || grant.IssuedMillis <= 0 || grant.ExpiresMillis-grant.IssuedMillis > runtimegrant.MaxLife.Milliseconds() ||
		grant.ExpiresMillis != phase.CredentialExpiresAt.UnixMilli() || !grant.ModelPin().Valid() {
		return out, ErrDenied
	}
	if grantSuccessor && (liveModel != grant.ModelPin() || livePin.Generation == grant.Generation || livePin.Binding.AccessEpoch != epoch) {
		return out, ErrDenied
	}
	var stop model.InteractiveSuspendStopProof
	if tx.Take(&stop, "execution_id = ?", s.Scope.ExecutionID).Error != nil || !validSuspendStop(stop) || suspendStopScope(stop) != s || stop.Installation != w.Binding ||
		stop.CapturedMillis < grant.IssuedMillis || stop.StopByMillis > grant.ExpiresMillis || nowMS >= stop.RetainUntilMillis ||
		phase.TerminalFinishedAt.UnixMilli() < stop.AuthorizedMillis || phase.TerminalFinishedAt.UnixMilli() >= stop.StopByMillis ||
		!hmac.Equal([]byte(stop.StopTag), []byte(k.suspendStopTag(stop, grant.ModelPin()))) {
		return out, ErrConflict
	}
	// Never treat ordinary successful Finish as a suspension.
	var n int64
	if tx.Model(&model.InteractiveFinishProof{}).Where("execution_id = ?", s.Scope.ExecutionID).Count(&n).Error != nil || n != 0 {
		return out, ErrConflict
	}
	intent, e := suspendLookup(tx, s)
	if e != nil || intent.CheckpointID != stop.CheckpointID || intent.RequestID != stop.RequestID || intent.IntentTag != stop.IntentTag ||
		!k.verifySuspend(intent, grant.ModelPin()) || stop.CapturedMillis < intent.ReservedMillis || stop.CapturedMillis >= intent.CaptureByMillis || stop.StopByMillis > intent.CaptureByMillis {
		return out, ErrConflict
	}
	var c model.InteractiveCursor
	if initialized || activated {
		// The separate inspector above validated the exact two immutable
		// cursors and successor binding. Read only the old root here so
		// full predecessor proof remains unchanged and ordinary lookup
		// still denies a session with multiple segments.
		e = tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&c, "session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND ordinal = 1", s.Scope.SessionID, s.Scope.ExecutionID, s.Scope.OwnerID, s.Scope.TeamID, s.Scope.Fence).Error
	} else {
		c, e = scopedCursor(tx, s.Scope, false)
	}
	if e != nil || c.ExecutionID == nil || *c.ExecutionID != s.Scope.ExecutionID || c.LastCommandSequence != intent.CommandSequence || c.LastSequence != intent.EventSequence {
		return out, ErrConflict
	}
	if forSuccessor {
		// The exact prospective successor, not another same-owner task,
		// must match the immutable keyed intent and reclaimed full receipt.
		// This stage cannot use a retired/expired intent or a new watermark.
		var resume model.InteractiveResumeIntent
		if tx.Take(&resume, "predecessor_execution_id = ? AND successor_execution_id = ?", s.Scope.ExecutionID, successor.ExecutionID).Error != nil || !k.verifyResume(resume, grant.ModelPin()) || resumeScope(resume) != s || resume.CheckpointID != stop.CheckpointID || resume.ReceiptTag != w.SuspendReceiptTag || resume.ReservationTag != intent.IntentTag || resume.NativeContentTag != stop.NativeTag || resume.AccessEpoch != epoch || resume.Installation != w.Binding || resume.SegmentOrdinal != c.Ordinal || resume.EventSequence != c.LastSequence || resume.CommandSequence != c.LastCommandSequence || nowMS < resume.CreatedMillis || nowMS >= resume.ExpiresMillis {
			return out, ErrDenied
		}
		var proof model.InteractiveWorkspaceCheckpointProof
		if tx.Take(&proof, "execution_id = ?", s.Scope.ExecutionID).Error != nil || proof.ReceiptTag != resume.ReceiptTag || proof.SessionID != s.Scope.SessionID || proof.OwnerID != s.Scope.OwnerID || proof.TeamID != s.Scope.TeamID || proof.Fence != s.Scope.Fence || proof.GrantGeneration != s.Generation || proof.CheckpointID != resume.CheckpointID || proof.TerminalDigest != phase.TerminalDigest || proof.CollectorDigest != w.CollectorDigest || proof.ReservationTag != resume.ReservationTag || proof.NativeContentTag != resume.NativeContentTag || resume.ExpiresMillis != min(stop.RetainUntilMillis, proof.ExpiresMillis) {
			return out, ErrDenied
		}
	}
	native, e := nativeLookup(tx, s)
	if e != nil || native.State != "bound" || native.Revision != intent.NativeRevision || native.PayloadTag != intent.CheckpointTag || native.LastEventSequence != intent.EventSequence || nowMS >= native.RetainUntilMillis {
		return out, ErrConflict
	}
	payload, e := k.openNative(native, s)
	if e != nil {
		return out, e
	}
	f, e := finishLookup(tx, s)
	if e != nil || f.State != "ready" || f.ReadyID != intent.ReadyID || f.ReadyMillis != intent.ReadyMillis || f.ExpiresMillis != intent.ReadyExpiresMillis || !matchFinishRecord(f, native, c) {
		return out, ErrConflict
	}
	if e = noOutstandingFinishActivity(tx, s.Scope); e != nil {
		return out, e
	}
	history, e := k.reconstructCheckpointPromptScope(tx, s.Scope, c.LastCommandSequence, now, activated)
	if e != nil {
		return out, e
	}
	expected := NativeCheckpointExpectation{Scope: s, CheckpointID: stop.CheckpointID, RuntimeID: payload.RuntimeID, Anchor: payload.Anchor, ModelAlias: grant.ModelAlias, WorkspaceDirectory: privateCheckpointWorkspaceDirectory, Prompts: history.Prompts}
	var candidate model.InteractiveNativeCheckpoint
	if tx.Take(&candidate, "execution_id = ?", s.Scope.ExecutionID).Error != nil {
		return out, ErrConflict
	}
	record, ok := checkpointRecord(candidate)
	defer clear(candidate.Ciphertext)
	defer clear(record.Ciphertext)
	if !ok || record.Scope != s || record.CheckpointID != stop.CheckpointID || record.CreatedMillis != stop.CapturedMillis || record.ExpiresMillis != stop.RetainUntilMillis || record.ContentTag != stop.NativeTag || record.KeyID != stop.KeyID {
		return out, ErrConflict
	}
	canonical, e := k.OpenNativeCheckpoint(record, expected, now, canaries)
	if e != nil {
		return out, e
	}
	defer clear(canonical)
	eventExpiry, e := k.matchingCheckpointEventScope(tx, s.Scope, c, canonical, now, activated)
	if e != nil {
		return out, e
	}
	if retain := min(intent.RetainUntilMillis, history.RetainUntilMillis, eventExpiry, native.RetainUntilMillis); retain != record.ExpiresMillis {
		return out, ErrConflict
	}
	if imported != nil && (!liveSuccessor || !compareRestoredNativeCheckpoint(canonical, imported, expected, canaries)) {
		return out, ErrDenied
	}
	evidence := StoppedSuspendEvidence{s, stop.CheckpointID, w.Binding, phase.TerminalDigest, intent.IntentTag, record.ContentTag, record.ExpiresMillis}
	if visit != nil {
		if !liveSuccessor || visit(evidence, payload.RuntimeID, payload.Anchor, canonical) != nil {
			return out, ErrDenied
		}
	}
	return evidence, nil
}
