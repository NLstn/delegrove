package broker

import (
	"context"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

// resumeStageKeys are private control keys, never part of a worker grant.
// This entrypoint is not mounted by the existing ordinary stage handler.
type resumeStageKeys struct {
	runtime   *runtimegrant.RuntimeCapabilityKeyring
	native    *interactive.Keyring
	workspace *artifact.WorkspaceCheckpointCipher
}
type resumeSourceQualification struct {
	destination sourceAuthorization
	predecessor retainedSuspensionEvidence
	intent      model.InteractiveResumeIntent
}

// resumeSourceLocked authenticates the exact new stage destination before
// reading the predecessor's private history. It establishes a historical
// source intersection, not an inherited old bearer or a fabricated owner
// login. The old intent is keyed, current source/model/access must match,
// and the old terminal lease and checkpoint must be positively qualified.
// Actual upstream reauthorization and workspace AEAD opening against a
// fresh Git base remain mandatory before releasing any restored bytes.
func (b *Broker) resumeSourceLocked(tx *gorm.DB, ref SourceStageRef, keys *resumeStageKeys, sourceToken string) (resumeSourceQualification, error) {
	var out resumeSourceQualification
	if b == nil || keys == nil || keys.runtime == nil || keys.native == nil || keys.workspace == nil {
		return out, ErrDenied
	}
	destination, e := b.sourceDestinationLocked(tx, ref, true)
	if e != nil {
		return out, e
	}
	return b.qualifyResumePredecessorLocked(tx, destination, keys, sourceToken)
}

// The installation's current worker claim is not by itself resume authority.
// Every live restored source/issuer path also needs the immutable narrow
// admission record, tied to the exact keyed intent and successor timestamp.
// A missing or contradictory row cannot fall back to ordinary source staging.
func resumeAdmissionMatches(tx *gorm.DB, destination sourceAuthorization, intent model.InteractiveResumeIntent) bool {
	var a model.WorkspaceResumeAdmission
	if tx.Take(&a, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", destination.ref.ExecutionID, destination.ref.SessionID, destination.scope.Owner, destination.scope.Team).Error != nil {
		return false
	}
	if a.ExecutionID != intent.SuccessorExecutionID || a.PredecessorExecutionID != intent.PredecessorExecutionID || a.PredecessorFence != intent.PredecessorFence || a.CheckpointID != intent.CheckpointID || a.Installation != intent.Installation || a.AccessEpoch != intent.AccessEpoch || a.ExpiresMillis != intent.ExpiresMillis || a.CreatedAt.UnixMilli() < intent.CreatedMillis || a.CreatedAt.UnixMilli() >= intent.ExpiresMillis {
		return false
	}
	var x model.Execution
	if tx.Select("id", "session_id", "owner_id", "team_id", "created_at", "started_at").Take(&x, "id=? AND session_id=? AND owner_id=? AND team_id=?", a.ExecutionID, a.SessionID, a.OwnerID, a.TeamID).Error != nil || !x.CreatedAt.Equal(a.CreatedAt) || x.StartedAt == nil || x.StartedAt.Before(a.CreatedAt) {
		return false
	}
	return true
}

// A trusted caller must first qualify the exact current successor stage
// or its positive completed handoff. This common predecessor check has
// no independent workload authentication or receipt minting authority.
func (b *Broker) qualifyResumePredecessorLocked(tx *gorm.DB, destination sourceAuthorization, keys *resumeStageKeys, sourceToken string) (resumeSourceQualification, error) {
	return b.qualifyResumePredecessorWithRuntimeLocked(tx, destination, keys, sourceToken, nil, nil, nil, resumeBeforeImport)
}
func (b *Broker) qualifyResumePredecessorWithRuntimeLocked(tx *gorm.DB, destination sourceAuthorization, keys *resumeStageKeys, sourceToken string, live *workspace.InteractiveRuntimeAuthorization, visit interactive.RetainedNativeExportVisitor, imported []byte, mode resumeRuntimeCheckMode) (resumeSourceQualification, error) {
	return b.qualifyResumePredecessorModeLocked(tx, destination, keys, sourceToken, live, visit, imported, mode, nil)
}

// Issuer-only modes are never selected by the workload runtime listener.
const (
	resumeIssuing resumeRuntimeCheckMode = resumeActivated + 1
	resumeIssued                         = resumeIssuing + 1
)

func (b *Broker) qualifyResumePredecessorModeLocked(tx *gorm.DB, destination sourceAuthorization, keys *resumeStageKeys, sourceToken string, live *workspace.InteractiveRuntimeAuthorization, visit interactive.RetainedNativeExportVisitor, imported []byte, mode resumeRuntimeCheckMode, issuedPin *runtimegrant.RuntimeGrantPin) (resumeSourceQualification, error) {
	var out resumeSourceQualification
	issuer := mode == resumeIssuing || mode == resumeIssued
	if b == nil || keys == nil || keys.runtime == nil || keys.native == nil || keys.workspace == nil || mode > resumeIssued ||
		(!issuer && mode != resumeBeforeImport && (live == nil || visit != nil || imported != nil)) ||
		(issuer && (live != nil || visit != nil || imported != nil)) || ((mode == resumeIssued) != (issuedPin != nil)) {
		return out, ErrDenied
	}
	ref := destination.ref
	var intent model.InteractiveResumeIntent
	if tx.Take(&intent, "successor_execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", ref.ExecutionID, ref.SessionID, destination.scope.Owner, destination.scope.Team).Error != nil || intent.AccessEpoch != destination.revision || intent.Installation != ref.Binding || !resumeAdmissionMatches(tx, destination, intent) {
		return out, ErrDenied
	}
	link := sourceResumeLink{intent.PredecessorExecutionID, intent.CheckpointID, intent.IntentTag}
	if !link.validFor(ref.ExecutionID) {
		return out, ErrDenied
	}
	oldScope := runtimegrant.Scope{SessionID: ref.SessionID, ExecutionID: intent.PredecessorExecutionID, OwnerID: destination.scope.Owner, TeamID: destination.scope.Team, Fence: intent.PredecessorFence}
	var historical interactiveSourceDelivery
	var e error
	if mode == resumeActivated {
		historical, e = b.interactiveActivatedRootSourceLocked(tx, oldScope, keys.native, live.Pin, live.Model)
	} else {
		historical, e = b.interactiveHistoricalSourceLocked(tx, oldScope)
	}
	defer historical.clear()
	if e != nil || historical.auth.pin.Generation != intent.GrantGeneration || historical.auth.source.github != destination.github || historical.auth.source.commit != destination.commit || historical.auth.source.repository != destination.repository || historical.auth.source.manifest != destination.manifest || historical.auth.source.resolution != destination.resolution || historical.auth.source.revision != destination.revision || !b.currentSuspendedModelPin(tx, destination.scope, historical.auth.modelPin) {
		return out, ErrDenied
	}
	canaries, e := keys.runtime.StoppedArtifactCanaries(historical.auth.pin)
	if e != nil {
		return out, ErrDenied
	}
	defer func() {
		for _, c := range canaries {
			clear(c)
		}
	}()
	if live != nil {
		if live.Model != historical.auth.modelPin || live.Pin.Binding.Scope.ExecutionID != ref.ExecutionID {
			return out, ErrDenied
		}
		canaries = append(canaries, live.Canaries()...)
	}
	if sourceToken != "" {
		canaries = append(canaries, []byte(sourceToken))
	}
	ns := interactive.NativeScope{Scope: interactive.Scope(oldScope), Generation: historical.auth.pin.Generation}
	next := interactive.Scope{SessionID: ref.SessionID, ExecutionID: ref.ExecutionID, OwnerID: destination.scope.Owner, TeamID: destination.scope.Team, Fence: ref.Fence}
	var native interactive.StoppedSuspendEvidence
	if mode == resumeIssuing {
		native, e = keys.native.VerifyRetainedSuspendForIssuingSuccessorInTransaction(tx, func(*gorm.DB) (interactive.NativeScope, error) { return ns, nil }, next, canaries)
	} else if mode == resumeIssued {
		if issuedPin == nil || interactive.Scope(issuedPin.Binding.Scope) != next {
			return out, ErrDenied
		}
		now, err := capacity.Now(tx)
		if err != nil {
			return out, ErrDenied
		}
		material, err := keys.runtime.SecretsForPin(*issuedPin, issuedPin.Binding, now)
		if err != nil {
			return out, ErrDenied
		}
		canaries = append(canaries, material.Canaries()...)
		native, e = keys.native.VerifyRetainedSuspendForIssuedSuccessorInTransaction(tx, func(*gorm.DB) (interactive.NativeScope, error) { return ns, nil }, *issuedPin, historical.auth.modelPin, canaries)
	} else if live == nil {
		native, e = keys.native.VerifyRetainedSuspendForSuccessorInTransaction(tx, func(*gorm.DB) (interactive.NativeScope, error) { return ns, nil }, next, canaries)
	} else {
		if interactive.Scope(live.Pin.Binding.Scope) != next {
			return out, ErrDenied
		}
		if mode == resumeActivated {
			native, e = keys.native.VerifyRetainedSuspendForActivatedSuccessorInTransaction(tx, func(*gorm.DB) (interactive.NativeScope, error) { return ns, nil }, live.Pin, live.Model, canaries)
		} else if mode == resumeInitialized {
			native, e = keys.native.VerifyRetainedSuspendForInitializedSuccessorInTransaction(tx, func(*gorm.DB) (interactive.NativeScope, error) { return ns, nil }, live.Pin, live.Model, canaries)
		} else if imported != nil {
			native, e = keys.native.VerifyRetainedSuspendForLiveImportInTransaction(tx, func(*gorm.DB) (interactive.NativeScope, error) { return ns, nil }, live.Pin, live.Model, canaries, imported, visit)
		} else if visit == nil {
			native, e = keys.native.VerifyRetainedSuspendForLiveSuccessorInTransaction(tx, func(*gorm.DB) (interactive.NativeScope, error) { return ns, nil }, live.Pin, live.Model, canaries)
		} else {
			native, e = keys.native.VisitRetainedSuspendForLiveSuccessorInTransaction(tx, func(*gorm.DB) (interactive.NativeScope, error) { return ns, nil }, live.Pin, live.Model, canaries, visit)
		}
	}

	if e != nil || native.Scope != ns || native.CheckpointID != intent.CheckpointID {
		return out, ErrDenied
	}
	var receipt model.InteractiveWorkspaceCheckpointProof
	if tx.Take(&receipt, "execution_id = ?", oldScope.ExecutionID).Error != nil || receipt.SessionID != oldScope.SessionID || receipt.OwnerID != oldScope.OwnerID || receipt.TeamID != oldScope.TeamID || receipt.Fence != oldScope.Fence || receipt.GrantGeneration != ns.Generation || receipt.CheckpointID != native.CheckpointID || receipt.ReceiptTag != intent.ReceiptTag || receipt.CollectorDigest == "" {
		return out, ErrDenied
	}
	destination.resume = link
	out.destination = destination
	out.intent = intent
	out.predecessor = retainedSuspensionEvidence{source: historical.auth, native: native, proof: receipt, partial: artifact.WorkspaceCheckpointExpectation{Scope: artifact.WorkspaceCheckpointScope{SessionID: oldScope.SessionID, ExecutionID: oldScope.ExecutionID, OwnerID: oldScope.OwnerID, TeamID: oldScope.TeamID, Fence: oldScope.Fence, GrantGeneration: ns.Generation, CheckpointID: native.CheckpointID}, Installation: native.Installation, Source: historical.auth.source.github.binding, BaseCommit: historical.auth.source.commit, Base: historical.auth.proof, StageID: historical.auth.stage, TerminalDigest: native.TerminalDigest, CollectorDigest: receipt.CollectorDigest, ReservationTag: native.ReservationTag, NativeContentTag: native.NativeContentTag}}
	return out, nil
}

// A streaming guard does not decrypt the entire native export on every
// bounded wire write. Recheck the independently qualified immutable intent
// and exact current destination, old authorization and receipt metadata.
// A full cryptographic qualification is repeated before opening the frame
// and after transfer; source authorization is also checked with real
// upstream GETs before and after the handoff.
func (b *Broker) restoreLocker(expected resumeSourceQualification) sourceLocker {
	return func(tx *gorm.DB, ref SourceStageRef) (sourceAuthorization, error) {
		var empty sourceAuthorization
		current, e := b.sourceDestinationLocked(tx, ref, true)
		if e != nil {
			return empty, e
		}
		current.resume = expected.destination.resume
		if current != expected.destination {
			return empty, ErrDenied
		}
		var intent model.InteractiveResumeIntent
		if tx.Take(&intent, "successor_execution_id = ?", ref.ExecutionID).Error != nil || intent != expected.intent || !resumeAdmissionMatches(tx, current, intent) {
			return empty, ErrDenied
		}
		old := expected.predecessor.source.pin.Binding.Scope
		historical, e := b.interactiveHistoricalSourceLocked(tx, old)
		defer historical.clear()
		if e != nil || historical.auth != expected.predecessor.source || !b.currentSuspendedModelPin(tx, current.scope, historical.auth.modelPin) {
			return empty, ErrDenied
		}
		now, e := capacity.Now(tx)
		if e != nil || now.UnixMilli() >= intent.ExpiresMillis || now.UnixMilli() >= expected.predecessor.native.RetainUntilMillis || now.UnixMilli() >= expected.predecessor.proof.ExpiresMillis {
			return empty, ErrDenied
		}
		var oldLease model.WorkerLease
		if tx.Take(&oldLease, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", old.ExecutionID, old.SessionID, old.OwnerID, old.TeamID, old.Fence).Error != nil || oldLease.Phase != "terminal" || oldLease.Result != model.Suspended {
			return empty, ErrDenied
		}
		var oldExecution model.Execution
		if tx.Take(&oldExecution, "id = ?", old.ExecutionID).Error != nil || oldExecution.Status != model.Suspended || oldExecution.FinishedAt == nil {
			return empty, ErrDenied
		}
		var w model.ExecutionWorkspace
		if tx.Take(&w, "execution_id = ?", old.ExecutionID).Error != nil || w.AbortedAt != nil || w.FinalizedAt == nil || w.ReclaimedAt == nil || w.SuspendVerifiedAt == nil || w.SuspendReceiptTag != intent.ReceiptTag || w.CollectorDigest != expected.predecessor.proof.CollectorDigest {
			return empty, ErrDenied
		}
		var p model.InteractiveWorkspaceCheckpointProof
		if tx.Take(&p, "execution_id = ?", old.ExecutionID).Error != nil || p != expected.predecessor.proof {
			return empty, ErrDenied
		}
		return current, nil
	}
}

func (b *Broker) resumeSourceCheck(ctx context.Context, ref SourceStageRef, keys *resumeStageKeys, token string) (resumeSourceQualification, error) {
	var out resumeSourceQualification
	e := b.trustedTx(ctx, func(tx *gorm.DB) error {
		var err error
		out, err = b.resumeSourceLocked(tx, ref, keys, token)
		return err
	})
	return out, e
}
