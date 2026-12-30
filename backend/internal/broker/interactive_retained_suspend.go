package broker

import (
	"context"
	"errors"
	"github.com/google/uuid"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

// RetainedSuspensionEvidence remains private control provenance. It
// contains no checkpoint plaintext or live capability. Reading it does
// not create execution, reserve quota, renew a grant, or authorize a
// future resume without a new exact admission transaction.
type retainedSuspensionEvidence struct {
	source  interactiveSourceAuthorization
	native  interactive.StoppedSuspendEvidence
	proof   model.InteractiveWorkspaceCheckpointProof
	partial artifact.WorkspaceCheckpointExpectation
}

func (b *Broker) retainedSuspensionLocked(tx *gorm.DB, owner interactiveOwnerProof, keys *runtimegrant.RuntimeCapabilityKeyring, nativeKeys *interactive.Keyring, token string) (retainedSuspensionEvidence, error) {
	var out retainedSuspensionEvidence
	if b == nil || keys == nil || nativeKeys == nil {
		return out, ErrDenied
	}
	current, e := b.interactiveOwnerReplayLocked(tx, owner)
	defer current.clear()
	if e != nil || !b.currentSuspendedModelPin(tx, current.auth.source.scope, current.auth.modelPin) {
		return out, ErrDenied
	}
	canaries, e := keys.StoppedArtifactCanaries(current.auth.pin)
	if e != nil {
		return out, ErrDenied
	}
	if token != "" {
		canaries = append(canaries, []byte(token))
	}
	defer func() {
		for _, c := range canaries {
			clear(c)
		}
	}()
	ns := interactive.NativeScope{Scope: interactive.Scope{SessionID: owner.scope.SessionID, ExecutionID: owner.scope.ExecutionID, OwnerID: owner.scope.OwnerID, TeamID: owner.scope.TeamID, Fence: owner.scope.Fence}, Generation: current.auth.pin.Generation}
	native, e := nativeKeys.VerifyRetainedSuspendInTransaction(tx, func(*gorm.DB) (interactive.NativeScope, error) { return ns, nil }, canaries)
	if e != nil || native.Scope != ns {
		return out, ErrDenied
	}
	var receipt model.InteractiveWorkspaceCheckpointProof
	if tx.Take(&receipt, "execution_id = ?", ns.Scope.ExecutionID).Error != nil || receipt.CheckpointID != native.CheckpointID || receipt.GrantGeneration != ns.Generation || receipt.OwnerID != ns.Scope.OwnerID || receipt.TeamID != ns.Scope.TeamID || receipt.SessionID != ns.Scope.SessionID || receipt.Fence != ns.Scope.Fence {
		return out, ErrDenied
	}
	var w model.ExecutionWorkspace
	if tx.Take(&w, "execution_id = ?", ns.Scope.ExecutionID).Error != nil || w.SuspendReceiptTag != receipt.ReceiptTag || w.CollectorDigest != receipt.CollectorDigest || w.SuspendVerifiedAt == nil {
		return out, ErrDenied
	}
	out.source = current.auth
	out.native = native
	out.proof = receipt
	out.partial = artifact.WorkspaceCheckpointExpectation{Scope: artifact.WorkspaceCheckpointScope{SessionID: ns.Scope.SessionID, ExecutionID: ns.Scope.ExecutionID, OwnerID: ns.Scope.OwnerID, TeamID: ns.Scope.TeamID, Fence: ns.Scope.Fence, GrantGeneration: ns.Generation, CheckpointID: native.CheckpointID}, Installation: native.Installation, Source: current.auth.source.github.binding, BaseCommit: current.auth.source.commit, Base: current.auth.proof, StageID: current.auth.stage, TerminalDigest: native.TerminalDigest, CollectorDigest: receipt.CollectorDigest, ReservationTag: native.ReservationTag, NativeContentTag: native.NativeContentTag}
	return out, nil
}

// Verify an already suspended and fully reclaimed allocation against a
// fresh actual source and current owner/model authorization. This read-only
// qualification is for future independent resume admission, not an
// installed route. Both retained ciphertexts and manifest are reopened,
// but no plaintext or old workload credential is delivered.
func (b *Broker) verifyRetainedSuspension(ctx context.Context, owner interactiveOwnerProof, keys *runtimegrant.RuntimeCapabilityKeyring, nativeKeys *interactive.Keyring, cipher *artifact.WorkspaceCheckpointCipher, parent string) (retainedSuspensionEvidence, error) {
	return b.withRetainedSuspension(ctx, owner, keys, nativeKeys, cipher, parent, nil)
}

// The callback runs only after both exact candidates have been reopened
// under the same current authorization transaction. It is not a public
// extension point; only the trusted controller may use it.
func (b *Broker) withRetainedSuspension(ctx context.Context, owner interactiveOwnerProof, keys *runtimegrant.RuntimeCapabilityKeyring, nativeKeys *interactive.Keyring, cipher *artifact.WorkspaceCheckpointCipher, parent string, accept func(*gorm.DB, retainedSuspensionEvidence) error) (retainedSuspensionEvidence, error) {
	var zero retainedSuspensionEvidence
	if cipher == nil {
		return zero, ErrDenied
	}
	check := func(ctx context.Context, token string) (retainedSuspensionEvidence, error) {
		var out retainedSuspensionEvidence
		e := b.trustedTx(ctx, func(tx *gorm.DB) error {
			var err error
			out, err = b.retainedSuspensionLocked(tx, owner, keys, nativeKeys, token)
			return err
		})
		return out, e
	}
	first, e := check(ctx, "")
	if e != nil {
		return zero, e
	}
	token, e := b.GitHubCredentials().Read(ctx, first.source.source.scope, first.source.source.github.credential)
	if e != nil {
		return zero, e
	}
	guard := func(ctx context.Context) error {
		current, e := check(ctx, token)
		if e != nil || current != first {
			return ErrDenied
		}
		return nil
	}
	if e = guard(ctx); e != nil {
		return zero, e
	}
	l := artifact.DefaultLimits()
	l.TotalBytes = min(l.TotalBytes, first.source.source.scratchMiB<<20, artifact.MaxWorkspaceCheckpointFrame)
	l.FileBytes = min(l.FileBytes, l.TotalBytes)
	l.PatchBytes = min(l.PatchBytes, l.TotalBytes)
	base, e := b.github.StageChecked(ctx, parent, first.source.source.github.binding, first.source.source.commit, token, l, nil, guard)
	if e != nil {
		return zero, mapGitHubError(e)
	}
	defer base.Close()
	if base.Authorization().Tree() != first.source.proof.GitTree || guard(ctx) != nil {
		return zero, ErrDenied
	}
	e = b.trustedTx(ctx, func(tx *gorm.DB) error {
		current, e := b.retainedSuspensionLocked(tx, owner, keys, nativeKeys, token)
		if e != nil || current != first {
			return ErrDenied
		}
		canaries, e := keys.StoppedArtifactCanaries(current.source.pin)
		if e != nil {
			return ErrDenied
		}
		canaries = append(canaries, []byte(token))
		defer func() {
			for _, c := range canaries {
				clear(c)
			}
		}()
		now, e := capacity.Now(tx)
		if e != nil {
			return ErrUnavailable
		}
		recovered, e := cipher.RecoverProvenWorkspaceExpectation(ctx, tx, base, current.partial, now, l, canaries)
		if e != nil || recovered.Scope != current.partial.Scope {
			return ErrDenied
		}
		if accept != nil {
			return accept(tx, current)
		}
		return nil
	})
	if e != nil {
		return zero, e
	}
	return first, nil
}

// reserveRetainedResume is a private control-side qualification, not an
// installed owner route. Each call, including an exact retry, checks the
// actual retained source and models again before obtaining the immutable
// intent. It does not create an execution or reserve any capacity.
func (b *Broker) reserveRetainedResume(ctx context.Context, owner interactiveOwnerProof, keys *runtimegrant.RuntimeCapabilityKeyring, nativeKeys *interactive.Keyring, cipher *artifact.WorkspaceCheckpointCipher, parent string, requestID uuid.UUID) (interactive.ResumeReservation, error) {
	var out interactive.ResumeReservation
	if requestID == uuid.Nil {
		return out, ErrDenied
	}
	_, e := b.withRetainedSuspension(ctx, owner, keys, nativeKeys, cipher, parent, func(tx *gorm.DB, current retainedSuspensionEvidence) error {
		var err error
		out, err = nativeKeys.ReserveResumeInTransaction(tx, current.native, current.proof, requestID, current.source.modelPin, current.source.pin.Binding.AccessEpoch)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, interactive.ErrConflict):
			return ErrConflict
		case errors.Is(err, interactive.ErrDenied):
			return ErrDenied
		default:
			return ErrUnavailable
		}
	})
	if e != nil {
		return interactive.ResumeReservation{}, e
	}
	return out, nil
}

// prepareRetainedResumeExecution requalifies an existing request against
// both stored checkpoints and current source. The narrow managed function
// inserts only a non-claimable pending successor. It does not queue a
// session, create a lease, grant inference, or open any runtime route.
func (b *Broker) prepareRetainedResumeExecution(ctx context.Context, owner interactiveOwnerProof, keys *runtimegrant.RuntimeCapabilityKeyring, nativeKeys *interactive.Keyring, cipher *artifact.WorkspaceCheckpointCipher, parent string, requestID uuid.UUID) (uuid.UUID, error) {
	if b == nil || b.db == nil || b.db.Dialector.Name() != "postgres" || requestID == uuid.Nil {
		return uuid.Nil, ErrDenied
	}
	var out uuid.UUID
	_, e := b.withRetainedSuspension(ctx, owner, keys, nativeKeys, cipher, parent, func(tx *gorm.DB, current retainedSuspensionEvidence) error {
		existing, err := nativeKeys.ExistingResumeInTransaction(tx, current.native, current.proof, requestID, current.source.modelPin, current.source.pin.Binding.AccessEpoch)
		if err != nil {
			return ErrDenied
		}
		var intent model.InteractiveResumeIntent
		if tx.Take(&intent, "predecessor_execution_id = ? AND request_id = ? AND successor_execution_id = ?", owner.scope.ExecutionID, requestID, existing.SuccessorExecutionID).Error != nil {
			return ErrDenied
		}
		var result string
		if tx.Raw("SELECT prepare_interactive_resume_execution(?,?,?)::text", owner.scope.ExecutionID, requestID, intent.IntentTag).Scan(&result).Error != nil {
			return ErrDenied
		}
		out, err = uuid.Parse(result)
		if err != nil || out != existing.SuccessorExecutionID {
			return ErrDenied
		}
		return nil
	})
	if e != nil {
		return uuid.Nil, e
	}
	return out, nil
}

// admitRetainedResumeExecution is only available to the disposable private
// control implementation. It reopens both retained candidates and rechecks
// the current owner, environment, model and GitHub source before atomically
// queuing the prepared successor. It does not claim capacity or issue a grant.
// A duplicate after the transaction commits cannot create another successor;
// the caller should observe the current logical session status on retry.
func (b *Broker) admitRetainedResumeExecution(ctx context.Context, owner interactiveOwnerProof, keys *runtimegrant.RuntimeCapabilityKeyring, nativeKeys *interactive.Keyring, cipher *artifact.WorkspaceCheckpointCipher, parent string, requestID uuid.UUID) (uuid.UUID, error) {
	if b == nil || b.db == nil || b.db.Dialector.Name() != "postgres" || requestID == uuid.Nil {
		return uuid.Nil, ErrDenied
	}
	var out uuid.UUID
	var rejection *capacity.Rejection
	_, e := b.withRetainedSuspension(ctx, owner, keys, nativeKeys, cipher, parent, func(tx *gorm.DB, current retainedSuspensionEvidence) error {
		existing, err := nativeKeys.ExistingResumeInTransaction(tx, current.native, current.proof, requestID, current.source.modelPin, current.source.pin.Binding.AccessEpoch)
		if err != nil {
			return ErrDenied
		}
		var intent model.InteractiveResumeIntent
		if tx.Take(&intent, "predecessor_execution_id = ? AND request_id = ? AND successor_execution_id = ?", owner.scope.ExecutionID, requestID, existing.SuccessorExecutionID).Error != nil {
			return ErrDenied
		}
		if err := capacity.CheckResumeAdmission(tx, owner.scope.SessionID, current.source.source.scope); err != nil {
			if errors.As(err, &rejection) {
				return ErrConflict
			}
			return ErrUnavailable
		}
		var result string
		if tx.Raw("SELECT admit_interactive_resume_execution(?,?,?)::text", owner.scope.ExecutionID, requestID, intent.IntentTag).Scan(&result).Error != nil {
			return ErrDenied
		}
		out, err = uuid.Parse(result)
		if err != nil || out != existing.SuccessorExecutionID {
			return ErrDenied
		}
		return model.Event(tx, owner.scope.SessionID, out, "status", "Resume queued; waiting for authorized runner capacity")
	})
	if e != nil {
		if rejection != nil {
			return uuid.Nil, rejection
		}
		return uuid.Nil, e
	}
	return out, nil
}
