package broker

import (
	"context"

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
		return nil
	})
	if e != nil {
		return zero, e
	}
	return first, nil
}
