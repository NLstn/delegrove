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
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

type suspensionSettlement struct {
	broker      *Broker
	parent      string
	keys        *runtimegrant.RuntimeCapabilityKeyring
	checkpoints *suspendedCollectionKeys
}
type suspensionSettlementAuth struct {
	source  interactiveSourceAuthorization
	partial artifact.WorkspaceCheckpointExpectation
	receipt model.InteractiveWorkspaceCheckpointProof
}

// Independently establish current original controller/ref, stopped
// provider facts, historical native/client generation, current model
// entitlement and exact repository connection/source receipt.
func (s *suspensionSettlement) locked(tx *gorm.DB, ref workspace.Ref, after bool, token string) (suspensionSettlementAuth, error) {
	var out suspensionSettlementAuth
	if s == nil || s.broker == nil || s.keys == nil || s.checkpoints == nil || s.checkpoints.native == nil || s.checkpoints.workspace == nil {
		return out, ErrDenied
	}
	pin, modelPin, e := workspace.New(tx).SuspendedSettlementPin(tx.Statement.Context, ref, after)
	if e != nil {
		return out, e
	}
	scope := model.Scope{Owner: pin.Binding.Scope.OwnerID, Team: pin.Binding.Scope.TeamID}
	if !s.broker.currentSuspendedModelPin(tx, scope, modelPin) {
		return out, workspace.ErrSuspensionAccessRevoked
	}
	src, e := s.broker.interactiveSourceFromPin(tx, pin, modelPin, nil)
	defer src.clear()
	if e != nil {
		return out, workspace.ErrSuspensionAccessRevoked
	}
	canaries, e := s.keys.StoppedArtifactCanaries(pin)
	if e != nil {
		return out, workspace.ErrSuspensionCandidateInvalid
	}
	if token != "" {
		canaries = append(canaries, []byte(token))
	}
	defer func() {
		for _, c := range canaries {
			clear(c)
		}
	}()
	ns := interactive.NativeScope{Scope: interactive.Scope{SessionID: ref.SessionID, ExecutionID: ref.ExecutionID, OwnerID: scope.Owner, TeamID: scope.Team, Fence: ref.Fence}, Generation: pin.Generation}
	guard := func(*gorm.DB) (interactive.NativeScope, error) { return ns, nil }
	var stopped interactive.StoppedSuspendEvidence
	if after {
		stopped, e = s.checkpoints.native.VerifyReclaimedSuspendInTransaction(tx, guard, canaries)
	} else {
		stopped, e = s.checkpoints.native.VerifyStoppedSuspendInTransaction(tx, guard, canaries)
	}
	if e != nil || stopped.Scope != ns {
		return out, workspace.ErrSuspensionCandidateInvalid
	}
	var receipt model.InteractiveWorkspaceCheckpointProof
	if tx.Take(&receipt, "execution_id = ?", ref.ExecutionID).Error != nil || receipt.CheckpointID != stopped.CheckpointID || receipt.GrantGeneration != pin.Generation {
		return out, workspace.ErrSuspensionCandidateInvalid
	}
	out.source = src.auth
	out.receipt = receipt
	out.partial = artifact.WorkspaceCheckpointExpectation{Scope: artifact.WorkspaceCheckpointScope{SessionID: ref.SessionID, ExecutionID: ref.ExecutionID, OwnerID: scope.Owner, TeamID: scope.Team, Fence: ref.Fence, GrantGeneration: pin.Generation, CheckpointID: stopped.CheckpointID}, Installation: stopped.Installation, Source: src.auth.source.github.binding, BaseCommit: src.auth.source.commit, Base: src.auth.proof, StageID: src.auth.stage, TerminalDigest: stopped.TerminalDigest, CollectorDigest: receipt.CollectorDigest, ReservationTag: stopped.ReservationTag, NativeContentTag: stopped.NativeContentTag}
	return out, nil
}
func (s *suspensionSettlement) check(ctx context.Context, ref workspace.Ref, after bool, token string) (suspensionSettlementAuth, error) {
	var out suspensionSettlementAuth
	e := s.broker.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if model.LockAccessPolicy(tx) != nil {
			return ErrUnavailable
		}
		var err error
		out, err = s.locked(tx, ref, after, token)
		return err
	})
	return out, e
}
func (s *suspensionSettlement) prepare(ctx context.Context, ref workspace.Ref, after bool) (suspensionSettlementAuth, *artifact.GitHubSource, string, artifact.Limits, error) {
	var zero suspensionSettlementAuth
	first, e := s.check(ctx, ref, after, "")
	limits := artifact.DefaultLimits()
	if e != nil {
		return zero, nil, "", limits, e
	}
	limits.TotalBytes = min(limits.TotalBytes, first.source.source.scratchMiB<<20, artifact.MaxWorkspaceCheckpointFrame)
	limits.FileBytes = min(limits.FileBytes, limits.TotalBytes)
	limits.PatchBytes = min(limits.PatchBytes, limits.TotalBytes)
	token, e := s.broker.GitHubCredentials().Read(ctx, first.source.source.scope, first.source.source.github.credential)
	if e != nil {
		return zero, nil, "", limits, e
	}
	guard := func(ctx context.Context) error {
		current, e := s.check(ctx, ref, after, token)
		if e != nil {
			return e
		}
		if current != first {
			return ErrDenied
		}
		return nil
	}
	if e = guard(ctx); e != nil {
		return zero, nil, "", limits, e
	}
	base, e := s.broker.github.StageChecked(ctx, s.parent, first.source.source.github.binding, first.source.source.commit, token, limits, nil, guard)
	if e != nil {
		if errors.Is(mapGitHubError(e), ErrDenied) {
			e = workspace.ErrSuspensionAccessRevoked
		}
		return zero, nil, "", limits, e
	}
	if base.Authorization().Tree() != first.source.proof.GitTree || guard(ctx) != nil {
		base.Close()
		return zero, nil, "", limits, ErrDenied
	}
	return first, base, token, limits, nil
}

// The locked verifier repeats all local/current binding checks and
// opens the exact manifest+full workspace AEAD and native candidate
// after fresh independently authorized source staging.
func (s *suspensionSettlement) verifier(ctx context.Context, ref workspace.Ref, after bool, auth suspensionSettlementAuth, base *artifact.GitHubSource, token string, limits artifact.Limits) workspace.SuspensionVerifier {
	return func(tx *gorm.DB, scope model.Scope, session uuid.UUID, receipt model.InteractiveWorkspaceCheckpointProof) error {
		current, e := s.locked(tx, ref, after, token)
		if e != nil {
			return e
		}
		if current != auth || scope != auth.source.source.scope || session != ref.SessionID || receipt != auth.receipt {
			return workspace.ErrSuspensionCandidateInvalid
		}
		canaries, e := s.keys.StoppedArtifactCanaries(auth.source.pin)
		if e != nil {
			return workspace.ErrSuspensionCandidateInvalid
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
		_, e = s.checkpoints.workspace.RecoverProvenWorkspaceExpectation(ctx, tx, base, auth.partial, now, limits, canaries)
		if e != nil {
			return workspace.ErrSuspensionCandidateInvalid
		}
		return nil
	}
}
func (s *suspensionSettlement) Observe(ctx context.Context, ref workspace.Ref) error {
	auth, base, token, limits, e := s.prepare(ctx, ref, false)
	if e != nil {
		return e
	}
	defer base.Close()
	return workspace.New(s.broker.db).ObserveSuspension(ctx, ref, s.verifier(ctx, ref, false, auth, base, token, limits))
}
func (s *suspensionSettlement) Finish(ctx context.Context, ref workspace.Ref) error {
	auth, base, token, limits, e := s.prepare(ctx, ref, true)
	j := workspace.New(s.broker.db)
	if e != nil {
		// Finalization still independently checks exact physical reclaim;
		// cancellation, deadline and current access revocation override a
		// successful checkpoint. Never classify transient uncertainty as
		// authorized suspension.
		return j.FinishSuspension(ctx, ref, func(*gorm.DB, model.Scope, uuid.UUID, model.InteractiveWorkspaceCheckpointProof) error { return e })
	}
	defer base.Close()
	return j.FinishSuspension(ctx, ref, s.verifier(ctx, ref, true, auth, base, token, limits))
}
