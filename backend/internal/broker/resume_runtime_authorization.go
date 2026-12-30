package broker

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

// resumeRuntimeCheckMode is private to trusted control. No request can
// choose a mode or upgrade an ordinary interactive capability.
type resumeRuntimeCheckMode uint8

const (
	resumeBeforeImport resumeRuntimeCheckMode = iota
	resumeInitialized
	resumeActivated
)

type resumeRuntimeQualification struct {
	completedResumeQualification
	pin      runtimegrant.RuntimeGrantPin
	modelPin model.InteractiveModelPin
}

// resumeRuntimeLocked is a separate private qualification, never called
// by ordinary interactive journal or inference. Actual current mTLS leaf,
// exact bearer, positive active provider phase, immutable resume input,
// retained keyed native proof and source intersection are all required.
func (b *Broker) resumeRuntimeLocked(tx *gorm.DB, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer, sourceToken string) (resumeRuntimeQualification, error) {
	return b.resumeRuntimeWithExportLocked(tx, keys, proof, bearer, sourceToken, nil, nil)
}
func (b *Broker) resumeRuntimeWithExportLocked(tx *gorm.DB, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer, sourceToken string, visit interactive.RetainedNativeExportVisitor, imported []byte) (resumeRuntimeQualification, error) {
	return b.resumeRuntimeModeLocked(tx, keys, proof, bearer, sourceToken, visit, imported, resumeBeforeImport)
}
func (b *Broker) resumeRuntimeModeLocked(tx *gorm.DB, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer, sourceToken string, visit interactive.RetainedNativeExportVisitor, imported []byte, mode resumeRuntimeCheckMode) (resumeRuntimeQualification, error) {

	var zero resumeRuntimeQualification
	if b == nil || keys == nil || keys.runtime == nil || proof.executionID == uuid.Nil || proof.podID == uuid.Nil {
		return zero, ErrDenied
	}
	var grant model.InteractiveRuntimeGrant
	if tx.Take(&grant, "execution_id = ?", proof.executionID).Error != nil || grant.PodID != proof.podID || grant.Installation != proof.binding || grant.CertificateDigest != proof.certificateDigest {
		return zero, ErrDenied
	}
	ref := workspace.Ref{ExecutionID: grant.ExecutionID, SessionID: grant.SessionID, HolderID: grant.HolderID, Fence: grant.Fence, Binding: grant.Installation}
	dest, e := b.resumeCompletedDestinationLocked(tx, ref, true)
	if e != nil {
		return zero, e
	}
	binding := runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope{SessionID: grant.SessionID, ExecutionID: grant.ExecutionID, OwnerID: grant.OwnerID, TeamID: grant.TeamID, Fence: grant.Fence}, HolderID: grant.HolderID, PodID: proof.podID, Installation: proof.binding, InputDigest: grant.InputDigest, PhasePlanDigest: grant.PhasePlanDigest, CertificateDigest: proof.certificateDigest, AccessEpoch: grant.AccessEpoch, Mode: grant.Mode}
	checked, e := workspace.New(tx).AuthorizeRestoredInteractiveRuntime(tx.Statement.Context, ref, keys.runtime, func(*gorm.DB) (runtimegrant.RuntimeBinding, time.Time, error) {
		return binding, proof.certificateExpiresAt, nil
	}, bearer, dest.binding)
	if e != nil {
		return zero, ErrDenied
	}
	defer checked.Clear()
	q, e := b.qualifyResumePredecessorWithRuntimeLocked(tx, dest.source, keys, sourceToken, &checked, visit, imported, mode)
	if e != nil || q.destination.resume != dest.source.resume || q.predecessor.partial.Base != dest.base || q.intent != dest.intent {
		return zero, ErrDenied
	}
	return resumeRuntimeQualification{completedResumeQualification{q, dest.binding}, checked.Pin, checked.Model}, nil
}

// qualifyResumeRuntime reauthorizes the exact historical/current source
// with actual upstream requests and local current grant checks. No native
// bytes, grants, cursors, events or provider calls are created by this
// read-only operation. No installed listener invokes it yet.
func (b *Broker) qualifyResumeRuntime(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string) (resumeRuntimeQualification, error) {
	return b.withQualifiedResumeRuntime(ctx, keys, proof, bearer, nil)
}
func (b *Broker) withQualifiedResumeRuntime(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string, perform func(resumeRuntimeQualification, string) error) (resumeRuntimeQualification, error) {
	return b.withResumeRuntimeMode(ctx, keys, proof, bearer, perform, resumeBeforeImport)
}

// An initialized qualification is distinct from a pre-import result.
// It confers no ordinary journal, model or runtime admission authority.
type initializedResumeQualification struct{ resumeRuntimeQualification }

func (b *Broker) qualifyInitializedResumeRuntime(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string) (initializedResumeQualification, error) {
	q, e := b.withResumeRuntimeMode(ctx, keys, proof, bearer, nil, resumeInitialized)
	if e != nil {
		return initializedResumeQualification{}, e
	}
	return initializedResumeQualification{q}, nil
}

// Activated qualification is distinct from initialization and is only
// an authenticated ongoing source/lineage prerequisite. Ordinary journal,
// owner replay and model paths still do not accept it.
type activatedResumeQualification struct{ resumeRuntimeQualification }

func (b *Broker) qualifyActivatedResumeRuntime(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string) (activatedResumeQualification, error) {
	q, e := b.withResumeRuntimeMode(ctx, keys, proof, bearer, nil, resumeActivated)
	if e != nil {
		return activatedResumeQualification{}, e
	}
	return activatedResumeQualification{q}, nil
}

func (b *Broker) withResumeRuntimeMode(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string, perform func(resumeRuntimeQualification, string) error, mode resumeRuntimeCheckMode) (resumeRuntimeQualification, error) {
	return b.withResumeRuntimeModeCanaries(ctx, keys, proof, bearer, perform, mode, nil)
}

func (b *Broker) qualifyActivatedResumeRuntimeCanaries(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string, canaries *[][]byte) (activatedResumeQualification, error) {
	q, e := b.withResumeRuntimeModeCanaries(ctx, keys, proof, bearer, nil, resumeActivated, canaries)
	if e != nil {
		return activatedResumeQualification{}, e
	}
	return activatedResumeQualification{q}, nil
}

func (b *Broker) withResumeRuntimeModeCanaries(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string, perform func(resumeRuntimeQualification, string) error, mode resumeRuntimeCheckMode, canaries *[][]byte) (resumeRuntimeQualification, error) {

	var zero resumeRuntimeQualification
	if b == nil || (mode != resumeBeforeImport && perform != nil) || mode > resumeActivated || (canaries != nil && mode != resumeActivated) {
		return zero, ErrDenied
	}
	check := func(ctx context.Context, token string) (resumeRuntimeQualification, error) {
		var out resumeRuntimeQualification
		e := b.trustedTx(ctx, func(tx *gorm.DB) error {
			var err error
			out, err = b.resumeRuntimeModeLocked(tx, keys, proof, bearer, token, nil, nil, mode)
			return err
		})
		return out, e
	}
	first, e := check(ctx, "")
	if e != nil {
		return zero, e
	}
	token, e := b.GitHubCredentials().Read(ctx, first.destination.scope, first.destination.github.credential)
	if e != nil {
		return zero, ErrDenied
	}
	guard := func(ctx context.Context) error {
		current, e := check(ctx, token)
		if e != nil || current != first {
			return ErrDenied
		}
		return nil
	}
	a, e := b.github.AuthorizeChecked(ctx, first.destination.github.binding, first.destination.commit, token, guard)
	if e != nil || a.Commit() != first.binding.BaseCommit || a.Tree() != first.binding.BaseTree || guard(ctx) != nil {
		return zero, ErrDenied
	}
	if perform != nil {
		if e = perform(first, token); e != nil || guard(ctx) != nil {
			return zero, ErrDenied
		}
		a, e = b.github.AuthorizeChecked(ctx, first.destination.github.binding, first.destination.commit, token, guard)
		if e != nil || a.Commit() != first.binding.BaseCommit || a.Tree() != first.binding.BaseTree || guard(ctx) != nil {
			return zero, ErrDenied
		}
	}
	if canaries != nil {
		c, e := activatedResumeCanaries(keys, first, token)
		if e != nil {
			return zero, e
		}
		*canaries = c
	}
	return first, nil
}
