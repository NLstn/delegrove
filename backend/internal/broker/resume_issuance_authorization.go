package broker

import (
	"context"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

// resumeIssuanceQualificationLocked is a distinct private controller
// guard for an active restored successor before credential issuance or
// after its exact immutable grant but BEFORE any Secret projection. It
// does not return a bearer, open a native export for delivery or authorize
// a runtime operation. The caller must independently authenticate the
// current controller, and freshly check upstream source access.
func (b *Broker) resumeIssuanceQualificationLocked(tx *gorm.DB, ref workspace.Ref, keys *resumeStageKeys, pod uuid.UUID, issued *runtimegrant.RuntimeGrantPin, token string) (completedResumeQualification, error) {
	var zero completedResumeQualification
	if b == nil || keys == nil || pod == uuid.Nil {
		return zero, ErrDenied
	}
	dest, e := b.resumeCompletedDestinationLocked(tx, ref, true)
	if e != nil {
		return zero, e
	}
	var w model.ExecutionWorkspace
	var p model.WorkspacePhase
	var agent model.ExternalWorkload
	if tx.Take(&w, "execution_id = ?", ref.ExecutionID).Error != nil ||
		tx.Take(&p, "execution_id = ? AND phase = ?", ref.ExecutionID, workspace.Agent).Error != nil ||
		tx.Take(&agent, "execution_id = ? AND session_id = ?", ref.ExecutionID, ref.SessionID).Error != nil ||
		p.LaunchFence != ref.Fence || p.NamespaceUID != w.NamespaceUID || p.PodUID != pod.String() || p.PodName != workspace.ExpectedPhaseName(ref.ExecutionID, ref.Fence, workspace.Agent) || !digestPattern.MatchString(p.PlanDigest) ||
		p.RunSeconds <= 0 || p.RunSeconds > 600 || p.CreateRequestedAt == nil || p.BoundAt == nil || p.ActivationRequestedAt == nil || p.ActivatedAt == nil || p.AgentCredentialRequestedAt == nil ||
		p.SecretCreateRequestedAt != nil || p.SecretObservedAt != nil || p.SecretUID != "" || p.SecretDataDigest != "" || p.TerminalObservedAt != nil || p.NeverActivatedAt != nil || p.AbsentAt != nil || p.SecretRemovedAt != nil || p.SecretDeleteRequestedAt != nil ||
		agent.Binding != ref.Binding || agent.LaunchFence != ref.Fence || agent.NamespaceUID != p.NamespaceUID || agent.PodUID != p.PodUID || agent.Name != p.PodName || agent.PlanDigest != p.PlanDigest || agent.RunSeconds != p.RunSeconds ||
		agent.CreateRequestedAt == nil || !agent.CreateRequestedAt.Equal(*p.CreateRequestedAt) || agent.BoundAt == nil || !agent.BoundAt.Equal(*p.BoundAt) || agent.ActivationRequestedAt == nil || !agent.ActivationRequestedAt.Equal(*p.ActivationRequestedAt) || agent.ActivatedAt == nil || !agent.ActivatedAt.Equal(*p.ActivatedAt) || agent.TerminalObservedAt != nil || agent.CleanupConfirmedAt != nil {
		return zero, ErrDenied
	}
	pin, e := workspace.PinnedAgentInput(w)
	if e != nil || !pin.Valid() || pin.RunMode != env.WorkspaceInteractiveV1 || pin.JiraEnabled {
		return zero, ErrDenied
	}
	mode := resumeIssuing
	if issued != nil {
		if !issued.Valid() || issued.Binding.Scope.ExecutionID != ref.ExecutionID || issued.Binding.Scope.SessionID != ref.SessionID || issued.Binding.Scope.Fence != ref.Fence || issued.Binding.HolderID != ref.HolderID || issued.Binding.Installation != ref.Binding || issued.Binding.PodID != pod ||
			issued.Binding.InputDigest != pin.Digest || issued.Binding.PhasePlanDigest != p.PlanDigest || issued.Binding.CertificateDigest != p.CredentialDigest || p.CredentialIssuedAt == nil || p.CredentialIssuedAt.UnixMilli() != issued.IssuedMillis || p.CredentialExpiresAt == nil || p.CredentialExpiresAt.UnixMilli() != issued.ExpiresMillis {
			return zero, ErrDenied
		}
		mode = resumeIssued
	} else if p.CredentialIssuedAt != nil || p.CredentialExpiresAt != nil || p.CredentialDigest != "" {
		return zero, ErrDenied
	}
	q, e := b.qualifyResumePredecessorModeLocked(tx, dest.source, keys, token, nil, nil, nil, mode, issued)
	if e != nil || q.destination.resume != dest.source.resume || q.predecessor.partial.Base != dest.base || q.intent != dest.intent {
		return zero, ErrDenied
	}
	return completedResumeQualification{q, dest.binding}, nil
}

// Current repository access is checked through real approved upstream
// reads, between the complete guarded local qualifications. A different
// current source, grant or phase can never be substituted.
func (b *Broker) qualifyResumeIssuance(ctx context.Context, ref workspace.Ref, keys *resumeStageKeys, pod uuid.UUID, issued *runtimegrant.RuntimeGrantPin) (completedResumeQualification, error) {
	var zero completedResumeQualification
	if b == nil || keys == nil || pod == uuid.Nil {
		return zero, ErrDenied
	}
	check := func(ctx context.Context, token string) (completedResumeQualification, error) {
		var out completedResumeQualification
		e := b.trustedTx(ctx, func(tx *gorm.DB) error {
			var err error
			out, err = b.resumeIssuanceQualificationLocked(tx, ref, keys, pod, issued, token)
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
	if e != nil || a.Commit() != first.binding.BaseCommit || a.Tree() != first.binding.BaseTree || guard(ctx) != nil || ctx.Err() != nil {
		return zero, ErrDenied
	}
	return first, nil
}
