package workspace

import (
	"context"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

// The private mode-specific issuer calls this after verifying the exact
// controller and positively activated dedicated plan. The legacy one-shot
// methods continue to reject the mode. No request chooses a certificate
// identity, fingerprint or expiry.
func (l *locked) interactiveIssuancePhase(id PhaseIdentity) (*model.WorkspacePhase, AgentInputPin, error) {
	var zero AgentInputPin
	if id.Phase != Agent || l.row == nil || l.row.AgentRunMode != env.WorkspaceInteractiveV1 || !l.initialExecution() {
		return nil, zero, ErrStale
	}
	pin, e := PinnedAgentInput(*l.row)
	if e != nil || pin.JiraEnabled || pin.RunMode != env.WorkspaceInteractiveV1 {
		return nil, zero, ErrStale
	}
	p, all, e := l.phaseFor(id, false)
	if e != nil || p.RunSeconds > 600 {
		return nil, zero, ErrUncertain
	}
	active, e := l.activeAgent(all, id.PodUID)
	if e != nil || active != p || p.SecretCreateRequestedAt != nil || p.CredentialIssuedAt != nil {
		return nil, zero, ErrUncertain
	}
	return p, pin, nil
}
func (j *Journal) RequestInteractiveCredential(ctx context.Context, r Ref, id PhaseIdentity) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, _, e := l.interactiveIssuancePhase(id)
		if e != nil {
			return e
		}
		if p.AgentCredentialRequestedAt != nil {
			return ErrUncertain
		}
		// Once committed, a lost request response is cleanup-only.
		return l.phaseUpdate(p, map[string]any{"agent_credential_requested_at": l.now})
	})
}

// InteractiveCertificateSigner is strictly local trusted cryptography. No
// external request or network operation may happen while the policy,
// session and lease locks are held. The caller must not deliver the
// resulting DER unless IssueInteractiveCredential commits.
type InteractiveCertificateSigner func(runtimegrant.RuntimeBinding, time.Time, time.Time) (string, error)
type InteractiveModelAuthorizer func(*gorm.DB, model.Scope, string) (model.InteractiveModelPin, error)

// IssueInteractiveCredential atomically pins the positive leaf digest and
// one immutable grant generation before returning any local/bridge
// capability. A second issuance is refused even if the response was lost.
// Controller and signing CA lifetimes bound the supplied trusted limit.
func (j *Journal) IssueInteractiveCredential(ctx context.Context, r Ref, id PhaseIdentity, keys *runtimegrant.RuntimeCapabilityKeyring, limit time.Time, authorizeModel InteractiveModelAuthorizer, sign InteractiveCertificateSigner) (runtimegrant.RuntimeGrantPin, runtimegrant.RuntimeGrantSecrets, error) {
	var out runtimegrant.RuntimeGrantPin
	var secrets runtimegrant.RuntimeGrantSecrets
	if keys == nil || authorizeModel == nil || sign == nil || limit.IsZero() {
		return out, secrets, ErrStale
	}
	e := j.transaction(ctx, r, true, func(l *locked) error {
		p, pin, e := l.interactiveIssuancePhase(id)
		if e != nil || p.AgentCredentialRequestedAt == nil {
			return ErrStale
		}
		var prior int64
		if l.tx.Model(&model.InteractiveRuntimeGrant{}).Where("execution_id = ?", r.ExecutionID).Count(&prior).Error != nil || prior != 0 {
			return ErrUncertain
		}
		modelPin, e := authorizeModel(l.tx, l.scope, pin.ModelAlias)
		if e != nil || !modelPin.Valid() || modelPin.Alias != pin.ModelAlias {
			return ErrStale
		}
		pod, e := uuid.Parse(id.PodUID)
		if e != nil || pod == uuid.Nil || pod.String() != id.PodUID {
			return ErrStale
		}
		expiry := l.now.Add(runtimegrant.MaxLife)
		for _, cap := range []time.Time{l.lease.Deadline, limit} {
			if cap.Before(expiry) {
				expiry = cap
			}
		}
		expiry = expiry.UTC().Truncate(time.Second)
		if !l.now.Before(expiry) {
			return ErrStale
		}
		b := runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope{SessionID: l.session.ID, ExecutionID: l.execution.ID, OwnerID: l.scope.Owner, TeamID: l.scope.Team, Fence: r.Fence}, HolderID: r.HolderID, PodID: pod, Installation: r.Binding, InputDigest: pin.Digest, PhasePlanDigest: p.PlanDigest, AccessEpoch: l.revision, Mode: pin.RunMode}
		fp, e := sign(b, l.now, expiry)
		if e != nil || !hashValid(fp, 32) {
			return ErrUncertain
		}
		b.CertificateDigest = fp
		if !b.Valid() {
			return ErrStale
		}
		grant, e := keys.NewPin(b, l.now, expiry)
		if e != nil {
			return ErrUncertain
		}
		material, e := keys.SecretsForPin(grant, b, l.now)
		if e != nil {
			return ErrUncertain
		}
		if e = l.phaseUpdate(p, map[string]any{"credential_issued_at": l.now, "credential_digest": fp, "credential_expires_at": expiry}); e != nil {
			return e
		}
		row := runtimeGrantModel(grant)
		row.BindModel(modelPin)
		if l.tx.Create(&row).Error != nil {
			return ErrUncertain
		}
		out, secrets = grant, material
		return nil
	})
	if e != nil {
		return runtimegrant.RuntimeGrantPin{}, runtimegrant.RuntimeGrantSecrets{}, ErrStale
	}
	return out, secrets, nil
}

// VerifyIssuedInteractiveGrant applies the same live policy, exact
// original phase and immutable grant after issuance and before controller
// delivery. It is not a new secret issuance or recovery API.
func (j *Journal) VerifyIssuedInteractiveGrant(ctx context.Context, r Ref, pin runtimegrant.RuntimeGrantPin, authorizeModel InteractiveModelAuthorizer) error {
	if authorizeModel == nil {
		return ErrStale
	}
	return j.transaction(ctx, r, true, func(l *locked) error {
		b, expires, e := l.interactiveRuntimeBinding(r, func(*gorm.DB) (runtimegrant.RuntimeBinding, time.Time, error) {
			return pin.Binding, time.UnixMilli(pin.ExpiresMillis).UTC(), nil
		}, true)
		if e != nil || b != pin.Binding || !pin.Live(l.now) || pin.ExpiresMillis > expires.UnixMilli() {
			return ErrStale
		}
		var row model.InteractiveRuntimeGrant
		if l.tx.Take(&row, "execution_id = ?", r.ExecutionID).Error != nil || runtimeGrantPin(row) != pin || !row.ModelPin().Valid() {
			return ErrStale
		}
		current, e := authorizeModel(l.tx, l.scope, row.ModelAlias)
		if e != nil || current != row.ModelPin() {
			return ErrStale
		}
		return nil
	})
}
