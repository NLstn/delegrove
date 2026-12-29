package workspace

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

// InteractiveRuntimeGuard is exclusively a trusted, authenticated
// controller/workload proof callback, not a deserialized request. Ingress
// must independently validate the appropriate pinned mTLS issuer/subject,
// exact leaf, current upstream repository entitlement, and current scope.
// This locked callback cannot perform network requests. The journal
// independently reconstructs all durable evidence before accepting it.
type InteractiveRuntimeGuard func(*gorm.DB) (runtimegrant.RuntimeBinding, time.Time, error)

type InteractiveRuntimeAuthorization struct {
	Pin      runtimegrant.RuntimeGrantPin
	Model    model.InteractiveModelPin
	canaries [][]byte
}

func (InteractiveRuntimeAuthorization) String() string { return "[private interactive authorization]" }
func (InteractiveRuntimeAuthorization) GoString() string {
	return "[private interactive authorization]"
}
func (a InteractiveRuntimeAuthorization) Canaries() [][]byte {
	out := make([][]byte, len(a.canaries))
	for i, v := range a.canaries {
		out[i] = append([]byte(nil), v...)
	}
	return out
}

// Clear releases the control-only canary copies after one authorization.
func (a *InteractiveRuntimeAuthorization) Clear() {
	for _, c := range a.canaries {
		clear(c)
	}
	a.canaries = nil
}

func runtimeGrantModel(p runtimegrant.RuntimeGrantPin) model.InteractiveRuntimeGrant {
	b := p.Binding
	return model.InteractiveRuntimeGrant{
		ExecutionID: b.Scope.ExecutionID, SessionID: b.Scope.SessionID, OwnerID: b.Scope.OwnerID, TeamID: b.Scope.TeamID, Fence: b.Scope.Fence,
		HolderID: b.HolderID, PodID: b.PodID, Installation: b.Installation, InputDigest: b.InputDigest, PhasePlanDigest: b.PhasePlanDigest, CertificateDigest: b.CertificateDigest,
		AccessEpoch: b.AccessEpoch, Mode: b.Mode, Generation: p.Generation, KeyID: p.KeyID, IssuedMillis: p.IssuedMillis, ExpiresMillis: p.ExpiresMillis,
	}
}
func runtimeGrantPin(row model.InteractiveRuntimeGrant) runtimegrant.RuntimeGrantPin {
	return runtimegrant.RuntimeGrantPin{Binding: runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope{SessionID: row.SessionID, ExecutionID: row.ExecutionID, OwnerID: row.OwnerID, TeamID: row.TeamID, Fence: row.Fence}, HolderID: row.HolderID, PodID: row.PodID, Installation: row.Installation, InputDigest: row.InputDigest, PhasePlanDigest: row.PhasePlanDigest, CertificateDigest: row.CertificateDigest, AccessEpoch: row.AccessEpoch, Mode: row.Mode}, Generation: row.Generation, KeyID: row.KeyID, IssuedMillis: row.IssuedMillis, ExpiresMillis: row.ExpiresMillis}
}

// Check the same scope/policy/session/lease/stage/agent/workload graph
// used by the one-shot adapter, but require the separate immutable mode.
// Already-issued ordinary inference credentials are not a grant. For use,
// insist on positive observed immutable projection installation, not merely
// a secret creation intent.
func (l *locked) interactiveRuntimeBinding(ref Ref, guard InteractiveRuntimeGuard, issue bool) (runtimegrant.RuntimeBinding, time.Time, error) {
	var out runtimegrant.RuntimeBinding
	if guard == nil || l.row == nil || l.row.AgentRunMode != env.WorkspaceInteractiveV1 {
		return out, time.Time{}, runtimegrant.ErrDenied
	}
	pin, err := PinnedAgentInput(*l.row)
	if err != nil || pin.RunMode != env.WorkspaceInteractiveV1 || pin.JiraEnabled {
		return out, time.Time{}, runtimegrant.ErrDenied
	}
	all, err := l.phases()
	if err != nil {
		return out, time.Time{}, runtimegrant.ErrDenied
	}
	p := all[Agent]
	if p == nil {
		return out, time.Time{}, runtimegrant.ErrDenied
	}
	if _, err = l.activeAgent(all, p.PodUID); err != nil || p.AgentCredentialRequestedAt == nil || p.CredentialIssuedAt == nil || p.CredentialExpiresAt == nil ||
		!l.now.Before(*p.CredentialExpiresAt) || p.SecretDeleteRequestedAt != nil || p.SecretRemovedAt != nil {
		return out, time.Time{}, runtimegrant.ErrDenied
	}
	if issue && p.SecretCreateRequestedAt != nil || !issue && (p.SecretCreateRequestedAt == nil || p.SecretObservedAt == nil) {
		return out, time.Time{}, runtimegrant.ErrDenied
	}
	pod, err := uuid.Parse(p.PodUID)
	if err != nil || pod == uuid.Nil {
		return out, time.Time{}, runtimegrant.ErrDenied
	}
	out = runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope{SessionID: l.session.ID, ExecutionID: l.execution.ID, OwnerID: l.scope.Owner, TeamID: l.scope.Team, Fence: ref.Fence}, HolderID: ref.HolderID, PodID: pod, Installation: ref.Binding, InputDigest: pin.Digest, PhasePlanDigest: p.PlanDigest, CertificateDigest: p.CredentialDigest, AccessEpoch: l.revision, Mode: pin.RunMode}
	verified, certificateExpiry, err := guard(l.tx)
	if err != nil || !out.Valid() || verified != out || !certificateExpiry.Equal(*p.CredentialExpiresAt) {
		return runtimegrant.RuntimeBinding{}, time.Time{}, runtimegrant.ErrDenied
	}
	expires := *p.CredentialExpiresAt
	if l.lease.Deadline.Before(expires) {
		expires = l.lease.Deadline
	}
	if cap := l.now.Add(runtimegrant.MaxLife); cap.Before(expires) {
		expires = cap
	}
	return out, expires, nil
}

// MintInteractiveRuntimeGrant is inactive private-control infrastructure.
// One immutable durable generation is committed BEFORE returning secrets.
// A lost issuance response is cleanup-only; a second mint never returns
// plaintext or replaces the old generation. Only a separate future
// interactive-specific authenticated provisioner may call this operation.
func (j *Journal) MintInteractiveRuntimeGrant(ctx context.Context, ref Ref, keys *runtimegrant.RuntimeCapabilityKeyring, guard InteractiveRuntimeGuard) (runtimegrant.RuntimeGrantPin, runtimegrant.RuntimeGrantSecrets, error) {
	var out runtimegrant.RuntimeGrantPin
	var secrets runtimegrant.RuntimeGrantSecrets
	if guard == nil || keys == nil {
		return out, secrets, runtimegrant.ErrDenied
	}
	err := j.transaction(ctx, ref, true, func(l *locked) error {
		b, expires, err := l.interactiveRuntimeBinding(ref, guard, true)
		if err != nil {
			return err
		}
		// The global policy lock serializes issuance. The grant table
		// deliberately lacks UPDATE privilege, including row locking.
		var prior model.InteractiveRuntimeGrant
		err = l.tx.Take(&prior, "execution_id = ?", ref.ExecutionID).Error
		if err == nil {
			return runtimegrant.ErrDenied
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return runtimegrant.ErrUnavailable
		}
		pin, err := keys.NewPin(b, l.now, expires)
		if err != nil {
			return err
		}
		material, err := keys.SecretsForPin(pin, b, l.now)
		if err != nil {
			return err
		}
		row := runtimeGrantModel(pin)
		if l.tx.Create(&row).Error != nil {
			return runtimegrant.ErrUnavailable
		}
		out = pin
		secrets = material
		return nil
	})
	if err != nil {
		return runtimegrant.RuntimeGrantPin{}, runtimegrant.RuntimeGrantSecrets{}, runtimegrant.ErrDenied
	}
	return out, secrets, nil
}

// AuthorizeInteractiveRuntime verifies the distinct bearer only after
// independent current durable evidence and the trusted proof callback.
// It yields only scoped metadata and control-owned canaries, never a new
// credential delivery. A future ingress must invoke this recheck inside
// each journal transaction via the current tx (New(tx)), and recheck
// before outbound delivery; this primitive alone is not public authority.
func (j *Journal) AuthorizeInteractiveRuntime(ctx context.Context, ref Ref, keys *runtimegrant.RuntimeCapabilityKeyring, guard InteractiveRuntimeGuard, bearer string) (InteractiveRuntimeAuthorization, error) {
	var out InteractiveRuntimeAuthorization
	if keys == nil || guard == nil || len(bearer) != 43 {
		return out, runtimegrant.ErrDenied
	}
	err := j.transaction(ctx, ref, true, func(l *locked) error {
		b, expires, err := l.interactiveRuntimeBinding(ref, guard, false)
		if err != nil {
			return err
		}
		var row model.InteractiveRuntimeGrant
		if l.tx.Take(&row, "execution_id = ?", ref.ExecutionID).Error != nil {
			return runtimegrant.ErrDenied
		}
		pin := runtimeGrantPin(row)
		if !pin.Live(l.now) || pin.Binding != b || pin.ExpiresMillis > expires.UnixMilli() || keys.CheckInteractiveBearer(pin, b, l.now, bearer) != nil {
			return runtimegrant.ErrDenied
		}
		secrets, err := keys.SecretsForPin(pin, b, l.now)
		if err != nil {
			return runtimegrant.ErrDenied
		}
		out = InteractiveRuntimeAuthorization{Pin: pin, Model: row.ModelPin(), canaries: secrets.Canaries()}
		return nil
	})
	if err != nil {
		out.Clear()
		return InteractiveRuntimeAuthorization{}, runtimegrant.ErrDenied
	}
	return out, nil
}
