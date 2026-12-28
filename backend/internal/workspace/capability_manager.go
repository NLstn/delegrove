package workspace

import (
	"context"
	"fmt"

	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"gorm.io/gorm"
)

// CapabilityProvider is implemented by the trusted Kubernetes management
// controller, not an agent/queue worker's own API identity.
type CapabilityProvider interface {
	CreateCapabilityObject(context.Context, kube.WorkspaceCapabilityPlan, int, kube.PhaseGuard) (kube.WorkspaceCapabilityObjectReceipt, error)
	RecoverCapabilityObject(context.Context, kube.WorkspaceCapabilityPlan, int, kube.PhaseGuard) (kube.WorkspaceCapabilityObjectReceipt, error)
	IssueCapabilityToken(context.Context, kube.WorkspaceCapabilityPlan, kube.WorkspaceCapabilityReceipt, string, kube.PhaseGuard) (kube.WorkspaceCapabilityToken, error)
	ReconcileCapabilityRemoval(context.Context, kube.WorkspaceCapabilityPlan, int, kube.WorkspaceCapabilityObjectReceipt, kube.PhaseGuard) (bool, error)
	VerifyCapabilityRevocation(context.Context, kube.WorkspaceCapabilityPlan, []kube.WorkspaceCapabilityObjectReceipt, kube.PhaseGuard) (string, error)
}

// CapabilityManager is a private, stepwise factory integrating the
// durable journal with the trusted management API. The caller must hold
// the execution advisory guard and recheck the installation independently.
// A future controller service owns this manager; it is not publicly wired.
type CapabilityManager struct {
	Journal  *Journal
	Provider CapabilityProvider
	Audience string
}

type CapabilityStepResult struct {
	// Ready is true only on the single successful token handoff. Pending
	// creates/recovery return false. A lost token acknowledgement requires
	// revoke/rotation, never token reissue. The bearer is kept in memory.
	Ready bool
	Token kube.WorkspaceCapabilityToken `json:"-"`
}

func (m CapabilityManager) verify(ctx context.Context, g kube.PhaseGuard) error {
	if m.Journal == nil || m.Provider == nil || g == nil {
		return ErrUncertain
	}
	return g(ctx)
}
func (m CapabilityManager) state(ctx context.Context, r Ref, d string) (CapabilityState, error) {
	all, e := m.Journal.InspectControllerCapabilities(ctx, r)
	if e != nil {
		return CapabilityState{}, e
	}
	for _, s := range all {
		if s.Grant.Digest == d {
			return s, nil
		}
	}
	return CapabilityState{}, ErrUncertain
}
func (m CapabilityManager) guard(g kube.PhaseGuard, check func(context.Context) error) kube.PhaseGuard {
	return func(ctx context.Context) error {
		if e := m.verify(ctx, g); e != nil {
			return e
		}
		return check(ctx)
	}
}

// ProvisionStep advances one durable capability creation/recovery step.
// A prior create intent permits only a positive exact-name read, never
// another Create. A prior token intent permits no issuance replay. A
// successful token is returned only after its expiry receipt commits.
func (m CapabilityManager) ProvisionStep(ctx context.Context, r Ref, p kube.WorkspaceCapabilityPlan, g kube.PhaseGuard) (CapabilityStepResult, error) {
	var out CapabilityStepResult
	if m.Audience == "" || len(m.Audience) > 512 {
		return out, ErrUncertain
	}
	if e := m.verify(ctx, g); e != nil {
		return out, e
	}
	if e := m.Journal.PlanControllerCapability(ctx, r, p); e != nil {
		return out, e
	}
	d, e := p.Digest()
	if e != nil {
		return out, e
	}
	s, e := m.state(ctx, r, d)
	if e != nil {
		return out, e
	}
	if s.Grant.TokenRequestedAt != nil || s.Grant.RevokeRequestedAt != nil {
		return out, fmt.Errorf("%w: capability token cannot be recovered; revoke generation", ErrUncertain)
	}
	for i, row := range s.Objects {
		if row.ObservedAt != nil {
			continue
		}
		var id kube.WorkspaceCapabilityObjectReceipt
		if row.CreateRequestedAt == nil {
			if e = m.verify(ctx, g); e != nil {
				return out, e
			}
			if e = m.Journal.RequestCapabilityObjectCreate(ctx, r, d, i); e != nil {
				return out, e
			}
			check := m.guard(g, func(ctx context.Context) error { return m.Journal.CheckCapabilityObjectCreate(ctx, r, d, i) })
			id, e = m.Provider.CreateCapabilityObject(ctx, p, i, check)
		} else {
			check := m.guard(g, func(ctx context.Context) error { return m.Journal.CheckCapabilityObjectCreate(ctx, r, d, i) })
			id, e = m.Provider.RecoverCapabilityObject(ctx, p, i, check)
		}
		if e != nil {
			return out, e
		}
		if e = m.verify(ctx, g); e != nil {
			return out, e
		}
		return out, m.Journal.ObserveCapabilityObject(ctx, r, d, i, id)
	}
	receipt := kube.WorkspaceCapabilityReceipt{PlanDigest: d}
	for _, row := range s.Objects {
		receipt.Objects = append(receipt.Objects, row.Identity)
	}
	if e = m.verify(ctx, g); e != nil {
		return out, e
	}
	if e = m.Journal.RequestCapabilityToken(ctx, r, d); e != nil {
		return out, e
	}
	check := m.guard(g, func(ctx context.Context) error { return m.Journal.CheckCapabilityToken(ctx, r, d) })
	token, e := m.Provider.IssueCapabilityToken(ctx, p, receipt, m.Audience, check)
	if e != nil {
		return out, e
	}
	if token.BearerToken() == "" {
		return out, ErrUncertain
	}
	if e = m.verify(ctx, g); e != nil {
		return out, e
	}
	if e = m.Journal.ObserveCapabilityToken(ctx, r, d, token.ExpiresAt); e != nil {
		return out, e
	}
	return CapabilityStepResult{Ready: true, Token: token}, nil
}

// RevokeStep may recover old grants using the current fenced holder. It
// never creates a missing object or issues a credential. Exact objects
// are removed in reverse order. Finalization requires the actual
// negative authorization witness, not a local status guess.
func (m CapabilityManager) RevokeStep(ctx context.Context, r Ref, d string, g kube.PhaseGuard) (bool, error) {
	if e := m.verify(ctx, g); e != nil {
		return false, e
	}
	if e := m.Journal.BeginCapabilityRevocation(ctx, r, d); e != nil {
		return false, e
	}
	s, e := m.state(ctx, r, d)
	if e != nil {
		return false, e
	}
	if s.Grant.RevokedAt != nil {
		return true, nil
	}
	for i := len(s.Objects) - 1; i >= 0; i-- {
		row := s.Objects[i]
		if row.AbsentAt != nil {
			continue
		}
		if row.CreateRequestedAt == nil {
			return false, ErrUncertain
		}
		if row.ObservedAt == nil {
			// A successor cannot create; read only the prior exact intent.
			check := m.guard(g, func(ctx context.Context) error {
				cur, e := m.state(ctx, r, d)
				if e != nil || cur.Grant.RevokeRequestedAt == nil || cur.Grant.RevokedAt != nil || i >= len(cur.Objects) || cur.Objects[i].CreateRequestedAt == nil || cur.Objects[i].ObservedAt != nil {
					return ErrUncertain
				}
				return nil
			})
			id, e := m.Provider.RecoverCapabilityObject(ctx, s.Plan, i, check)
			if e != nil {
				return false, e
			}
			if e = m.verify(ctx, g); e != nil {
				return false, e
			}
			return false, m.Journal.ObserveCapabilityObject(ctx, r, d, i, id)
		}
		if e = m.verify(ctx, g); e != nil {
			return false, e
		}
		if e = m.Journal.RequestCapabilityObjectDelete(ctx, r, d, i, row.Identity); e != nil {
			return false, e
		}
		check := m.guard(g, func(ctx context.Context) error {
			return m.Journal.CheckCapabilityObjectDelete(ctx, r, d, i, row.Identity)
		})
		done, e := m.Provider.ReconcileCapabilityRemoval(ctx, s.Plan, i, row.Identity, check)
		if e != nil || !done {
			return false, e
		}
		if e = m.verify(ctx, g); e != nil {
			return false, e
		}
		return false, m.Journal.ObserveCapabilityObjectAbsent(ctx, r, d, i, row.Identity)
	}
	ids := make([]kube.WorkspaceCapabilityObjectReceipt, 0, len(s.Objects))
	for _, row := range s.Objects {
		ids = append(ids, row.Identity)
	}
	check := m.guard(g, func(ctx context.Context) error {
		cur, e := m.state(ctx, r, d)
		if e != nil || cur.Grant.RevokeRequestedAt == nil || cur.Grant.RevokedAt != nil {
			return ErrUncertain
		}
		for _, row := range cur.Objects {
			if row.AbsentAt == nil {
				return ErrUncertain
			}
		}
		return nil
	})
	proof, e := m.Provider.VerifyCapabilityRevocation(ctx, s.Plan, ids, check)
	if e != nil {
		return false, e
	}
	if e = m.verify(ctx, g); e != nil {
		return false, e
	}
	// The witness originates from the trusted provider, and its exact
	// canonical digest must still match the locked current receipt.
	e = m.Journal.FinishCapabilityRevocation(ctx, r, d, proof, func(_ *gorm.DB, current CapabilityState, got string) error {
		currentIDs := make([]kube.WorkspaceCapabilityObjectReceipt, 0, len(current.Objects))
		for _, row := range current.Objects {
			currentIDs = append(currentIDs, row.Identity)
		}
		want, e := kube.CapabilityRevocationDigest(current.Plan, currentIDs)
		if e != nil || got != proof || got != want {
			return ErrUncertain
		}
		return nil
	})
	return e == nil, e
}
