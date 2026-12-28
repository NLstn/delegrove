package workspace

import (
	"context"
	"encoding/json"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"gorm.io/gorm"
	"k8s.io/apimachinery/pkg/types"
)

// Phase provider guards are short database transactions called around
// every provider operation while the coordinator holds the advisory lock.
// Initial mutation authority and read-only recovery are intentionally
// separate. A later fenced holder cannot create, activate or issue a Secret.
func (j *Journal) CheckPhaseCreate(ctx context.Context, r Ref, plan PhasePlan) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		rows, e := l.phases()
		if e != nil {
			return e
		}
		p := rows[plan.Phase]
		if !samePhasePlan(p, plan) || p.CreateRequestedAt == nil || p.BoundAt != nil {
			return ErrUncertain
		}
		return l.readyFor(plan.Phase, rows)
	})
}
func samePhasePlan(p *model.WorkspacePhase, plan PhasePlan) bool {
	return p != nil && p.Phase == plan.Phase && p.PodName == plan.Name && p.PlanDigest == plan.Digest && p.RunSeconds == plan.RunSeconds
}
func (j *Journal) CheckPhaseRead(ctx context.Context, r Ref, plan PhasePlan) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		rows, e := l.phases()
		if e != nil {
			return e
		}
		p := rows[plan.Phase]
		if !samePhasePlan(p, plan) || p.CreateRequestedAt == nil || p.AbsentAt != nil || l.row.ReclaimRequestedAt != nil {
			return ErrUncertain
		}
		return nil
	})
}
func (j *Journal) CheckPhaseActivation(ctx context.Context, r Ref, id PhaseIdentity) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, all, e := l.phaseFor(id, false)
		if e != nil {
			return e
		}
		if p.ActivationRequestedAt == nil || p.ActivatedAt != nil || p.SecretCreateRequestedAt != nil || p.TerminalObservedAt != nil || p.NeverActivatedAt != nil ||
			(transferPhase(id.Phase) && (p.CredentialExpiresAt == nil || !l.now.Before(*p.CredentialExpiresAt))) ||
			(id.Phase == Agent && p.AgentCredentialRequestedAt != nil) {
			return ErrUncertain
		}
		return l.readyFor(id.Phase, all)
	})
}

func (l *locked) readyForSecret(p *model.WorkspacePhase, all map[string]*model.WorkspacePhase) error {
	if p.Phase == Agent {
		_, e := l.activeAgent(all, p.PodUID)
		return e
	}
	return l.readyFor(p.Phase, all)
}
func phaseSecretName(p *model.WorkspacePhase) string {
	if p.Phase == Agent {
		return p.PodName + "-agent"
	}
	return p.PodName + "-transfer"
}

// RequestPhaseSecret is one-shot and only after positive activation
// confirmation. The mandatory Secret was absent when the gate was removed,
// so the container could not execute before this committed intent.
func (j *Journal) RequestPhaseSecret(ctx context.Context, r Ref, id PhaseIdentity) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, all, e := l.phaseFor(id, false)
		if e != nil {
			return e
		}
		if p.ActivatedAt == nil || p.SecretCreateRequestedAt != nil || p.SecretObservedAt != nil ||
			p.CredentialExpiresAt == nil || !l.now.Before(*p.CredentialExpiresAt) || p.TerminalObservedAt != nil || p.NeverActivatedAt != nil {
			return ErrUncertain
		}
		if e = l.readyForSecret(p, all); e != nil {
			return e
		}
		return l.phaseUpdate(p, map[string]any{"secret_create_requested_at": l.now})
	})
}
func (j *Journal) CheckPhaseSecretCreate(ctx context.Context, r Ref, id PhaseIdentity) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, all, e := l.phaseFor(id, false)
		if e != nil {
			return e
		}
		if p.ActivatedAt == nil || p.SecretCreateRequestedAt == nil || p.SecretObservedAt != nil ||
			p.CredentialExpiresAt == nil || !l.now.Before(*p.CredentialExpiresAt) || p.TerminalObservedAt != nil || p.NeverActivatedAt != nil {
			return ErrUncertain
		}
		return l.readyForSecret(p, all)
	})
}
func expectedSecret(p *model.WorkspacePhase) kube.WorkspacePhaseSecretReceipt {
	return kube.WorkspacePhaseSecretReceipt{Name: phaseSecretName(p), UID: types.UID(p.SecretUID), CertificateDigest: p.CredentialDigest, DataDigest: p.SecretDataDigest}
}
func (j *Journal) ObservePhaseSecret(ctx context.Context, r Ref, id PhaseIdentity, secret kube.WorkspacePhaseSecretReceipt) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, _, e := l.phaseFor(id, false)
		if e != nil {
			return e
		}
		if p.SecretCreateRequestedAt == nil || p.SecretRemovedAt != nil || p.AbsentAt != nil || l.row.ReclaimRequestedAt != nil ||
			secret.Name != phaseSecretName(p) || !exactID(string(secret.UID)) || secret.CertificateDigest != p.CredentialDigest || !hashValid(secret.DataDigest, 32) {
			return ErrUncertain
		}
		if p.SecretObservedAt != nil {
			if expectedSecret(p) != secret {
				return ErrUncertain
			}
			return nil
		}
		return l.phaseUpdate(p, map[string]any{"secret_uid": string(secret.UID), "secret_data_digest": secret.DataDigest, "secret_observed_at": l.now})
	})
}
func (j *Journal) CheckPhaseStopRead(ctx context.Context, r Ref, id PhaseIdentity, never bool) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, _, e := l.phaseFor(id, false)
		if e != nil {
			return e
		}
		if p.AbsentAt != nil || l.row.ReclaimRequestedAt != nil {
			return ErrUncertain
		}
		if never && (p.ActivationRequestedAt != nil || l.row.AbortedAt == nil || l.lease.Phase != Cleaning) {
			return ErrUncertain
		}
		return nil
	})
}
func (j *Journal) CheckPhaseCancel(ctx context.Context, r Ref, id PhaseIdentity) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, _, e := l.phaseFor(id, false)
		if e != nil {
			return e
		}
		if p.AbsentAt != nil || l.row.ReclaimRequestedAt != nil || l.row.AbortedAt == nil || l.lease.Phase != Cleaning {
			return ErrUncertain
		}
		return nil
	})
}

func terminalFromStop(id PhaseIdentity, s kube.WorkspacePhaseStopReceipt) TerminalEvidence {
	return TerminalEvidence{Identity: id, ProviderDigest: s.Digest, ContainerID: s.ContainerID, NodeName: s.NodeName, StartedAt: s.StartedAt, FinishedAt: s.FinishedAt, Phase: s.Phase, Reason: s.Reason, ExitCode: s.ExitCode}
}
func loadProviderStop(p *model.WorkspacePhase, id PhaseIdentity) (kube.WorkspacePhaseStopReceipt, error) {
	var stop kube.WorkspacePhaseStopReceipt
	if len(p.ProviderStopJSON) == 0 || len(p.ProviderStopJSON) > 4096 || json.Unmarshal([]byte(p.ProviderStopJSON), &stop) != nil || !stop.ValidFor(id.Name, types.UID(id.PodUID), id.PlanDigest) {
		return stop, ErrUncertain
	}
	raw, e := json.Marshal(stop)
	if e != nil || string(raw) != p.ProviderStopJSON {
		return stop, ErrUncertain
	}
	return stop, nil
}
func checkProviderStop(l *locked, p *model.WorkspacePhase, id PhaseIdentity, stop kube.WorkspacePhaseStopReceipt) error {
	if !stop.ValidFor(id.Name, types.UID(id.PodUID), id.PlanDigest) ||
		(stop.Kind == kube.WorkspacePhaseTerminated && (id.Phase == Agent) != (stop.SidecarDigest != "")) {
		return ErrUncertain
	}
	switch stop.Kind {
	case kube.WorkspacePhaseTerminated:
		d, e := terminalFromStop(id, stop).digest(l.now)
		if e != nil || p.TerminalObservedAt == nil || p.TerminalDigest != d {
			return ErrUncertain
		}
	case kube.WorkspacePhaseNeverActivated:
		d, e := digest(struct {
			Identity       PhaseIdentity
			ProviderDigest string
		}{id, stop.Digest})
		if e != nil || p.NeverActivatedAt == nil || p.NeverActivatedDigest != d {
			return ErrUncertain
		}
	default:
		return ErrUncertain
	}
	return nil
}

// VerifyCompletedProviderPhase revalidates the persisted provider receipt
// for a completed phase. This is a read-only integrity check for the trusted
// result store, not permission to perform an operation or infer absence.
func VerifyCompletedProviderPhase(id PhaseIdentity, p model.WorkspacePhase, now time.Time) error {
	if !completed(&p) || p.SecretRemovedAt == nil || p.AbsentAt.Before(*p.SecretRemovedAt) ||
		p.ExecutionID != id.ExecutionID || p.Phase != id.Phase || p.PodName != id.Name ||
		p.PodUID != id.PodUID || p.LaunchFence != id.LaunchFence || p.NamespaceUID != id.NamespaceUID || p.PlanDigest != id.PlanDigest {
		return ErrUncertain
	}
	stop, e := loadProviderStop(&p, id)
	if e != nil || stop.Kind != kube.WorkspacePhaseTerminated ||
		!p.TerminalFinishedAt.Equal(stop.FinishedAt.UTC().Truncate(time.Microsecond)) {
		return ErrUncertain
	}
	return checkProviderStop(&locked{now: now}, &p, id, stop)
}

// ObserveProviderStop records the full non-secret, immutable provider receipt
// and journal terminal/no-activation evidence atomically. A takeover can
// replay exact cleanup even if the API object already disappeared.
func (j *Journal) ObserveProviderStop(ctx context.Context, r Ref, id PhaseIdentity, stop kube.WorkspacePhaseStopReceipt) (string, error) {
	var result string
	raw, e := json.Marshal(stop)
	if e != nil || len(raw) > 4096 || !stop.ValidFor(id.Name, types.UID(id.PodUID), id.PlanDigest) || (stop.Kind == kube.WorkspacePhaseTerminated && (id.Phase == Agent) != (stop.SidecarDigest != "")) {
		return "", ErrUncertain
	}
	e = j.transaction(ctx, r, true, func(l *locked) error {
		p, _, e := l.phaseFor(id, false)
		if e != nil {
			return e
		}
		if p.ProviderStopJSON != "" {
			if p.ProviderStopJSON != string(raw) || checkProviderStop(l, p, id, stop) != nil {
				return ErrUncertain
			}
			result = p.TerminalDigest
			if result == "" {
				result = p.NeverActivatedDigest
			}
			return nil
		}
		inner := New(l.tx.Session(&gorm.Session{NewDB: true}))
		if stop.Kind == kube.WorkspacePhaseNeverActivated {
			result, e = inner.ObserveNeverActivated(ctx, r, id, stop.Digest)
		} else {
			result, e = inner.ObserveTerminal(ctx, r, terminalFromStop(id, stop))
		}
		if e != nil {
			return e
		}
		return l.phaseUpdate(p, map[string]any{"provider_stop_json": string(raw)})
	})
	if e != nil {
		return "", e
	}
	return result, nil
}
func (l *locked) stoppedProvider(id PhaseIdentity, stop kube.WorkspacePhaseStopReceipt) (*model.WorkspacePhase, error) {
	p, _, e := l.phaseFor(id, false)
	if e != nil {
		return nil, e
	}
	got, e := loadProviderStop(p, id)
	if e != nil || got != stop || checkProviderStop(l, p, id, stop) != nil || l.row.ReclaimRequestedAt != nil {
		return nil, ErrUncertain
	}
	return p, nil
}
func (j *Journal) RequestPhaseSecretRemoval(ctx context.Context, r Ref, id PhaseIdentity, stop kube.WorkspacePhaseStopReceipt, secret kube.WorkspacePhaseSecretReceipt) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, e := l.stoppedProvider(id, stop)
		if e != nil {
			return e
		}
		if p.SecretObservedAt == nil || expectedSecret(p) != secret || p.SecretRemovedAt != nil {
			return ErrUncertain
		}
		if p.SecretDeleteRequestedAt != nil {
			return nil
		}
		return l.phaseUpdate(p, map[string]any{"secret_delete_requested_at": l.now})
	})
}
func (j *Journal) CheckPhaseSecretRemoval(ctx context.Context, r Ref, id PhaseIdentity, stop kube.WorkspacePhaseStopReceipt, secret kube.WorkspacePhaseSecretReceipt) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, e := l.stoppedProvider(id, stop)
		if e != nil {
			return e
		}
		if p.SecretDeleteRequestedAt == nil || expectedSecret(p) != secret {
			return ErrUncertain
		}
		return nil
	})
}
func (j *Journal) ObservePhaseSecretRemoved(ctx context.Context, r Ref, id PhaseIdentity, stop kube.WorkspacePhaseStopReceipt, secret kube.WorkspacePhaseSecretReceipt) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, e := l.stoppedProvider(id, stop)
		if e != nil {
			return e
		}
		if p.SecretDeleteRequestedAt == nil || expectedSecret(p) != secret {
			return ErrUncertain
		}
		if p.SecretRemovedAt != nil {
			return nil
		}
		return l.phaseUpdate(p, map[string]any{"secret_removed_at": l.now})
	})
}
func (j *Journal) CheckPhaseRelease(ctx context.Context, r Ref, id PhaseIdentity, stop kube.WorkspacePhaseStopReceipt) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, e := l.stoppedProvider(id, stop)
		if e != nil {
			return e
		}
		if p.SecretCreateRequestedAt != nil && p.SecretRemovedAt == nil {
			return ErrUncertain
		}
		return nil
	})
}

func (j *Journal) CheckPhaseRunning(ctx context.Context, r Ref, id PhaseIdentity) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, all, e := l.phaseFor(id, false)
		if e != nil {
			return e
		}
		if p.ActivatedAt == nil || p.SecretObservedAt == nil || p.SecretRemovedAt != nil || p.TerminalObservedAt != nil || p.NeverActivatedAt != nil || p.AbsentAt != nil ||
			p.CredentialExpiresAt == nil || !l.now.Before(*p.CredentialExpiresAt) {
			return ErrUncertain
		}
		return l.readyForSecret(p, all)
	})
}
