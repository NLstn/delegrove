package workspace

import (
	"context"
	"errors"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func equalInstant(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

// The existing external-workload receipt is the authoritative inference
// boundary. The workspace agent phase and that receipt are two projections
// of one launch, never independently writable claims. Both are advanced
// under the same policy/session/lease/workspace transaction.
func (l *locked) checkAgentReceipt(p *model.WorkspacePhase) error {
	var w model.ExternalWorkload
	e := l.tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&w, "execution_id = ?", l.row.ExecutionID).Error
	if p == nil {
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return nil
		}
		return ErrUncertain
	}
	if e != nil || w.ExecutionID != p.ExecutionID || w.SessionID != l.row.SessionID || w.Binding != l.row.Binding || w.LaunchFence != p.LaunchFence ||
		w.Namespace != l.plan.Namespace || w.NamespaceUID != p.NamespaceUID || w.Name != p.PodName || w.PlanDigest != p.PlanDigest || w.RunSeconds != p.RunSeconds || w.PodUID != p.PodUID ||
		!equalInstant(w.CreateRequestedAt, p.CreateRequestedAt) || !equalInstant(w.BoundAt, p.BoundAt) || !equalInstant(w.ActivationRequestedAt, p.ActivationRequestedAt) ||
		!equalInstant(w.ActivatedAt, p.ActivatedAt) || !equalInstant(w.TerminalObservedAt, p.TerminalObservedAt) || !equalInstant(w.ContainerFinishedAt, p.TerminalFinishedAt) ||
		w.TerminalDigest != p.TerminalDigest || !equalInstant(w.CleanupConfirmedAt, p.AbsentAt) {
		return ErrUncertain
	}
	if p.TerminalObservedAt == nil {
		if w.ContainerID != "" || w.ContainerStartedAt != nil || w.ContainerPhase != "" || w.ContainerReason != "" || w.ContainerNode != "" || w.ContainerExitCode != 0 {
			return ErrUncertain
		}
	} else if w.ContainerID == "" || w.ContainerNode == "" || w.ContainerStartedAt == nil || w.ContainerFinishedAt == nil || w.ContainerFinishedAt.Before(*w.ContainerStartedAt) ||
		(w.ContainerPhase != "Succeeded" && w.ContainerPhase != "Failed") || w.ContainerExitCode < 0 || w.ContainerExitCode > 255 ||
		(p.TerminalSuccess != (w.ContainerPhase == "Succeeded" && w.ContainerExitCode == 0)) {
		return ErrUncertain
	}
	if p.ProviderStopJSON != "" && p.TerminalObservedAt != nil {
		stop, e := loadProviderStop(p, l.identity(p))
		if e != nil || stop.SidecarDigest == "" || w.ContainerID != stop.ContainerID || w.ContainerNode != stop.NodeName || w.ContainerPhase != stop.Phase || w.ContainerReason != stop.Reason ||
			w.ContainerExitCode != stop.ExitCode || w.ContainerStartedAt == nil || !w.ContainerStartedAt.Equal(stop.StartedAt.Truncate(time.Microsecond)) ||
			w.ContainerFinishedAt == nil || !w.ContainerFinishedAt.Equal(stop.FinishedAt.Truncate(time.Microsecond)) {
			return ErrUncertain
		}
	}
	return nil
}
func (l *locked) planAgentReceipt(p PhasePlan) error {
	w := model.ExternalWorkload{ExecutionID: l.row.ExecutionID, SessionID: l.row.SessionID, Binding: l.row.Binding, LaunchFence: l.row.LaunchFence, Namespace: l.plan.Namespace, NamespaceUID: l.row.NamespaceUID, Name: p.Name, PlanDigest: p.Digest, RunSeconds: p.RunSeconds, PlannedAt: l.now}
	return l.tx.Create(&w).Error
}
func (l *locked) updateAgentReceipt(values map[string]any) error {
	if len(values) == 0 {
		return nil
	}
	res := l.tx.Session(&gorm.Session{NewDB: true}).Model(&model.ExternalWorkload{}).Where("execution_id = ? AND session_id = ? AND launch_fence = ? AND binding = ?", l.row.ExecutionID, l.row.SessionID, l.row.LaunchFence, l.row.Binding).Updates(values)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return ErrUncertain
	}
	return nil
}
func (l *locked) mirrorAgentFields(p *model.WorkspacePhase, values map[string]any) error {
	if p.Phase != Agent {
		return nil
	}
	m := map[string]any{}
	for k, v := range values {
		switch k {
		case "create_requested_at", "pod_uid", "bound_at", "activation_requested_at", "activated_at", "terminal_observed_at", "terminal_digest":
			m[k] = v
		case "terminal_finished_at":
			m["container_finished_at"] = v
		case "absent_at":
			m["cleanup_confirmed_at"] = v
		}
	}
	return l.updateAgentReceipt(m)
}
func (l *locked) mirrorAgentTerminal(p *model.WorkspacePhase, e TerminalEvidence) error {
	if p.Phase != Agent {
		return nil
	}
	return l.updateAgentReceipt(map[string]any{"container_id": e.ContainerID, "container_started_at": e.StartedAt.UTC().Truncate(time.Microsecond), "container_phase": e.Phase, "container_reason": e.Reason, "container_node": e.NodeName, "container_exit_code": e.ExitCode})
}

// CheckAgentExecution is an inference-only guard for the reserved workspace
// adapter. It validates the exact active original agent phase, matched
// external receipt, current environment/membership/lease, and stopped
// verified stage. No public shared assignment or generic grants are enabled.
func (l *locked) activeAgent(all map[string]*model.WorkspacePhase, podUID string) (*model.WorkspacePhase, error) {
	if e := l.authorize(); e != nil {
		return nil, e
	}
	p := all[Agent]
	if p == nil || podUID == "" || p.PodUID != podUID || p.ActivatedAt == nil || p.TerminalObservedAt != nil || p.NeverActivatedAt != nil || p.AbsentAt != nil ||
		l.lease.Phase != Executing || l.lease.WorkStartedAt == nil || l.lease.Result != "" || all[Collector] != nil || !completed(all[Stage]) ||
		!hashValid(l.row.StageSenderDigest, 32) || l.row.StageSenderDigest != l.row.StageReceiverDigest {
		return nil, ErrUncertain
	}
	return p, nil
}
func (j *Journal) CheckAgentExecution(ctx context.Context, r Ref, podUID string) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		// Inference-only/one-shot operation. The reserved interactive
		// mode must use a distinct verified provisioning/authorization path.
		if l.row.AgentRunMode != "" {
			return ErrStale
		}

		all, e := l.phases()
		if e != nil {
			return e
		}
		_, e = l.activeAgent(all, podUID)
		return e
	})
}

// Agent broker credential issuance is one-shot and only after positive
// agent activation. The authenticated controller records the intent,
// and the broker commits the exact leaf fingerprint atomically with the
// inference ticket. A lost issuance response is cleanup-only.
func (j *Journal) RequestAgentCredential(ctx context.Context, r Ref, podUID string) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		// Inference-only/one-shot operation. The reserved interactive
		// mode must use a distinct verified provisioning/authorization path.
		if l.row.AgentRunMode != "" {
			return ErrStale
		}

		all, e := l.phases()
		if e != nil {
			return e
		}
		p, e := l.activeAgent(all, podUID)
		if e != nil {
			return e
		}
		if p.AgentCredentialRequestedAt != nil || p.CredentialIssuedAt != nil || p.SecretCreateRequestedAt != nil {
			return ErrUncertain
		}
		return l.phaseUpdate(p, map[string]any{"agent_credential_requested_at": l.now})
	})
}
func (j *Journal) RecordAgentCredential(ctx context.Context, r Ref, podUID, fingerprint string, expires time.Time) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		// Inference-only/one-shot operation. The reserved interactive
		// mode must use a distinct verified provisioning/authorization path.
		if l.row.AgentRunMode != "" {
			return ErrStale
		}

		all, e := l.phases()
		if e != nil {
			return e
		}
		p, e := l.activeAgent(all, podUID)
		if e != nil {
			return e
		}
		if p.AgentCredentialRequestedAt == nil || p.CredentialIssuedAt != nil || p.SecretCreateRequestedAt != nil || !hashValid(fingerprint, 32) ||
			!expires.After(l.now) || expires.After(l.lease.Deadline) {
			return ErrUncertain
		}
		return l.phaseUpdate(p, map[string]any{"credential_issued_at": l.now, "credential_digest": fingerprint, "credential_expires_at": expires.UTC()})
	})
}
func (j *Journal) CheckAgentCredential(ctx context.Context, r Ref, podUID, fingerprint string, expires time.Time) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		// Inference-only/one-shot operation. The reserved interactive
		// mode must use a distinct verified provisioning/authorization path.
		if l.row.AgentRunMode != "" {
			return ErrStale
		}

		all, e := l.phases()
		if e != nil {
			return e
		}
		p, e := l.activeAgent(all, podUID)
		if e != nil {
			return e
		}
		if p.SecretCreateRequestedAt == nil || p.CredentialIssuedAt == nil || p.CredentialDigest != fingerprint || p.CredentialExpiresAt == nil ||
			!p.CredentialExpiresAt.Equal(expires) || !l.now.Before(expires) {
			return ErrStale
		}
		return nil
	})
}
