package workspace

import (
	"context"
	"encoding/json"

	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// ResumeAgentInputAuthorizer is only a trusted controller callback. The
// caller must independently verify current upstream source, exact keyed
// predecessor, retained native checkpoint and positive restored stage in
// this transaction. It must not be constructed from a workload request.
type ResumeAgentInputAuthorizer func(*gorm.DB) (env.WorkspaceResumeBinding, error)

// PrepareResumeAgentInput pins only the distinct canonical resume input.
// It never selects or passes the original prompt to an encoder. The
// existing ordinary input/plan/issuance/authorization paths continue to
// reject multiple executions. No production controller calls this yet.
func (j *Journal) PrepareResumeAgentInput(ctx context.Context, r Ref, authorize ResumeAgentInputAuthorizer) (PreparedAgentInput, error) {
	var out PreparedAgentInput
	if authorize == nil {
		return out, ErrUncertain
	}
	e := j.transaction(ctx, r, true, func(l *locked) error {
		if l.initialExecution() {
			return ErrStale
		}
		all, e := l.phases()
		if e != nil {
			return e
		}
		if e = l.readyFor(Agent, all); e != nil {
			return e
		}
		if all[Agent] != nil || VerifyCompletedProviderPhase(l.identity(all[Stage]), *all[Stage], l.now) != nil {
			return ErrStale
		}
		bound, e := authorize(l.tx)
		if e != nil {
			return ErrStale
		}
		prepared, e := l.resumeInputPin(r, bound)
		if e != nil {
			return e
		}
		raw, pin := prepared.Data, prepared.Pin
		if l.row.AgentInputDigest != "" {
			old, e := PinnedAgentInput(*l.row)
			if e != nil || old != pin {
				clear(raw)
				return ErrStale
			}
		} else {
			bindingJSON, e := json.Marshal(bound)
			if e != nil || len(bindingJSON) > 2048 {
				clear(raw)
				return ErrUncertain
			}
			record := model.WorkspaceResumePlanPin{ExecutionID: r.ExecutionID, SessionID: r.SessionID, OwnerID: l.scope.Owner, TeamID: l.scope.Team, LaunchFence: r.Fence, Installation: r.Binding, InputDigest: pin.Digest, BindingJSON: string(bindingJSON), CreatedAt: l.now}
			// No upsert: a preexisting unexpected binding blocks this input.
			if e = l.tx.Create(&record).Error; e != nil {
				clear(raw)
				return ErrUncertain
			}
			if e = l.update(map[string]any{"agent_input_digest": pin.Digest, "agent_image": pin.Image, "agent_model_alias": pin.ModelAlias, "agent_jira_enabled": false, "agent_run_mode": pin.RunMode}); e != nil {
				clear(raw)
				return e
			}
		}
		out = PreparedAgentInput{Pin: pin, Data: raw}
		return nil
	})
	if e != nil {
		clear(out.Data)
		return PreparedAgentInput{}, e
	}
	return out, nil
}

// resumeInputPin reconstructs the exact prompt-free bytes from current
// environment and independently checked restored stage and predecessor
// rows. The caller must separately authenticate the keyed source/native
// proof. This read-only helper is also used after a successor starts.
func (l *locked) resumeInputPin(r Ref, bound env.WorkspaceResumeBinding) (PreparedAgentInput, error) {
	var zero PreparedAgentInput
	if l.row == nil || !bound.Valid() || bound.SessionID != r.SessionID || bound.ExecutionID != r.ExecutionID || bound.Fence != r.Fence || bound.StageDigest != l.row.StageSenderDigest || bound.BaseCommit != l.row.RepositoryCommit || l.row.StageSenderDigest != l.row.StageReceiverDigest {
		return zero, ErrStale
	}
	if l.row.AgentInputDigest != "" {
		stored, e := l.restoredPlanBinding()
		if e != nil || stored != bound {
			return zero, ErrStale
		}
	}
	all, e := l.phases()
	if e != nil || all[Stage] == nil || VerifyCompletedProviderPhase(l.identity(all[Stage]), *all[Stage], l.now) != nil {
		return zero, ErrStale
	}
	frozen, e := model.CheckSessionEnvironment(l.tx, l.session.ID, l.scope)
	if e != nil || frozen.ManifestDigest != l.row.EnvironmentDigest || frozen.ResolutionDigest != l.row.ResolutionDigest {
		return zero, ErrStale
	}
	var predecessors int64
	if e = l.tx.Model(&model.Execution{}).Where("session_id = ? AND id <> ?", r.SessionID, r.ExecutionID).Count(&predecessors).Error; e != nil || predecessors != 1 {
		return zero, ErrStale
	}
	var previous model.Execution
	if l.scope.Rows(l.tx).Select("id", "session_id", "status", "finished_at").Take(&previous, "id = ? AND session_id = ?", bound.PredecessorExecutionID, r.SessionID).Error != nil || previous.Status != model.Suspended || previous.FinishedAt == nil {
		return zero, ErrStale
	}
	var prior model.WorkerLease
	if l.tx.Take(&prior, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", bound.PredecessorExecutionID, r.SessionID, l.scope.Owner, l.scope.Team).Error != nil || prior.Fence != bound.PredecessorFence || prior.Adapter != model.WorkspaceAdapter || prior.Binding != r.Binding || prior.Phase != "terminal" || prior.Result != model.Suspended {
		return zero, ErrStale
	}
	raw, d, e := env.EncodeWorkspaceResumeInput(env.WorkspaceResumeInput{Kind: env.WorkspaceResumeInputKind, Resolution: frozen, Binding: bound})
	pin := AgentInputPin{Digest: d, Image: frozen.Manifest.Image, ModelAlias: frozen.Manifest.ModelAlias, RunMode: env.WorkspaceInteractiveV1}
	if e != nil || !pin.Valid() {
		clear(raw)
		return zero, ErrUncertain
	}
	return PreparedAgentInput{Pin: pin, Data: raw}, nil
}
