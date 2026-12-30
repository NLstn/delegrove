package workspace

import (
	"context"
	"encoding/json"

	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// RestoredPlanBinding is deliberately read-only and cleanup-capable. It
// reconstructs immutable nonsecret plan provenance from the original
// controller-authored input transaction, not renewed source credentials,
// historical prompts, or raw canonical agent input. It conveys no launch
// authority; the launch path must independently qualify the exact input.
func (j *Journal) RestoredPlanBinding(ctx context.Context, r Ref) (env.WorkspaceResumeBinding, error) {
	var out env.WorkspaceResumeBinding
	e := j.transaction(ctx, r, true, func(l *locked) error {
		var err error
		out, err = l.restoredPlanBinding()
		return err
	})
	if e != nil {
		return env.WorkspaceResumeBinding{}, e
	}
	return out, nil
}

func (l *locked) restoredPlanBinding() (env.WorkspaceResumeBinding, error) {
	var zero env.WorkspaceResumeBinding
	if l.row == nil {
		return zero, ErrUncertain
	}
	return ReadRestoredPlanBinding(l.tx, *l.row)
}

// ReadRestoredPlanBinding gives only immutable nonsecret metadata to a
// trusted already scoped and locked historical verifier. It does not
// authorize a session, grant, provider operation or owner replay.
func ReadRestoredPlanBinding(tx *gorm.DB, w model.ExecutionWorkspace) (env.WorkspaceResumeBinding, error) {
	var zero env.WorkspaceResumeBinding
	if tx == nil {
		return zero, ErrUncertain
	}
	pin, e := PinnedAgentInput(w)
	if e != nil || pin.RunMode != env.WorkspaceInteractiveV1 || pin.JiraEnabled {
		return zero, ErrUncertain
	}
	var row model.WorkspaceResumePlanPin
	if tx.Take(&row, "execution_id = ?", w.ExecutionID).Error != nil ||
		row.ExecutionID != w.ExecutionID || row.SessionID != w.SessionID || row.OwnerID != w.OwnerID || row.TeamID != w.TeamID ||
		row.LaunchFence != w.LaunchFence || row.Installation != w.Binding || row.InputDigest != pin.Digest || row.CreatedAt.IsZero() ||
		len(row.BindingJSON) == 0 || len(row.BindingJSON) > 2048 {
		return zero, ErrUncertain
	}
	var bound env.WorkspaceResumeBinding
	if json.Unmarshal([]byte(row.BindingJSON), &bound) != nil || !bound.Valid() || bound.SessionID != w.SessionID ||
		bound.ExecutionID != w.ExecutionID || bound.Fence != w.LaunchFence || bound.BaseCommit != w.RepositoryCommit ||
		bound.StageDigest != w.StageSenderDigest || bound.StageDigest != w.StageReceiverDigest {
		return zero, ErrUncertain
	}
	raw, e := json.Marshal(bound)
	if e != nil || string(raw) != row.BindingJSON {
		return zero, ErrUncertain
	}
	// The phase plan itself additionally commits to every field of bound.
	// An unauthorized change to any nonsecret pin fails exact plan identity
	// comparison before a provider cleanup is performed.
	return bound, nil
}

// RestoredExecutionRequired classifies the exact claimed execution from
// nonsecret durable history. It is not a source, resume, admission, or
// credential authorizer. A contradictory history cannot select ordinary
// launch as a fallback, and classification remains possible for cleanup.
func (j *Journal) RestoredExecutionRequired(ctx context.Context, r Ref) (bool, error) {
	var restored bool
	e := j.transaction(ctx, r, true, func(l *locked) error {
		var prior []model.Execution
		if l.tx.Select("id", "session_id", "owner_id", "team_id", "status", "finished_at").Where("session_id = ? AND id <> ?", r.SessionID, r.ExecutionID).Limit(2).Find(&prior).Error != nil {
			return ErrUncertain
		}
		if len(prior) == 0 {
			return nil
		}
		if len(prior) != 1 {
			return ErrUncertain
		}
		x := prior[0]
		if x.OwnerID == nil || *x.OwnerID != l.scope.Owner || x.TeamID == nil || *x.TeamID != l.scope.Team || x.Status != model.Suspended || x.FinishedAt == nil {
			return ErrUncertain
		}
		var lease model.WorkerLease
		if l.tx.Take(&lease, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", x.ID, r.SessionID, l.scope.Owner, l.scope.Team).Error != nil || lease.Binding != r.Binding || lease.Adapter != model.WorkspaceAdapter || lease.Fence < 1 || lease.Phase != "terminal" || lease.Result != model.Suspended {
			return ErrUncertain
		}
		restored = true
		return nil
	})
	if e != nil {
		return false, e
	}
	return restored, nil
}
