package broker

import (
	"context"
	"errors"
	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// The explicitly installed restorable owner protocol performs reserve,
// prepare and admission in one transaction after fresh actual retained
// qualification. A rejected quota check rolls back the prospective intent
// and successor. No intermediate server response exposes checkpoint material.
func (b *Broker) ownerQueueResume(ctx context.Context, owner interactiveOwnerProof, keys *resumeStageKeys, parent string, request uuid.UUID) (uuid.UUID, error) {
	if b == nil || b.db == nil || b.db.Dialector.Name() != "postgres" || keys == nil || keys.native == nil || keys.runtime == nil || keys.workspace == nil || request == uuid.Nil {
		return uuid.Nil, interactive.ErrDenied
	}
	var out uuid.UUID
	var rejection *capacity.Rejection
	_, e := b.withRetainedSuspension(ctx, owner, keys.runtime, keys.native, keys.workspace, parent, func(tx *gorm.DB, current retainedSuspensionEvidence) error {
		if err := capacity.CheckResumeAdmission(tx, owner.scope.SessionID, current.source.source.scope); err != nil {
			if errors.As(err, &rejection) {
				return ErrConflict
			}
			return ErrUnavailable
		}
		reservation, err := keys.native.ReserveResumeInTransaction(tx, current.native, current.proof, request, current.source.modelPin, current.source.pin.Binding.AccessEpoch)
		if err != nil {
			if errors.Is(err, interactive.ErrConflict) {
				return ErrConflict
			}
			return ErrDenied
		}
		var intent model.InteractiveResumeIntent
		if tx.Take(&intent, "predecessor_execution_id=? AND request_id=? AND successor_execution_id=?", owner.scope.ExecutionID, request, reservation.SuccessorExecutionID).Error != nil {
			return ErrDenied
		}
		for _, query := range []string{"SELECT prepare_interactive_resume_execution(?,?,?)::text", "SELECT admit_interactive_resume_execution(?,?,?)::text"} {
			var id string
			if tx.Raw(query, owner.scope.ExecutionID, request, intent.IntentTag).Scan(&id).Error != nil {
				return ErrDenied
			}
			out, err = uuid.Parse(id)
			if err != nil || out != reservation.SuccessorExecutionID {
				return ErrDenied
			}
		}
		return model.Event(tx, owner.scope.SessionID, out, "status", "Resume queued; waiting for authorized runner capacity")
	})
	if e == nil {
		return out, nil
	}
	if rejection != nil {
		if block := resumeQuotaBlock(rejection); block != nil {
			return uuid.Nil, block
		}
		if rejection.Status == 429 {
			return uuid.Nil, interactive.ErrCapacity
		}
		if rejection.Status == 403 {
			return uuid.Nil, interactive.ErrDenied
		}
		return uuid.Nil, interactive.ErrConflict
	}
	if errors.Is(e, ErrDenied) {
		return uuid.Nil, interactive.ErrDenied
	}
	if errors.Is(e, ErrConflict) {
		return uuid.Nil, interactive.ErrConflict
	}
	return uuid.Nil, interactive.ErrUnavailable
}

// Only fixed quota codes produced by the trusted local policy check map
// to the corresponding owner-visible status; raw messages never cross wire.
func resumeQuotaBlock(r *capacity.Rejection) *wire.ResumeBlock {
	if r == nil {
		return nil
	}
	switch r.Code {
	case "QueueFull":
		return wire.NewResumeBlock(429, wire.ResumeQueueFull)
	case "RateLimit":
		return wire.NewResumeBlock(429, wire.ResumeRateLimit)
	case "SubmissionDisabled", "RuntimeDisabled", "NoRunnerSize", "RunnerSizeDenied":
		return wire.NewResumeBlock(403, wire.ResumePolicyDisabled)
	case "RunnerSizeChanged", "UnknownRunnerSize":
		return wire.NewResumeBlock(409, wire.ResumeSizeChanged)
	}
	return nil
}
