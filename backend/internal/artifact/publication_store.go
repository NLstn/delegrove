package artifact

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrPublicationClaimed = errors.New("publication operation already reserved")

const maxPublicationIntentBytes = 4096
const maxPublicationApprovalsPerExecution = 64

func approvalRow(intent PublicationIntent) (model.PublicationApproval, error) {
	raw, e := json.Marshal(intent)
	if e != nil || len(raw) == 0 || len(raw) > maxPublicationIntentBytes {
		return model.PublicationApproval{}, ErrArtifactDenied
	}
	return model.PublicationApproval{RequestID: intent.RequestID, ExecutionID: intent.Review.ExecutionID, SessionID: intent.Review.SessionID, OwnerID: intent.Review.Scope.Owner, TeamID: intent.Review.Scope.Team, IntentDigest: intent.Digest(), IntentJSON: raw, CreatedMillis: intent.CreatedMillis, ExpiresMillis: intent.ExpiresMillis}, nil
}

// decodeApproval rejects noncanonical, truncated or substituted stored rows.
// A digest alone is not authorization: the record must have been inserted by
// the distinct trusted approver, and freshly requalified before consumption.
func decodeApproval(row model.PublicationApproval, now time.Time) (PublicationIntent, error) {
	var intent PublicationIntent
	if len(row.IntentJSON) == 0 || len(row.IntentJSON) > maxPublicationIntentBytes || json.Unmarshal(row.IntentJSON, &intent) != nil {
		return PublicationIntent{}, ErrArtifactDenied
	}
	expected, e := approvalRow(intent)
	if e != nil || !sameApproval(row, expected) || !intent.MatchesCurrent(intent.Review.Scope, intent.Review, intent.Write, intent.Credential, intent.AccessEpoch, now) {
		return PublicationIntent{}, ErrArtifactDenied
	}
	return intent, nil
}
func sameApproval(a, b model.PublicationApproval) bool {
	return a.RequestID == b.RequestID && a.ExecutionID == b.ExecutionID && a.SessionID == b.SessionID && a.OwnerID == b.OwnerID && a.TeamID == b.TeamID && a.IntentDigest == b.IntentDigest && a.CreatedMillis == b.CreatedMillis && a.ExpiresMillis == b.ExpiresMillis && bytes.Equal(a.IntentJSON, b.IntentJSON)
}

func readApproval(tx *gorm.DB, scope model.Scope, execution, request uuid.UUID) (model.PublicationApproval, error) {
	var row model.PublicationApproval
	if e := scope.Rows(tx).Where("execution_id=? AND request_id=? AND length(intent_json)<=?", execution, request, maxPublicationIntentBytes).Take(&row).Error; e != nil {
		return model.PublicationApproval{}, e
	}
	return row, nil
}
func operationAbsent(tx *gorm.DB, scope model.Scope, execution uuid.UUID) error {
	// A claim on this result is never deleted or silently recreated when a
	// write response is uncertain. Only a separate verified reconciliation
	// operation may inspect that claim later.
	var count int64
	if e := scope.Rows(tx.Model(&model.PublicationOperation{})).Where("execution_id=?", execution).Count(&count).Error; e != nil {
		return ErrArtifactUnavailable
	}
	if count != 0 {
		return ErrPublicationClaimed
	}
	return nil
}

// Approve records an explicit owner's exact reviewed digest. It is not a
// public endpoint. A trusted authenticated owner handler must call this with
// the scope from the verified login (never from browser input), using the
// independent approver database login. The resolver and actual live read and
// write App checks supply current authority; caller supplies only digest and
// idempotency request ID. Repeating an identical request does not extend it.
func (s *PublicationStore) Approve(ctx context.Context, scope model.Scope, execution, request uuid.UUID, reviewedDigest string) (PublicationIntent, error) {
	var empty PublicationIntent
	if s == nil || (s.role != "" && s.role != model.PublicationApprover) || request == uuid.Nil {
		return empty, ErrArtifactDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	q, e := s.qualify(ctx, scope, execution, reviewedDigest)
	if e != nil {
		return empty, e
	}
	var out PublicationIntent
	e = s.results.tx(ctx, scope, func(tx *gorm.DB) error {
		if e := s.checkLocked(ctx, tx, q); e != nil {
			return e
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return ErrArtifactUnavailable
		}
		if e = operationAbsent(tx, scope, execution); e != nil {
			return e
		}
		prior, e := readApproval(tx, scope, execution, request)
		if e == nil {
			intent, e := decodeApproval(prior, now)
			if e != nil || !intent.MatchesCurrent(scope, q.review, q.write, q.writeRef, q.epoch, now) || intent.ReviewDigest != reviewedDigest || !intent.sameOwnerLogin(ctx) {
				return ErrArtifactDenied
			}
			out = intent
			return nil
		}
		if !errors.Is(e, gorm.ErrRecordNotFound) {
			return ErrArtifactUnavailable
		}
		// Bound retained retries per artifact without expiring an old operation
		// tombstone or allowing the same request to acquire a fresh lifetime.
		var count int64
		if e = scope.Rows(tx.Model(&model.PublicationApproval{})).Where("execution_id=?", execution).Count(&count).Error; e != nil {
			return ErrArtifactUnavailable
		}
		if count >= maxPublicationApprovalsPerExecution {
			return ErrArtifactDenied
		}
		intent, e := NewPublicationIntent(scope, request, reviewedDigest, q.review, q.write, q.writeRef, q.epoch, now)
		if e != nil {
			return e
		}
		if e = intent.bindOwnerLogin(ctx); e != nil {
			return e
		}
		if e = intent.checkDurableLoginLocked(tx); e != nil {
			return e
		}
		row, e := approvalRow(intent)
		if e != nil {
			return e
		}
		inserted := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
		if inserted.Error != nil {
			return ErrArtifactUnavailable
		}
		if inserted.RowsAffected != 1 {
			return ErrArtifactDenied
		}
		out = intent
		return nil
	})
	if e != nil {
		return empty, e
	}
	return out, nil
}

// Claim consumes one persisted approval for one immutable result, using a
// separately provisioned publisher DB role that may not insert approvals.
// A successful return records ONLY local exclusive claim, not branch or PR
// creation. Any repeat (including after a lost response) is denied a second
// claim; later recovery must reconcile the deterministic remote identity.
// No GitHub writes are performed here.
func (s *PublicationStore) Claim(ctx context.Context, scope model.Scope, execution, request uuid.UUID) (PublicationIntent, error) {
	var empty PublicationIntent
	if s == nil || (s.role != "" && s.role != model.PublicationPublisher) || !scope.Valid() || scope.Local() || execution == uuid.Nil || request == uuid.Nil {
		return empty, ErrArtifactDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var row model.PublicationApproval
	var stored PublicationIntent
	e := s.results.tx(ctx, scope, func(tx *gorm.DB) error {
		var e error
		row, e = readApproval(tx, scope, execution, request)
		if e != nil {
			return ErrArtifactDenied
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return ErrArtifactUnavailable
		}
		stored, e = decodeApproval(row, now)
		if e != nil {
			return e
		}
		return stored.checkDurableLoginLocked(tx)
	})
	if e != nil {
		return empty, e
	}
	ctx, e = stored.withDurableLogin(ctx)
	if e != nil {
		return empty, e
	}
	q, e := s.qualify(ctx, scope, execution, stored.ReviewDigest)
	if e != nil {
		return empty, e
	}
	e = s.results.tx(ctx, scope, func(tx *gorm.DB) error {
		if e := s.checkLocked(ctx, tx, q); e != nil {
			return e
		}
		current, e := readApproval(tx, scope, execution, request)
		if e != nil || !sameApproval(row, current) {
			return ErrArtifactDenied
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return ErrArtifactUnavailable
		}
		intent, e := decodeApproval(current, now)
		if e != nil || intent != stored || !intent.MatchesCurrent(scope, q.review, q.write, q.writeRef, q.epoch, now) {
			return ErrArtifactDenied
		}
		if e = intent.checkDurableLoginLocked(tx); e != nil {
			return e
		}
		if e = operationAbsent(tx, scope, execution); e != nil {
			return e
		}
		claim := model.PublicationOperation{ExecutionID: execution, RequestID: request, SessionID: intent.Review.SessionID, OwnerID: scope.Owner, TeamID: scope.Team, IntentDigest: intent.Digest(), ClaimedMillis: now.UnixMilli()}
		inserted := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&claim)
		if inserted.Error != nil {
			return ErrArtifactUnavailable
		}
		if inserted.RowsAffected != 1 {
			return ErrPublicationClaimed
		}
		return nil
	})
	if e != nil {
		return empty, e
	}
	return stored, nil
}
