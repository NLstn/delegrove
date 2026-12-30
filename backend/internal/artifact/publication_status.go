package artifact

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// PublicationStatus is a bounded nonsecret historical projection for an
// authenticated owner with current source repository access. A draft_created
// receipt records when the exact draft was observed; it is not a claim about
// the PR's current live state, which may have changed outside Delegrove.
// This type has no installed public route yet.
type PublicationStatus struct {
	State             string     `json:"state"`
	CanApprove        bool       `json:"canApprove,omitempty"`
	CanInspect        bool       `json:"canInspect,omitempty"`
	ApprovalExpiresAt *time.Time `json:"approvalExpiresAt,omitempty"`
	ObservedAt        *time.Time `json:"observedAt,omitempty"`
	PullNumber        int64      `json:"pullNumber,omitempty"`
	PullURL           string     `json:"pullUrl,omitempty"`
	CommitSHA         string     `json:"commitSha,omitempty"`
}

// Historical status can inspect an expired, canonically valid approval but
// never use it for writes. The ordinary decoder at the recorded creation
// time still enforces the original exact bounded lifetime and identity.
func historicalApproval(row model.PublicationApproval, review PublicationReview) (PublicationIntent, error) {
	intent, e := decodeApproval(row, time.UnixMilli(row.CreatedMillis))
	if e != nil || intent.Review != review {
		return PublicationIntent{}, ErrArtifactDenied
	}
	return intent, nil
}

func historicalPinMatches(pin model.PublicationPlanPin, op model.PublicationOperation, intent PublicationIntent) bool {
	actor := publicationAppIdentity{pin.AppID, pin.BotUserID, pin.AppSlug}
	commit, e := planPublicationCommit(intent, actor)
	return e == nil && pin.ExecutionID == op.ExecutionID && pin.RequestID == op.RequestID && pin.SessionID == op.SessionID && pin.OwnerID == op.OwnerID && pin.TeamID == op.TeamID && pin.IntentDigest == op.IntentDigest && pin.CommitSHA == commit.SHA && validSHA256Digest(pin.PlanDigest) && pin.StepCount >= 3 && pin.StepCount <= publicationMaxSteps && pin.CreatedMillis >= op.ClaimedMillis && pin.CreatedMillis < intent.ExpiresMillis
}

func journalPublicationStatus(intent PublicationIntent, pin model.PublicationPlanPin, intents []model.PublicationStepIntent, receipts []model.PublicationStepReceipt, now time.Time) (PublicationStatus, error) {
	var empty PublicationStatus
	if pin.StepCount < 3 || pin.StepCount > publicationMaxSteps || len(intents) > pin.StepCount || len(receipts) > len(intents) || len(intents)-len(receipts) > 1 {
		return empty, ErrArtifactDenied
	}
	descriptors := make([]publicationStep, 0, len(intents))
	seen := map[string]bool{}
	trees := false
	for n, row := range intents {
		kind := publicationStepKind(row.Kind)
		d := publicationStepDescriptor{Ordinal: n + 1, Kind: kind, ExpectedSHA: row.ExpectedSHA, RequestDigest: row.RequestDigest}
		if !validSHA256Digest(d.RequestDigest) || !hashPattern.MatchString(d.ExpectedSHA) || !stepIntentMatches(row, pin, d, intent.ExpiresMillis) {
			return empty, ErrArtifactDenied
		}
		if d.Ordinal <= pin.StepCount-3 {
			if kind == pubTree {
				trees = true
			} else if kind != pubBlob || trees {
				return empty, ErrArtifactDenied
			}
			key := row.Kind + ":" + row.ExpectedSHA
			if seen[key] {
				return empty, ErrArtifactDenied
			}
			seen[key] = true
		} else {
			expected := []publicationStepKind{pubCommit, pubBranch, pubPull}[d.Ordinal-(pin.StepCount-2)]
			if kind != expected || d.ExpectedSHA != pin.CommitSHA {
				return empty, ErrArtifactDenied
			}
		}
		if n < len(receipts) && !stepReceiptMatches(receipts[n], row, intent.ExpiresMillis) {
			return empty, ErrArtifactDenied
		}
		descriptors = append(descriptors, publicationStep{Descriptor: d})
	}
	expiry := time.UnixMilli(intent.ExpiresMillis).UTC()
	status := PublicationStatus{State: "publishing", ApprovalExpiresAt: &expiry}
	if len(receipts) == pin.StepCount {
		// Reconstruct the frozen complete descriptor manifest from immutable
		// database rows; never trust a final receipt in isolation.
		digest, e := planDescriptorDigest(intent, publicationAppIdentity{pin.AppID, pin.BotUserID, pin.AppSlug}, pin.CommitSHA, descriptors)
		if e != nil || digest != pin.PlanDigest {
			return empty, ErrArtifactDenied
		}
		final := receipts[len(receipts)-1]
		if final.Kind != string(pubPull) || final.PullNumber <= 0 {
			return empty, ErrArtifactDenied
		}
		observed := time.UnixMilli(final.ObservedMillis).UTC()
		return PublicationStatus{State: "draft_created", ObservedAt: &observed, PullNumber: final.PullNumber, PullURL: "https://github.com/" + intent.Write.Owner + "/" + intent.Write.Repository + "/pull/" + strconv.FormatInt(final.PullNumber, 10), CommitSHA: pin.CommitSHA}, nil
	}
	if len(intents) > len(receipts) {
		status.State = "reconciliation_required"
	} else if !now.Before(expiry) {
		status.State = "approval_expired"
	}
	return status, nil
}

func (s *PublicationStore) publicationStatusLocked(tx *gorm.DB, review PublicationReview) (PublicationStatus, error) {
	var empty PublicationStatus
	scope := review.Scope
	now, e := capacity.Now(tx)
	if e != nil {
		return empty, ErrArtifactUnavailable
	}
	var op model.PublicationOperation
	e = scope.Rows(tx).Take(&op, "execution_id=?", review.ExecutionID).Error
	if errors.Is(e, gorm.ErrRecordNotFound) {
		// Several request IDs can exist before a single durable claim. Report
		// any still-current approval, not just the latest (which could have
		// been revoked independently), and never offer another review while
		// an existing valid approval is pending. The bounded scan is read-only.
		var count int64
		if e = scope.Rows(tx.Model(&model.PublicationApproval{})).Where("execution_id=?", review.ExecutionID).Count(&count).Error; e != nil {
			return empty, ErrArtifactUnavailable
		}
		if count == 0 {
			return PublicationStatus{State: "awaiting_approval", CanApprove: true}, nil
		}
		if count > maxPublicationApprovalsPerExecution {
			return empty, ErrArtifactDenied
		}
		var approvals []model.PublicationApproval
		if e = scope.Rows(tx).Where("execution_id=? AND length(intent_json)<=?", review.ExecutionID, maxPublicationIntentBytes).Order("created_millis DESC, request_id DESC").Limit(maxPublicationApprovalsPerExecution + 1).Find(&approvals).Error; e != nil {
			return empty, ErrArtifactUnavailable
		}
		if int64(len(approvals)) != count {
			return empty, ErrArtifactDenied
		}
		var latest PublicationStatus
		for i, row := range approvals {
			intent, e := historicalApproval(row, review)
			if e != nil {
				return empty, e
			}
			expiry := time.UnixMilli(intent.ExpiresMillis).UTC()
			state := "approval_recorded"
			if !now.Before(expiry) {
				state = "approval_expired"
			} else if intent.checkDurableLoginLocked(tx) != nil {
				state = "approval_revoked"
			}
			if state == "approval_recorded" {
				return PublicationStatus{State: state, ApprovalExpiresAt: &expiry}, nil
			}
			if i == 0 {
				latest = PublicationStatus{State: state, ApprovalExpiresAt: &expiry, CanApprove: count < maxPublicationApprovalsPerExecution}
			}
		}
		return latest, nil
	}
	if e != nil {
		return empty, ErrArtifactUnavailable
	}
	row, e := readApproval(tx, scope, review.ExecutionID, op.RequestID)
	if e != nil {
		return empty, ErrArtifactDenied
	}
	intent, e := historicalApproval(row, review)
	if e != nil {
		return empty, e
	}
	actual, e := readPublicationOperation(tx, scope, intent)
	if e != nil || actual != op {
		return empty, ErrArtifactDenied
	}
	var pin model.PublicationPlanPin
	e = scope.Rows(tx).Take(&pin, "execution_id=?", review.ExecutionID).Error
	if errors.Is(e, gorm.ErrRecordNotFound) {
		expiry := time.UnixMilli(intent.ExpiresMillis).UTC()
		state := "claimed"
		if !now.Before(expiry) {
			state = "approval_expired"
		} else if intent.checkDurableLoginLocked(tx) != nil {
			state = "approval_revoked"
		}
		return PublicationStatus{State: state, ApprovalExpiresAt: &expiry}, nil
	}
	if e != nil || !historicalPinMatches(pin, op, intent) {
		return empty, ErrArtifactDenied
	}
	var intents []model.PublicationStepIntent
	var receipts []model.PublicationStepReceipt
	if e = scope.Rows(tx).Where("execution_id=?", pin.ExecutionID).Order("ordinal").Limit(publicationMaxSteps + 1).Find(&intents).Error; e != nil {
		return empty, ErrArtifactUnavailable
	}
	if e = scope.Rows(tx).Where("execution_id=?", pin.ExecutionID).Order("ordinal").Limit(publicationMaxSteps + 1).Find(&receipts).Error; e != nil {
		return empty, ErrArtifactUnavailable
	}
	status, e := journalPublicationStatus(intent, pin, intents, receipts, now)
	if e != nil {
		return empty, e
	}
	// A complete historical receipt remains valid after login logout. An
	// uncertain external write stays uncertain; never hide it behind a
	// revoked label. A currently claimed and partially observed prefix
	// cannot continue after the original browser login is invalidated.
	if status.State == "publishing" && intent.checkDurableLoginLocked(tx) != nil {
		status.State = "approval_revoked"
	}
	// The separate read-only inspection is offered only for a durable
	// mutable branch intent, never for a new or fully observed publication.
	if len(intents) >= pin.StepCount-1 && (status.State == "reconciliation_required" || status.State == "approval_expired" || status.State == "approval_revoked") {
		status.CanInspect = true
	}
	return status, nil
}

// Status rechecks the owner, exact authenticated artifact and current
// read-side source App authorization. Historical status does not need or
// renew write entitlement and does not issue installation tokens. It is
// deliberately separate from approval/claim/mutation and is never a way to
// resume expired authorization. The future owner HTTP service must supply
// the verified login scope, not caller-provided identity.
func (s *PublicationStore) Status(ctx context.Context, scope model.Scope, id uuid.UUID) (PublicationStatus, error) {
	var empty PublicationStatus
	if s == nil || (s.role != "" && s.role != model.PublicationPublisher) || !scope.Valid() || scope.Local() || id == uuid.Nil {
		return empty, ErrArtifactDenied
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var q publicationQualification
	e := s.results.tx(ctx, scope, func(tx *gorm.DB) error { var e error; q, e = s.readLocked(ctx, tx, scope, id); return e })
	if e != nil {
		return empty, e
	}
	auth := GitHubAuthorization{binding: q.review.Source, commit: q.review.BaseCommit, tree: q.review.BaseTree}
	if _, e = s.results.authorizedToken(ctx, scope, id, auth, q.finished, q.readRef); e != nil {
		return empty, e
	}
	var status PublicationStatus
	e = s.results.tx(ctx, scope, func(tx *gorm.DB) error {
		if e := s.checkReadLocked(ctx, tx, q); e != nil {
			return e
		}
		var e error
		status, e = s.publicationStatusLocked(tx, q.review)
		return e
	})
	if e != nil {
		return empty, e
	}
	return status, nil
}
