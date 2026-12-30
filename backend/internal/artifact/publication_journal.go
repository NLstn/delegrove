package artifact

import (
	"context"
	"errors"
	"time"

	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type publicationStepDecision uint8

const (
	publicationSendOnce publicationStepDecision = iota + 1
	publicationReconcileOnly
	publicationAlreadyObserved
)

// A typed, private positive observation is constructed only by the future
// narrowly bound GitHub provider verifier (never from request JSON). The
// DB journal compares it to the exact persisted step intent before receipt.
type verifiedPublicationStep struct {
	Descriptor publicationStepDescriptor
	PullNumber int64
}

func publicationPinMatches(pin model.PublicationPlanPin, claim claimedPublicationPlan, plan publicationExecutionPlan) bool {
	intent := claim.intent
	return plan.intent == intent && plan.descriptorsValid() && pin.ExecutionID == intent.Review.ExecutionID && pin.RequestID == intent.RequestID && pin.SessionID == intent.Review.SessionID && pin.OwnerID == intent.Review.Scope.Owner && pin.TeamID == intent.Review.Scope.Team && pin.IntentDigest == intent.Digest() && pin.PlanDigest == plan.digest && pin.CommitSHA == plan.commit.SHA && pin.AppID == plan.actor.AppID && pin.BotUserID == plan.actor.BotUserID && pin.AppSlug == plan.actor.Slug && pin.StepCount == len(plan.steps) && pin.CreatedMillis >= claim.operation.ClaimedMillis && pin.CreatedMillis < intent.ExpiresMillis
}

// pinPublicationPlan freezes the exact expected object/actor/step manifest
// before any external write. A subsequent process may reconstruct the same
// plan, but cannot replace the actor, content, destination or expected SHA.
func (s *PublicationStore) pinPublicationPlan(ctx context.Context, claim claimedPublicationPlan, plan publicationExecutionPlan, installation publicationInstallation) (model.PublicationPlanPin, error) {
	var empty model.PublicationPlanPin
	if s == nil || (s.role != "" && s.role != model.PublicationPublisher) || plan.intent != claim.intent || !plan.valid() || plan.actor != installation.actor || !installation.valid(time.Now(), claim.intent.Write) {
		return empty, ErrArtifactDenied
	}
	var out model.PublicationPlanPin
	e := s.results.tx(ctx, claim.intent.Review.Scope, func(tx *gorm.DB) error {
		if e := s.checkClaimedLocked(ctx, tx, claim); e != nil {
			return e
		}
		intent := claim.intent
		scope := intent.Review.Scope
		var prior model.PublicationPlanPin
		e := scope.Rows(tx).Take(&prior, "execution_id=?", intent.Review.ExecutionID).Error
		if e == nil {
			if !publicationPinMatches(prior, claim, plan) {
				return ErrArtifactDenied
			}
			out = prior
			return nil
		}
		if !errors.Is(e, gorm.ErrRecordNotFound) {
			return ErrArtifactUnavailable
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return ErrArtifactUnavailable
		}
		pin := model.PublicationPlanPin{ExecutionID: intent.Review.ExecutionID, RequestID: intent.RequestID, SessionID: intent.Review.SessionID, OwnerID: scope.Owner, TeamID: scope.Team, IntentDigest: intent.Digest(), PlanDigest: plan.digest, CommitSHA: plan.commit.SHA, AppID: plan.actor.AppID, BotUserID: plan.actor.BotUserID, AppSlug: plan.actor.Slug, StepCount: len(plan.steps), CreatedMillis: now.UnixMilli()}
		if !publicationPinMatches(pin, claim, plan) {
			return ErrArtifactDenied
		}
		inserted := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&pin)
		if inserted.Error != nil {
			return ErrArtifactUnavailable
		}
		if inserted.RowsAffected != 1 {
			return ErrArtifactDenied
		}
		out = pin
		return nil
	})
	if e != nil {
		return empty, e
	}
	return out, nil
}

func (s *PublicationStore) checkPlanLocked(ctx context.Context, tx *gorm.DB, claim claimedPublicationPlan, plan publicationExecutionPlan, pin model.PublicationPlanPin) error {
	if e := s.checkClaimedLocked(ctx, tx, claim); e != nil {
		return e
	}
	var actual model.PublicationPlanPin
	if e := claim.intent.Review.Scope.Rows(tx).Take(&actual, "execution_id=?", pin.ExecutionID).Error; e != nil || actual != pin || !publicationPinMatches(actual, claim, plan) {
		return ErrArtifactDenied
	}
	return nil
}
func stepIntentMatches(row model.PublicationStepIntent, pin model.PublicationPlanPin, d publicationStepDescriptor, expires int64) bool {
	return row.ExecutionID == pin.ExecutionID && row.Ordinal == d.Ordinal && row.RequestID == pin.RequestID && row.OwnerID == pin.OwnerID && row.TeamID == pin.TeamID && row.PlanDigest == pin.PlanDigest && row.Kind == string(d.Kind) && row.ExpectedSHA == d.ExpectedSHA && row.RequestDigest == d.RequestDigest && row.ReservedMillis >= pin.CreatedMillis && row.ReservedMillis < expires
}
func stepReceiptMatches(row model.PublicationStepReceipt, intent model.PublicationStepIntent, expires int64) bool {
	return row.ExecutionID == intent.ExecutionID && row.Ordinal == intent.Ordinal && row.RequestID == intent.RequestID && row.OwnerID == intent.OwnerID && row.TeamID == intent.TeamID && row.PlanDigest == intent.PlanDigest && row.Kind == intent.Kind && row.ExpectedSHA == intent.ExpectedSHA && row.RequestDigest == intent.RequestDigest && row.ObservedMillis >= intent.ReservedMillis && row.ObservedMillis < expires && ((row.Kind == string(pubPull) && row.PullNumber > 0) || (row.Kind != string(pubPull) && row.PullNumber == 0))
}

// No later step can run without every earlier step's exact positive receipt.
// This also rejects missing, contradictory or misplaced durable rows instead
// of treating a count or an unrelated provider response as sufficient.
func checkPublicationPrefix(tx *gorm.DB, claim claimedPublicationPlan, plan publicationExecutionPlan, pin model.PublicationPlanPin, ordinal int) error {
	if ordinal < 1 || ordinal > len(plan.steps) {
		return ErrArtifactDenied
	}
	scope := claim.intent.Review.Scope
	var intents []model.PublicationStepIntent
	var receipts []model.PublicationStepReceipt
	if e := scope.Rows(tx).Where("execution_id=? AND ordinal<?", pin.ExecutionID, ordinal).Order("ordinal").Limit(ordinal).Find(&intents).Error; e != nil {
		return ErrArtifactUnavailable
	}
	if e := scope.Rows(tx).Where("execution_id=? AND ordinal<?", pin.ExecutionID, ordinal).Order("ordinal").Limit(ordinal).Find(&receipts).Error; e != nil {
		return ErrArtifactUnavailable
	}
	if len(intents) != ordinal-1 || len(receipts) != ordinal-1 {
		return ErrArtifactDenied
	}
	for n, i := range intents {
		if !stepIntentMatches(i, pin, plan.steps[n].Descriptor, claim.intent.ExpiresMillis) || !stepReceiptMatches(receipts[n], i, claim.intent.ExpiresMillis) {
			return ErrArtifactDenied
		}
	}
	return nil
}
func readStepIntent(tx *gorm.DB, scope model.Scope, pin model.PublicationPlanPin, ordinal int) (model.PublicationStepIntent, error) {
	var row model.PublicationStepIntent
	e := scope.Rows(tx).Take(&row, "execution_id=? AND ordinal=?", pin.ExecutionID, ordinal).Error
	return row, e
}
func readStepReceipt(tx *gorm.DB, scope model.Scope, pin model.PublicationPlanPin, ordinal int) (model.PublicationStepReceipt, error) {
	var row model.PublicationStepReceipt
	e := scope.Rows(tx).Take(&row, "execution_id=? AND ordinal=?", pin.ExecutionID, ordinal).Error
	return row, e
}

// reservePublicationStep returns the one and only SendOnce decision for an
// exact POST, only after committing its intent. If a response/process is
// lost, the retained intent permits read-only reconciliation, never another
// SendOnce. Caller must still check live source/write authority and exact
// immutable claim before using the single-use result.
func (s *PublicationStore) reservePublicationStep(ctx context.Context, claim claimedPublicationPlan, plan publicationExecutionPlan, pin model.PublicationPlanPin, ordinal int) (publicationStepDecision, error) {
	return s.reservePublicationStepWithExisting(ctx, claim, plan, pin, ordinal, false)
}

// A mutable branch/PR that was already present before any committed intent
// is not ours to adopt. Keep the durable state unchanged, even if its
// content looks exact. Existing content-addressed objects are reusable.
func (s *PublicationStore) reservePublicationStepWithExisting(ctx context.Context, claim claimedPublicationPlan, plan publicationExecutionPlan, pin model.PublicationPlanPin, ordinal int, preexisting bool) (publicationStepDecision, error) {
	if s == nil || (s.role != "" && s.role != model.PublicationPublisher) || ordinal < 1 || ordinal > len(plan.steps) || !plan.steps[ordinal-1].valid(claim.intent.Write) {
		return 0, ErrArtifactDenied
	}
	var decision publicationStepDecision
	e := s.results.tx(ctx, claim.intent.Review.Scope, func(tx *gorm.DB) error {
		if e := s.checkPlanLocked(ctx, tx, claim, plan, pin); e != nil {
			return e
		}
		if e := checkPublicationPrefix(tx, claim, plan, pin, ordinal); e != nil {
			return e
		}
		scope := claim.intent.Review.Scope
		d := plan.steps[ordinal-1].Descriptor
		prior, e := readStepIntent(tx, scope, pin, ordinal)
		receipt, re := readStepReceipt(tx, scope, pin, ordinal)
		if e == nil {
			if !stepIntentMatches(prior, pin, d, claim.intent.ExpiresMillis) {
				return ErrArtifactDenied
			}
			if re == nil {
				if !stepReceiptMatches(receipt, prior, claim.intent.ExpiresMillis) {
					return ErrArtifactDenied
				}
				decision = publicationAlreadyObserved
				return nil
			}
			if !errors.Is(re, gorm.ErrRecordNotFound) {
				return ErrArtifactUnavailable
			}
			decision = publicationReconcileOnly
			return nil
		}
		if !errors.Is(e, gorm.ErrRecordNotFound) {
			return ErrArtifactUnavailable
		}
		if re == nil {
			return ErrArtifactDenied
		}
		if !errors.Is(re, gorm.ErrRecordNotFound) {
			return ErrArtifactUnavailable
		}
		if preexisting && (d.Kind == pubBranch || d.Kind == pubPull) {
			return ErrPublicationConflict
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return ErrArtifactUnavailable
		}
		row := model.PublicationStepIntent{ExecutionID: pin.ExecutionID, Ordinal: ordinal, RequestID: pin.RequestID, OwnerID: pin.OwnerID, TeamID: pin.TeamID, PlanDigest: pin.PlanDigest, Kind: string(d.Kind), ExpectedSHA: d.ExpectedSHA, RequestDigest: d.RequestDigest, ReservedMillis: now.UnixMilli()}
		if !stepIntentMatches(row, pin, d, claim.intent.ExpiresMillis) {
			return ErrArtifactDenied
		}
		inserted := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
		if inserted.Error != nil {
			return ErrArtifactUnavailable
		}
		if inserted.RowsAffected != 1 {
			return ErrArtifactDenied
		}
		decision = publicationSendOnce
		return nil
	})
	if e != nil {
		return 0, e
	}
	return decision, nil
}

// recordPublicationObservation persists only an exact positive typed
// provider witness corresponding to the committed step. It cannot itself
// manufacture a reservation, skip a step, update a receipt, or supply a URL.
// If local approval was revoked or expired while an external response was
// in flight, leave the durable intent unresolved for future reconciliation.
func (s *PublicationStore) recordPublicationObservation(ctx context.Context, claim claimedPublicationPlan, plan publicationExecutionPlan, pin model.PublicationPlanPin, witness verifiedPublicationStep) error {
	ordinal := witness.Descriptor.Ordinal
	if s == nil || (s.role != "" && s.role != model.PublicationPublisher) || ordinal < 1 || ordinal > len(plan.steps) || witness.Descriptor != plan.steps[ordinal-1].Descriptor || !plan.steps[ordinal-1].valid(claim.intent.Write) || !(witness.Descriptor.Kind == pubPull && witness.PullNumber > 0 || witness.Descriptor.Kind != pubPull && witness.PullNumber == 0) {
		return ErrArtifactDenied
	}
	return s.results.tx(ctx, claim.intent.Review.Scope, func(tx *gorm.DB) error {
		if e := s.checkPlanLocked(ctx, tx, claim, plan, pin); e != nil {
			return e
		}
		if e := checkPublicationPrefix(tx, claim, plan, pin, ordinal); e != nil {
			return e
		}
		scope := claim.intent.Review.Scope
		reserved, e := readStepIntent(tx, scope, pin, ordinal)
		if e != nil || !stepIntentMatches(reserved, pin, witness.Descriptor, claim.intent.ExpiresMillis) {
			return ErrArtifactDenied
		}
		prior, e := readStepReceipt(tx, scope, pin, ordinal)
		if e == nil {
			if !stepReceiptMatches(prior, reserved, claim.intent.ExpiresMillis) || prior.PullNumber != witness.PullNumber {
				return ErrArtifactDenied
			}
			return nil
		}
		if !errors.Is(e, gorm.ErrRecordNotFound) {
			return ErrArtifactUnavailable
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return ErrArtifactUnavailable
		}
		receipt := model.PublicationStepReceipt{ExecutionID: reserved.ExecutionID, Ordinal: reserved.Ordinal, RequestID: reserved.RequestID, OwnerID: reserved.OwnerID, TeamID: reserved.TeamID, PlanDigest: reserved.PlanDigest, Kind: reserved.Kind, ExpectedSHA: reserved.ExpectedSHA, RequestDigest: reserved.RequestDigest, ObservedMillis: now.UnixMilli(), PullNumber: witness.PullNumber}
		if !stepReceiptMatches(receipt, reserved, claim.intent.ExpiresMillis) {
			return ErrArtifactDenied
		}
		inserted := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&receipt)
		if inserted.Error != nil {
			return ErrArtifactUnavailable
		}
		if inserted.RowsAffected != 1 {
			return ErrArtifactDenied
		}
		return nil
	})
}
