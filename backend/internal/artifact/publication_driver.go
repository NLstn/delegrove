package artifact

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// PublicationResult is the nonsecret result of a positively verified and
// durably recorded draft PR. It is not currently exposed by any HTTP API.
type PublicationResult struct {
	ExecutionID, SessionID uuid.UUID
	PullNumber             int64
	URL, CommitSHA         string
}

func (s *PublicationStore) requalifyClaimed(ctx context.Context, claim claimedPublicationPlan) error {
	ctx, e := claim.intent.withDurableLogin(ctx)
	if e != nil {
		return e
	}
	if e := s.recheckClaimed(ctx, claim); e != nil {
		return e
	}
	q, e := s.qualify(ctx, claim.intent.Review.Scope, claim.intent.Review.ExecutionID, claim.intent.ReviewDigest)
	if e != nil {
		return e
	}
	prior := claim.qualification
	if !sameArtifact(q.row, prior.row) || q.finished != prior.finished || q.review != prior.review || q.write != prior.write || q.readRef != prior.readRef || q.writeRef != prior.writeRef || q.epoch != prior.epoch {
		return ErrArtifactDenied
	}
	return s.recheckClaimed(ctx, claim)
}

// executeClaimedPublication is an inactive trusted service operation, not a
// public route or general-purpose GitHub adapter. It accepts a previously
// qualified exclusive claim and exact installation token, pins its plan,
// and consumes one durable send decision per POST. Each step independently
// requalifies actual read and write authority before provider access and
// again before its one allowed mutation. Unknown responses are read-only
// reconciled; there is never a force update, protected target push or merge.
func (s *PublicationStore) executeClaimedPublication(ctx context.Context, claim claimedPublicationPlan, plan publicationExecutionPlan, installation publicationInstallation, provider *publicationGitHub) (PublicationResult, error) {
	var empty PublicationResult
	if s == nil || (s.role != "" && s.role != model.PublicationPublisher) || provider == nil || !plan.valid() || plan.intent != claim.intent || !installation.valid(time.Now(), claim.intent.Write) || installation.actor != plan.actor {
		return empty, ErrArtifactDenied
	}
	ctx, e := claim.intent.withDurableLogin(ctx)
	if e != nil {
		return empty, e
	}
	ctx, cancel := context.WithDeadline(ctx, installation.until)
	defer cancel()
	if e := s.requalifyClaimed(ctx, claim); e != nil {
		return empty, e
	}
	pin, e := s.pinPublicationPlan(ctx, claim, plan, installation)
	if e != nil {
		return empty, e
	}
	guard := func(c context.Context) error {
		return s.results.tx(c, claim.intent.Review.Scope, func(tx *gorm.DB) error { return s.checkPlanLocked(c, tx, claim, plan, pin) })
	}
	var last verifiedPublicationStep
	for _, step := range plan.steps {
		if e = s.requalifyClaimed(ctx, claim); e != nil {
			return empty, e
		}
		// Preflight GET before claiming the POST. An unclaimed existing mutable
		// ref/PR is a collision, not proof we published it. Content-addressed
		// immutable blobs/trees/commits may safely already exist.
		observed, e := provider.observePublicationStep(ctx, guard, plan, step, installation)
		found := e == nil
		if e != nil && !errors.Is(e, errPublicationAbsent) {
			return empty, e
		}
		decision, e := s.reservePublicationStepWithExisting(ctx, claim, plan, pin, step.Descriptor.Ordinal, found)
		if e != nil {
			return empty, e
		}
		if !found {
			if decision != publicationSendOnce {
				return empty, ErrPublicationUncertain
			}
			if e = s.requalifyClaimed(ctx, claim); e != nil {
				return empty, e
			}
			// A concurrent reconciliation may already have positively observed an
			// object. Refuse the send if that happened. This guard is checked before
			// and after the provider request and before the independent readback.
			sendGuard := func(c context.Context) error {
				return s.results.tx(c, claim.intent.Review.Scope, func(tx *gorm.DB) error {
					if e := s.checkPlanLocked(c, tx, claim, plan, pin); e != nil {
						return e
					}
					i, e := readStepIntent(tx, claim.intent.Review.Scope, pin, step.Descriptor.Ordinal)
					if e != nil || !stepIntentMatches(i, pin, step.Descriptor, claim.intent.ExpiresMillis) {
						return ErrArtifactDenied
					}
					if _, e = readStepReceipt(tx, claim.intent.Review.Scope, pin, step.Descriptor.Ordinal); e == nil {
						return ErrPublicationClaimed
					} else if !errors.Is(e, gorm.ErrRecordNotFound) {
						return ErrArtifactUnavailable
					}
					return nil
				})
			}
			observed, e = provider.createPublicationStep(ctx, sendGuard, plan, step, installation)
			if errors.Is(e, ErrPublicationUncertain) || errors.Is(e, ErrPublicationClaimed) {
				// The response can disappear AFTER acceptance; do not make a second
				// POST. Recheck live user/write entitlement before exact GET recovery.
				if e = s.requalifyClaimed(ctx, claim); e != nil {
					return empty, e
				}
				observed, e = provider.observePublicationStep(ctx, guard, plan, step, installation)
				if errors.Is(e, errPublicationAbsent) {
					return empty, ErrPublicationUncertain
				}
			}
			if e != nil {
				return empty, e
			}
		}
		if observed.Descriptor != step.Descriptor {
			return empty, ErrPublicationConflict
		}
		if e = s.recordPublicationObservation(ctx, claim, plan, pin, observed); e != nil {
			return empty, e
		}
		last = observed
	}
	// Mutable final PR and branch may have changed since a stored observation.
	// Verify actual current user access, target and final draft once more;
	// never synthesize success from the existence of the last database row.
	if e = s.requalifyClaimed(ctx, claim); e != nil {
		return empty, e
	}
	final := plan.steps[len(plan.steps)-1]
	observed, e := provider.observePublicationStep(ctx, guard, plan, final, installation)
	if e != nil || observed != last {
		return empty, ErrPublicationConflict
	}
	if e = provider.getExactRef(ctx, guard, installation, claim.intent.Review.HeadBranch, plan.commit.SHA); e != nil {
		return empty, e
	}
	if e = provider.getExactRef(ctx, guard, installation, claim.intent.Review.Source.Branch, claim.intent.Review.BaseCommit); e != nil {
		return empty, e
	}
	if e = guard(ctx); e != nil {
		return empty, e
	}
	link, e := publicationPullURL(plan, observed)
	if e != nil {
		return empty, e
	}
	return PublicationResult{ExecutionID: claim.intent.Review.ExecutionID, SessionID: claim.intent.Review.SessionID, PullNumber: observed.PullNumber, URL: link, CommitSHA: plan.commit.SHA}, nil
}
