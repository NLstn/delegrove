package artifact

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// PublicationInspection is an explicitly requested live, read-only remote
// observation of a claimed incomplete publication. It is not a journal
// receipt, a renewed approval, or permission to create a missing object.
type PublicationInspection struct {
	State      string    `json:"state"`
	ObservedAt time.Time `json:"observedAt"`
	CommitSHA  string    `json:"commitSha,omitempty"`
	PullNumber int64     `json:"pullNumber,omitempty"`
	PullURL    string    `json:"pullUrl,omitempty"`
}
type inspectionWitness struct {
	approval     model.PublicationApproval
	intent       PublicationIntent
	operation    model.PublicationOperation
	pin          model.PublicationPlanPin
	intents      []model.PublicationStepIntent
	receipts     []model.PublicationStepReceipt
	branch, pull bool
}

func (a inspectionWitness) equal(b inspectionWitness) bool {
	return sameApproval(a.approval, b.approval) && a.intent == b.intent && a.operation == b.operation && a.pin == b.pin && slices.Equal(a.intents, b.intents) && slices.Equal(a.receipts, b.receipts) && a.branch == b.branch && a.pull == b.pull
}

// Do not inspect an arbitrary repo/ref or adopt a preexisting branch/PR.
// Only a previously committed mutable intent in the exact pinned journal
// authorizes an inspection of that particular remote object.
func inspectionWitnessLocked(tx *gorm.DB, review PublicationReview) (inspectionWitness, error) {
	var empty inspectionWitness
	var w inspectionWitness
	scope := review.Scope
	if e := scope.Rows(tx).Take(&w.operation, "execution_id=?", review.ExecutionID).Error; e != nil {
		return empty, ErrArtifactDenied
	}
	row, e := readApproval(tx, scope, review.ExecutionID, w.operation.RequestID)
	if e != nil {
		return empty, ErrArtifactDenied
	}
	w.approval = row
	w.intent, e = historicalApproval(row, review)
	if e != nil {
		return empty, e
	}
	actual, e := readPublicationOperation(tx, scope, w.intent)
	if e != nil || actual != w.operation {
		return empty, ErrArtifactDenied
	}
	if e = scope.Rows(tx).Take(&w.pin, "execution_id=?", review.ExecutionID).Error; e != nil || !historicalPinMatches(w.pin, w.operation, w.intent) {
		return empty, ErrArtifactDenied
	}
	if e = scope.Rows(tx).Where("execution_id=?", review.ExecutionID).Order("ordinal").Limit(publicationMaxSteps + 1).Find(&w.intents).Error; e != nil {
		return empty, ErrArtifactUnavailable
	}
	if e = scope.Rows(tx).Where("execution_id=?", review.ExecutionID).Order("ordinal").Limit(publicationMaxSteps + 1).Find(&w.receipts).Error; e != nil {
		return empty, ErrArtifactUnavailable
	}
	now, e := capacity.Now(tx)
	if e != nil {
		return empty, ErrArtifactUnavailable
	}
	status, e := journalPublicationStatus(w.intent, w.pin, w.intents, w.receipts, now)
	if e != nil || status.State == "draft_created" {
		return empty, ErrArtifactDenied
	}
	if status.State == "publishing" && w.intent.checkDurableLoginLocked(tx) == nil {
		return empty, ErrPublicationClaimed
	}
	branchOrdinal, pullOrdinal := w.pin.StepCount-1, w.pin.StepCount
	for _, r := range w.intents {
		switch r.Ordinal {
		case branchOrdinal:
			step, e := makePublicationStep(w.intent.Write, branchOrdinal, pubBranch, w.pin.CommitSHA, publicationRefRequest{Ref: "refs/heads/" + review.HeadBranch, SHA: w.pin.CommitSHA})
			if e != nil || !stepIntentMatches(r, w.pin, step.Descriptor, w.intent.ExpiresMillis) {
				return empty, ErrArtifactDenied
			}
			w.branch = true
		case pullOrdinal:
			step, e := makePublicationStep(w.intent.Write, pullOrdinal, pubPull, w.pin.CommitSHA, publicationPullForIntent(w.intent))
			if e != nil || !stepIntentMatches(r, w.pin, step.Descriptor, w.intent.ExpiresMillis) {
				return empty, ErrArtifactDenied
			}
			w.pull = true
		}
	}
	if !w.branch {
		return empty, ErrArtifactDenied
	}
	return w, nil
}

// InspectIncomplete uses fresh source and distinct write-user entitlement,
// the current browser login and only GET requests. It never uses an App
// signing key, installation token, POST, or journal mutation, and does not
// extend the historical approval. A missing or denied provider response is
// not proof that no remote mutation happened.
func (s *PublicationStore) InspectIncomplete(ctx context.Context, scope model.Scope, execution uuid.UUID) (PublicationInspection, error) {
	var empty PublicationInspection
	if s == nil || s.role != model.PublicationPublisher || !scope.Valid() || scope.Local() || execution == uuid.Nil {
		return empty, ErrArtifactDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var q publicationQualification
	var w inspectionWitness
	e := s.results.tx(ctx, scope, func(tx *gorm.DB) error {
		var e error
		q, e = s.loadLocked(ctx, tx, scope, execution)
		if e != nil {
			return e
		}
		w, e = inspectionWitnessLocked(tx, q.review)
		if e != nil {
			return e
		}
		if w.intent.Write != q.write {
			return ErrArtifactDenied
		}
		return nil
	})
	if e != nil {
		return empty, e
	}
	fresh, e := s.qualify(ctx, scope, execution, q.review.Digest())
	if e != nil {
		return empty, e
	}
	if fresh.readRef != q.readRef || fresh.writeRef != q.writeRef || fresh.write != q.write || fresh.epoch != q.epoch || !sameArtifact(fresh.row, q.row) || fresh.finished != q.finished {
		return empty, ErrArtifactDenied
	}
	guard := func(c context.Context) error {
		return s.results.tx(c, scope, func(tx *gorm.DB) error {
			if e := s.checkLocked(c, tx, q); e != nil {
				return e
			}
			current, e := inspectionWitnessLocked(tx, q.review)
			if e != nil || !w.equal(current) {
				return ErrArtifactDenied
			}
			return nil
		})
	}
	if e = guard(ctx); e != nil {
		return empty, e
	}
	token, e := s.credentials.Read(ctx, scope, q.write, q.writeRef)
	if e != nil || !validGithubToken(token) {
		return empty, ErrArtifactDenied
	}
	if e = guard(ctx); e != nil {
		return empty, e
	}
	// The guarded materializer has only GET operations. Its source/write
	// entitlement rechecks are separate from the historical claim.
	m := s.writeGitHub.withGuard(guard)
	finish := func(out PublicationInspection) (PublicationInspection, error) {
		// Check both provider entitlements once more before revealing an
		// observation; a source App revocation during the other App's GET
		// must not expose the result to the formerly authorized owner.
		if e := guard(ctx); e != nil {
			return empty, e
		}
		current, e := s.qualify(ctx, scope, q.review.ExecutionID, q.review.Digest())
		if e != nil {
			return empty, e
		}
		if current.readRef != q.readRef || current.writeRef != q.writeRef || current.write != q.write || current.epoch != q.epoch || !sameArtifact(current.row, q.row) || current.finished != q.finished {
			return empty, ErrArtifactDenied
		}
		if e = guard(ctx); e != nil {
			return empty, e
		}
		out.ObservedAt = time.Now().UTC()
		return out, nil
	}
	var ref publicationProviderRef
	e = m.get(ctx, token, q.write.repositoryPath()+"/git/ref/heads/"+q.review.HeadBranch, 1<<20, &ref)
	if e != nil {
		if errors.Is(e, ErrRepositoryAccess) {
			if e = guard(ctx); e != nil {
				return empty, e
			}
			return finish(PublicationInspection{State: "not_confirmed"})
		}
		return empty, ErrArtifactUnavailable
	}
	if ref.Ref != "refs/heads/"+q.review.HeadBranch || ref.Object.Type != "commit" || ref.Object.SHA != w.pin.CommitSHA {
		return finish(PublicationInspection{State: "different_remote_state"})
	}
	out := PublicationInspection{State: "branch_observed", ObservedAt: time.Now().UTC(), CommitSHA: w.pin.CommitSHA}
	if w.pull {
		expected := publicationPullForIntent(w.intent)
		actor := publicationAppIdentity{w.pin.AppID, w.pin.BotUserID, w.pin.AppSlug}
		commit, e := planPublicationCommit(w.intent, actor)
		if e != nil || commit.SHA != w.pin.CommitSHA {
			return empty, ErrArtifactDenied
		}
		plan := publicationExecutionPlan{intent: w.intent, actor: actor, commit: commit}
		query := url.Values{"state": {"all"}, "head": {q.write.Owner + ":" + expected.Head}, "base": {expected.Base}, "per_page": {"100"}}
		var pulls []publicationProviderPull
		if e = m.get(ctx, token, q.write.repositoryPath()+"/pulls?"+query.Encode(), 4<<20, &pulls); e != nil {
			return empty, ErrArtifactUnavailable
		}
		if pulls == nil {
			return empty, ErrArtifactUnavailable
		}
		if len(pulls) > 0 {
			if len(pulls) != 1 || !pulls[0].matches(plan, expected) {
				return finish(PublicationInspection{State: "different_remote_state"})
			}
			out.State = "draft_observed"
			out.PullNumber = pulls[0].Number
			out.PullURL = "https://github.com/" + q.write.Owner + "/" + q.write.Repository + "/pull/" + strconv.FormatInt(out.PullNumber, 10)
		}
	}
	return finish(out)
}
