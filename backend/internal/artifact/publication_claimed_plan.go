package artifact

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// A claimed plan is a private ephemeral witness. An existing durable claim
// is not permission to repeat a remote write. Future provider actions must
// use separate per-phase intent/receipt reconciliation with current checks.
type claimedPublicationPlan struct {
	intent        PublicationIntent
	approval      model.PublicationApproval
	operation     model.PublicationOperation
	qualification publicationQualification
	objects       publicationPlan
}

func readPublicationOperation(tx *gorm.DB, scope model.Scope, intent PublicationIntent) (model.PublicationOperation, error) {
	var op model.PublicationOperation
	if e := scope.Rows(tx).Take(&op, "execution_id=? AND request_id=?", intent.Review.ExecutionID, intent.RequestID).Error; e != nil || op.ExecutionID != intent.Review.ExecutionID || op.RequestID != intent.RequestID || op.SessionID != intent.Review.SessionID || op.OwnerID != scope.Owner || op.TeamID != scope.Team || op.IntentDigest != intent.Digest() || op.ClaimedMillis < intent.CreatedMillis || op.ClaimedMillis >= intent.ExpiresMillis {
		return model.PublicationOperation{}, ErrArtifactDenied
	}
	return op, nil
}

func (s *PublicationStore) checkClaimedLocked(ctx context.Context, tx *gorm.DB, p claimedPublicationPlan) error {
	if e := p.intent.checkDurableLoginLocked(tx); e != nil {
		return e
	}
	if e := s.checkLocked(ctx, tx, p.qualification); e != nil {
		return e
	}
	scope := p.intent.Review.Scope
	row, e := readApproval(tx, scope, p.intent.Review.ExecutionID, p.intent.RequestID)
	if e != nil || !sameApproval(row, p.approval) {
		return ErrArtifactDenied
	}
	now, e := capacity.Now(tx)
	if e != nil {
		return ErrArtifactUnavailable
	}
	intent, e := decodeApproval(row, now)
	q := p.qualification
	if e != nil || intent != p.intent || !intent.MatchesCurrent(scope, q.review, q.write, q.writeRef, q.epoch, now) {
		return ErrArtifactDenied
	}
	op, e := readPublicationOperation(tx, scope, intent)
	if e != nil || op != p.operation {
		return ErrArtifactDenied
	}
	return nil
}
func (s *PublicationStore) recheckClaimed(ctx context.Context, p claimedPublicationPlan) error {
	return s.results.tx(ctx, p.intent.Review.Scope, func(tx *gorm.DB) error { return s.checkClaimedLocked(ctx, tx, p) })
}

// prepareClaimedPublication fetches the exact original base only through
// the existing read-only App and independently rebuilds the exact reviewed
// patch. The already committed approval and exclusive claim are checked
// before any network access, and again around all fresh source/download
// requests. No provider write or new approval/claim is made. A lost or
// expired claim does not silently acquire a new lifetime.
func (s *PublicationStore) prepareClaimedPublication(ctx context.Context, scope model.Scope, execution, request uuid.UUID) (claimedPublicationPlan, error) {
	var empty claimedPublicationPlan
	if s == nil || (s.role != "" && s.role != model.PublicationPublisher) || !scope.Valid() || scope.Local() || execution == uuid.Nil || request == uuid.Nil {
		return empty, ErrArtifactDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var p claimedPublicationPlan
	e := s.results.tx(ctx, scope, func(tx *gorm.DB) error {
		var e error
		p.approval, e = readApproval(tx, scope, execution, request)
		if e != nil {
			return ErrArtifactDenied
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return ErrArtifactUnavailable
		}
		p.intent, e = decodeApproval(p.approval, now)
		if e != nil {
			return e
		}
		if e = p.intent.checkDurableLoginLocked(tx); e != nil {
			return e
		}
		p.operation, e = readPublicationOperation(tx, scope, p.intent)
		return e
	})
	if e != nil {
		return empty, e
	}
	ctx, e = p.intent.withDurableLogin(ctx)
	if e != nil {
		return empty, e
	}
	ctx, stop := context.WithDeadline(ctx, time.UnixMilli(p.intent.ExpiresMillis))
	defer stop()
	p.qualification, e = s.qualify(ctx, scope, execution, p.intent.ReviewDigest)
	if e != nil {
		return empty, e
	}
	if e = s.recheckClaimed(ctx, p); e != nil {
		return empty, e
	}
	q := p.qualification
	readToken, e := s.results.credentials.Read(ctx, scope, q.readRef)
	if e != nil || !validGithubToken(readToken) {
		return empty, ErrArtifactDenied
	}
	if e = s.recheckClaimed(ctx, p); e != nil {
		return empty, e
	}
	writeToken, e := s.credentials.Read(ctx, scope, q.write, q.writeRef)
	if e != nil || !validGithubToken(writeToken) || writeToken == readToken {
		return empty, ErrArtifactDenied
	}
	if e = s.recheckClaimed(ctx, p); e != nil {
		return empty, e
	}
	// The private parent and downloaded base are entirely separate from any
	// previous agent mount. The source materializer itself revalidates the
	// exact Git tree and current local guard on all provider requests.
	parent, e := os.MkdirTemp("", "delegrove-publication-source-")
	if e != nil {
		return empty, ErrArtifactUnavailable
	}
	defer os.RemoveAll(parent)
	canaries := [][]byte{[]byte(readToken), []byte(writeToken)}
	defer func() {
		for _, c := range canaries {
			clear(c)
		}
	}()
	source, e := s.results.github.StageChecked(ctx, parent, q.review.Source, q.review.BaseCommit, readToken, s.results.config.Limits, canaries[1:], func(c context.Context) error { return s.recheckClaimed(c, p) })
	if e != nil {
		if errors.Is(e, ErrRepositoryAccess) || errors.Is(e, ErrBase) || errors.Is(e, ErrArtifactDenied) {
			return empty, ErrArtifactDenied
		}
		return empty, e
	}
	defer source.Close()
	if source.authorization.binding != q.review.Source || source.authorization.commit != q.review.BaseCommit || source.authorization.tree != q.review.BaseTree {
		return empty, ErrArtifactDenied
	}
	payload, e := s.results.cipher.open(q.row)
	if e != nil || !payload.matchesFinished(q.finished) {
		return empty, ErrArtifactDenied
	}
	artifact := artifactResult(q.row, payload)
	p.objects, e = preparePublicationPlan(ctx, q.review, artifact, source.Base(), s.results.config.Limits, canaries)
	if e != nil {
		return empty, e
	}
	if e = s.recheckClaimed(ctx, p); e != nil {
		return empty, e
	}
	return p, nil
}
