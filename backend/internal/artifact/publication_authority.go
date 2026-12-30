package artifact

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// PublicationCredentials is a separate trusted resolver. Current must check
// the operator-approved write mapping under the caller's access-policy lock,
// including the exact active connection generation, revision and policy. Read
// must recheck that reference before and after the vault read. It must not
// select a read-side credential, fall back to another user or accept an
// arbitrary GitHub binding from a request. No installed resolver is wired yet.
type PublicationCredentials interface {
	Current(context.Context, *gorm.DB, model.Scope, GitHubBinding) (GitHubBinding, RepositoryCredentialRef, error)
	Read(context.Context, model.Scope, GitHubBinding, RepositoryCredentialRef) (string, error)
}

// PublicationStore is trusted, inactive publisher-side infrastructure. The
// results store must use the dedicated publisher/approver database role, not
// the browser API, worker, or existing workspace control role. Both provider
// verifiers perform only GET; no external write methods exist here.
type PublicationStore struct {
	results     *ResultStore
	writeGitHub *GitHubMaterializer
	credentials PublicationCredentials
	role        model.PublicationRole
}

func newPublicationStore(results *ResultStore, writeGitHub *GitHubMaterializer, credentials PublicationCredentials) (*PublicationStore, error) {
	if results == nil || results.db == nil || writeGitHub == nil || credentials == nil {
		return nil, ErrArtifactUnavailable
	}
	return &PublicationStore{results: results, writeGitHub: writeGitHub, credentials: credentials}, nil
}

// NewManagedPublicationStore refuses an existing API/control/worker login,
// migration owner, broad grants or mixed approval/publication authority. It
// is not called by any installed executable. The unauthenticated fixture
// constructor is package private.
func NewManagedPublicationStore(results *ResultStore, writeGitHub *GitHubMaterializer, credentials PublicationCredentials, role model.PublicationRole, expectedLogin string) (*PublicationStore, error) {
	store, e := newPublicationStore(results, writeGitHub, credentials)
	if e != nil {
		return nil, e
	}
	if e = model.CheckPublicationRole(results.db, role, expectedLogin); e != nil {
		return nil, ErrArtifactUnavailable
	}
	store.role = role
	return store, nil
}

// qualification is a private in-process witness for one bounded verification.
// It carries authenticated ciphertext identity and independent grant refs,
// but no provider tokens. It is not retained or returned to the browser.
type publicationQualification struct {
	row               model.ExecutionArtifact
	finished          completedExecution
	review            PublicationReview
	readRef, writeRef RepositoryCredentialRef
	write             GitHubBinding
	epoch             uint64
}

func (s *PublicationStore) currentWriteLocked(ctx context.Context, tx *gorm.DB, scope model.Scope, review PublicationReview, read RepositoryCredentialRef) (GitHubBinding, RepositoryCredentialRef, error) {
	binding, ref, e := s.credentials.Current(ctx, tx, scope, review.Source)
	if e != nil || !publicationBinding(review, binding) || !ref.valid() || ref.ConnectionID == read.ConnectionID || ref.GenerationID == read.GenerationID {
		return GitHubBinding{}, RepositoryCredentialRef{}, ErrArtifactDenied
	}
	// Independently bind the resolver's result to the live scoped connection
	// and active vault generation; no bare reference can supply authority.
	var connection model.Connection
	if e = scope.Rows(tx).Take(&connection, "id=?", ref.ConnectionID).Error; e != nil || connection.GenerationID == nil || *connection.GenerationID != ref.GenerationID || connection.Revision != ref.Revision || connection.PolicyDigest != ref.PolicyDigest || connection.VerifiedAt == nil || connection.Name == "" {
		return GitHubBinding{}, RepositoryCredentialRef{}, ErrArtifactDenied
	}
	var generation model.VaultGeneration
	if e = scope.Rows(tx).Take(&generation, "id=?", ref.GenerationID).Error; e != nil || generation.ConnectionName != connection.Name || generation.State != "active" || generation.RetiredAt != nil || generation.PurgedAt != nil || generation.StoreBinding == "" {
		return GitHubBinding{}, RepositoryCredentialRef{}, ErrArtifactDenied
	}
	return binding, ref, nil
}

// loadLocked uses the same authenticated payload and completed-execution
// rules as Get; read authority alone can never qualify a publication.
func (s *PublicationStore) loadLocked(ctx context.Context, tx *gorm.DB, scope model.Scope, id uuid.UUID) (publicationQualification, error) {
	q, e := s.readLocked(ctx, tx, scope, id)
	if e != nil {
		return publicationQualification{}, e
	}
	q.write, q.writeRef, e = s.currentWriteLocked(ctx, tx, scope, q.review, q.readRef)
	if e != nil {
		return publicationQualification{}, e
	}
	return q, nil
}

// Read-only historical status uses the same artifact/source witness without
// resolving a write grant, minting a token or authorizing publication.
func (s *PublicationStore) readLocked(ctx context.Context, tx *gorm.DB, scope model.Scope, id uuid.UUID) (publicationQualification, error) {
	var empty publicationQualification
	row, e := s.results.rowLocked(tx, scope, id)
	if e != nil {
		return empty, e
	}
	payload, e := s.results.cipher.open(row)
	if e != nil {
		return empty, e
	}
	finished, e := s.results.completedLocked(tx, scope, id, payload.Binding, payload.BaseCommit)
	if e != nil || finished.session != row.SessionID || !payload.matchesFinished(finished) || (finished.artifactDigest != "" && ArtifactDigest(row) != finished.artifactDigest) {
		return empty, ErrArtifactDenied
	}
	review, e := reviewPublication(scope, artifactResult(row, payload), payload.Binding)
	if e != nil {
		return empty, e
	}
	read, e := refFor(ctx, tx, s.results, scope, payload.Binding)
	if e != nil {
		return empty, e
	}
	epoch, e := scope.AccessEpoch(tx)
	if e != nil {
		return empty, ErrArtifactDenied
	}
	return publicationQualification{row: row, finished: finished, review: review, readRef: read, epoch: epoch}, nil
}

// checkLocked is called only under a current membership/access-policy lock.
// Preserve the exact artifact, completion proof, source credential, write
// credential and epoch across all network requests and the final transaction.
func (s *PublicationStore) checkLocked(ctx context.Context, tx *gorm.DB, q publicationQualification) error {
	if e := s.checkReadLocked(ctx, tx, q); e != nil {
		return e
	}
	write, ref, e := s.currentWriteLocked(ctx, tx, q.review.Scope, q.review, q.readRef)
	if e != nil || write != q.write || ref != q.writeRef {
		return ErrArtifactDenied
	}
	return nil
}
func (s *PublicationStore) checkReadLocked(ctx context.Context, tx *gorm.DB, q publicationQualification) error {
	scope := q.review.Scope
	id := q.review.ExecutionID
	row, e := s.results.rowLocked(tx, scope, id)
	if e != nil || !sameArtifact(q.row, row) {
		return ErrArtifactDenied
	}
	finished, e := s.results.completedLocked(tx, scope, id, q.review.Source, q.review.BaseCommit)
	if e != nil || finished != q.finished {
		return ErrArtifactDenied
	}
	read, e := refFor(ctx, tx, s.results, scope, q.review.Source)
	if e != nil || read != q.readRef {
		return ErrArtifactDenied
	}
	epoch, e := scope.AccessEpoch(tx)
	if e != nil || epoch != q.epoch {
		return ErrArtifactDenied
	}
	return nil
}

func (s *PublicationStore) recheck(ctx context.Context, q publicationQualification) error {
	return s.results.tx(ctx, q.review.Scope, func(tx *gorm.DB) error { return s.checkLocked(ctx, tx, q) })
}

// qualify checks live read and distinct write App authorization, never
// merely the result's recorded source or a caller-provided capability. The
// claimed destination and patch must match the owner's exact reviewed digest
// before any provider contact. Every subsequent write-side GET is guarded.
func (s *PublicationStore) qualify(ctx context.Context, scope model.Scope, id uuid.UUID, reviewedDigest string) (publicationQualification, error) {
	var empty publicationQualification
	if s == nil || !scope.Valid() || scope.Local() || id == uuid.Nil || !validSHA256Digest(reviewedDigest) {
		return empty, ErrArtifactDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var q publicationQualification
	e := s.results.tx(ctx, scope, func(tx *gorm.DB) error { var e error; q, e = s.loadLocked(ctx, tx, scope, id); return e })
	if e != nil {
		return empty, e
	}
	if q.review.Digest() != reviewedDigest {
		return empty, ErrArtifactDenied
	}
	if e = s.recheck(ctx, q); e != nil {
		return empty, e
	}
	auth := GitHubAuthorization{binding: q.review.Source, commit: q.review.BaseCommit, tree: q.review.BaseTree}
	// This uses exactly the separately verified read-only source App. The
	// source token is not retained and never reaches the publication verifier.
	if _, e = s.results.authorizedToken(ctx, scope, id, auth, q.finished, q.readRef); e != nil {
		return empty, e
	}
	if e = s.recheck(ctx, q); e != nil {
		return empty, e
	}
	token, e := s.credentials.Read(ctx, scope, q.write, q.writeRef)
	if e != nil || !validGithubToken(token) {
		return empty, ErrArtifactDenied
	}
	if e = s.recheck(ctx, q); e != nil {
		return empty, e
	}
	if e = s.writeGitHub.VerifyPublicationEntitlement(ctx, q.review, q.write, token, func(c context.Context) error { return s.recheck(c, q) }); e != nil {
		if errors.Is(e, ErrRepositoryAccess) || errors.Is(e, ErrBase) || errors.Is(e, ErrArtifactDenied) {
			return empty, ErrArtifactDenied
		}
		return empty, ErrArtifactUnavailable
	}
	if e = s.recheck(ctx, q); e != nil {
		return empty, e
	}
	return q, nil
}
