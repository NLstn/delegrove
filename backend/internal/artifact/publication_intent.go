package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

const publicationApprovalWindow = 5 * time.Minute

// PublicationIntent is the exact proposed durable approval record. It is not
// itself authority: the future trusted owner endpoint must authenticate an
// explicit request, verify the live read and distinct write entitlement, then
// insert it transactionally under the current access-policy lock. A publisher
// must atomically consume that persisted record before any provider write.
// This type never carries a provider token or a user-supplied repository URL.
type PublicationIntent struct {
	RequestID                    uuid.UUID
	Review                       PublicationReview
	ReviewDigest                 string
	Write                        GitHubBinding
	Credential                   RepositoryCredentialRef
	AccessEpoch                  uint64
	CreatedMillis, ExpiresMillis int64
	// Optional only for older dormant fixture records; an installed publisher
	// must require a login-bound approval. The empty fields preserve the
	// historical canonical encoding of those pre-service records.
	LoginID      string `json:",omitempty"`
	LoginVersion uint64 `json:",omitempty"`
}

// NewPublicationIntent binds exactly the review digest shown to the owner to
// the server's freshly authorized candidate and current separate write grant.
// The caller must use an authenticated owner scope and trusted database time.
// No persistence, signing, or authorization occurs in this constructor.
func NewPublicationIntent(owner model.Scope, request uuid.UUID, reviewedDigest string, current PublicationReview, write GitHubBinding, credential RepositoryCredentialRef, epoch uint64, now time.Time) (PublicationIntent, error) {
	if owner != current.Scope || request == uuid.Nil || !validSHA256Digest(reviewedDigest) || reviewedDigest != current.Digest() || !current.Matches(current, now) || !publicationBinding(current, write) || !credential.valid() {
		return PublicationIntent{}, ErrArtifactDenied
	}
	expires := min(now.Add(publicationApprovalWindow).UnixMilli(), current.ArtifactExpiresMillis)
	if expires <= now.UnixMilli() {
		return PublicationIntent{}, ErrArtifactDenied
	}
	return PublicationIntent{RequestID: request, Review: current, ReviewDigest: reviewedDigest, Write: write, Credential: credential, AccessEpoch: epoch, CreatedMillis: now.UnixMilli(), ExpiresMillis: expires}, nil
}

// MatchesCurrent is only a comparison against freshly requalified trusted
// state. The independent durable store must prevent replay and concurrent use;
// a caller cannot grant itself publication merely by computing this record.
func (p PublicationIntent) MatchesCurrent(owner model.Scope, current PublicationReview, write GitHubBinding, ref RepositoryCredentialRef, epoch uint64, now time.Time) bool {
	return p.validLoginBinding() && p.RequestID != uuid.Nil && p.Review.Scope == owner && p.Review.Matches(current, now) && p.ReviewDigest == current.Digest() && p.Write == write && publicationBinding(current, write) && p.Credential == ref && ref.valid() && p.AccessEpoch == epoch && p.CreatedMillis >= current.ArtifactCreatedMillis && p.CreatedMillis <= now.UnixMilli() && p.ExpiresMillis > now.UnixMilli() && p.ExpiresMillis <= current.ArtifactExpiresMillis && p.ExpiresMillis == min(p.CreatedMillis+publicationApprovalWindow.Milliseconds(), current.ArtifactExpiresMillis)
}

// Digest is domain separated from the review; it pins the access epoch,
// credential generation, request ID and limited lifetime too. It is not a
// signature, bearer credential or substitute for stored owner approval.
func (p PublicationIntent) Digest() string {
	raw, _ := json.Marshal(p)
	digest := sha256.Sum256(append([]byte("delegrove.publication.intent.v1\x00"), raw...))
	return hex.EncodeToString(digest[:])
}
