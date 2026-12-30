package artifact

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

// PublicationReview identifies the exact, owner-scoped artifact and proposed
// draft destination. It is not approval, write entitlement, a token, or an
// executable command. Only a separate trusted publisher may later check its
// own distinct write App, current user permission and durable owner approval.
// This type has no HTTP route or agent/tool access.
type PublicationReview struct {
	Scope                                        model.Scope
	ExecutionID, SessionID                       uuid.UUID
	Source                                       GitHubBinding
	BaseCommit, BaseTree, ResultTree             string
	HeadBranch, PatchDigest                      string
	ArtifactCreatedMillis, ArtifactExpiresMillis int64
}

// The deterministic, reserved head name permits one future publisher operation
// per immutable result. It cannot be the checked source branch. A future
// publisher must refuse an existing unrelated branch, not force-update it.
func reviewPublication(scope model.Scope, result ExecutionResult, binding GitHubBinding) (PublicationReview, error) {
	head := "delegrove/" + result.ExecutionID.String()
	if !scope.Valid() || scope.Local() || result.ExecutionID == uuid.Nil || result.SessionID == uuid.Nil || !binding.Valid() || binding.Branch == head ||
		!hashPattern.MatchString(result.BaseCommit) || !hashPattern.MatchString(result.BaseTree) || !hashPattern.MatchString(result.ResultTree) || result.BaseTree == result.ResultTree || len(result.Patch) == 0 || len(result.Changes) == 0 ||
		result.CreatedAt.IsZero() || !result.ExpiresAt.After(result.CreatedAt) {
		return PublicationReview{}, ErrArtifactDenied
	}
	digest := sha256.Sum256(result.Patch)
	return PublicationReview{Scope: scope, ExecutionID: result.ExecutionID, SessionID: result.SessionID, Source: binding, BaseCommit: result.BaseCommit, BaseTree: result.BaseTree, ResultTree: result.ResultTree, HeadBranch: head, PatchDigest: hex.EncodeToString(digest[:]), ArtifactCreatedMillis: result.CreatedAt.UnixMilli(), ArtifactExpiresMillis: result.ExpiresAt.UnixMilli()}, nil
}

// Digest binds the entire canonical server-side review, not client-supplied
// text, a mutable branch tip, or a filename. Future owner approval must also
// bind a distinct checked write grant and have a much shorter expiry.
func (r PublicationReview) Digest() string {
	raw, _ := json.Marshal(r) // fixed struct of comparable primitive fields
	digest := sha256.Sum256(append([]byte("delegrove.publication.review.v1\x00"), raw...))
	return hex.EncodeToString(digest[:])
}

// Matches requires a newly authorized server-side candidate as its witness.
// It does not recheck permission itself or grant authority to publish.
func (r PublicationReview) Matches(current PublicationReview, now time.Time) bool {
	return r == current && !now.IsZero() && now.UnixMilli() >= r.ArtifactCreatedMillis && now.UnixMilli() < r.ArtifactExpiresMillis && r.Scope.Valid() && !r.Scope.Local() && r.ExecutionID != uuid.Nil && r.SessionID != uuid.Nil && r.Source.Valid() && hashPattern.MatchString(r.BaseCommit) && hashPattern.MatchString(r.BaseTree) && hashPattern.MatchString(r.ResultTree) && r.BaseTree != r.ResultTree && validSHA256Digest(r.PatchDigest) && r.HeadBranch == "delegrove/"+r.ExecutionID.String() && r.HeadBranch != r.Source.Branch
}

// ReviewPublication reuses exact artifact decryption, owner scope and live
// read-side GitHub authorization before deriving a proposed draft destination.
// It deliberately performs no GitHub write, approval persistence or dispatch.
func (s *ResultStore) ReviewPublication(ctx context.Context, scope model.Scope, id uuid.UUID) (PublicationReview, error) {
	result, binding, e := s.getAuthorized(ctx, scope, id)
	if e != nil {
		return PublicationReview{}, e
	}
	return reviewPublication(scope, result, binding)
}
