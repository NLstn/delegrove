package artifact

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

// PublicationReviewView is the bounded owner-visible proposal, not a grant.
// The exact patch is available through the existing authenticated artifact
// endpoint. The checksum lets the UI bind that patch to this proposal. No
// vault reference, installation token, internal user/team ID or epoch leaves
// the private service.
type PublicationReviewView struct {
	ExecutionID       uuid.UUID `json:"executionId"`
	Repository        string    `json:"repository"`
	BaseBranch        string    `json:"baseBranch"`
	HeadBranch        string    `json:"headBranch"`
	BaseCommit        string    `json:"baseCommit"`
	ResultTree        string    `json:"resultTree"`
	PatchSHA256       string    `json:"patchSha256"`
	ReviewDigest      string    `json:"reviewDigest"`
	ArtifactExpiresAt time.Time `json:"artifactExpiresAt"`
	Draft             bool      `json:"draft"`
	Title             string    `json:"title"`
	BodyDescription   string    `json:"bodyDescription"`
}

const publicationDraftTitle = "Delegrove: reviewed changes"
const publicationBodyDescription = "The draft description identifies the requesting GitHub user and publishing GitHub App by numeric ID, the reviewed patch SHA-256, and the approval request ID. It contains no prompts, test output, or private session history."

// ReviewForOwner uses the exact already authenticated result and source
// authorization. It is intentionally not an eligibility claim: distinct
// write permission and an unchanged base are checked by Approve. This
// method does not accept a client-supplied repo, branch, title or patch.
func (s *PublicationStore) ReviewForOwner(ctx context.Context, scope model.Scope, id uuid.UUID) (PublicationReviewView, error) {
	var empty PublicationReviewView
	if s == nil || (s.role != "" && s.role != model.PublicationApprover) {
		return empty, ErrArtifactDenied
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	r, e := s.results.ReviewPublication(ctx, scope, id)
	if e != nil {
		return empty, e
	}
	return PublicationReviewView{
		ExecutionID: r.ExecutionID, Repository: r.Source.Owner + "/" + r.Source.Repository,
		BaseBranch: r.Source.Branch, HeadBranch: r.HeadBranch, BaseCommit: r.BaseCommit, ResultTree: r.ResultTree,
		PatchSHA256: r.PatchDigest, ReviewDigest: r.Digest(), ArtifactExpiresAt: time.UnixMilli(r.ArtifactExpiresMillis).UTC(),
		Draft: true, Title: publicationDraftTitle, BodyDescription: publicationBodyDescription,
	}, nil
}

// PublicationApprovalView is the only proposed owner response to an explicit
// approval. It does not imply publication, dispatch or provider receipt.
type PublicationApprovalView struct {
	RequestID    uuid.UUID `json:"requestId"`
	ExecutionID  uuid.UUID `json:"executionId"`
	ReviewDigest string    `json:"reviewDigest"`
	ExpiresAt    time.Time `json:"expiresAt"`
	State        string    `json:"state"`
}

func (s *PublicationStore) ApproveForOwner(ctx context.Context, scope model.Scope, execution, request uuid.UUID, reviewedDigest string) (PublicationApprovalView, error) {
	intent, e := s.Approve(ctx, scope, execution, request, reviewedDigest)
	if e != nil {
		return PublicationApprovalView{}, e
	}
	return PublicationApprovalView{
		RequestID: intent.RequestID, ExecutionID: intent.Review.ExecutionID,
		ReviewDigest: intent.ReviewDigest, ExpiresAt: time.UnixMilli(intent.ExpiresMillis).UTC(),
		State: "approval_recorded",
	}, nil
}
