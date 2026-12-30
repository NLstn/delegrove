package artifact

import (
	"context"
	"time"
)

// Keep source authorization strictly read-only. The distinct publication App
// must have exactly the two necessary write permissions, plus metadata read;
// do not accept broad administration, workflow or other write authority.
func installationPermissions(p map[string]string, publication bool) bool {
	if p["metadata"] != "read" {
		return false
	}
	if publication {
		if p["contents"] != "write" || p["pull_requests"] != "write" {
			return false
		}
		for name, value := range p {
			if name != "contents" && name != "pull_requests" && name != "metadata" && value != "none" {
				return false
			}
		}
		return true
	}
	if p["contents"] != "read" {
		return false
	}
	for _, value := range p {
		if value != "read" && value != "none" {
			return false
		}
	}
	return true
}

// publicationBinding checks the operator-provided write App mapping against
// the exact source identity; same App or installation is never accepted.
func publicationBinding(review PublicationReview, write GitHubBinding) bool {
	source := review.Source
	return write.Valid() && source.Valid() && write.AppID != source.AppID && write.InstallationID != source.InstallationID && write.UserID == source.UserID && write.OwnerID == source.OwnerID && write.RepositoryID == source.RepositoryID && write.Owner == source.Owner && write.Repository == source.Repository && write.Branch == source.Branch
}

// VerifyPublicationEntitlement is deliberately GET-only. The caller must pass
// a separately approved current user token for the distinct write App, and a
// trusted guard which rechecks local scope and current write grant. The method
// does not issue installation tokens, write to GitHub or admit publication.
// A moved target must be reviewed again against a newly prepared base; never
// silently reinterpret a reviewed patch against a different branch tip.
func (m *GitHubMaterializer) VerifyPublicationEntitlement(ctx context.Context, review PublicationReview, write GitHubBinding, token string, guard func(context.Context) error) error {
	if m == nil || guard == nil || !review.Matches(review, time.Now()) || !publicationBinding(review, write) || !validGithubToken(token) {
		return ErrRepositoryAccess
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	checked := m.withGuard(guard)
	if e := checked.verifyRepositoryMode(ctx, write, token, true); e != nil {
		return e
	}
	head, e := checked.branchHead(ctx, write, token)
	if e != nil {
		return e
	}
	if head != review.BaseCommit {
		return ErrBase
	}
	var commit struct {
		SHA  string `json:"sha"`
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if e = checked.get(ctx, token, write.repositoryPath()+"/git/commits/"+head, 2<<20, &commit); e != nil {
		return e
	}
	if commit.SHA != review.BaseCommit || commit.Tree.SHA != review.BaseTree {
		return ErrBase
	}
	// Detect movement during this multi-request check. The eventual writer
	// must repeat the check immediately before each external side effect.
	latest, e := checked.branchHead(ctx, write, token)
	if e != nil {
		return e
	}
	if latest != head {
		return ErrBase
	}
	return nil
}
