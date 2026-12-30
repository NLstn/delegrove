package artifact

import (
	"fmt"
	"regexp"
	"time"
)

var publicationAppSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// The future trusted installation-token issuer must verify these numeric
// App and bot identities against GitHub; never accept them from a browser,
// agent prompt or task input. A plan alone grants no provider authority.
type publicationAppIdentity struct {
	AppID, BotUserID int64
	Slug             string
}
type publicationCommitIdentity struct {
	Name  string `json:"name"`
	Email string `json:"email"`
	Date  string `json:"date"`
}
type publicationCommitRequest struct {
	Message   string                    `json:"message"`
	Tree      string                    `json:"tree"`
	Parents   []string                  `json:"parents"`
	Author    publicationCommitIdentity `json:"author"`
	Committer publicationCommitIdentity `json:"committer"`
}
type publicationCommitPlan struct {
	SHA     string
	Request publicationCommitRequest
}

// Build a deterministic single-parent Git commit from the exact already
// reviewed tree. The publishing bot is both author and committer: the
// requesting owner is attributed by immutable GitHub user ID in the
// message, not impersonated or assigned a guessed private email. An approval
// ID and patch digest identify this exact operation for later reconciliation.
// A provider must prove the returned object has this expected SHA before
// any branch is created. See https://docs.github.com/en/rest/git/commits .
func planPublicationCommit(intent PublicationIntent, actor publicationAppIdentity) (publicationCommitPlan, error) {
	var empty publicationCommitPlan
	if actor.AppID != intent.Write.AppID || actor.AppID <= 0 || actor.BotUserID <= 0 || actor.BotUserID == intent.Write.UserID || !publicationAppSlug.MatchString(actor.Slug) || !intent.MatchesCurrent(intent.Review.Scope, intent.Review, intent.Write, intent.Credential, intent.AccessEpoch, time.UnixMilli(intent.CreatedMillis)) {
		return empty, ErrArtifactDenied
	}
	// Explicit UTC seconds and fixed message make recovery by expected SHA
	// possible even when the response to commit creation was lost.
	when := time.UnixMilli(intent.CreatedMillis).UTC().Truncate(time.Second)
	if when.Unix() <= 0 {
		return empty, ErrArtifactDenied
	}
	name := actor.Slug + "[bot]"
	email := fmt.Sprintf("%d+%s@users.noreply.github.com", actor.BotUserID, name)
	identity := publicationCommitIdentity{Name: name, Email: email, Date: when.Format(time.RFC3339)}
	message := fmt.Sprintf("Publish reviewed Delegrove changes\n\nRequested-by-GitHub-User-ID: %d\nPublishing-GitHub-App-ID: %d\nDelegrove-Execution: %s\nDelegrove-Approval: %s\nReviewed-Patch-SHA256: %s\n", intent.Write.UserID, actor.AppID, intent.Review.ExecutionID, intent.RequestID, intent.Review.PatchDigest)
	request := publicationCommitRequest{Message: message, Tree: intent.Review.ResultTree, Parents: []string{intent.Review.BaseCommit}, Author: identity, Committer: identity}
	raw := fmt.Sprintf("tree %s\nparent %s\nauthor %s <%s> %d +0000\ncommitter %s <%s> %d +0000\n\n%s", request.Tree, request.Parents[0], name, email, when.Unix(), name, email, when.Unix(), message)
	return publicationCommitPlan{SHA: gitObjectID("commit", []byte(raw)), Request: request}, nil
}
