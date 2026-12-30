package broker

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

const maximumGitHubRepositories = 4

// Source credentials have one immutable GitHub user and App per connection;
// each repo has a single approved branch for now (the session identifies a
// repository plus pinned commit, not a branch). Exact numeric identity is
// authoritative; no inference from a display name or arbitrary repo URL.
func validGitHubMappings(subject string, repos []artifact.GitHubBinding) bool {
	if len(repos) == 0 || len(repos) > maximumGitHubRepositories {
		return false
	}
	user, e := strconv.ParseInt(subject, 10, 64)
	if e != nil || user < 1 || strconv.FormatInt(user, 10) != subject {
		return false
	}
	ids := map[int64]bool{}
	names := map[string]bool{}
	for _, repo := range repos {
		name := strings.ToLower(repo.Owner + "/" + repo.Repository)
		if !repo.Valid() || repo.UserID != user || repo.AppID != repos[0].AppID || ids[repo.RepositoryID] || names[name] {
			return false
		}
		// The optional .git suffix must not make two approved names ambiguous.
		trimmed := strings.TrimSuffix(name, ".git")
		if names[trimmed] && trimmed != name || names[name+".git"] {
			return false
		}
		ids[repo.RepositoryID] = true
		names[name] = true
	}
	return true
}
func githubProvider(provider string) bool {
	return provider == "github-app" || provider == "github-publication-app"
}

// Publication mapping must name exactly the already approved source
// intersection, using an independent App and installation.
func pairedPublication(source, write artifact.GitHubBinding) bool {
	return source.Valid() && write.Valid() &&
		source.AppID != write.AppID && source.InstallationID != write.InstallationID &&
		source.UserID == write.UserID && source.OwnerID == write.OwnerID &&
		source.RepositoryID == write.RepositoryID && source.Owner == write.Owner &&
		source.Repository == write.Repository && source.Branch == write.Branch
}

func (b *Broker) connectionTimeout(a approved, otherwise time.Duration) time.Duration {
	if githubProvider(a.binding.Provider) {
		// The public HTTP write deadline is 30 seconds; leave time for
		// vault CAS, cleanup and the response rather than silently finishing
		// a long connection attempt after the browser timed out.
		return 22 * time.Second
	}
	return otherwise
}
func mapGitHubError(e error) error {
	if e == nil {
		return nil
	}
	switch {
	case errors.Is(e, ErrDenied), errors.Is(e, ErrConflict):
		return e
	case errors.Is(e, artifact.ErrRepositoryAccess), errors.Is(e, artifact.ErrBase):
		return ErrDenied
	case errors.Is(e, artifact.ErrLimit), errors.Is(e, artifact.ErrUnsafe), errors.Is(e, artifact.ErrSecret):
		return ErrInvalid
	default:
		return ErrUnavailable
	}
}

// The GitHub adapter proves all configured repository intersections during
// connection enrollment/test. A task independently proves its exact current
// branch and pin again. No user-supplied identity assertions or Git remote.
func (b *Broker) verifyConnectionIdentity(ctx context.Context, a approved, secret string, guard func(context.Context) error) error {
	if !githubProvider(a.binding.Provider) {
		return verifyIdentity(ctx, b.http, a, secret)
	}
	if b.github == nil || !artifact.ValidGitHubUserToken(secret) || !validGitHubMappings(a.identity.Subject, a.githubRepositories) {
		return ErrIdentity
	}
	for _, repo := range a.githubRepositories {
		var e error
		if a.binding.Provider == "github-publication-app" {
			e = b.github.VerifyPublicationRepository(ctx, repo, secret, guard)
		} else {
			e = b.github.VerifyRepository(ctx, repo, secret, guard)
		}
		if e != nil {
			if errors.Is(e, artifact.ErrRepositoryAccess) {
				return ErrIdentity
			}
			return mapGitHubError(e)
		}
	}
	return nil
}

// GitHubCredentials bridges the approved connection broker and the trusted
// artifact service. No generic issue/operation grant can read this provider.
// No HTTP handler accepts its reference, and no agent receives its token.
type GitHubCredentials struct{ b *Broker }

func (b *Broker) GitHubCredentials() *GitHubCredentials { return &GitHubCredentials{b: b} }

var _ artifact.RepositoryCredentials = (*GitHubCredentials)(nil)

type githubSelection struct {
	binding    artifact.GitHubBinding
	credential artifact.RepositoryCredentialRef
	name       string
}

func githubRef(c model.Connection, g model.VaultGeneration, a approved) artifact.RepositoryCredentialRef {
	return artifact.RepositoryCredentialRef{ConnectionID: c.ID, GenerationID: g.ID, Revision: c.Revision, PolicyDigest: a.digest}
}
func (b *Broker) githubSelect(tx *gorm.DB, scope model.Scope, match func(artifact.GitHubBinding) bool) (githubSelection, error) {
	var empty githubSelection
	if scope.Local() || !scope.Valid() || scope.CheckMembership(tx, false) != nil {
		return empty, ErrDenied
	}
	var chosen *githubSelection
	for _, policy := range b.policy.Bindings {
		if policy.Provider != "github-app" {
			continue
		}
		a, e := b.policy.approval(scope, policy.Name)
		if errors.Is(e, ErrDenied) {
			continue
		}
		if e != nil {
			return empty, e
		}
		for _, repo := range a.githubRepositories {
			if !match(repo) {
				continue
			}
			// A repo must have exactly one approved route, not a fallback from a
			// disconnected or stale connection to some other account or installation.
			if chosen != nil {
				return empty, ErrDenied
			}
			c, g, current, e := b.loadActive(tx, scope, policy.Name)
			if e != nil {
				return empty, e
			}
			if current.binding.Provider != "github-app" || current.digest != a.digest {
				return empty, ErrDenied
			}
			selected := githubSelection{binding: repo, credential: githubRef(c, g, current), name: policy.Name}
			chosen = &selected
		}
	}
	if chosen == nil {
		return empty, ErrDenied
	}
	return *chosen, nil
}
func (g *GitHubCredentials) Current(_ context.Context, tx *gorm.DB, scope model.Scope, binding artifact.GitHubBinding) (artifact.RepositoryCredentialRef, error) {
	if g == nil || g.b == nil || tx == nil || !binding.Valid() {
		return artifact.RepositoryCredentialRef{}, ErrDenied
	}
	selected, e := g.b.githubSelect(tx, scope, func(repo artifact.GitHubBinding) bool { return repo == binding })
	if e != nil {
		return artifact.RepositoryCredentialRef{}, e
	}
	return selected.credential, nil
}
func (g *GitHubCredentials) checkRef(ctx context.Context, scope model.Scope, ref artifact.RepositoryCredentialRef) error {
	if g == nil || g.b == nil || scope.Local() || !scope.Valid() || ref.ConnectionID == uuid.Nil || ref.GenerationID == uuid.Nil || ref.Revision < 1 || ref.PolicyDigest == "" {
		return ErrDenied
	}
	return g.b.tx(ctx, scope, func(tx *gorm.DB) error {
		var c model.Connection
		if e := tx.Take(&c, "id = ? AND owner_id = ? AND team_id = ?", ref.ConnectionID, scope.Owner, scope.Team).Error; e != nil {
			return ErrDenied
		}
		current, generation, a, e := g.b.loadActive(tx, scope, c.Name)
		if e != nil {
			return e
		}
		if a.binding.Provider != "github-app" || githubRef(current, generation, a) != ref {
			return ErrDenied
		}
		return nil
	})
}

// Read checks the exact active generation on both sides of vault access.
// The caller must additionally prove its specific repo and live task
// before and after each provider operation. No old token is retained.
func (g *GitHubCredentials) Read(ctx context.Context, scope model.Scope, ref artifact.RepositoryCredentialRef) (string, error) {
	if e := g.checkRef(ctx, scope, ref); e != nil {
		return "", e
	}
	token, e := g.b.vault.Read(ctx, ref.GenerationID)
	if e != nil {
		return "", ErrUnavailable
	}
	if !artifact.ValidGitHubUserToken(token) {
		return "", ErrIdentity
	}
	if e = g.checkRef(ctx, scope, ref); e != nil {
		return "", e
	}
	return token, nil
}
