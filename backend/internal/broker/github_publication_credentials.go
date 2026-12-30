package broker

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// GitHubPublicationCredentials is deliberately separate from source and
// execution credentials. Only the trusted publication service may use it.
type GitHubPublicationCredentials struct{ b *Broker }

func (b *Broker) GitHubPublicationCredentials() *GitHubPublicationCredentials {
	return &GitHubPublicationCredentials{b: b}
}

var _ artifact.PublicationCredentials = (*GitHubPublicationCredentials)(nil)

func (g *GitHubPublicationCredentials) Current(_ context.Context, tx *gorm.DB, scope model.Scope, source artifact.GitHubBinding) (artifact.GitHubBinding, artifact.RepositoryCredentialRef, error) {
	var empty artifact.GitHubBinding
	var noRef artifact.RepositoryCredentialRef
	if g == nil || g.b == nil || tx == nil || !source.Valid() || scope.Local() || !scope.Valid() {
		return empty, noRef, ErrDenied
	}
	read, e := g.b.githubSelect(tx, scope, func(repo artifact.GitHubBinding) bool { return repo == source })
	if e != nil {
		return empty, noRef, e
	}
	var chosen *githubSelection
	for _, policy := range g.b.policy.Bindings {
		if policy.Provider != "github-publication-app" {
			continue
		}
		a, e := g.b.policy.approval(scope, policy.Name)
		if errors.Is(e, ErrDenied) {
			continue
		}
		if e != nil {
			return empty, noRef, e
		}
		for _, repo := range a.githubRepositories {
			if !pairedPublication(source, repo) {
				continue
			}
			if chosen != nil {
				return empty, noRef, ErrDenied
			}
			c, gen, current, e := g.b.loadActive(tx, scope, policy.Name)
			if e != nil {
				return empty, noRef, e
			}
			ref := githubRef(c, gen, current)
			if c.VerifiedAt == nil || gen.PurgedAt != nil || gen.RetiredAt != nil || current.binding.Provider != "github-publication-app" || current.digest != a.digest || c.ID == read.credential.ConnectionID || gen.ID == read.credential.GenerationID {
				return empty, noRef, ErrDenied
			}
			selected := githubSelection{binding: repo, credential: ref, name: policy.Name}
			chosen = &selected
		}
	}
	if chosen == nil {
		return empty, noRef, ErrDenied
	}
	return chosen.binding, chosen.credential, nil
}

func (g *GitHubPublicationCredentials) checkRef(ctx context.Context, scope model.Scope, write artifact.GitHubBinding, ref artifact.RepositoryCredentialRef) error {
	if g == nil || g.b == nil || scope.Local() || !scope.Valid() || !write.Valid() || ref.ConnectionID == uuid.Nil || ref.GenerationID == uuid.Nil || ref.Revision < 1 || ref.PolicyDigest == "" {
		return ErrDenied
	}
	return g.b.tx(ctx, scope, func(tx *gorm.DB) error {
		// Find the exact source mapping from trusted policy, never a request.
		var source *artifact.GitHubBinding
		for _, policy := range g.b.policy.Bindings {
			if policy.Provider != "github-app" {
				continue
			}
			a, e := g.b.policy.approval(scope, policy.Name)
			if errors.Is(e, ErrDenied) {
				continue
			}
			if e != nil {
				return e
			}
			for _, repo := range a.githubRepositories {
				if !pairedPublication(repo, write) {
					continue
				}
				if source != nil {
					return ErrDenied
				}
				copy := repo
				source = &copy
			}
		}
		if source == nil {
			return ErrDenied
		}
		current, currentRef, e := g.Current(ctx, tx, scope, *source)
		if e != nil {
			return e
		}
		if current != write || currentRef != ref {
			return ErrDenied
		}
		return nil
	})
}

// Read can retrieve only the active independently approved write generation.
// The publication store additionally checks the immutable artifact and
// fresh repo entitlement around every provider call.
func (g *GitHubPublicationCredentials) Read(ctx context.Context, scope model.Scope, write artifact.GitHubBinding, ref artifact.RepositoryCredentialRef) (string, error) {
	if e := g.checkRef(ctx, scope, write, ref); e != nil {
		return "", e
	}
	token, e := g.b.vault.Read(ctx, ref.GenerationID)
	if e != nil {
		return "", ErrUnavailable
	}
	if !artifact.ValidGitHubUserToken(token) {
		return "", ErrIdentity
	}
	if e = g.checkRef(ctx, scope, write, ref); e != nil {
		return "", e
	}
	return token, nil
}
