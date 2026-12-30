// Package broker manages write-only personal connections and trusted,
// execution-fenced operations. It never gives reusable secrets to callers.
package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
)

var (
	ErrDenied      = errors.New("connection access denied")
	ErrInvalid     = errors.New("invalid connection request")
	ErrConflict    = errors.New("connection changed; refresh and try again")
	ErrUnavailable = errors.New("connection service unavailable")
	ErrIdentity    = errors.New("credential identity or audience could not be verified")
)

var namePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var pathPattern = regexp.MustCompile(`^(/[A-Za-z0-9_-]+)+$`)

// An operator-controlled mapping, never a browser request. Identity is
// authenticated by a fixed upstream HTTPS endpoint. The adapter contract is
// a verified subject, team, and audience; provider-specific adapters (e.g.
// LiteLLM) may be added without trusting user-supplied identity assertions.
type Mapping struct {
	OwnerID            uuid.UUID                `json:"ownerId"`
	TeamID             uuid.UUID                `json:"teamId"`
	Subject            string                   `json:"subject"`
	Team               string                   `json:"upstreamTeam,omitempty"`
	JiraProjects       map[string]string        `json:"jiraProjects,omitempty"`
	GitHubRepositories []artifact.GitHubBinding `json:"githubRepositories,omitempty"`
}
type Binding struct {
	Provider        string            `json:"provider,omitempty"`
	JiraContextPath string            `json:"jiraContextPath,omitempty"`
	ModelAliases    map[string]string `json:"modelAliases,omitempty"`
	MCPBinding      string            `json:"mcpBinding,omitempty"`
	Name            string            `json:"name"`
	Label           string            `json:"label"`
	// Audience is the exact origin to which this bearer may be sent.
	Audience     string            `json:"audience"`
	IdentityPath string            `json:"identityPath,omitempty"`
	Operations   map[string]string `json:"operations,omitempty"`
	Mappings     []Mapping         `json:"mappings"`
}
type Policy struct {
	Bindings []Binding `json:"bindings"`
}
type Identity struct {
	Subject  string `json:"subject"`
	Team     string `json:"team"`
	Audience string `json:"audience"`
}
type approved struct {
	binding            Binding
	identity           Identity
	digest             string
	jiraProjects       map[string]string
	githubRepositories []artifact.GitHubBinding
}

func validText(s string, max int) bool {
	if len(s) == 0 || len(s) > max || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}
func validSecret(s string) bool {
	if len(s) == 0 || len(s) > 4096 {
		return false
	}
	for _, r := range s {
		if r < 33 || r > 126 {
			return false
		}
	}
	return true
}
func origin(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Opaque == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Path == "" && u.RawPath == "" && u.String() == s
}

// ValidatePolicy checks the exact broker configuration contract without
// accessing a connection or provider. It does not attest live credentials.
func ValidatePolicy(p Policy) error { return p.validate() }

func (p Policy) validate() error {
	if len(p.Bindings) > 64 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	type repoScope struct {
		scope    model.Scope
		provider string
	}
	githubScopes := map[repoScope]map[string]artifact.GitHubBinding{}
	githubIDs := map[repoScope]map[int64]bool{}
	sourceApps, publicationApps := map[int64]bool{}, map[int64]bool{}
	sourceInstallations, publicationInstallations := map[int64]bool{}, map[int64]bool{}
	for _, b := range p.Bindings {
		if !namePattern.MatchString(b.Name) || seen[b.Name] || !validText(b.Label, 100) || !origin(b.Audience) || len(b.Mappings) > 500 {
			return ErrInvalid
		}
		seen[b.Name] = true
		switch b.Provider {
		case "":
			if b.JiraContextPath != "" {
				return ErrInvalid
			}
			if !namePattern.MatchString(b.MCPBinding) || !pathPattern.MatchString(b.IdentityPath) || len(b.Operations) == 0 || len(b.Operations) > 32 || len(b.ModelAliases) != 0 {
				return ErrInvalid
			}
			for op, path := range b.Operations {
				if !namePattern.MatchString(op) || !pathPattern.MatchString(path) || path == b.IdentityPath {
					return ErrInvalid
				}
			}
		case "litellm":
			if b.JiraContextPath != "" {
				return ErrInvalid
			}
			// Fixed adapter routes, not operator- or user-supplied arbitrary
			// operation paths. Each local alias is mapped to an exact model ID.
			if b.MCPBinding != "" || b.IdentityPath != "" || len(b.Operations) != 0 || len(b.ModelAliases) == 0 || len(b.ModelAliases) > 128 {
				return ErrInvalid
			}
			for alias, target := range b.ModelAliases {
				if !namePattern.MatchString(alias) || !validText(target, 200) {
					return ErrInvalid
				}
			}
		case "jira-dc":
			// Native Data Center PAT adapter. Only the fixed read-only tool,
			// explicitly approved project mapping and optional context prefix.
			if !namePattern.MatchString(b.MCPBinding) || b.IdentityPath != "" || len(b.Operations) != 0 || len(b.ModelAliases) != 0 || (b.JiraContextPath != "" && !pathPattern.MatchString(b.JiraContextPath)) || len(b.JiraContextPath) > 100 {
				return ErrInvalid
			}
		case "github-app", "github-publication-app":
			// Distinct source and publication connections, fixed official API.
			// Never advertise this as an arbitrary MCP operation.
			if b.Audience != "https://api.github.com" || b.MCPBinding != "" || b.IdentityPath != "" || len(b.Operations) != 0 || len(b.Mappings) == 0 || len(b.ModelAliases) != 0 || b.JiraContextPath != "" {
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
		scopes := map[model.Scope]bool{}
		for _, m := range b.Mappings {
			scope := model.Scope{Owner: m.OwnerID, Team: m.TeamID}
			if scope.Local() || !scope.Valid() || scopes[scope] || !validText(m.Subject, 256) {
				return ErrInvalid
			}
			if b.Provider == "jira-dc" {
				// Jira Data Center identifies a user key, not an upstream team.
				// The Delegrove scope has an explicit per-user/team project list.
				if m.Team != "" || !validJiraProjects(m.JiraProjects) || len(m.GitHubRepositories) != 0 {
					return ErrInvalid
				}
			} else if githubProvider(b.Provider) {
				if m.Team != "" || len(m.JiraProjects) != 0 || !validGitHubMappings(m.Subject, m.GitHubRepositories) {
					return ErrInvalid
				}
				key := repoScope{scope, b.Provider}
				repos := githubScopes[key]
				ids := githubIDs[key]
				if repos == nil {
					repos = map[string]artifact.GitHubBinding{}
					ids = map[int64]bool{}
					githubScopes[key], githubIDs[key] = repos, ids
				}
				for _, repo := range m.GitHubRepositories {
					name := strings.TrimSuffix(strings.ToLower(repo.Owner+"/"+repo.Repository), ".git")
					if _, exists := repos[name]; exists || ids[repo.RepositoryID] {
						return ErrInvalid
					}
					repos[name], ids[repo.RepositoryID] = repo, true
					if b.Provider == "github-app" {
						sourceApps[repo.AppID], sourceInstallations[repo.InstallationID] = true, true
					} else {
						publicationApps[repo.AppID], publicationInstallations[repo.InstallationID] = true, true
					}
				}
			} else if !validText(m.Team, 256) || len(m.GitHubRepositories) != 0 || len(m.JiraProjects) != 0 {
				return ErrInvalid
			}
			scopes[scope] = true
		}
	}
	for id := range publicationApps {
		if sourceApps[id] {
			return ErrInvalid
		}
	}
	for id := range publicationInstallations {
		if sourceInstallations[id] {
			return ErrInvalid
		}
	}
	for key, repos := range githubScopes {
		if key.provider != "github-publication-app" {
			continue
		}
		for name, write := range repos {
			source := githubScopes[repoScope{key.scope, "github-app"}][name]
			if !pairedPublication(source, write) {
				return ErrInvalid
			}
		}
	}
	return nil
}
func (p Policy) approval(scope model.Scope, name string) (approved, error) {
	for _, b := range p.Bindings {
		if b.Name != name {
			continue
		}
		for _, m := range b.Mappings {
			if m.OwnerID != scope.Owner || m.TeamID != scope.Team {
				continue
			}
			identity := Identity{Subject: m.Subject, Team: m.Team, Audience: b.Audience}
			// Changes to the caller's mapping, audience or allowed operation paths
			// invalidate both existing connection and short-lived grant.
			copy := b
			copy.Mappings = []Mapping{m}
			raw, e := json.Marshal(copy)
			if e != nil {
				return approved{}, ErrUnavailable
			}
			sum := sha256.Sum256(raw)
			return approved{binding: b, identity: identity, digest: hex.EncodeToString(sum[:]), jiraProjects: m.JiraProjects, githubRepositories: m.GitHubRepositories}, nil
		}
	}
	return approved{}, ErrDenied
}

// Direct outbound connections only; no environment proxy, redirects or
// caller-supplied URL, header, method, query string or arbitrary body.
func trustedTransport(roots *x509.CertPool) http.RoundTripper {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return t
}
func client(transport http.RoundTripper) *http.Client {
	if transport == nil {
		transport = trustedTransport(nil)
	}
	return &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func upstream(ctx context.Context, h *http.Client, a approved, path, secret string) (*http.Response, error) {
	if !validSecret(secret) {
		return nil, ErrUnavailable
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, a.binding.Audience+path, nil)
	if e != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	res, e := h.Do(req)
	if e != nil {
		return nil, ErrUnavailable
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, ErrIdentity
	}
	return res, nil
}
func verifyIdentity(ctx context.Context, h *http.Client, a approved, secret string) error {
	if a.binding.Provider == "litellm" {
		return verifyLiteLLMConnection(ctx, h, a, secret)
	}
	if a.binding.Provider == "jira-dc" {
		return verifyJiraDCIdentity(ctx, h, a, secret)
	}
	res, e := upstream(ctx, h, a, a.binding.IdentityPath, secret)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, 4097))
	if e != nil || len(b) > 4096 {
		return ErrIdentity
	}
	// The strict parser rejects duplicate and case-variant keys and
	// unknown fields. Never expose upstream response or parse errors.
	id, e := env.DecodeStrict[Identity](bytes.NewReader(b))
	if e != nil || id != a.identity {
		return ErrIdentity
	}
	return nil
}
func runApproved(ctx context.Context, h *http.Client, a approved, operation, secret string) error {
	path, ok := a.binding.Operations[operation]
	if !ok {
		return ErrDenied
	}
	res, e := upstream(ctx, h, a, path, secret)
	if e != nil {
		return ErrUnavailable
	}
	// Do not forward upstream bodies or headers. Each future provider adapter
	// must define a bounded typed response contract. This read-only probe
	// returns success only, not a generic arbitrary proxy.
	res.Body.Close()
	return nil
}
func (p Policy) String() string {
	return fmt.Sprintf("connection policy (%d bindings)", len(p.Bindings))
}
