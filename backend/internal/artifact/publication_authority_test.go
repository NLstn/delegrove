package artifact

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

const syntheticWriteUserToken = "ghu_synthetic_publication_owner_test"

type publicationCredentialFixture struct {
	scope           model.Scope
	source, binding GitHubBinding
	ref             RepositoryCredentialRef
	reads           atomic.Int64
}

func (f *publicationCredentialFixture) Current(_ context.Context, _ *gorm.DB, scope model.Scope, source GitHubBinding) (GitHubBinding, RepositoryCredentialRef, error) {
	if scope != f.scope || source != f.source {
		return GitHubBinding{}, RepositoryCredentialRef{}, ErrRepositoryAccess
	}
	return f.binding, f.ref, nil
}
func (f *publicationCredentialFixture) Read(_ context.Context, scope model.Scope, b GitHubBinding, ref RepositoryCredentialRef) (string, error) {
	if scope != f.scope || b != f.binding || ref != f.ref {
		return "", ErrRepositoryAccess
	}
	f.reads.Add(1)
	return syntheticWriteUserToken, nil
}

type publicationProviderFixture struct {
	f                         *resultFixture
	creds                     *publicationCredentialFixture
	store                     *PublicationStore
	review                    PublicationReview
	requests, writes, foreign atomic.Int64
	mode                      atomic.Value
	hook                      atomic.Pointer[func(*http.Request)]
}

func makePublicationFixture(t *testing.T) *publicationProviderFixture {
	t.Helper()
	f := makeResultFixture(t)
	// The exact source and publication App independently see the same pinned
	// target tip. Neither fixture reaches a real repository or token.
	f.gateway.r.head = f.repo.commit
	f.save(t, f.alice, f.aliceExec)
	review, e := f.store.ReviewPublication(t.Context(), f.alice, f.aliceExec)
	if e != nil {
		t.Fatal(e)
	}
	write := review.Source
	write.AppID += 100
	write.InstallationID += 100
	ref := RepositoryCredentialRef{ConnectionID: uuid.New(), GenerationID: uuid.New(), Revision: 1, PolicyDigest: strings.Repeat("d", 64)}
	now := time.Now().UTC()
	createFixtureRow(t, f.db, &model.Connection{ID: ref.ConnectionID, OwnerID: f.alice.Owner, TeamID: f.alice.Team, Name: "github-publication", Revision: 1, PolicyDigest: ref.PolicyDigest, GenerationID: &ref.GenerationID, VerifiedAt: &now})
	createFixtureRow(t, f.db, &model.VaultGeneration{ID: ref.GenerationID, OwnerID: f.alice.Owner, TeamID: f.alice.Team, ConnectionName: "github-publication", State: "active", StoreBinding: "fixture", PendingUntil: now.Add(time.Hour), CreatedAt: now})
	creds := &publicationCredentialFixture{scope: f.alice, source: review.Source, binding: write, ref: ref}
	p := &publicationProviderFixture{f: f, creds: creds, review: review}
	p.mode.Store("")
	server := httptest.NewTLSServer(http.HandlerFunc(p.serve))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	m := NewGitHubFixtureMaterializer(server.URL, roots)
	t.Cleanup(m.Close)
	p.store, e = newPublicationStore(f.store, m, creds)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func (p *publicationProviderFixture) serve(w http.ResponseWriter, r *http.Request) {
	p.requests.Add(1)
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet {
		p.writes.Add(1)
		w.WriteHeader(405)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+syntheticWriteUserToken {
		p.foreign.Add(1)
		w.WriteHeader(401)
		return
	}
	if hook := p.hook.Load(); hook != nil {
		(*hook)(r)
	}
	b := p.creds.binding
	mode := p.mode.Load().(string)
	send := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	repo := map[string]any{"id": b.RepositoryID, "full_name": b.Owner + "/" + b.Repository, "owner": map[string]any{"id": b.OwnerID}, "permissions": map[string]bool{"pull": true, "push": mode != "no-push"}, "disabled": false}
	switch r.URL.Path {
	case "/user":
		send(map[string]any{"id": b.UserID})
	case "/user/installations":
		installs := []any{map[string]any{"id": b.InstallationID, "app_id": b.AppID, "target_id": b.OwnerID, "account": map[string]any{"id": b.OwnerID}, "suspended_at": nil, "permissions": map[string]string{"metadata": "read", "contents": "write", "pull_requests": "write"}}}
		if mode == "revoked" {
			installs = []any{}
		}
		send(map[string]any{"total_count": len(installs), "installations": installs})
	case "/user/installations/" + strconv.FormatInt(b.InstallationID, 10) + "/repositories":
		send(map[string]any{"total_count": 1, "repositories": []any{repo}})
	case b.repositoryPath():
		send(repo)
	case b.repositoryPath() + "/git/ref/heads/" + b.Branch:
		head := p.review.BaseCommit
		if mode == "moved" {
			head = p.f.repo.head
		}
		send(map[string]any{"ref": "refs/heads/" + b.Branch, "object": map[string]any{"type": "commit", "sha": head}})
	case b.repositoryPath() + "/git/commits/" + p.review.BaseCommit:
		send(map[string]any{"sha": p.review.BaseCommit, "tree": map[string]any{"sha": p.review.BaseTree}})
	default:
		p.foreign.Add(1)
		w.WriteHeader(404)
	}
}
func TestPublicationQualificationRequiresCurrentSeparateAuthorities(t *testing.T) {
	p := makePublicationFixture(t)
	ctx := t.Context()
	f := p.f
	qualify := func() (publicationQualification, error) {
		return p.store.qualify(ctx, f.alice, f.aliceExec, p.review.Digest())
	}
	q, e := qualify()
	if e != nil || q.review != p.review || q.write != p.creds.binding || q.writeRef != p.creds.ref || q.readRef != f.resolver.entries[f.alice].ref {
		t.Fatal("valid qualification failed", e)
	}
	before := p.requests.Load()
	reads := f.gateway.requests.Load()
	if _, e = p.store.qualify(ctx, f.alice, f.aliceExec, strings.Repeat("f", 64)); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("wrong digest qualified", e)
	}
	for _, scope := range []model.Scope{f.bob, f.otherTeam, {}} {
		if _, e = p.store.qualify(ctx, scope, f.aliceExec, p.review.Digest()); !errors.Is(e, ErrArtifactDenied) {
			t.Fatal("foreign qualification", e)
		}
	}
	if before != p.requests.Load() || reads != f.gateway.requests.Load() {
		t.Fatal("wrong digest or scope contacted provider")
	}
	f.upstreamRevoked.Store(true)
	if _, e = qualify(); !errors.Is(e, ErrArtifactDenied) || p.requests.Load() != before {
		t.Fatal("revoked source reached write provider", e)
	}
	f.upstreamRevoked.Store(false)
	for _, mode := range []string{"revoked", "no-push", "moved"} {
		p.mode.Store(mode)
		if _, e = qualify(); !errors.Is(e, ErrArtifactDenied) {
			t.Fatal("invalid write entitlement qualified", mode, e)
		}
	}
	p.mode.Store("")
	// A fake resolver cannot claim the read credential as a separate App.
	original := p.creds.ref
	p.creds.ref = q.readRef
	before = p.requests.Load()
	if _, e = qualify(); !errors.Is(e, ErrArtifactDenied) || p.requests.Load() != before {
		t.Fatal("read ref reused", e)
	}
	p.creds.ref = original
	f.mutatePolicy(t, func(tx *gorm.DB) error {
		return tx.Model(&model.VaultGeneration{}).Where("id=?", original.GenerationID).Update("state", "retired").Error
	})
	if _, e = qualify(); !errors.Is(e, ErrArtifactDenied) || p.requests.Load() != before {
		t.Fatal("retired write generation qualified", e)
	}
	f.mutatePolicy(t, func(tx *gorm.DB) error {
		return tx.Model(&model.VaultGeneration{}).Where("id=?", original.GenerationID).Update("state", "active").Error
	})
	// Change the exact local write reference while a provider request is in
	// flight. The post-request guard must stop further requests.
	hook := func(r *http.Request) {
		if r.URL.Path == "/user" {
			p.hook.Store(nil)
			f.mutatePolicy(t, func(tx *gorm.DB) error {
				return tx.Model(&model.Connection{}).Where("id=?", original.ConnectionID).Update("revision", gorm.Expr("revision+1")).Error
			})
		}
	}
	p.hook.Store(&hook)
	before = p.requests.Load()
	if _, e = qualify(); !errors.Is(e, ErrArtifactDenied) || p.requests.Load() != before+1 {
		t.Fatal("local revocation during request was ignored", e)
	}
	if e = p.store.recheck(ctx, q); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("old qualification survived local grant change", e)
	}
	if p.writes.Load() != 0 || p.foreign.Load() != 0 || f.gateway.writes.Load() != 0 {
		t.Fatal("unexpected provider write or foreign request")
	}
}
