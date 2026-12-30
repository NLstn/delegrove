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
)

func TestSeparatePublicationEntitlementGETOnly(t *testing.T) {
	source := bindingAlice()
	write := source
	write.AppID += 100
	write.InstallationID += 100
	id := uuid.New()
	now := time.Now().UTC()
	review := PublicationReview{Scope: model.Scope{Owner: uuid.New(), Team: uuid.New()}, ExecutionID: id, SessionID: uuid.New(), Source: source, BaseCommit: strings.Repeat("a", 40), BaseTree: strings.Repeat("b", 40), ResultTree: strings.Repeat("c", 40), HeadBranch: "delegrove/" + id.String(), PatchDigest: strings.Repeat("d", 64), ArtifactCreatedMillis: now.Add(-time.Minute).UnixMilli(), ArtifactExpiresMillis: now.Add(time.Hour).UnixMilli()}
	token := "ghu_synthetic_publication_test_only"
	var requests, writes, foreign atomic.Int64
	var mode atomic.Value
	mode.Store("")
	var revoked, commitObserved atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			writes.Add(1)
			w.WriteHeader(405)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			foreign.Add(1)
			w.WriteHeader(401)
			return
		}
		state := mode.Load().(string)
		send := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		repoID := write.RepositoryID
		if state == "wrong-repo" {
			repoID++
		}
		repo := map[string]any{"id": repoID, "full_name": write.Owner + "/" + write.Repository, "owner": map[string]any{"id": write.OwnerID}, "permissions": map[string]bool{"pull": true, "push": state != "no-push" && !(state == "no-push-final" && r.URL.Path == write.repositoryPath())}, "disabled": false}
		switch r.URL.Path {
		case "/user":
			user := write.UserID
			if state == "wrong-user" {
				user++
			}
			send(map[string]any{"id": user})
			if state == "guard-revoked" {
				revoked.Store(true)
			}
		case "/user/installations":
			perms := map[string]string{"metadata": "read", "contents": "write", "pull_requests": "write"}
			if state == "read-only" {
				perms["contents"] = "read"
			}
			if state == "no-pr" {
				delete(perms, "pull_requests")
			}
			if state == "too-broad" {
				perms["workflows"] = "write"
			}
			var suspended any
			if state == "suspended" {
				suspended = "2026-01-01T00:00:00Z"
			}
			app := write.AppID
			if state == "wrong-app" {
				app++
			}
			install := map[string]any{"id": write.InstallationID, "app_id": app, "account": map[string]any{"id": write.OwnerID}, "target_id": write.OwnerID, "suspended_at": suspended, "permissions": perms}
			installs := []any{install}
			if state == "revoked" {
				installs = []any{}
			}
			send(map[string]any{"total_count": len(installs), "installations": installs})
		case "/user/installations/" + strconv.FormatInt(write.InstallationID, 10) + "/repositories":
			send(map[string]any{"total_count": 1, "repositories": []any{repo}})
		case write.repositoryPath():
			send(repo)
		case write.repositoryPath() + "/git/ref/heads/" + write.Branch:
			tip := review.BaseCommit
			if state == "moved-base" || (state == "move-after-commit" && commitObserved.Load()) {
				tip = review.ResultTree
			}
			send(map[string]any{"ref": "refs/heads/" + write.Branch, "object": map[string]any{"type": "commit", "sha": tip}})
		case write.repositoryPath() + "/git/commits/" + review.BaseCommit:
			commitObserved.Store(true)
			tree := review.BaseTree
			if state == "changed-tree" {
				tree = review.ResultTree
			}
			send(map[string]any{"sha": review.BaseCommit, "tree": map[string]any{"sha": tree}})
		default:
			foreign.Add(1)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	m := NewGitHubFixtureMaterializer(server.URL, roots)
	defer m.Close()
	guard := func(context.Context) error {
		if revoked.Load() {
			return ErrRepositoryAccess
		}
		return nil
	}
	if e := m.VerifyPublicationEntitlement(t.Context(), review, write, token, guard); e != nil {
		t.Fatal("valid distinct write entitlement rejected", e)
	}
	// The identical credential cannot be used for source materialization.
	if e := m.VerifyRepository(t.Context(), write, token, guard); !errors.Is(e, ErrRepositoryAccess) {
		t.Fatal("source admitted write-capable App", e)
	}
	before := requests.Load()
	wrong := []GitHubBinding{source, write, write, write, write, write}
	wrong[1].AppID = source.AppID
	wrong[2].InstallationID = source.InstallationID
	wrong[3].RepositoryID++
	wrong[4].UserID++
	wrong[5].Branch = "different"
	for i, b := range wrong {
		if e := m.VerifyPublicationEntitlement(t.Context(), review, b, token, guard); !errors.Is(e, ErrRepositoryAccess) {
			t.Fatalf("invalid mapping %d admitted: %v", i, e)
		}
	}
	if e := m.VerifyPublicationEntitlement(t.Context(), review, write, token, nil); !errors.Is(e, ErrRepositoryAccess) {
		t.Fatal("missing current guard admitted", e)
	}
	if requests.Load() != before {
		t.Fatal("invalid mapping contacted provider")
	}
	for _, state := range []string{"wrong-user", "wrong-app", "wrong-repo", "read-only", "no-pr", "too-broad", "suspended", "revoked", "no-push", "no-push-final", "moved-base", "changed-tree", "move-after-commit", "guard-revoked"} {
		t.Run(state, func(t *testing.T) {
			mode.Store(state)
			commitObserved.Store(false)
			before := requests.Load()
			e := m.VerifyPublicationEntitlement(t.Context(), review, write, token, guard)
			want := ErrRepositoryAccess
			if state == "moved-base" || state == "changed-tree" || state == "move-after-commit" {
				want = ErrBase
			}
			if !errors.Is(e, want) {
				t.Fatalf("wanted %v, got %v", want, e)
			}
			if state == "guard-revoked" && requests.Load() != before+1 {
				t.Fatal("provider queried after local revocation")
			}
		})
	}
	if writes.Load() != 0 || foreign.Load() != 0 {
		t.Fatal("provider write or unbound access")
	}
}
