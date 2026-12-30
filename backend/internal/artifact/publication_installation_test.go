package artifact

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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

const syntheticInstallationToken = "ghs_synthetic_installation_fixture_never_real"

func TestPublicationInstallationIsExactRepoScopedAndGuarded(t *testing.T) {
	p := makePublicationFixture(t)
	ctx := t.Context()
	intent, e := p.store.Approve(ctx, p.f.alice, p.f.aliceExec, uuid.New(), p.review.Digest())
	if e != nil {
		t.Fatal(e)
	}
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := newPublicationAppSigner(intent.Write.AppID, key)
	if e != nil {
		t.Fatal(e)
	}
	b := intent.Write
	slug := "fixture-publisher"
	botID := b.UserID + 500
	var mode atomic.Value
	mode.Store("")
	var revoked atomic.Bool
	var requests, mints, unexpected, tokenReads atomic.Int64
	verifyJWT := func(token string) bool {
		parts := strings.Split(token, ".")
		if len(parts) != 3 {
			return false
		}
		enc := base64.RawURLEncoding
		header, e := enc.DecodeString(parts[0])
		if e != nil || string(header) != `{"alg":"RS256","typ":"JWT"}` {
			return false
		}
		body, e := enc.DecodeString(parts[1])
		if e != nil {
			return false
		}
		var c struct {
			Iat, Exp int64
			Iss      string
		}
		if json.Unmarshal(body, &c) != nil || c.Iss != strconv.FormatInt(b.AppID, 10) || c.Iat > time.Now().Unix() || c.Iat < time.Now().Unix()-60 || c.Exp <= time.Now().Unix() || c.Exp > time.Now().Unix()+301 {
			return false
		}
		sig, e := enc.DecodeString(parts[2])
		if e != nil {
			return false
		}
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		return rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig) == nil
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		state := mode.Load().(string)
		w.Header().Set("Content-Type", "application/json")
		send := func(status int, v any) { w.WriteHeader(status); _ = json.NewEncoder(w).Encode(v) }
		jwtPath := r.URL.Path == "/app" || strings.HasPrefix(r.URL.Path, "/app/installations/")
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || r.Header.Get("X-GitHub-Api-Version") != githubAPIVersion || (jwtPath && !verifyJWT(token)) || (!jwtPath && token != syntheticInstallationToken) {
			unexpected.Add(1)
			w.WriteHeader(401)
			return
		}
		perms := map[string]string{"metadata": "read", "contents": "write", "pull_requests": "write"}
		if state == "broad-permissions" {
			perms["workflows"] = "write"
		}
		repoID := b.RepositoryID
		if state == "wrong-repo" {
			repoID++
		}
		repo := map[string]any{"id": repoID, "full_name": b.Owner + "/" + b.Repository, "owner": map[string]any{"id": b.OwnerID}, "disabled": false}
		repos := []any{repo}
		if state == "broad-repos" {
			repos = append(repos, map[string]any{"id": b.RepositoryID + 22})
		}
		switch r.URL.Path {
		case "/app":
			if r.Method != http.MethodGet {
				unexpected.Add(1)
				w.WriteHeader(405)
				return
			}
			appID := b.AppID
			if state == "wrong-app" {
				appID++
			}
			if state == "revoke-before-mint" {
				revoked.Store(true)
			}
			send(200, map[string]any{"id": appID, "slug": slug})
		case "/app/installations/" + strconv.FormatInt(b.InstallationID, 10):
			if r.Method != http.MethodGet {
				unexpected.Add(1)
				w.WriteHeader(405)
				return
			}
			var suspended any
			if state == "suspended" {
				suspended = "2026-01-01T00:00:00Z"
			}
			owner := b.OwnerID
			if state == "wrong-owner" {
				owner++
			}
			send(200, map[string]any{"id": b.InstallationID, "app_id": b.AppID, "target_id": owner, "account": map[string]any{"id": owner}, "suspended_at": suspended, "permissions": perms})
		case "/app/installations/" + strconv.FormatInt(b.InstallationID, 10) + "/access_tokens":
			if r.Method != http.MethodPost {
				unexpected.Add(1)
				w.WriteHeader(405)
				return
			}
			mints.Add(1)
			var req installationAccessRequest
			if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.RepositoryIDs) != 1 || req.RepositoryIDs[0] != b.RepositoryID || len(req.Permissions) != 3 || !installationPermissions(req.Permissions, true) {
				unexpected.Add(1)
				w.WriteHeader(400)
				return
			}
			if state == "redirect" {
				w.Header().Set("Location", "https://127.0.0.1:1/leak")
				w.WriteHeader(302)
				return
			}
			if state == "lost-mint" {
				panic(http.ErrAbortHandler)
			}
			if state == "revoke-after-mint" {
				revoked.Store(true)
			}
			expiry := time.Now().Add(time.Hour)
			if state == "expired" {
				expiry = time.Now().Add(-time.Minute)
			}
			if state == "too-long" {
				expiry = time.Now().Add(2 * time.Hour)
			}
			selection := "selected"
			if state == "all-repos" {
				selection = "all"
			}
			issuedToken := syntheticInstallationToken
			if state == "wrong-token-type" {
				issuedToken = "ghu_synthetic_wrong_type"
			}
			if state == "broad-mint-permissions" {
				perms["administration"] = "write"
			}
			send(201, map[string]any{"token": issuedToken, "expires_at": expiry.Format(time.RFC3339), "permissions": perms, "repository_selection": selection, "repositories": repos})
		case "/installation/repositories":
			if r.Method != http.MethodGet || r.URL.Query().Get("per_page") != "100" {
				unexpected.Add(1)
				w.WriteHeader(405)
				return
			}
			tokenReads.Add(1)
			total := len(repos)
			if state == "broad-token-list" {
				total = 2
			}
			send(200, map[string]any{"total_count": total, "repositories": repos})
		case "/users/" + slug + "[bot]":
			if r.Method != http.MethodGet {
				unexpected.Add(1)
				w.WriteHeader(405)
				return
			}
			tokenReads.Add(1)
			id := botID
			kind := "Bot"
			if state == "wrong-bot" {
				id = b.UserID
			}
			if state == "human" {
				kind = "User"
			}
			send(200, map[string]any{"id": id, "login": slug + "[bot]", "type": kind})
		default:
			unexpected.Add(1)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	ca := x509.NewCertPool()
	ca.AddCert(server.Certificate())
	provider := newPublicationGitHub(server.URL, ca)
	if provider == nil {
		t.Fatal("fixture TLS client failed")
	}
	defer provider.Close()
	guard := func(context.Context) error {
		if revoked.Load() {
			return ErrArtifactDenied
		}
		return nil
	}
	out, e := provider.issueInstallation(ctx, signer, intent, guard)
	if e != nil || !out.valid(time.Now(), b) || out.actor != (publicationAppIdentity{b.AppID, botID, slug}) || out.until.UnixMilli() != intent.ExpiresMillis || strings.Contains(fmt.Sprintf("%v %#v", out, out), syntheticInstallationToken) {
		t.Fatal("valid exact token rejected or exposed", e)
	}
	if mints.Load() != 1 || tokenReads.Load() != 2 {
		t.Fatal("unexpected positive request count")
	}
	for _, state := range []string{"wrong-app", "wrong-owner", "suspended", "broad-permissions", "revoke-before-mint", "broad-repos", "wrong-repo", "expired", "too-long", "all-repos", "wrong-token-type", "broad-mint-permissions", "broad-token-list", "wrong-bot", "human", "redirect", "lost-mint", "revoke-after-mint"} {
		t.Run(state, func(t *testing.T) {
			mode.Store(state)
			revoked.Store(false)
			beforeMint, beforeReads := mints.Load(), tokenReads.Load()
			token, e := provider.issueInstallation(ctx, signer, intent, guard)
			if e == nil || token.token != "" {
				t.Fatal("invalid token returned")
			}
			if state == "wrong-app" || state == "wrong-owner" || state == "suspended" || state == "broad-permissions" || state == "revoke-before-mint" {
				if mints.Load() != beforeMint {
					t.Fatal("minted despite invalid App or guard")
				}
			} else {
				if mints.Load() != beforeMint+1 {
					t.Fatal("unexpected mint retry")
				}
			}
			if state != "broad-token-list" && state != "wrong-bot" && state != "human" && tokenReads.Load() != beforeReads {
				t.Fatal("invalid token was used")
			}
			if (state == "redirect" || state == "lost-mint") && !errors.Is(e, ErrPublicationUncertain) {
				t.Fatal("ambiguous mint not distinguished", e)
			}
		})
	}
	mode.Store("")
	revoked.Store(false)
	before := mints.Load()
	// The actual stored claim, not a constructed intent, is needed by the
	// trusted store entrypoint. A valid approval alone cannot mint.
	if _, e = p.store.issueClaimedInstallation(ctx, claimedPublicationPlan{intent: intent}, provider, signer); e == nil || mints.Load() != before {
		t.Fatal("unclaimed approval minted", e)
	}
	if _, e = p.store.Claim(ctx, p.f.alice, p.f.aliceExec, intent.RequestID); e != nil {
		t.Fatal(e)
	}
	plan, e := p.store.prepareClaimedPublication(ctx, p.f.alice, p.f.aliceExec, intent.RequestID)
	if e != nil {
		t.Fatal(e)
	}
	actual, e := p.store.issueClaimedInstallation(ctx, plan, provider, signer)
	if e != nil || !actual.valid(time.Now(), b) || mints.Load() != before+1 {
		t.Fatal("qualified claim failed limited mint", e)
	}
	if e = model.AdvanceGlobalAccessEpoch(p.f.db); e != nil {
		t.Fatal(e)
	}
	if _, e = p.store.issueClaimedInstallation(ctx, plan, provider, signer); e == nil || mints.Load() != before+1 {
		t.Fatal("revoked local claim minted again", e)
	}
	if unexpected.Load() != 0 {
		t.Fatal("unexpected provider access", unexpected.Load())
	}
	if newPublicationGitHub("https://example.com", ca) != nil || newPublicationGitHub("http://127.0.0.1:1", ca) != nil {
		t.Fatal("unapproved publication origin")
	}
}
