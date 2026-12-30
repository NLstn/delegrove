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

func TestPublicationProcessorClaimsIssuesAndPublishesExactSyntheticDraft(t *testing.T) {
	p := makePublicationFixture(t)
	if p.f.db.Dialector.Name() != "postgres" {
		t.Skip("requires disposable PostgreSQL live login")
	}
	if e := model.MigrateManaged(p.f.db); e != nil {
		t.Fatal(e)
	}
	owner, _ := newPublicationBrowserLogin(t, p)
	req := uuid.New()
	intent, e := p.store.Approve(owner, p.f.alice, p.review.ExecutionID, req, p.review.Digest())
	if e != nil {
		t.Fatal(e)
	}
	ctx := t.Context()
	result, e := p.f.store.Get(ctx, p.f.alice, p.review.ExecutionID)
	if e != nil {
		t.Fatal(e)
	}
	base := Snapshot{files: map[string]file{}}
	for _, entry := range p.f.repo.entries {
		if entry.Type == "blob" {
			base.files[entry.Path] = file{entry.Mode, append([]byte(nil), p.f.repo.blobs[entry.SHA]...)}
		}
	}
	objects, e := preparePublicationPlan(ctx, p.review, result, base, p.f.store.config.Limits, nil)
	if e != nil {
		t.Fatal(e)
	}
	b := intent.Write
	slug := "fixture-publisher"
	botID := b.UserID + 500
	token := publicationInstallation{token: syntheticInstallationToken, binding: b, actor: publicationAppIdentity{b.AppID, botID, slug}, until: time.UnixMilli(intent.ExpiresMillis)}
	// Independent fixture's expected Git plan is computed from its original
	// immutable repository bytes and returned patch before any claim exists.
	plan, e := buildPublicationExecutionPlan(claimedPublicationPlan{intent: intent, objects: objects, operation: model.PublicationOperation{ExecutionID: intent.Review.ExecutionID, RequestID: intent.RequestID, IntentDigest: intent.Digest()}}, token)
	if e != nil {
		t.Fatal(e)
	}
	f := &publicationWriteFixture{plan: plan, installation: token, stored: map[int]bool{}, posts: map[int]int{}, lost: map[publicationStepKind]bool{}, dropBefore: map[publicationStepKind]bool{}}
	f.lose(pubPull)
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	var mints, unexpected atomic.Int64
	verifyJWT := func(jwt string) bool {
		parts := strings.Split(jwt, ".")
		if len(parts) != 3 {
			return false
		}
		body, e := base64.RawURLEncoding.DecodeString(parts[1])
		if e != nil {
			return false
		}
		var c struct {
			Iss      string
			Iat, Exp int64
		}
		if json.Unmarshal(body, &c) != nil || c.Iss != strconv.FormatInt(b.AppID, 10) || c.Exp <= time.Now().Unix() || c.Iat > time.Now().Unix() {
			return false
		}
		sig, e := base64.RawURLEncoding.DecodeString(parts[2])
		if e != nil {
			return false
		}
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		return rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig) == nil
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, b.repositoryPath()) {
			f.serve(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		send := func(status int, value any) { w.WriteHeader(status); _ = json.NewEncoder(w).Encode(value) }
		bad := func() { unexpected.Add(1); w.WriteHeader(400) }
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		appPath := strings.HasPrefix(r.URL.Path, "/app")
		if r.Header.Get("X-GitHub-Api-Version") != githubAPIVersion || (appPath && !verifyJWT(bearer)) || (!appPath && bearer != syntheticInstallationToken) {
			bad()
			return
		}
		perms := map[string]string{"metadata": "read", "contents": "write", "pull_requests": "write"}
		repos := []any{f.repo()}
		switch r.URL.Path {
		case "/app":
			if r.Method != "GET" {
				bad()
				return
			}
			send(200, map[string]any{"id": b.AppID, "slug": slug})
		case "/app/installations/" + strconv.FormatInt(b.InstallationID, 10):
			if r.Method != "GET" {
				bad()
				return
			}
			send(200, map[string]any{"id": b.InstallationID, "app_id": b.AppID, "target_id": b.OwnerID, "account": map[string]any{"id": b.OwnerID}, "suspended_at": nil, "permissions": perms})
		case "/app/installations/" + strconv.FormatInt(b.InstallationID, 10) + "/access_tokens":
			var request installationAccessRequest
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&request) != nil || len(request.RepositoryIDs) != 1 || request.RepositoryIDs[0] != b.RepositoryID || len(request.Permissions) != 3 || !installationPermissions(request.Permissions, true) {
				bad()
				return
			}
			mints.Add(1)
			send(201, map[string]any{"token": syntheticInstallationToken, "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339), "permissions": perms, "repository_selection": "selected", "repositories": repos})
		case "/installation/repositories":
			if r.Method != "GET" {
				bad()
				return
			}
			send(200, map[string]any{"total_count": 1, "repositories": repos})
		case "/users/" + slug + "[bot]":
			if r.Method != "GET" {
				bad()
				return
			}
			send(200, map[string]any{"id": botID, "login": slug + "[bot]", "type": "Bot"})
		default:
			bad()
		}
	}))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	provider := newPublicationGitHub(srv.URL, roots)
	defer provider.Close()
	if _, e = newPublicationProcessor(p.store, provider, map[int64]*rsa.PrivateKey{b.AppID: key}); e == nil {
		t.Fatal("unmanaged store accepted")
	}
	p.store.role = model.PublicationPublisher
	if _, e = newPublicationProcessor(p.store, provider, map[int64]*rsa.PrivateKey{b.AppID: key, b.AppID + 1: key}); e == nil {
		t.Fatal("same key accepted for distinct Apps")
	}
	processor, e := newPublicationProcessor(p.store, provider, map[int64]*rsa.PrivateKey{b.AppID: key})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = processor.process(ctx, p.f.bob, p.review.ExecutionID, req); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("foreign process allowed", e)
	}
	if _, e = processor.process(ctx, p.f.alice, p.review.ExecutionID, uuid.New()); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("unapproved request processed", e)
	}
	if mints.Load() != 0 {
		t.Fatal("denied process minted token")
	}
	// A second worker may observe a pending approval but must not execute it
	// while an exact execution advisory lock is held.
	sqlDB, e := p.f.db.DB()
	if e != nil {
		t.Fatal(e)
	}
	release, locked, e := publicationWorkerLock(ctx, sqlDB, p.review.ExecutionID)
	if e != nil || !locked {
		t.Fatal("could not acquire fixture lock", e)
	}
	worker, e := NewPublicationWorker(processor)
	if e != nil {
		t.Fatal(e)
	}
	if attempted, e := worker.RunOne(ctx); e != nil || attempted || mints.Load() != 0 {
		release()
		t.Fatal("competing worker ignored held lock", e)
	}
	release()
	worker, e = NewPublicationWorker(processor)
	if e != nil {
		t.Fatal(e)
	}
	// Simulate actual worker disappearance immediately after the provider
	// accepted a branch write, before the independent positive receipt.
	firstCtx, cancel := context.WithCancel(ctx)
	f.mu.Lock()
	f.hook = func(step publicationStep) {
		if step.Descriptor.Kind == pubBranch {
			cancel()
		}
	}
	f.mu.Unlock()
	attempted, e := worker.RunOne(firstCtx)
	cancel()
	if !attempted || e == nil {
		t.Fatal("interrupted worker reported complete", e)
	}
	firstPosts, bad := f.counts()
	if bad != 0 || firstPosts[len(plan.steps)-1] != 1 || firstPosts[len(plan.steps)] != 0 {
		t.Fatal("interrupted worker did not leave exact partial result", firstPosts)
	}
	// A fresh worker reconciles the already accepted branch via GET and
	// publishes the remaining draft; the old POST is never repeated.
	worker, e = NewPublicationWorker(processor)
	if e != nil {
		t.Fatal(e)
	}
	if attempted, e = worker.RunOne(ctx); e != nil || !attempted {
		t.Fatal("replacement worker could not reconcile claim", e)
	}
	status, e := p.store.Status(ctx, p.f.alice, p.review.ExecutionID)
	if e != nil || status.State != "draft_created" || status.PullNumber != 42 || status.CommitSHA != plan.commit.SHA || mints.Load() != 2 || unexpected.Load() != 0 {
		t.Fatal("processor did not create exact synthetic draft", status, e)
	}
	posts, bad := f.counts()
	if bad != 0 || len(posts) != len(plan.steps) {
		t.Fatal("wrong write manifest", posts, bad)
	}
	for _, n := range posts {
		if n != 1 {
			t.Fatal("replayed provider mutation", posts)
		}
	}
	again, e := processor.process(ctx, p.f.alice, p.review.ExecutionID, req)
	if e != nil || again.PullURL != status.PullURL || mints.Load() != 2 {
		t.Fatal("completed processor re-minted or changed status", e)
	}
	worker, e = NewPublicationWorker(processor)
	if e != nil {
		t.Fatal(e)
	}
	if attempted, e := worker.RunOne(ctx); e != nil || attempted || mints.Load() != 2 {
		t.Fatal("worker retried final receipt", e)
	}
}
