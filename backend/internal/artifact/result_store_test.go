//go:build linux

package artifact

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func resultTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	cfg := &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}
	dsn := os.Getenv("DELEGROVE_TEST_POSTGRES")
	var db *gorm.DB
	var e error
	if dsn == "" {
		db, e = gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "results.db")), cfg)
	} else {
		admin, err := gorm.Open(postgres.Open(dsn), cfg)
		if err != nil {
			t.Fatal(err)
		}
		pool, _ := admin.DB()
		t.Cleanup(func() { _ = pool.Close() })
		schema := "result_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		if e = admin.Exec("CREATE SCHEMA " + schema).Error; e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() {
			if e := admin.Exec("DROP SCHEMA " + schema + " CASCADE").Error; e != nil {
				t.Error(e)
			}
		})
		u, e := url.Parse(dsn)
		if e != nil {
			t.Fatal(e)
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		db, e = gorm.Open(postgres.Open(u.String()), cfg)
		if e != nil {
			t.Fatal(e)
		}
	}
	if e != nil {
		t.Fatal(e)
	}
	pool, _ := db.DB()
	t.Cleanup(func() { _ = pool.Close() })
	if dsn == "" {
		pool.SetMaxOpenConns(1)
	} else {
		pool.SetMaxOpenConns(8)
	}
	if e = model.Migrate(db); e != nil {
		t.Fatal(e)
	}
	if e = db.Create(&model.AccessPolicy{ID: 1, Revision: 1}).Error; e != nil {
		t.Fatal(e)
	}
	return db
}

type fixtureCredential struct {
	binding GitHubBinding
	token   string
	ref     RepositoryCredentialRef
}
type resultCredentialFixture struct {
	// Fixed immutable operator mapping, secret stored in fixture memory only.
	entries map[model.Scope]fixtureCredential
	reads   atomic.Int64
	onRead  func() error
}

func (f *resultCredentialFixture) Current(_ context.Context, tx *gorm.DB, scope model.Scope, b GitHubBinding) (RepositoryCredentialRef, error) {
	item, ok := f.entries[scope]
	if !ok || item.binding != b {
		return RepositoryCredentialRef{}, ErrRepositoryAccess
	}
	var c model.Connection
	if e := tx.Take(&c, "id = ? AND owner_id = ? AND team_id = ?", item.ref.ConnectionID, scope.Owner, scope.Team).Error; e != nil || c.GenerationID == nil || c.VerifiedAt == nil {
		return RepositoryCredentialRef{}, ErrRepositoryAccess
	}
	return RepositoryCredentialRef{ConnectionID: c.ID, GenerationID: *c.GenerationID, Revision: c.Revision, PolicyDigest: c.PolicyDigest}, nil
}
func (f *resultCredentialFixture) Read(_ context.Context, scope model.Scope, ref RepositoryCredentialRef) (string, error) {
	f.reads.Add(1)
	item, ok := f.entries[scope]
	if !ok || item.ref != ref {
		return "", ErrRepositoryAccess
	}
	if f.onRead != nil {
		if e := f.onRead(); e != nil {
			return "", e
		}
	}
	return item.token, nil
}

type resultFixture struct {
	db                    *gorm.DB
	m                     *GitHubMaterializer
	gateway               *githubFixture
	keys                  ResultKeyring
	resolver              *resultCredentialFixture
	store                 *ResultStore
	repo                  syntheticGitRepository
	alice, bob, otherTeam model.Scope
	aliceExec, bobExec    uuid.UUID
	// Optional synthetic local policy revocation while an upstream request
	// is in flight. Activated only after fixture setup.
	onRequest       atomic.Pointer[func(*http.Request)]
	upstreamRevoked atomic.Bool
}

func createFixtureRow(t *testing.T, db *gorm.DB, row any) {
	t.Helper()
	if e := db.Session(&gorm.Session{SkipHooks: true}).Create(row).Error; e != nil {
		t.Fatalf("seed synthetic row %T: %v", row, e)
	}
}
func addCredential(t *testing.T, f *resultFixture, scope model.Scope, b GitHubBinding, token string) {
	t.Helper()
	now := time.Now().UTC()
	ref := RepositoryCredentialRef{ConnectionID: uuid.New(), GenerationID: uuid.New(), Revision: 1, PolicyDigest: strings.Repeat("c", 64)}
	createFixtureRow(t, f.db, &model.Connection{ID: ref.ConnectionID, OwnerID: scope.Owner, TeamID: scope.Team, Name: "github-source", Revision: ref.Revision, GenerationID: &ref.GenerationID, PolicyDigest: ref.PolicyDigest, VerifiedAt: &now})
	f.resolver.entries[scope] = fixtureCredential{b, token, ref}
}
func makeResultFixture(t *testing.T) *resultFixture {
	t.Helper()
	f := &resultFixture{db: resultTestDB(t), repo: syntheticRepository(t, "", nil)}
	f.gateway = &githubFixture{r: f.repo}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hook := f.onRequest.Load(); hook != nil {
			(*hook)(r)
		}
		if f.upstreamRevoked.Load() && r.URL.Path == "/user/installations" {
			f.gateway.requests.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 0, "installations": []any{}})
			return
		}
		f.gateway.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	f.m = newGitHubMaterializer(srv.URL, roots)
	t.Cleanup(f.m.Close)
	f.alice = model.Scope{Owner: uuid.New(), Team: uuid.New()}
	f.bob = model.Scope{Owner: uuid.New(), Team: f.alice.Team}
	f.otherTeam = model.Scope{Owner: f.alice.Owner, Team: uuid.New()}
	for _, scope := range []model.Scope{f.alice, f.bob} {
		createFixtureRow(t, f.db, &model.User{ID: scope.Owner, Issuer: "https://identity.example.test", Subject: scope.Owner.String(), Email: "fixture@example.test", PlatformAdmin: scope == f.bob})
	}
	for i, team := range []uuid.UUID{f.alice.Team, f.otherTeam.Team} {
		createFixtureRow(t, f.db, &model.Team{ID: team, Slug: []string{"alpha", "beta"}[i], Name: "Fixture"})
	}
	for _, scope := range []model.Scope{f.alice, f.bob, f.otherTeam} {
		role := model.TeamMember
		if scope == f.bob {
			role = model.TeamAdmin
		}
		createFixtureRow(t, f.db, &model.Membership{UserID: scope.Owner, TeamID: scope.Team, ManualRole: role})
	}
	f.resolver = &resultCredentialFixture{entries: map[model.Scope]fixtureCredential{}}
	addCredential(t, f, f.alice, bindingAlice(), aliceGitHubToken)
	addCredential(t, f, f.bob, bindingBob(), bobGitHubToken)
	addCredential(t, f, f.otherTeam, bindingAlice(), aliceGitHubToken)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	f.keys = ResultKeyring{Active: "key-1", Keys: map[string][]byte{"key-1": key}}
	var e error
	f.store, e = NewResultStore(f.db, f.keys, f.m, f.resolver, DefaultResultConfig())
	if e != nil {
		t.Fatal(e)
	}
	f.aliceExec = f.createCompleted(t, f.alice, bindingAlice(), model.Succeeded, 0)
	f.bobExec = f.createCompleted(t, f.bob, bindingBob(), model.Failed, 7)
	return f
}
func (f *resultFixture) createCompleted(t *testing.T, scope model.Scope, b GitHubBinding, status string, exit int32) uuid.UUID {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	started := now.Add(-time.Minute)
	finished := now.Add(-time.Second)
	binding := "sha256:" + strings.Repeat("a", 64)
	profile := model.Profile{ID: uuid.New(), OwnerID: &scope.Owner, Name: "Fixture", Model: "fixture/model", Version: 1}
	createFixtureRow(t, f.db, &profile)
	session := model.Session{ID: uuid.New(), OwnerID: &scope.Owner, TeamID: &scope.Team, ProfileID: profile.ID, Title: "Disposable", Repository: "https://github.com/" + b.Owner + "/" + b.Repository, RepositoryCommit: f.repo.commit, Prompt: "Fixture", Status: status, RunnerMode: "shared", ExecutionBinding: binding, ExecutionAdapter: model.KubernetesProbeAdapter}
	createFixtureRow(t, f.db, &session)
	execution := model.Execution{ID: uuid.New(), OwnerID: &scope.Owner, TeamID: &scope.Team, SessionID: session.ID, Status: status, StartedAt: &started, FinishedAt: &finished}
	createFixtureRow(t, f.db, &execution)
	lease := model.WorkerLease{ExecutionID: execution.ID, SessionID: session.ID, HolderID: uuid.New(), OwnerID: &scope.Owner, TeamID: &scope.Team, Fence: 1, Adapter: session.ExecutionAdapter, Binding: binding, Phase: "terminal", Result: status, WorkStartedAt: &started, ExpiresAt: now, Deadline: now}
	createFixtureRow(t, f.db, &lease)
	phase := "Succeeded"
	if exit != 0 {
		phase = "Failed"
	}
	receipt := model.ExternalWorkload{ExecutionID: execution.ID, SessionID: session.ID, Binding: binding, LaunchFence: 1, Namespace: "synthetic", NamespaceUID: uuid.NewString(), Name: "pod-" + execution.ID.String(), PlanDigest: strings.Repeat("e", 64), RunSeconds: 60, PodUID: uuid.NewString(), PlannedAt: started, BoundAt: &started, ActivatedAt: &started, TerminalObservedAt: &finished, TerminalDigest: strings.Repeat("f", 64), ContainerID: "fixture://" + execution.ID.String(), ContainerStartedAt: &started, ContainerFinishedAt: &finished, ContainerPhase: phase, ContainerExitCode: exit, CleanupConfirmedAt: &now}
	createFixtureRow(t, f.db, &receipt)
	return execution.ID
}
func (f *resultFixture) stage(t *testing.T, scope model.Scope) (*GitHubSource, Snapshot) {
	t.Helper()
	c := f.resolver.entries[scope]
	source, e := f.m.Stage(t.Context(), t.TempDir(), c.binding, f.repo.commit, c.token, DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = source.Close() })
	write(t, source.WorkspacePath(), "alpha/x.txt", []byte("synthetic private result text\n"), 0600)
	write(t, source.WorkspacePath(), "new.txt", []byte("another synthetic change\n"), 0600)
	changed, e := Capture(t.Context(), source.WorkspacePath(), DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	return source, changed
}
func (f *resultFixture) save(t *testing.T, scope model.Scope, id uuid.UUID) ResultReceipt {
	t.Helper()
	source, changed := f.stage(t, scope)
	c := f.resolver.entries[scope]
	log := []byte("tests passed: " + c.token + "; " + base64.StdEncoding.EncodeToString([]byte(c.token)) + "; \x1b[31mcolor\x1b[0m\r\n")
	saved, e := f.store.Save(t.Context(), scope, id, source, changed, log, nil)
	if e != nil {
		t.Fatal("save result:", e)
	}
	return saved
}
func (f *resultFixture) mutatePolicy(t *testing.T, fn func(*gorm.DB) error) {
	t.Helper()
	if e := f.db.Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		return fn(tx)
	}); e != nil {
		t.Fatal(e)
	}
}
func TestEncryptedResultStoreAndScopedHTTP(t *testing.T) {
	f := makeResultFixture(t)
	saved := f.save(t, f.alice, f.aliceExec)
	bob := f.save(t, f.bob, f.bobExec)
	if saved.ExecutionID != f.aliceExec || (saved.ExpiresAt.Sub(saved.CreatedAt) > 7*24*time.Hour || saved.ExpiresAt.Sub(saved.CreatedAt) < 7*24*time.Hour-10*time.Second) || bob.ExecutionID != f.bobExec {
		t.Fatal("invalid receipt")
	}
	var row model.ExecutionArtifact
	if e := f.db.Take(&row, "execution_id = ?", f.aliceExec).Error; e != nil {
		t.Fatal(e)
	}
	for _, forbidden := range []string{"synthetic private result text", aliceGitHubToken, "alice/project", "alpha/x.txt", "tests passed", "another synthetic change"} {
		if bytes.Contains(row.Ciphertext, []byte(forbidden)) {
			t.Fatalf("plaintext in ciphertext")
		}
	}
	// The production auth wrapper supplies this context from a current
	// OIDC cookie and selected team. The fixture emulates only that boundary.
	handler := f.store.Handler()
	req := func(scope model.Scope, path string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r = r.WithContext(model.WithScope(r.Context(), scope))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s returned %d (want %d): %s", path, w.Code, status, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "private, no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("unsafe response headers")
		}
		return w
	}
	path := "/artifacts/" + f.aliceExec.String()
	metadata := req(f.alice, path, 200)
	var out ExecutionResult
	if e := json.Unmarshal(metadata.Body.Bytes(), &out); e != nil {
		t.Fatal(e)
	}
	if out.BaseCommit != f.repo.commit || out.BaseTree != f.repo.tree || len(out.Changes) != 2 || out.ExitCode != 0 || !out.TestOutputRedacted || !strings.Contains(out.TestOutput, "[REDACTED]") || strings.Contains(out.TestOutput, aliceGitHubToken) || strings.Contains(out.TestOutput, "\x1b") || out.Patch != nil {
		t.Fatal("unsafe or inaccurate metadata")
	}
	if bytes.Contains(metadata.Body.Bytes(), []byte("credential")) || bytes.Contains(metadata.Body.Bytes(), []byte("installation")) {
		t.Fatal("upstream private fields leaked")
	}
	// Exercise the exact handler over a real loopback HTTP connection as
	// well as the direct scope checks; this fixture server is never public.
	network := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r.WithContext(model.WithScope(r.Context(), f.alice)))
	}))
	t.Cleanup(network.Close)
	response, e := network.Client().Get(network.URL + path + "/patch")
	if e != nil {
		t.Fatal(e)
	}
	rawPatch, e := io.ReadAll(io.LimitReader(response.Body, DefaultLimits().PatchBytes+1))
	_ = response.Body.Close()
	if e != nil || response.StatusCode != 200 || response.Header.Get("Cache-Control") != "private, no-store" {
		t.Fatal("loopback artifact download failed", e)
	}
	download := req(f.alice, path+"/patch", 200)
	if !bytes.Equal(rawPatch, download.Body.Bytes()) {
		t.Fatal("loopback patch changed bytes")
	}
	if download.Header().Get("Content-Type") != "application/octet-stream" || !strings.HasPrefix(download.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatal("unsafe patch serving")
	}
	patchFile := filepath.Join(t.TempDir(), "received.patch")
	if e := os.WriteFile(patchFile, download.Body.Bytes(), 0600); e != nil {
		t.Fatal(e)
	}
	git(t, f.repo.root, "checkout", "--detach", f.repo.commit)
	git(t, f.repo.root, "apply", "--check", "--index", patchFile)
	git(t, f.repo.root, "apply", "--index", patchFile)
	if got := git(t, f.repo.root, "write-tree"); got != out.ResultTree {
		t.Fatal("downloaded patch did not apply exactly")
	}
	bobMeta := req(f.bob, "/artifacts/"+f.bobExec.String(), 200)
	var bo ExecutionResult
	if e := json.Unmarshal(bobMeta.Body.Bytes(), &bo); e != nil || bo.ExitCode != 7 {
		t.Fatal("actual failure exit code lost", e)
	}
	reads, requests := f.resolver.reads.Load(), f.gateway.requests.Load()
	for _, scope := range []model.Scope{f.bob, f.otherTeam, {}} {
		req(scope, path, 404)
		req(scope, path+"/patch", 404)
	}
	req(f.alice, "/artifacts/"+uuid.NewString(), 404)
	if f.resolver.reads.Load() != reads || f.gateway.requests.Load() != requests {
		t.Fatal("foreign or absent artifact probed upstream")
	}
	if f.gateway.writes.Load() != 0 || f.gateway.foreignRequests.Load() != 0 {
		t.Fatal("upstream write or foreign access")
	}
}

func TestArtifactRetrievalRevocationAndLiveRecheck(t *testing.T) {
	f := makeResultFixture(t)
	f.save(t, f.alice, f.aliceExec)
	// Same account, currently accessible repository; revoke the GitHub App
	// installation upstream, with local team membership unchanged.
	f.upstreamRevoked.Store(true)
	out, e := f.store.Get(t.Context(), f.alice, f.aliceExec)
	if !errors.Is(e, ErrArtifactDenied) || len(out.Patch) != 0 || out.TestOutput != "" {
		t.Fatal("revoked GitHub access still served result", e)
	}
	f.upstreamRevoked.Store(false)
	// Current local credential disconnect, without reading the old secret.
	ref := f.resolver.entries[f.alice].ref
	f.mutatePolicy(t, func(tx *gorm.DB) error {
		return tx.Model(&model.Connection{}).Where("id = ?", ref.ConnectionID).Update("generation_id", nil).Error
	})
	reads := f.resolver.reads.Load()
	if _, e = f.store.Get(t.Context(), f.alice, f.aliceExec); !errors.Is(e, ErrArtifactDenied) || f.resolver.reads.Load() != reads {
		t.Fatal("disconnected credential was read", e)
	}
	f.mutatePolicy(t, func(tx *gorm.DB) error {
		return tx.Model(&model.Connection{}).Where("id = ?", ref.ConnectionID).Update("generation_id", ref.GenerationID).Error
	})
	// A newly approved generation may read an old artifact if it still
	// proves the exact same live user/installation/repository access.
	entry := f.resolver.entries[f.alice]
	entry.ref.GenerationID = uuid.New()
	entry.ref.Revision++
	f.mutatePolicy(t, func(tx *gorm.DB) error {
		return tx.Model(&model.Connection{}).Where("id = ?", ref.ConnectionID).Updates(map[string]any{"generation_id": entry.ref.GenerationID, "revision": entry.ref.Revision}).Error
	})
	f.resolver.entries[f.alice] = entry
	if _, e = f.store.Get(t.Context(), f.alice, f.aliceExec); e != nil {
		t.Fatal("fresh valid credential could not retrieve result", e)
	}
	// Remove membership between the initial provider identity GET and the
	// next network call. The per-request guard must stop further reads.
	hook := func(r *http.Request) {
		if r.URL.Path == "/user" {
			f.onRequest.Store(nil)
			f.mutatePolicy(t, func(tx *gorm.DB) error {
				return tx.Where("user_id = ? AND team_id = ?", f.alice.Owner, f.alice.Team).Delete(&model.Membership{}).Error
			})
		}
	}
	f.onRequest.Store(&hook)
	calls := f.gateway.requests.Load()
	if got, e := f.store.Get(t.Context(), f.alice, f.aliceExec); !errors.Is(e, ErrArtifactDenied) || len(got.Patch) != 0 || f.gateway.requests.Load() != calls+1 {
		t.Fatal("local revocation during upstream call did not stop subsequent reads", e)
	}
	reads = f.resolver.reads.Load()
	if _, e = f.store.Get(t.Context(), f.alice, f.aliceExec); !errors.Is(e, ErrArtifactDenied) || f.resolver.reads.Load() != reads {
		t.Fatal("revoked membership reached vault", e)
	}
	// Bob's unrelated valid current role and credentials stay intact.
	if f.gateway.writes.Load() != 0 {
		t.Fatal("unexpected write")
	}
}

func TestArtifactEncryptionRotationTamperExpiryAndPurge(t *testing.T) {
	f := makeResultFixture(t)
	f.save(t, f.alice, f.aliceExec)
	var original model.ExecutionArtifact
	if e := f.db.Take(&original, "execution_id = ?", f.aliceExec).Error; e != nil {
		t.Fatal(e)
	}
	key2 := make([]byte, 32)
	_, _ = rand.Read(key2)
	rotated, e := NewResultStore(f.db, ResultKeyring{Active: "key-2", Keys: map[string][]byte{"key-1": f.keys.Keys["key-1"], "key-2": key2}}, f.m, f.resolver, DefaultResultConfig())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = rotated.Get(t.Context(), f.alice, f.aliceExec); e != nil {
		t.Fatal("retained key no longer decrypts", e)
	}
	f.store = rotated
	f.save(t, f.bob, f.bobExec)
	var next model.ExecutionArtifact
	if e = f.db.Take(&next, "execution_id = ?", f.bobExec).Error; e != nil || next.KeyID != "key-2" {
		t.Fatal("new result used wrong key", e)
	}
	withoutOld, e := NewResultStore(f.db, ResultKeyring{Active: "key-2", Keys: map[string][]byte{"key-2": key2}}, f.m, f.resolver, DefaultResultConfig())
	if e != nil {
		t.Fatal(e)
	}
	if out, e := withoutOld.Get(t.Context(), f.alice, f.aliceExec); !errors.Is(e, ErrArtifactUnavailable) || len(out.Patch) != 0 {
		t.Fatal("missing old key did not fail closed", e)
	}
	reads := f.resolver.reads.Load()
	for _, fields := range []map[string]any{
		{"ciphertext": next.Ciphertext}, {"expires_millis": original.ExpiresMillis + 1000}, {"session_id": uuid.New()}, {"key_id": "key-2"}, {"ciphertext": append([]byte{0}, original.Ciphertext...)},
	} {
		if e = f.db.Model(&model.ExecutionArtifact{}).Where("execution_id = ?", original.ExecutionID).Updates(fields).Error; e != nil {
			t.Fatal(e)
		}
		if out, e := rotated.Get(t.Context(), f.alice, f.aliceExec); e == nil || len(out.Patch) != 0 || f.resolver.reads.Load() != reads {
			t.Fatal("tampered result reached upstream or caller")
		}
		if e = f.db.Save(&original).Error; e != nil {
			t.Fatal(e)
		}
	}
	payload, e := rotated.cipher.open(original)
	if e != nil {
		t.Fatal(e)
	}
	expired := original
	now := time.Now().UTC()
	expired.CreatedMillis = now.Add(-8 * 24 * time.Hour).UnixMilli()
	expired.ExpiresMillis = now.Add(-time.Second).UnixMilli()
	if e = rotated.cipher.seal(&expired, payload); e != nil {
		t.Fatal(e)
	}
	if e = f.db.Save(&expired).Error; e != nil {
		t.Fatal(e)
	}
	if _, e = rotated.Get(t.Context(), f.alice, f.aliceExec); !errors.Is(e, ErrArtifactDenied) || f.resolver.reads.Load() != reads {
		t.Fatal("expired artifact reachable", e)
	}
	n, e := rotated.PurgeExpired(t.Context())
	if e != nil || n != 1 {
		t.Fatal("expired purge failed", n, e)
	}
	n, e = rotated.PurgeExpired(t.Context())
	if e != nil || n != 0 {
		t.Fatal("purge not idempotent", n, e)
	}
	if _, e = rotated.Get(t.Context(), f.bob, f.bobExec); e != nil {
		t.Fatal("expiry purge removed live result", e)
	}
}

func TestArtifactRequiresTerminalEvidenceAndNoSecretOrDuplicate(t *testing.T) {
	f := makeResultFixture(t)
	source, changed := f.stage(t, f.alice)
	reads := f.resolver.reads.Load()
	// No final cleanup evidence means no artifact creation and no vault read.
	if e := f.db.Model(&model.ExternalWorkload{}).Where("execution_id = ?", f.aliceExec).Update("cleanup_confirmed_at", nil).Error; e != nil {
		t.Fatal(e)
	}
	if _, e := f.store.Save(t.Context(), f.alice, f.aliceExec, source, changed, nil, nil); !errors.Is(e, ErrArtifactDenied) || f.resolver.reads.Load() != reads {
		t.Fatal("unfenced execution allowed result", e)
	}
	now := time.Now().UTC()
	if e := f.db.Model(&model.ExternalWorkload{}).Where("execution_id = ?", f.aliceExec).Update("cleanup_confirmed_at", now).Error; e != nil {
		t.Fatal(e)
	}
	secret := []byte("synthetic-credential-canary-test")
	write(t, source.WorkspacePath(), "secret.txt", []byte(base64.StdEncoding.EncodeToString(secret)), 0600)
	bad, e := Capture(t.Context(), source.WorkspacePath(), DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.Save(t.Context(), f.alice, f.aliceExec, source, bad, nil, [][]byte{secret}); !errors.Is(e, ErrSecret) {
		t.Fatal("encoded known credential export allowed", e)
	}
	if _, e = f.store.Save(t.Context(), f.alice, f.aliceExec, source, changed, make([]byte, maximumTestOutput+1), nil); !errors.Is(e, ErrLimit) {
		t.Fatal("unbounded output allowed", e)
	}
	cfg := DefaultResultConfig()
	cfg.MaxOwnerArtifacts = 1
	f.store, e = NewResultStore(f.db, f.keys, f.m, f.resolver, cfg)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.Save(t.Context(), f.alice, f.aliceExec, source, changed, nil, nil); e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.Save(t.Context(), f.alice, f.aliceExec, source, changed, nil, nil); !errors.Is(e, ErrArtifactConflict) {
		t.Fatal("duplicate overwrote artifact", e)
	}
	second := f.createCompleted(t, f.otherTeam, bindingAlice(), model.Succeeded, 0)
	if _, e = f.store.Save(t.Context(), f.otherTeam, second, source, changed, nil, nil); !errors.Is(e, ErrLimit) {
		t.Fatal("cross-team quota bypass", e)
	}
	var count int64
	if e = f.db.Model(&model.ExecutionArtifact{}).Count(&count).Error; e != nil || count != 1 {
		t.Fatal("unexpected artifact row count", e)
	}
	if f.gateway.writes.Load() != 0 {
		t.Fatal("unexpected upstream writes")
	}
}

func TestConcurrentArtifactSaveAndExpiredExecution(t *testing.T) {
	f := makeResultFixture(t)
	source, changed := f.stage(t, f.alice)
	start := make(chan struct{})
	results := make(chan error, 2)
	var group sync.WaitGroup
	for i := 0; i < 2; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			_, e := f.store.Save(t.Context(), f.alice, f.aliceExec, source, changed, nil, nil)
			results <- e
		}()
	}
	close(start)
	group.Wait()
	close(results)
	success, conflict := 0, 0
	for e := range results {
		if e == nil {
			success++
		} else if errors.Is(e, ErrArtifactConflict) {
			conflict++
		} else {
			t.Fatal("unexpected concurrent save", e)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatal("concurrent saves not fenced", success, conflict)
	}
	// A terminal receipt change is not the same execution evidence.
	if e := f.db.Model(&model.ExternalWorkload{}).Where("execution_id = ?", f.aliceExec).Update("terminal_digest", strings.Repeat("a", 64)).Error; e != nil {
		t.Fatal(e)
	}
	reads := f.resolver.reads.Load()
	if _, e := f.store.Get(t.Context(), f.alice, f.aliceExec); !errors.Is(e, ErrArtifactDenied) || f.resolver.reads.Load() != reads {
		t.Fatal("changed terminal receipt reached vault", e)
	}
	past := time.Now().UTC().Add(-8 * 24 * time.Hour)
	id := f.createCompleted(t, f.alice, bindingAlice(), model.Succeeded, 0)
	if e := f.db.Model(&model.Execution{}).Where("id = ?", id).Updates(map[string]any{"started_at": past.Add(-time.Minute), "finished_at": past}).Error; e != nil {
		t.Fatal(e)
	}
	if _, e := f.store.Save(t.Context(), f.alice, id, source, changed, nil, nil); !errors.Is(e, ErrArtifactDenied) || f.resolver.reads.Load() != reads {
		t.Fatal("expired execution could recreate artifact", e)
	}
}

func TestArtifactGenericDetectionOnlyOnChangedFiles(t *testing.T) {
	base := Snapshot{files: map[string]file{"fixture.txt": {mode: "100644", data: []byte("ghu_synthetic_test_token")}, "task.txt": {mode: "100644", data: []byte("task-12345678901234567890")}}}
	next := Snapshot{files: map[string]file{"fixture.txt": base.files["fixture.txt"], "task.txt": {mode: "100644", data: []byte("task-23456789012345678901")}}}
	patch := Patch{Changes: []Change{{Path: "task.txt", Kind: "modified"}}, Data: []byte("task-23456789012345678901")}
	if e := checkArtifactSecretMaterial(t.Context(), base, next, patch, nil); e != nil {
		t.Fatal("unrelated fixture or task identifier should not block export", e)
	}
	next.files["task.txt"] = file{mode: "100644", data: []byte("github_pat_synthetic_123456")}
	if e := checkArtifactSecretMaterial(t.Context(), base, next, patch, nil); !errors.Is(e, ErrSecret) {
		t.Fatal("changed suspected credential was not denied", e)
	}
}

func TestResultRedactionAndRandomNonce(t *testing.T) {
	a := []byte("abcdefghijk")
	b := []byte("ijklmnopqrst")
	raw := []byte("prefix abcdefghijklmnopqrst suffix token=" + base64.RawURLEncoding.EncodeToString(a) + "\r\n")
	out, redacted, e := redactTestOutput(raw, [][]byte{a, b})
	if e != nil || !redacted || out != "prefix [REDACTED] suffix token=[REDACTED]\n" {
		t.Fatal("overlap/encoded redaction", out, e)
	}
	if out, redacted, e = redactTestOutput([]byte("-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----"), nil); e != nil || !redacted || strings.Contains(out, "fixture") {
		t.Fatal("private key body not withheld")
	}
	f := makeResultFixture(t)
	f.save(t, f.alice, f.aliceExec)
	var row model.ExecutionArtifact
	if e = f.db.Take(&row, "execution_id = ?", f.aliceExec).Error; e != nil {
		t.Fatal(e)
	}
	p, e := f.store.cipher.open(row)
	if e != nil {
		t.Fatal(e)
	}
	copyRow := row
	if e = f.store.cipher.seal(&copyRow, p); e != nil || bytes.Equal(copyRow.Ciphertext, row.Ciphertext) {
		t.Fatal("nonce reuse or deterministic ciphertext", e)
	}
	if _, e = f.store.cipher.open(copyRow); e != nil {
		t.Fatal(e)
	}
}
