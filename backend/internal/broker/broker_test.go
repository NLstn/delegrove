package broker

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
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
	"github.com/nlstn/delegrove/backend/internal/api"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const aliceKey = "SYNTHETIC_ALICE_CANARY_NOT_A_REAL_SECRET"
const rotatedKey = "SYNTHETIC_ALICE_ROTATED_CANARY"
const bobKey = "SYNTHETIC_BOB_CANARY_NOT_A_REAL_SECRET"

type fixtureVault struct {
	mu         sync.Mutex
	values     map[uuid.UUID]string
	down       bool
	reads      int
	beforeRead func()
}

func (v *fixtureVault) Binding() string { return "disposable-fixture-vault" }
func (v *fixtureVault) Put(_ context.Context, id uuid.UUID, key string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.down || v.values[id] != "" {
		return ErrUnavailable
	}
	v.values[id] = key
	return nil
}
func (v *fixtureVault) Read(_ context.Context, id uuid.UUID) (string, error) {
	v.mu.Lock()
	v.reads++
	hook := v.beforeRead
	v.beforeRead = nil
	value := v.values[id]
	down := v.down
	v.mu.Unlock()
	if hook != nil {
		hook()
	}
	if down || value == "" {
		return "", ErrUnavailable
	}
	return value, nil
}
func (v *fixtureVault) Delete(_ context.Context, id uuid.UUID) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.down {
		return ErrUnavailable
	}
	delete(v.values, id)
	return nil
}
func (v *fixtureVault) outage(down bool) { v.mu.Lock(); defer v.mu.Unlock(); v.down = down }
func (v *fixtureVault) count() int       { v.mu.Lock(); defer v.mu.Unlock(); return len(v.values) }
func (v *fixtureVault) readCount() int   { v.mu.Lock(); defer v.mu.Unlock(); return v.reads }
func (v *fixtureVault) onRead(fn func()) { v.mu.Lock(); defer v.mu.Unlock(); v.beforeRead = fn }

func brokerDB(t *testing.T) *gorm.DB {
	db, _ := brokerDBWithOwner(t, false)
	return db
}

// Installed chart qualification has an independently provisioned schema
// owner. Ordinary broker fixtures retain the original simple schema setup.
func brokerDBWithOwner(t *testing.T, independentOwner bool) (*gorm.DB, string) {
	t.Helper()
	cfg := &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}
	dsn := os.Getenv("DELEGROVE_TEST_POSTGRES")
	var db *gorm.DB
	var e error
	var migrationDSN string
	if dsn == "" {
		if independentOwner {
			t.Fatal("installed migration owner requires disposable PostgreSQL")
		}
		db, e = gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "broker.db")), cfg)
	} else {
		admin, err := gorm.Open(postgres.Open(dsn), cfg)
		if err != nil {
			t.Fatal(err)
		}
		pool, _ := admin.DB()
		t.Cleanup(func() { pool.Close() })
		schema := "broker_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		u, err := url.Parse(dsn)
		combinedMust(t, err)
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		ownerClause := ""
		if independentOwner {
			// Only exact generated fixture role/schema identifiers and random
			// disposable password, never a real migration/admin credential.
			role := "workspace_migration_" + strings.ReplaceAll(uuid.NewString(), "-", "")
			pw := strings.ReplaceAll(uuid.NewString(), "-", "")
			combinedMust(t, admin.Exec("CREATE ROLE "+role+" LOGIN PASSWORD '"+pw+"'").Error)
			t.Cleanup(func() {
				if e := admin.Exec("DROP OWNED BY " + role).Error; e != nil {
					t.Error("could not drop migration fixture grants")
				}
				if e := admin.Exec("DROP ROLE " + role).Error; e != nil {
					t.Error("could not drop migration fixture role")
				}
			})
			ownerClause = " AUTHORIZATION " + role
			ownerURL := *u
			ownerURL.User = url.UserPassword(role, pw)
			migrationDSN = ownerURL.String()
		}
		if err = admin.Exec("CREATE SCHEMA " + schema + ownerClause).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := admin.Exec("DROP SCHEMA " + schema + " CASCADE").Error; err != nil {
				t.Error(err)
			}
		})
		if independentOwner {
			owner, err := gorm.Open(postgres.Open(migrationDSN), cfg)
			if err != nil {
				t.Fatal("synthetic migration owner could not connect")
			}
			ownerPool, err := owner.DB()
			combinedMust(t, err)
			err = model.MigrateManaged(owner)
			_ = ownerPool.Close()
			combinedMust(t, err)
		}
		db, e = gorm.Open(postgres.Open(u.String()), cfg)
	}
	if e != nil {
		t.Fatal(e)
	}
	pool, _ := db.DB()
	t.Cleanup(func() { pool.Close() })
	// SQLite serializes writers in this fixture; PostgreSQL exercises actual
	// independent connection concurrency and row locks.
	if dsn == "" {
		pool.SetMaxOpenConns(1)
	} else {
		pool.SetMaxOpenConns(12)
	}
	if independentOwner {
		combinedMust(t, model.RequireManagedSchema(db))
	} else if e = model.Migrate(db); e != nil {
		t.Fatal(e)
	}
	return db, migrationDSN
}

type brokerFixture struct {
	db         *gorm.DB
	v          *fixtureVault
	store      Store
	b          *Broker
	alice, bob model.Scope
	profile    model.Profile
	h          http.Handler
	bind       string
	operations atomic.Int64
}

func makeBrokerFixture(t *testing.T) *brokerFixture { return makeBrokerFixtureWithStore(t, nil) }

func (f *brokerFixture) secretStore() Store {
	if f.store != nil {
		return f.store
	}
	return f.v
}

func makeBrokerFixtureWithStore(t *testing.T, store Store) *brokerFixture {
	t.Helper()
	return makeBrokerFixtureWithDB(t, store, brokerDB(t), "https://identity.example.test")
}

func makeBrokerFixtureWithDB(t *testing.T, store Store, db *gorm.DB, issuer string) *brokerFixture {
	t.Helper()
	f := &brokerFixture{db: db, v: &fixtureVault{values: map[uuid.UUID]string{}}, store: store, bind: "sha256:" + strings.Repeat("a", 64)}
	team := model.Team{ID: uuid.New(), Slug: "fixture", Name: "Fixture"}
	other := model.Team{ID: uuid.New(), Slug: "other", Name: "Other"}
	alice := model.User{ID: uuid.New(), Issuer: issuer, Subject: "alice", Email: "alice@example.test"}
	bob := model.User{ID: uuid.New(), Issuer: alice.Issuer, Subject: "bob", Email: "bob@example.test"}
	f.alice = model.Scope{Owner: alice.ID, Team: team.ID}
	f.bob = model.Scope{Owner: bob.ID, Team: other.ID}
	f.profile = model.Profile{ID: uuid.New(), Name: "Approved", Model: "small", Version: 1, SharedDefault: true}
	for _, row := range []any{&alice, &bob, &team, &other, &model.AccessPolicy{ID: 1}, &model.Membership{UserID: alice.ID, TeamID: team.ID, ManualRole: model.TeamMember}, &model.Membership{UserID: bob.ID, TeamID: other.ID, ManualRole: model.TeamMember}, &f.profile} {
		if e := f.db.Create(row).Error; e != nil {
			t.Fatal(e)
		}
	}
	small := "small"
	asset := env.AssetRef{Kind: env.MCP, Name: "test-jira", Digest: "sha256:" + strings.Repeat("b", 64)}
	p := env.PlatformPolicy{ID: "platform", Version: 1, Image: "registry.example.test/runner@sha256:" + strings.Repeat("c", 64), CLI: env.OpenCodeVersion, AllowedModels: []string{small}, Assets: []env.Approval{{Ref: asset, Binding: "jira-broker", CredentialName: "jira-personal"}}, Defaults: env.Preferences{Model: &small, MCP: []env.AssetRef{asset}}}
	if e := model.InstallEnvironmentBundle(f.db, model.EnvironmentBundle{Platform: &p, Teams: []model.TeamEnvironment{{TeamID: team.ID, Version: 1}, {TeamID: other.ID, Version: 1}}}); e != nil {
		t.Fatal(e)
	}
	var upstream *httptest.Server
	upstream = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RawQuery != "" {
			w.WriteHeader(400)
			return
		}
		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		id := Identity{Audience: upstream.URL}
		switch key {
		case aliceKey, rotatedKey:
			id.Subject = "alice-upstream"
			id.Team = "alpha"
		case bobKey:
			id.Subject = "bob-upstream"
			id.Team = "beta"
		default:
			w.WriteHeader(401)
			_, _ = w.Write([]byte(key))
			return
		}
		switch r.URL.Path {
		case "/identity":
			_ = json.NewEncoder(w).Encode(id)
		case "/read-check":
			f.operations.Add(1)
			_, _ = w.Write([]byte(key))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(upstream.Close)
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	policy := Policy{Bindings: []Binding{{Name: "jira-personal", MCPBinding: "jira-broker", Label: "Jira test", Audience: upstream.URL, IdentityPath: "/identity", Operations: map[string]string{"read-check": "/read-check"}, Mappings: []Mapping{{OwnerID: alice.ID, TeamID: team.ID, Subject: "alice-upstream", Team: "alpha"}, {OwnerID: bob.ID, TeamID: other.ID, Subject: "bob-upstream", Team: "beta"}}}}}
	var e error
	f.b, e = NewWithRoots(f.db, f.secretStore(), policy, roots)
	if e != nil {
		t.Fatal(e)
	}
	f.h, e = api.NewSharedWithAdapter(f.db, model.KubernetesProbeAdapter, f.bind)
	if e != nil {
		t.Fatal(e)
	}
	return f
}
func (f *brokerFixture) request(t *testing.T, scope model.Scope, method, path, body string, status int) []byte {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = r.WithContext(model.WithScope(r.Context(), scope))
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s => %d (want %d): %s", method, path, w.Code, status, w.Body.String())
	}
	for _, secret := range []string{aliceKey, bobKey, rotatedKey} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("canary leaked in OData")
		}
	}
	return w.Body.Bytes()
}
func (f *brokerFixture) execution(t *testing.T, scope model.Scope) ExecutionRef {
	t.Helper()
	return f.executionAdapter(t, scope, model.KubernetesProbeAdapter)
}

func (f *brokerFixture) executionAdapter(t *testing.T, scope model.Scope, adapter string) ExecutionRef {
	t.Helper()
	h, err := api.NewSharedWithAdapter(f.db, adapter, f.bind)
	if err != nil {
		t.Fatal(err)
	}
	previous := f.h
	f.h = h
	defer func() { f.h = previous }()
	b, _ := json.Marshal(map[string]string{"Title": "Synthetic", "Prompt": "Synthetic task", "Repository": "https://github.com/NLstn/delegrove", "RepositoryCommit": strings.Repeat("d", 40), "TeamID": scope.Team.String(), "ProfileID": f.profile.ID.String()})
	var s model.Session
	if e := json.Unmarshal(f.request(t, scope, "POST", "/odata/Sessions", string(b), 201), &s); e != nil || s.EnvironmentDigest == "" {
		t.Fatal("missing snapshot", e)
	}
	var exec model.Execution
	if e := f.db.Take(&exec, "session_id = ?", s.ID).Error; e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	ref := ExecutionRef{ExecutionID: exec.ID, SessionID: s.ID, HolderID: uuid.New(), Fence: 1, PodUID: uuid.NewString(), Binding: f.bind}
	for _, op := range []func() error{
		func() error { return f.db.Model(&s).Update("status", model.Running).Error },
		func() error {
			return f.db.Model(&exec).Updates(map[string]any{"status": model.Running, "started_at": now}).Error
		},
		func() error {
			return f.db.Create(&model.WorkerLease{ExecutionID: exec.ID, SessionID: s.ID, HolderID: ref.HolderID, Fence: ref.Fence, OwnerID: &scope.Owner, TeamID: &scope.Team, Adapter: adapter, Binding: f.bind, Phase: "executing", ExpiresAt: now.Add(2 * time.Minute), Deadline: now.Add(3 * time.Minute)}).Error
		},
		func() error {
			return f.db.Create(&model.ExternalWorkload{ExecutionID: exec.ID, SessionID: s.ID, Binding: f.bind, LaunchFence: ref.Fence, Namespace: "synthetic", NamespaceUID: uuid.NewString(), Name: "fixture-" + uuid.NewString(), PodUID: ref.PodUID, PlanDigest: "synthetic", PlannedAt: now, BoundAt: &now, ActivatedAt: &now}).Error
		},
	} {
		if e := op(); e != nil {
			t.Fatal(e)
		}
	}
	return ref
}
func mustPut(t *testing.T, b *Broker, scope model.Scope, rev int64, key string) ConnectionView {
	t.Helper()
	v, e := b.Put(t.Context(), scope, "jira-personal", rev, key)
	if e != nil || v.Revision != rev+1 || v.State != "connected" {
		t.Fatalf("connection failed: %v %#v", e, v)
	}
	return v
}
func mustMint(t *testing.T, b *Broker, ref ExecutionRef) string {
	t.Helper()
	token, e := b.Mint(t.Context(), ref, "jira-personal", "read-check")
	if e != nil || token == "" {
		t.Fatal("grant refused", e)
	}
	return token
}
func TestBrokerConnectionLifecycle(t *testing.T) {
	f := makeBrokerFixture(t)
	if _, e := f.b.Put(t.Context(), f.alice, "jira-personal", 0, bobKey); !errors.Is(e, ErrIdentity) {
		t.Fatal("foreign upstream identity accepted", e)
	}
	if f.v.count() != 0 {
		t.Fatal("wrong identity stored")
	}
	a := mustPut(t, f.b, f.alice, 0, aliceKey)
	mustPut(t, f.b, f.bob, 0, bobKey)
	if a.CleanupPending || f.v.count() != 2 {
		t.Fatal("incorrect vault generation state")
	}
	if _, e := f.b.Put(t.Context(), f.alice, "jira-personal", 0, rotatedKey); !errors.Is(e, ErrConflict) {
		t.Fatal("lost update accepted", e)
	}
	if _, e := f.b.Test(t.Context(), model.Scope{Owner: f.alice.Owner, Team: f.bob.Team}, "jira-personal", 1); !errors.Is(e, ErrDenied) {
		t.Fatal("foreign team accepted", e)
	}
	if v, e := f.b.Test(t.Context(), f.alice, "jira-personal", 1); e != nil || v.VerifiedAt == nil {
		t.Fatal("identity test failed", e)
	}
	mustPut(t, f.b, f.alice, 1, rotatedKey)
	if f.v.count() != 2 {
		t.Fatal("old generation was retained")
	}
	f.v.outage(true)
	if _, e := f.b.Test(t.Context(), f.alice, "jira-personal", 2); !errors.Is(e, ErrUnavailable) {
		t.Fatal("vault failure not fail-closed", e)
	}
	v, e := f.b.Disconnect(t.Context(), f.alice, "jira-personal", 2)
	if e != nil || v.State != "disconnected" || !v.CleanupPending || v.Revision != 3 {
		t.Fatal("disconnect depended on vault", e, v)
	}
	if f.v.count() != 2 {
		t.Fatal("unexpected vault modification")
	}
	f.v.outage(false)
	if e = f.b.Sweep(t.Context()); e != nil || f.v.count() != 1 {
		t.Fatal("cleanup failed", e)
	}
	v, e = f.b.view(t.Context(), f.alice, "jira-personal")
	if e != nil || v.CleanupPending || v.State != "disconnected" {
		t.Fatal("cleanup status wrong", e, v)
	}
	mustPut(t, f.b, f.alice, 3, aliceKey)
	// Synthetic abandoned write during crash must not become active; sweep
	// retains the intent and deletes the abandoned generation.
	old := model.VaultGeneration{ID: uuid.New(), OwnerID: f.alice.Owner, TeamID: f.alice.Team, ConnectionName: "jira-personal", StoreBinding: f.v.Binding(), State: pending, PendingUntil: time.Now().UTC().Add(-time.Minute)}
	if e = f.db.Create(&old).Error; e != nil {
		t.Fatal(e)
	}
	if e = f.v.Put(t.Context(), old.ID, rotatedKey); e != nil {
		t.Fatal(e)
	}
	if e = f.b.Sweep(t.Context()); e != nil || f.v.count() != 2 {
		t.Fatal("abandoned write retained", e)
	}
	if e = f.db.Take(&old, "id = ?", old.ID).Error; e != nil || old.State != retired || old.PurgedAt == nil {
		t.Fatal("missing durable cleanup", e)
	}
}
func TestBrokerExecutionGrants(t *testing.T) {
	f := makeBrokerFixture(t)
	mustPut(t, f.b, f.alice, 0, aliceKey)
	mustPut(t, f.b, f.bob, 0, bobKey)
	ref := f.execution(t, f.alice)
	second := f.execution(t, f.alice)
	other := f.execution(t, f.bob)
	if _, e := f.b.Mint(t.Context(), ref, "jira-personal", "write"); !errors.Is(e, ErrDenied) {
		t.Fatal("unapproved operation minted", e)
	}
	wrong := ref
	wrong.PodUID = uuid.NewString()
	if _, e := f.b.Mint(t.Context(), wrong, "jira-personal", "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("foreign Pod granted", e)
	}
	expired := mustMint(t, f.b, ref)
	digest, _ := grantDigest(expired)
	if e := f.db.Model(&model.ConnectionGrant{}).Where("digest = ?", digest).Update("expires_at", time.Now().UTC().Add(-time.Second)).Error; e != nil {
		t.Fatal(e)
	}
	if e := f.b.Use(t.Context(), ref, expired, "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("expired grant accepted", e)
	}
	token := mustMint(t, f.b, ref)
	before := f.v.readCount()
	for _, r := range []ExecutionRef{wrong, second, other} {
		if e := f.b.Use(t.Context(), r, token, "read-check"); !errors.Is(e, ErrDenied) {
			t.Fatal("cross-attempt replay accepted", e)
		}
	}
	if e := f.b.Use(t.Context(), ref, token, "write"); !errors.Is(e, ErrDenied) {
		t.Fatal("operation replay accepted", e)
	}
	if f.v.readCount() != before {
		t.Fatal("denied grant read vault")
	}
	if e := f.b.Use(t.Context(), ref, token, "read-check"); e != nil {
		t.Fatal(e)
	}
	if f.operations.Load() != 1 {
		t.Fatal("approved operation not called exactly once")
	}
	if e := f.b.Use(t.Context(), ref, token, "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("replay accepted", e)
	}
	concurrent := mustMint(t, f.b, ref)
	var wg sync.WaitGroup
	var successes atomic.Int64
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f.b.Use(t.Context(), ref, concurrent, "read-check") == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 || f.operations.Load() != 2 {
		t.Fatal("concurrent grant replay")
	}
	outage := mustMint(t, f.b, ref)
	f.v.outage(true)
	if e := f.b.Use(t.Context(), ref, outage, "read-check"); !errors.Is(e, ErrUnavailable) {
		t.Fatal("vault outage accepted", e)
	}
	f.v.outage(false)
	if e := f.b.Use(t.Context(), ref, outage, "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("outage grant reusable", e)
	}
	rotation := mustMint(t, f.b, ref)
	mustPut(t, f.b, f.alice, 1, rotatedKey)
	if e := f.b.Use(t.Context(), ref, rotation, "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("rotation retained old grant", e)
	}
	// Revocation between vault read and upstream dispatch must stop traffic.
	token = mustMint(t, f.b, ref)
	f.v.onRead(func() {
		if e := model.AdvanceGlobalAccessEpoch(f.db); e != nil {
			t.Error(e)
		}
	})
	if e := f.b.Use(t.Context(), ref, token, "read-check"); !errors.Is(e, ErrDenied) || f.operations.Load() != 2 {
		t.Fatal("live revocation did not stop operation", e)
	}
	token = mustMint(t, f.b, ref)
	f.request(t, f.alice, "POST", "/odata/Sessions("+ref.SessionID.String()+")/Delegrove.Cancel", `{}`, 204)
	if e := f.b.Use(t.Context(), ref, token, "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("cancelled grant accepted", e)
	}
	token = mustMint(t, f.b, second)
	if e := f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", second.ExecutionID).Update("fence", 2).Error; e != nil {
		t.Fatal(e)
	}
	if e := f.b.Use(t.Context(), second, token, "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("stale worker grant accepted", e)
	}
	token = mustMint(t, f.b, other)
	if e := f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", other.ExecutionID).Update("expires_at", time.Now().Add(-time.Second)).Error; e != nil {
		t.Fatal(e)
	}
	if e := f.b.Use(t.Context(), other, token, "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("worker loss retained grant", e)
	}
	third := f.execution(t, f.bob)
	token = mustMint(t, f.b, third)
	if e := f.db.Model(&model.User{}).Where("id = ?", f.bob.Owner).Update("suspended", true).Error; e != nil {
		t.Fatal(e)
	}
	if e := f.b.Use(t.Context(), third, token, "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("suspended account granted access", e)
	}
	if f.operations.Load() != 2 {
		t.Fatal("revoked operation reached upstream")
	}
	// Raw secret and grant canaries must not be in persistent DB rows or
	// session/environment/OData projections. The fake vault is separate.
	// Byte payloads must be inspected directly; JSON marshaling []byte
	// would base64-encode their contents and hide a raw canary.
	var snapshots []model.SessionEnvironment
	if e := f.db.Find(&snapshots).Error; e != nil {
		t.Fatal(e)
	}
	var revisions []model.EnvironmentRevision
	if e := f.db.Find(&revisions).Error; e != nil {
		t.Fatal(e)
	}
	for _, secret := range []string{aliceKey, bobKey, rotatedKey, token, concurrent, outage, rotation} {
		for _, snapshot := range snapshots {
			if strings.Contains(string(snapshot.Payload), secret) {
				t.Fatal("canary in raw environment snapshot")
			}
		}
		for _, revision := range revisions {
			if strings.Contains(string(revision.Payload), secret) {
				t.Fatal("canary in raw environment revision")
			}
		}
	}
	for _, entity := range []any{&[]model.Connection{}, &[]model.VaultGeneration{}, &[]model.ConnectionGrant{}, &[]model.Session{}, &[]model.Execution{}, &[]model.SessionEvent{}, &[]model.SessionEnvironment{}, &[]model.EnvironmentRevision{}, &[]model.Credential{}} {
		if e := f.db.Find(entity).Error; e != nil {
			t.Fatal(e)
		}
		raw, _ := json.Marshal(entity)
		for _, secret := range []string{aliceKey, bobKey, rotatedKey, token, concurrent, outage, rotation} {
			if strings.Contains(string(raw), secret) {
				t.Fatal("canary in database metadata")
			}
		}
	}
	metadata := f.request(t, f.alice, "GET", "/odata/$metadata", "", 200)
	for _, private := range []string{"ConnectionGrant", "VaultGeneration", "SecretRef", "CredentialName"} {
		if strings.Contains(string(metadata), private) {
			t.Fatal("private broker schema exposed through OData")
		}
	}
	for _, path := range []string{"/odata/$metadata", "/odata/Sessions", "/odata/Executions", "/odata/SessionEvents", "/odata/Profiles"} {
		f.request(t, f.alice, "GET", path, "", 200)
	}
	f.request(t, f.alice, "GET", "/odata/Connections", "", 405)
}

func TestBrokerPolicyRevocation(t *testing.T) {
	f := makeBrokerFixture(t)
	mustPut(t, f.b, f.alice, 0, aliceKey)
	ref := f.execution(t, f.alice)
	token := mustMint(t, f.b, ref)
	// A restarted broker with changed operator policy must not reuse a
	// generation approved for a different identity, audience or operation.
	changed := f.b.policy
	changed.Bindings = append([]Binding(nil), changed.Bindings...)
	changed.Bindings[0].Operations = map[string]string{"read-check": "/different-read"}
	b, e := newBroker(f.db, f.v, changed, f.b.http.Transport)
	if e != nil {
		t.Fatal(e)
	}
	if view, e := b.view(t.Context(), f.alice, "jira-personal"); e != nil || view.State != "reconnect_required" {
		t.Fatal("stale policy connection remained active", e)
	}
	if e = b.Use(t.Context(), ref, token, "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("policy change accepted old grant", e)
	}
	// Revoking the MCP asset in the current authoritative environment policy
	// also invalidates the unchanged broker connection's runtime grants.
	var historical model.EnvironmentRevision
	if e = f.db.Take(&historical, "scope = ? AND source_id = ? AND version = ?", "platform", "platform", 1).Error; e != nil {
		t.Fatal(e)
	}
	var platform env.PlatformPolicy
	if e = json.Unmarshal(historical.Payload, &platform); e != nil {
		t.Fatal(e)
	}
	platform.Version = 2
	platform.Assets[0].Revoked = true
	platform.Defaults.MCP = []env.AssetRef{}
	if e = model.InstallEnvironmentBundle(f.db, model.EnvironmentBundle{Platform: &platform}); e != nil {
		t.Fatal(e)
	}
	if e = f.b.Use(t.Context(), ref, token, "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("revoked environment asset still granted", e)
	}
	if _, e = f.b.Mint(t.Context(), ref, "jira-personal", "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("revoked environment asset minted grant", e)
	}
	if f.operations.Load() != 0 {
		t.Fatal("revoked operations reached upstream")
	}
}
