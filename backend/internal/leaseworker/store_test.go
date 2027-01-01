package leaseworker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/api"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func pgDB(t *testing.T) (*gorm.DB, string) {
	t.Helper()
	dsn := os.Getenv("DELEGROVE_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("provide a disposable PostgreSQL test database")
	}
	admin, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := admin.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	schema := "test_lease_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if err = admin.Exec("CREATE SCHEMA " + schema).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := admin.Exec("DROP SCHEMA " + schema + " CASCADE").Error; err != nil {
			t.Error(err)
		}
	})
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := parsed.Query()
	q.Set("search_path", schema)
	parsed.RawQuery = q.Encode()
	scoped := parsed.String()
	db, err := gorm.Open(postgres.Open(scoped), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	testPool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	testPool.SetMaxOpenConns(12)
	t.Cleanup(func() { _ = testPool.Close() })
	if err = model.Migrate(db); err != nil {
		t.Fatal(err)
	}
	return db, scoped
}

type fixture struct {
	db      *gorm.DB
	scope   model.Scope
	profile model.Profile
	handler http.Handler
}

func newFixture(t *testing.T, db *gorm.DB) fixture {
	t.Helper()
	user := model.User{ID: model.ID(), Issuer: "https://fixture.example.test", Subject: uuid.NewString(), Email: "fixture@example.test"}
	team := model.Team{ID: model.ID(), Name: "Synthetic", Slug: uuid.NewString()}
	profile := model.Profile{ID: model.ID(), Name: "Demo", Model: "fixture", Version: 1, SharedDefault: true}
	for _, row := range []any{&user, &team, &model.AccessPolicy{ID: 1}, &model.Membership{UserID: user.ID, TeamID: team.ID, ManualRole: model.TeamMember}, &profile} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	h, err := api.NewShared(db)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{db: db, scope: model.Scope{Owner: user.ID, Team: team.ID}, profile: profile, handler: h}
}
func (f fixture) request(t *testing.T, method, path, body string, status int) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r = r.WithContext(model.WithScope(r.Context(), f.scope))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s => %d (want %d): %s", method, path, w.Code, status, w.Body)
	}
	return w
}
func (f fixture) queueProbe(t *testing.T, title string) (model.Session, model.Execution) {
	t.Helper()
	return f.queueBoundProbe(t, title, fixtureBinding)
}
func (f fixture) queueBoundProbe(t *testing.T, title, binding string) (model.Session, model.Execution) {
	t.Helper()
	h, err := api.NewSharedWithAdapter(f.db, model.KubernetesProbeAdapter, binding)
	if err != nil {
		t.Fatal(err)
	}
	f.handler = h
	return f.queue(t, title)
}
func (f fixture) queue(t *testing.T, title string) (model.Session, model.Execution) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"Title": title, "Repository": "https://github.com/NLstn/delegrove", "Prompt": "Synthetic simulation only", "TeamID": f.scope.Team.String(), "ProfileID": f.profile.ID.String()})
	w := f.request(t, "POST", "/odata/Sessions", string(body), 201)
	var session model.Session
	if err := json.Unmarshal(w.Body.Bytes(), &session); err != nil {
		t.Fatal(err)
	}
	var execution model.Execution
	if err := f.db.Take(&execution, "session_id = ?", session.ID).Error; err != nil {
		t.Fatal(err)
	}
	return session, execution
}
func makeStore(t *testing.T, db *gorm.DB, ttl, timeout time.Duration) *Store {
	t.Helper()
	s, err := NewStore(db, uuid.New(), ttl, timeout)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func waitUntil(t *testing.T, timeout time.Duration, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatal("timed out waiting for expected worker state")
}
func assertStatus(t *testing.T, db *gorm.DB, session, execution uuid.UUID, want string) {
	t.Helper()
	var s model.Session
	var e model.Execution
	if err := db.Take(&s, "id = ?", session).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Take(&e, "id = ?", execution).Error; err != nil {
		t.Fatal(err)
	}
	if s.Status != want || e.Status != want || e.FinishedAt == nil {
		t.Fatalf("want terminal %s, got session %s execution %s", want, s.Status, e.Status)
	}
	var lease model.WorkerLease
	if err := db.Take(&lease, "execution_id = ?", execution).Error; err == nil {
		if lease.Phase != Terminal || lease.Result != want {
			t.Fatalf("lease result disagrees with terminal state: %+v", lease)
		}
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatal(err)
	}
	var attempts int64
	if err := db.Model(&model.Execution{}).Where("session_id = ?", session).Count(&attempts).Error; err != nil || attempts != 1 {
		t.Fatalf("duplicate execution: %d %v", attempts, err)
	}
}
func assertTerminalEvents(t *testing.T, db *gorm.DB, id uuid.UUID, count int64) {
	t.Helper()
	var n int64
	err := db.Model(&model.SessionEvent{}).Where("execution_id = ? AND kind = ? AND (message LIKE ? OR message LIKE ? OR message = ?)", id, "status", "Demo execution %", "Abandoned demo execution reconciled %", "Team access removed before execution").Count(&n).Error
	if err != nil || n != count {
		t.Fatalf("terminal events=%d want %d, %v", n, count, err)
	}
}

func TestFencedClaimsAndRecovery(t *testing.T) {
	db, _ := pgDB(t)
	f := newFixture(t, db)
	session, execution := f.queue(t, "fencing")
	a := makeStore(t, db, 3*time.Second, 30*time.Second)
	b := makeStore(t, db, 3*time.Second, 30*time.Second)
	type result struct {
		s   *Store
		c   *Claim
		g   *Guard
		err error
	}
	out := make(chan result, 2)
	var wg sync.WaitGroup
	for _, store := range []*Store{a, b} {
		wg.Add(1)
		go func(s *Store) {
			defer wg.Done()
			c, g, err := s.ClaimNext(context.Background())
			out <- result{s, c, g, err}
		}(store)
	}
	wg.Wait()
	close(out)
	var picked result
	idle := 0
	for r := range out {
		if errors.Is(r.err, ErrIdle) {
			idle++
			continue
		}
		if r.err != nil {
			t.Fatal(r.err)
		}
		if picked.c != nil {
			r.g.Close()
			t.Fatal("duplicate active claim")
		}
		picked = r
	}
	if idle != 1 || picked.c == nil {
		t.Fatal("expected exactly one claim")
	}
	defer picked.g.Close()
	stale := b
	if picked.s == b {
		stale = a
	}
	if _, err := stale.Heartbeat(t.Context(), picked.c); !errors.Is(err, ErrStale) {
		t.Fatalf("wrong holder heartbeat: %v", err)
	}
	wrongFence := *picked.c
	wrongFence.Lease.Fence++
	if _, err := picked.s.Heartbeat(t.Context(), &wrongFence); !errors.Is(err, ErrStale) {
		t.Fatalf("wrong generation heartbeat: %v", err)
	}
	if reason, err := picked.s.Start(t.Context(), picked.c); reason != "" || err != nil {
		t.Fatalf("start: %s %v", reason, err)
	}
	if err := picked.s.Emit(t.Context(), picked.c, "fixture output"); err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&model.WorkerLease{}).Where("execution_id = ?", execution.ID).Update("expires_at", gorm.Expr("clock_timestamp() - interval '1 second'")).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := picked.s.Heartbeat(t.Context(), picked.c); !errors.Is(err, ErrStale) {
		t.Fatalf("expired heartbeat: %v", err)
	}
	if err := picked.s.Emit(t.Context(), picked.c, "stale output"); !errors.Is(err, ErrStale) {
		t.Fatalf("expired event: %v", err)
	}
	if err := picked.s.BeginCleanup(t.Context(), picked.c, model.Succeeded); !errors.Is(err, ErrStale) {
		t.Fatalf("expired cleanup: %v", err)
	}
	if err := picked.s.Finish(t.Context(), picked.c); !errors.Is(err, ErrStale) {
		t.Fatalf("expired finish: %v", err)
	}
	if err := stale.ReconcileOne(t.Context()); !errors.Is(err, ErrIdle) {
		t.Fatalf("reclaimed a live guarded execution: %v", err)
	}
	picked.g.Close()
	picked.g = nil
	if err := stale.ReconcileOne(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, db, session.ID, execution.ID, model.Failed)
	assertTerminalEvents(t, db, execution.ID, 1)
	if err := stale.ReconcileOne(t.Context()); !errors.Is(err, ErrIdle) {
		t.Fatalf("repeated reconcile: %v", err)
	}
	if _, _, err := stale.ClaimNext(t.Context()); !errors.Is(err, ErrIdle) {
		t.Fatalf("retried terminal attempt: %v", err)
	}
	var staleEvents int64
	if err := db.Model(&model.SessionEvent{}).Where("execution_id = ? AND message = ?", execution.ID, "stale output").Count(&staleEvents).Error; err != nil || staleEvents != 0 {
		t.Fatalf("stale event persisted: %d %v", staleEvents, err)
	}
	var lease model.WorkerLease
	if err := db.Take(&lease, "execution_id = ?", execution.ID).Error; err != nil || lease.Fence != 2 || lease.Phase != Terminal {
		t.Fatalf("incorrect fence: %+v %v", lease, err)
	}
	if err := picked.s.Finish(t.Context(), picked.c); !errors.Is(err, ErrStale) {
		t.Fatalf("old worker finalized after recovery: %v", err)
	}
}

func TestDemoLifecycleAndCancellation(t *testing.T) {
	db, _ := pgDB(t)
	f := newFixture(t, db)
	store := makeStore(t, db, 3*time.Second, 15*time.Second)
	w := Worker{Store: store}
	a, ae := f.queue(t, "normal")
	if err := w.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, db, a.ID, ae.ID, model.Succeeded)
	assertTerminalEvents(t, db, ae.ID, 1)
	b, be := f.queue(t, "cancel-running")
	done := make(chan error, 1)
	go func() { done <- w.Step(t.Context()) }()
	waitUntil(t, 5*time.Second, func() bool {
		var s model.Session
		return db.Take(&s, "id = ?", b.ID).Error == nil && s.Status == model.Running
	})
	path := "/odata/Sessions(" + b.ID.String() + ")/Delegrove.Cancel"
	f.request(t, "POST", path, `{}`, 204)
	f.request(t, "POST", path, `{}`, 204)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	assertStatus(t, db, b.ID, be.ID, model.Cancelled)
	assertTerminalEvents(t, db, be.ID, 1)
	f.request(t, "POST", path, `{}`, 204)
	timeout, te := f.queue(t, "timeout")
	if err := (Worker{Store: makeStore(t, db, 2*time.Second, time.Second)}).Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, db, timeout.ID, te.ID, model.Failed)
	assertTerminalEvents(t, db, te.ID, 1)
	activeRevoked, activeExecution := f.queue(t, "revoked during run")
	go func() { done <- w.Step(t.Context()) }()
	waitUntil(t, 5*time.Second, func() bool {
		var n int64
		return db.Model(&model.SessionEvent{}).Where("execution_id = ? AND kind = ?", activeExecution.ID, "output").Count(&n).Error == nil && n > 0
	})
	if err := db.Where("user_id = ? AND team_id = ?", f.scope.Owner, f.scope.Team).Delete(&model.Membership{}).Error; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	assertStatus(t, db, activeRevoked.ID, activeExecution.ID, model.Cancelled)
	assertTerminalEvents(t, db, activeExecution.ID, 1)
	if err := db.Create(&model.Membership{UserID: f.scope.Owner, TeamID: f.scope.Team, ManualRole: model.TeamMember}).Error; err != nil {
		t.Fatal(err)
	}
	revoked, re := f.queue(t, "revoked")
	if err := db.Where("user_id = ? AND team_id = ?", f.scope.Owner, f.scope.Team).Delete(&model.Membership{}).Error; err != nil {
		t.Fatal(err)
	}
	if err := w.Step(t.Context()); !errors.Is(err, ErrIdle) {
		t.Fatalf("revoked queue not cancelled: %v", err)
	}
	assertStatus(t, db, revoked.ID, re.ID, model.Cancelled)
	assertTerminalEvents(t, db, re.ID, 1)
}

// A fresh test subprocess is a real worker using the same store and demo. The
// startup/cleanup hooks hold only after the actual durable phase transition.
// The execution crash is triggered after the first real demo event persists.
func TestLeaseWorkerChild(t *testing.T) {
	dsn := os.Getenv("DELEGROVE_LEASE_CHILD_DSN")
	if dsn == "" {
		t.Skip("child only")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	store := makeStore(t, db, 2*time.Second, 20*time.Second)
	target := os.Getenv("DELEGROVE_LEASE_CHILD_PHASE")
	w := Worker{Store: store, phaseHook: func(phase string) {
		if phase == target && phase != Executing {
			if err := os.WriteFile(os.Getenv("DELEGROVE_LEASE_CHILD_MARKER"), []byte(phase), 0600); err != nil {
				panic(err)
			}
			time.Sleep(25 * time.Second)
		}
	}}
	if err = w.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
}
func TestKilledWorkerReconciliation(t *testing.T) {
	for _, phase := range []string{Starting, Executing, Cleaning} {
		t.Run(phase, func(t *testing.T) {
			db, dsn := pgDB(t)
			f := newFixture(t, db)
			session, execution := f.queue(t, "kill "+phase)
			store := makeStore(t, db, 2*time.Second, 20*time.Second)
			marker := filepath.Join(t.TempDir(), "phase")
			cmd := exec.Command(os.Args[0], "-test.run=^TestLeaseWorkerChild$", "-test.count=1", "-test.timeout=35s")
			cmd.Env = append(os.Environ(), "DELEGROVE_LEASE_CHILD_DSN="+dsn, "DELEGROVE_LEASE_CHILD_PHASE="+phase, "DELEGROVE_LEASE_CHILD_MARKER="+marker)
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			waitUntil(t, 12*time.Second, func() bool {
				if phase != Executing {
					_, err := os.Stat(marker)
					return err == nil
				}
				var n int64
				return db.Model(&model.SessionEvent{}).Where("execution_id = ? AND kind = ?", execution.ID, "output").Count(&n).Error == nil && n > 0
			})
			if phase != Executing { // Expired but live, guard must prevent recovery.
				waitUntil(t, 6*time.Second, func() bool {
					var n int64
					return db.Model(&model.WorkerLease{}).Where("execution_id = ? AND expires_at <= clock_timestamp()", execution.ID).Count(&n).Error == nil && n == 1
				})
				if err := store.ReconcileOne(t.Context()); !errors.Is(err, ErrIdle) {
					t.Fatalf("recovered live phase %s: %v", phase, err)
				}
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err == nil {
				t.Fatal("worker was not killed")
			}
			waitUntil(t, 6*time.Second, func() bool {
				err := store.ReconcileOne(t.Context())
				if err == nil {
					return true
				}
				if !errors.Is(err, ErrIdle) {
					t.Fatal(err)
				}
				return false
			})
			assertStatus(t, db, session.ID, execution.ID, model.Failed)
			assertTerminalEvents(t, db, execution.ID, 1)
			if err := store.ReconcileOne(t.Context()); !errors.Is(err, ErrIdle) {
				t.Fatalf("duplicate recovery: %v", err)
			}
			if _, _, err := store.ClaimNext(t.Context()); !errors.Is(err, ErrIdle) {
				t.Fatalf("duplicate active attempt: %v", err)
			}
		})
	}
}

// Exercise the actual worker with a separately provisioned login role, not the
// API/migration account. The disposable CI PostgreSQL account can create roles.
func TestWorkerRoleBoundary(t *testing.T) {
	db, dsn := pgDB(t)
	if err := model.MigrateManaged(db); err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, db)
	session, execution := f.queue(t, "least privilege")
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Query().Get("search_path")
	role := "lease_role_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	password := strings.ReplaceAll(uuid.NewString(), "-", "")
	// Names/passwords are generated hex values, not supplied by requests.
	if err = db.Exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "'").Error; err != nil {
		t.Fatal("disposable PostgreSQL role creation failed")
	}
	t.Cleanup(func() {
		if err := db.Exec("DROP OWNED BY " + role).Error; err != nil {
			t.Error(err)
		}
		if err := db.Exec("DROP ROLE " + role).Error; err != nil {
			t.Error(err)
		}
	})
	if err = db.Exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role).Error; err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../../scripts/preview-worker-grants.sql")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "delegrove_preview_worker", role), "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "--") {
			lines[i] = ""
		}
	}
	if err = db.Transaction(func(tx *gorm.DB) error {
		for _, stmt := range strings.Split(strings.Join(lines, "\n"), ";") {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" || stmt == "BEGIN" || stmt == "COMMIT" {
				continue
			}
			if e := tx.Exec(stmt).Error; e != nil {
				return e
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	parsed.User = url.UserPassword(role, password)
	workerDB, err := gorm.Open(postgres.Open(parsed.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal("worker role could not connect")
	}
	pool, err := workerDB.DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(4)
	t.Cleanup(func() { _ = pool.Close() })
	if CheckPreviewWorkerRole(db) == nil || CheckPreviewWorkerRole(workerDB) != nil {
		t.Fatal("preview role boundary rejected")
	}
	if err := db.Exec("GRANT SELECT (prompt) ON sessions TO " + role).Error; err != nil {
		t.Fatal(err)
	}
	if CheckPreviewWorkerRole(workerDB) == nil {
		t.Fatal("preview worker accepted prompt privilege")
	}
	if err := db.Exec("GRANT SELECT ON mcp_invocations TO " + role).Error; err != nil {
		t.Fatal(err)
	}
	if CheckPreviewWorkerRole(workerDB) == nil {
		t.Fatal("preview worker accepted private MCP audit")
	}
	if err := db.Exec("REVOKE SELECT ON mcp_invocations FROM " + role).Error; err != nil {
		t.Fatal(err)
	}

	if err := db.Exec("REVOKE SELECT (prompt) ON sessions FROM " + role).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("GRANT UPDATE ON access_epochs TO " + role).Error; err != nil {
		t.Fatal(err)
	}
	if CheckPreviewWorkerRole(workerDB) == nil {
		t.Fatal("preview worker accepted authorization epoch mutation")
	}
	if err := db.Exec("REVOKE UPDATE ON access_epochs FROM " + role).Error; err != nil {
		t.Fatal(err)
	}
	if CheckPreviewWorkerRole(workerDB) != nil {
		t.Fatal("preview role remained rejected after exact grant removal")
	}
	for _, grant := range []string{"SELECT (intent_json) ON publication_approvals", "INSERT ON publication_operations", "SELECT (socket_digest) ON desktop_pairing_attempts", "INSERT ON desktop_pairing_attempts", "DELETE ON desktop_pairing_attempts", "MAINTAIN ON desktop_pairing_attempts", "SELECT (holder_id) ON owner_stream_leases", "DELETE ON owner_stream_leases", "MAINTAIN ON owner_stream_leases", "SELECT ON interactive_native_checkpoints", "SELECT ON interactive_suspend_intents", "SELECT ON interactive_workspace_checkpoints", "SELECT ON interactive_workspace_checkpoint_proofs", "SELECT ON interactive_suspend_stop_proofs", "INSERT ON interactive_native_checkpoints", "UPDATE (ciphertext) ON interactive_native_checkpoints"} {
		if e := db.Exec("GRANT " + grant + " TO " + role).Error; e != nil {
			t.Fatal(e)
		}
		if CheckPreviewWorkerRole(workerDB) == nil {
			t.Fatal("preview worker accepted inactive checkpoint privileges", grant)
		}
		if e := db.Exec("REVOKE " + grant + " FROM " + role).Error; e != nil {
			t.Fatal(e)
		}
		if CheckPreviewWorkerRole(workerDB) != nil {
			t.Fatal("preview role remained rejected after inactive checkpoint grant removed")
		}
	}
	if !workerDB.Migrator().HasTable("worker_leases") {
		t.Fatal("worker role cannot check schema")
	}
	if binary := os.Getenv("DELEGROVE_WORKER_BINARY"); binary != "" {
		// Optional manual smoke: launch the separately built deployable worker.
		cmd := exec.Command(binary)
		cmd.Env = append(os.Environ(), "WORKER_DATABASE_URL="+parsed.String(), "RUNNER_MODE=demo", "WORKER_MANAGED_DEPLOYMENT=1")
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		}()
		waitUntil(t, 15*time.Second, func() bool {
			var row model.Session
			return db.Take(&row, "id = ?", session.ID).Error == nil && row.Status == model.Succeeded
		})
		if err = cmd.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
		if err = cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	} else if err = (Worker{Store: makeStore(t, workerDB, 3*time.Second, 15*time.Second)}).Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, db, session.ID, execution.ID, model.Succeeded)
	body := f.request(t, "GET", "/odata/Sessions("+session.ID.String()+")?$expand=Executions,Events", "", 200).Body.String()
	if !strings.Contains(body, `"Status":"succeeded"`) || !strings.Contains(body, "DEMO: complete") {
		t.Fatalf("missing completed public session: %s", body)
	}
	metadata := f.request(t, "GET", "/odata/$metadata", "", 200).Body.String()
	if strings.Contains(metadata, "WorkerLease") || strings.Contains(metadata, "HolderID") || strings.Contains(metadata, "Fence") {
		t.Fatal("internal lease state is exposed in OData metadata")
	}

	var value string
	if err = workerDB.Exec("DELETE FROM execution_usage WHERE FALSE").Error; err == nil {
		t.Fatal("demo role can erase usage receipts")
	}
	if err = workerDB.Exec("UPDATE worker_leases SET binding = '' WHERE FALSE").Error; err == nil {
		t.Fatal("demo role can rewrite installation binding")
	}
	for _, table := range []string{"environment_revisions", "session_environments"} {
		if err = workerDB.Raw("SELECT payload FROM " + table + " LIMIT 1").Scan(&value).Error; err == nil {
			t.Fatal("demo worker can read private environment payload")
		}
	}
	if err = workerDB.Raw("SELECT plan_digest FROM external_workloads LIMIT 1").Scan(&value).Error; err == nil {
		t.Fatal("demo worker can read external workload receipts")
	}
	if err = workerDB.Raw("SELECT prompt FROM sessions LIMIT 1").Scan(&value).Error; err == nil {
		t.Fatal("demo role can read prompts")
	}
	if err = workerDB.Raw("SELECT token_digest FROM browser_sessions LIMIT 1").Scan(&value).Error; err == nil {
		t.Fatal("demo role can read browser sessions")
	}
	if err = workerDB.Raw("SELECT secret_ref FROM credentials LIMIT 1").Scan(&value).Error; err == nil {
		t.Fatal("demo role can read credential references")
	}
	for _, table := range []string{"connections", "vault_generations", "connection_grants", "inference_tickets", "inference_attempts", "inference_usages", "mcp_budgets", "execution_artifacts", "interactive_cursors", "interactive_segment_cursors", "interactive_events", "interactive_commands", "interactive_permissions", "interactive_runtime_grants", "interactive_native_sessions", "interactive_native_checkpoints", "interactive_suspend_intents", "interactive_resume_intents", "interactive_resume_deliveries", "interactive_resume_delivery_sents", "interactive_resume_import_proofs", "interactive_resume_activation_proofs", "workspace_resume_plan_pins", "workspace_resume_admissions", "interactive_workspace_checkpoints", "interactive_workspace_checkpoint_proofs", "interactive_suspend_stop_proofs", "interactive_finishes", "interactive_finish_proofs", "source_stage_receipts", "execution_workspaces", "workspace_phases", "workspace_capability_grants"} {
		if err = workerDB.Raw("SELECT 1 FROM " + table + " LIMIT 1").Scan(&value).Error; err == nil {
			t.Fatal("demo role can read private broker table")
		}
		if err = workerDB.Exec("DELETE FROM " + table + " WHERE FALSE").Error; err == nil {
			t.Fatal("demo role can mutate private broker table")
		}
	}
}
