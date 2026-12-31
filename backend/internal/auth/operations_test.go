package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestOperationsHTTPScopeAndAggregate(t *testing.T) {
	f := newFixture(t)
	db, err := ownershipTestDB(t)
	if err != nil {
		t.Fatal(err)
	}
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	if db.Dialector.Name() == "postgres" {
		must(model.MigrateManaged(db))
	} else {
		must(model.Migrate(db))
	}
	service := newTestService(t, f, db, f.URL)
	login := func(code string) (*http.Cookie, uuid.UUID) {
		attempt, state := startLogin(t, service.Handler(), f)
		cookie := finishLogin(t, service.Handler(), attempt, state, code, "/")
		return cookie, uuid.MustParse(whoAmI(t, service.Handler(), cookie).ID)
	}
	alice, aid := login("valid")
	bob, bid := login("same-email")
	must(service.access.Bootstrap(t.Context(), "fixture", f.URL, "alice"))
	team, e := service.access.CreateTeam(t.Context(), aid, "ops-fixture", "Ops fixture")
	must(e)
	must(service.access.SetManualRole(t.Context(), aid, team.ID, bid, model.TeamAdmin))
	call := func(cookie *http.Cookie, path string, status int) model.OperationsSnapshot {
		t.Helper()
		req := httptest.NewRequest("GET", path, nil)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		service.AccessHandler().ServeHTTP(rec, req)
		if rec.Code != status || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("operations status=%d wanted=%d header=%v body=%s", rec.Code, status, rec.Header(), rec.Body.String())
		}
		var out model.OperationsSnapshot
		if status == 200 {
			if e := json.Unmarshal(rec.Body.Bytes(), &out); e != nil {
				t.Fatal(e)
			}
			for _, secret := range []string{bid.String(), aid.String(), team.ID.String(), "private-content-canary", "private-gateway-canary", "sessionId", "ownerId", "teamId", "modelAlias", "repository", "prompt", "provider"} {
				if strings.Contains(rec.Body.String(), secret) {
					t.Fatal("private detail in aggregate")
				}
			}
		}
		return out
	}
	const path = "/access/operations"
	call(nil, path, 401)
	call(bob, path, 403)
	call(alice, path+"?team="+team.ID.String(), 400)
	if db.Dialector.Name() != "postgres" {
		call(alice, path, 503)
		return
	}
	empty := call(alice, path, 200)
	if empty.Queued != 0 || empty.ActiveReservations != 0 || empty.TerminalReceipts != 0 || empty.QueueClaimP95Seconds != nil || empty.OldestExpiredSeconds != nil || empty.GatewayFinished != 0 || empty.ReservedCPUMilli == nil || *empty.ReservedCPUMilli != 0 {
		t.Fatal("empty snapshot must distinguish known zero and unknown observations", empty)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	minus := func(s int) time.Time { return now.Add(-time.Duration(s) * time.Second) }
	profile := model.Profile{ID: model.ID(), Name: "private-content-canary", Model: "private-content-canary"}
	must(db.Create(&profile).Error)
	mk := func(status string, created time.Time, adapter string) (model.Session, model.Execution) {
		s := model.Session{ID: model.ID(), OwnerID: &bid, TeamID: &team.ID, ProfileID: profile.ID, Title: "private-content-canary", Repository: "private-content-canary", Prompt: "private-content-canary", RunnerMode: "shared", ExecutionAdapter: adapter, Status: status, CreatedAt: minus(10000)}
		must(db.Session(&gorm.Session{SkipHooks: true}).Create(&s).Error)
		x := model.Execution{ID: model.ID(), SessionID: s.ID, OwnerID: &bid, TeamID: &team.ID, Status: status, CreatedAt: created}
		must(db.Session(&gorm.Session{SkipHooks: true}).Create(&x).Error)
		return s, x
	}
	_, _ = mk(model.Queued, minus(40), model.DemoAdapter)
	s2, x2 := mk(model.Running, minus(90), model.WorkspaceAdapter)
	l := model.WorkerLease{ExecutionID: x2.ID, SessionID: s2.ID, OwnerID: &bid, TeamID: &team.ID, HolderID: model.ID(), Fence: 1, Adapter: model.WorkspaceAdapter, Phase: "cleaning", ExpiresAt: minus(25), Deadline: now.Add(time.Hour), ReservedCPUMilli: 1000, ReservedMemoryMiB: 2048}
	must(db.Create(&l).Error)
	s3, x3 := mk(model.Succeeded, minus(120), model.WorkspaceAdapter)
	reserved, started, released := minus(100), minus(90), minus(10)
	x3.StartedAt = &reserved
	must(db.Model(&x3).Update("started_at", reserved).Error)
	// Deliberately inaccurate old session-based queue value; use exact attempt timestamp.
	legacyQueue := int64(9_900_000_000)
	preclaim := int64(250_000)
	u := model.ExecutionUsage{ExecutionID: x3.ID, SessionID: s3.ID, OwnerID: bid, TeamID: team.ID, Adapter: model.WorkspaceAdapter, ReservedAt: &reserved, WorkStartedAt: &started, ReleasedAt: released, QueueWaitMicros: &legacyQueue, PreclaimCheckMicros: &preclaim, EndReason: model.UsageCompleted, Outcome: model.Succeeded}
	must(db.Create(&u).Error)
	reclaim, stop, absent, removed := minus(20), minus(45), minus(35), minus(30)
	w := model.ExecutionWorkspace{ExecutionID: x3.ID, SessionID: s3.ID, OwnerID: bid, TeamID: team.ID, LaunchHolderID: model.ID(), LaunchFence: 1, NamespaceUID: uuid.NewString(), ClaimName: "private-content-canary", ReclaimedAt: &reclaim, FinalizedAt: &released, ReclaimProofDigest: strings.Repeat("a", 64)}
	must(db.Create(&w).Error)
	p := model.WorkspacePhase{ExecutionID: x3.ID, Phase: "agent", LaunchFence: 1, NamespaceUID: w.NamespaceUID, PodName: "private-content-canary", TerminalObservedAt: &stop, TerminalDigest: strings.Repeat("b", 64), AbsentAt: &absent, SecretRemovedAt: &removed}
	must(db.Create(&p).Error)
	// Historical and incomplete samples must not manufacture timing values.
	unknown := model.ExecutionUsage{ExecutionID: model.ID(), SessionID: model.ID(), OwnerID: bid, TeamID: team.ID, ReleasedAt: released, EndReason: model.UsageWorkerLost, Outcome: model.Failed, InfrastructureFailure: true, FailedStart: true}
	must(db.Create(&unknown).Error)
	outside := unknown
	outside.ExecutionID = model.ID()
	outside.ReleasedAt = minus(90000)
	must(db.Create(&outside).Error)
	orphanAt := minus(60)
	orphan := model.ExternalWorkload{ExecutionID: model.ID(), SessionID: model.ID(), NamespaceUID: uuid.NewString(), Name: "private-content-canary", CreateRequestedAt: &orphanAt}
	must(db.Create(&orphan).Error)
	for _, state := range []string{"completed", "invalid_response", "unavailable", "throttled", "budget_exceeded", "denied", "cancelled", "authorized"} {
		a := model.InferenceAttempt{ID: model.ID(), OwnerID: bid, TeamID: team.ID, ExecutionID: x3.ID, SessionID: s3.ID, ModelAlias: "private-gateway-canary", State: state, StartedAt: minus(20), GatewayUser: "private-gateway-canary"}
		if state != "authorized" {
			a.FinishedAt = &released
		}
		must(db.Create(&a).Error)
	}
	got := call(alice, path, 200)
	near := func(p *float64, want float64) bool { return p != nil && *p >= want-1 && *p <= want+5 }
	if got.Queued != 1 || got.QueueAgeKnown != 1 || !near(got.OldestQueuedSeconds, 40) ||
		got.ActiveReservations != 1 || got.ReservationCapacityKnown != 1 || got.ReservedCPUMilli == nil || *got.ReservedCPUMilli != 1000 || got.ReservedMemoryMiB == nil || *got.ReservedMemoryMiB != 2048 ||
		got.ExpiredReservations != 1 || !near(got.OldestExpiredSeconds, 25) || got.OrphanCandidates != 1 || !near(got.OldestOrphanCandidateSeconds, 60) ||
		got.TerminalReceipts != 2 || got.WorkerLost != 1 || got.FailedStarts != 1 || got.InfrastructureFailures != 1 ||
		got.PreclaimCheckKnown != 1 || got.PreclaimCheckP95Seconds == nil || *got.PreclaimCheckP95Seconds != 0.25 || got.QueueClaimKnown != 1 || !near(got.QueueClaimP95Seconds, 20) || got.StartDelayKnown != 1 || !near(got.StartDelayP95Seconds, 10) ||
		got.WorkspaceStopReleaseKnown != 1 || !near(got.WorkspaceStopReleaseP95Sec, 35) || got.StorageReleaseKnown != 1 || !near(got.StorageReleaseP95Seconds, 10) ||
		got.GatewayFinished != 7 || got.GatewayErrors != 2 || got.GatewayDenied != 1 || got.GatewayThrottled != 1 || got.GatewayBudgetExceeded != 1 || got.GatewayCancelled != 1 {
		t.Fatalf("unexpected durable aggregate %+v", got)
	}
	// Incomplete active legacy reservation keeps the total unknown, not zero
	// or a misleading partial sum; the lease still counts against capacity.
	l.ExecutionID = model.ID()
	l.ReservedCPUMilli = 0
	l.ReservedMemoryMiB = 0
	must(db.Create(&l).Error)
	got = call(alice, path, 200)
	if got.ActiveReservations != 2 || got.ReservationCapacityKnown != 1 || got.ReservedCPUMilli != nil || got.ReservedMemoryMiB != nil {
		t.Fatal("partial reservation capacity was reported as complete", got)
	}
	must(service.access.SetPlatformAdmin(t.Context(), aid, bid, true))
	call(bob, path, 200)
	must(service.access.SetPlatformAdmin(t.Context(), aid, bid, false))
	call(bob, path, 403)
	// A DB consumer of the view does not gain access to the underlying
	// sensitive columns or any write authority. Test actual PostgreSQL ACLs.
	role := "ops_reader_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	var schema string
	must(db.Raw("SELECT current_schema()").Scan(&schema).Error)
	password := uuid.NewString()
	must(db.Exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").Error)
	defer func() {
		must(db.Exec("REVOKE ALL ON operator_operations,users,browser_sessions FROM " + role).Error)
		must(db.Exec("REVOKE USAGE ON SCHEMA " + schema + " FROM " + role).Error)
		must(db.Exec("DROP ROLE " + role).Error)
	}()
	must(db.Exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role).Error)
	must(db.Transaction(func(tx *gorm.DB) error {
		if e := tx.Exec("SET LOCAL ROLE " + role).Error; e != nil {
			return e
		}
		var allowed bool
		if e := tx.Raw("SELECT has_table_privilege(current_user,'operator_operations','SELECT')").Scan(&allowed).Error; e != nil {
			return e
		}
		if allowed {
			return fmt.Errorf("PUBLIC received operator view")
		}
		return nil
	}))
	// Actual browser authentication and the same route work through a
	// restricted SQL login, with just user/session reads and the view.
	must(db.Exec("GRANT SELECT ON users,browser_sessions TO " + role).Error)
	dsn, e := url.Parse(os.Getenv("DELEGROVE_TEST_POSTGRES"))
	must(e)
	dsn.User = url.UserPassword(role, password)
	q := dsn.Query()
	q.Set("search_path", schema)
	dsn.RawQuery = q.Encode()
	runtime, e := gorm.Open(postgres.Open(dsn.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	must(e)
	pool, e := runtime.DB()
	must(e)
	defer pool.Close()
	original := service
	restricted := *service
	restricted.db = runtime
	restricted.access = access.New(runtime)
	service = &restricted
	call(alice, path, 503)
	call(bob, path, 403)
	must(db.Exec("GRANT SELECT ON operator_operations TO " + role).Error)
	call(alice, path, 200)
	call(bob, path, 403)
	service = original
	must(db.Transaction(func(tx *gorm.DB) error {
		if e := tx.Exec("SET LOCAL ROLE " + role).Error; e != nil {
			return e
		}
		var out model.OperationsSnapshot
		if e := tx.Raw("SELECT * FROM operator_operations").Scan(&out).Error; e != nil {
			return e
		}
		if out.Queued != 1 {
			return fmt.Errorf("aggregate reader missing report")
		}
		var allowed bool
		if e := tx.Raw("SELECT has_table_privilege(current_user,'operator_operations','UPDATE') OR has_any_column_privilege(current_user,'sessions','SELECT') OR has_any_column_privilege(current_user,'execution_workspaces','SELECT') OR has_any_column_privilege(current_user,'inference_attempts','SELECT')").Scan(&allowed).Error; e != nil {
			return e
		}
		if allowed {
			return fmt.Errorf("aggregate consumer granted raw or mutation access")
		}
		return nil
	}))
}
