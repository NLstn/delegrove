package workspace

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestPrivateInteractiveRuntimeGrant(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		f.allocate()
		f.stageDone()
		input, e := f.j.PrepareInteractiveAgentInput(f.ctx, f.ref, func(r env.Resolution, prompt string) ([]byte, string, error) {
			raw, e := json.Marshal(struct {
				RunMode    string         `json:"runMode"`
				Resolution env.Resolution `json:"resolution"`
				Prompt     string         `json:"prompt"`
			}{env.WorkspaceInteractiveV1, r, prompt})
			sum := sha256.Sum256(raw)
			return raw, hex.EncodeToString(sum[:]), e
		}, func(*gorm.DB, model.Scope, env.Resolution) error { return nil })
		ok(t, e)
		// The production planner still refuses the reserved mode. Construct
		// ONLY a disposable synthetic mirror of a positive future dedicated
		// interactive agent activation, to exercise the exact real journal
		// checks. This is not a Kubernetes attestation or runtime dispatch.
		plan, id := f.phase(Agent)
		now := time.Now().UTC().Truncate(time.Microsecond)
		created := now.Add(-time.Second)
		expiry := now.Add(time.Minute)
		certDigest := strings.Repeat("a", 64)
		phase := model.WorkspacePhase{ExecutionID: f.ref.ExecutionID, Phase: Agent, LaunchFence: f.ref.Fence, NamespaceUID: id.NamespaceUID, PodName: id.Name, PlanDigest: id.PlanDigest, RunSeconds: plan.RunSeconds, PodUID: id.PodUID,
			CreateRequestedAt: &created, BoundAt: &created, ActivationRequestedAt: &created, ActivatedAt: &created, AgentCredentialRequestedAt: &created, CredentialIssuedAt: &created, CredentialExpiresAt: &expiry, CredentialDigest: certDigest}
		receipt := model.ExternalWorkload{ExecutionID: f.ref.ExecutionID, SessionID: f.ref.SessionID, Binding: f.ref.Binding, LaunchFence: f.ref.Fence, Namespace: f.plan.Namespace, NamespaceUID: id.NamespaceUID, Name: id.Name, PlanDigest: id.PlanDigest, RunSeconds: plan.RunSeconds, PodUID: id.PodUID, PlannedAt: created, CreateRequestedAt: &created, BoundAt: &created, ActivationRequestedAt: &created, ActivatedAt: &created}
		ok(t, db.Create(&phase).Error)
		ok(t, db.Create(&receipt).Error)
		ok(t, db.Model(&model.WorkerLease{}).Where("execution_id = ?", f.ref.ExecutionID).Updates(map[string]any{"phase": Executing, "work_started_at": created}).Error)
		epoch, e := f.scope.AccessEpoch(db)
		ok(t, e)
		binding := runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope{SessionID: f.ref.SessionID, ExecutionID: f.ref.ExecutionID, OwnerID: f.scope.Owner, TeamID: f.scope.Team, Fence: f.ref.Fence},
			HolderID: f.ref.HolderID, PodID: uuid.MustParse(id.PodUID), Installation: f.ref.Binding, InputDigest: input.Pin.Digest, PhasePlanDigest: id.PlanDigest, CertificateDigest: certDigest, AccessEpoch: epoch, Mode: env.WorkspaceInteractiveV1}
		guard := func(*gorm.DB) (runtimegrant.RuntimeBinding, time.Time, error) { return binding, expiry, nil }
		if !binding.Valid() {
			t.Fatalf("invalid synthetic binding: epoch=%d scope=%v", epoch, binding.Scope)
		}
		ok(t, f.j.transaction(f.ctx, f.ref, true, func(l *locked) error {
			if e := l.authorize(); e != nil {
				t.Fatalf("fixture authorize: %v", e)
			}
			all, e := l.phases()
			if e != nil {
				t.Fatalf("fixture phases: %v", e)
			}
			if _, e = l.activeAgent(all, id.PodUID); e != nil {
				t.Fatalf("fixture active agent: %v", e)
			}
			got, deadline, e := l.interactiveRuntimeBinding(f.ref, guard, true)
			if e != nil || got != binding || !deadline.Equal(expiry) {
				t.Fatalf("fixture interactive binding: %v epoch=%d current=%d", e, epoch, l.revision)
			}
			return nil
		}))

		grantJournal := f.j
		if db.Dialector.Name() == "postgres" {
			control := interactiveControlFixture(t, db)
			grantJournal = New(control)
			// Even a trusted control DB login may not change or delete
			// an existing immutable runtime generation.
			if e := control.Exec("UPDATE interactive_runtime_grants SET mode='interactive-v1' WHERE FALSE").Error; e == nil {
				t.Fatal("control role can overwrite runtime grant")
			}
			if e := control.Exec("DELETE FROM interactive_runtime_grants WHERE FALSE").Error; e == nil {
				t.Fatal("control role can delete runtime grant")
			}
		}
		keys, e := runtimegrant.NewRuntimeCapabilityKeyring("control", map[string][]byte{"control": bytes.Repeat([]byte{83}, 32)})
		ok(t, e)
		// The guard is independently authenticated in a real caller. Even a
		// synthetic trusted callback cannot override the durable certificate,
		// mode, current scope, exact plan or original holder/fence.
		foreign := binding
		foreign.Scope.OwnerID = uuid.New()
		if _, _, e = grantJournal.MintInteractiveRuntimeGrant(f.ctx, f.ref, keys, func(*gorm.DB) (runtimegrant.RuntimeBinding, time.Time, error) { return foreign, expiry, nil }); e == nil {
			t.Fatal("mismatched scope minted")
		}
		badCert := binding
		badCert.CertificateDigest = strings.Repeat("b", 64)
		if _, _, e = grantJournal.MintInteractiveRuntimeGrant(f.ctx, f.ref, keys, func(*gorm.DB) (runtimegrant.RuntimeBinding, time.Time, error) { return badCert, expiry, nil }); e == nil {
			t.Fatal("mismatched cert minted")
		}
		if _, _, e = grantJournal.MintInteractiveRuntimeGrant(f.ctx, f.ref, keys, nil); e == nil {
			t.Fatal("nil guard minted")
		}
		type result struct {
			pin    runtimegrant.RuntimeGrantPin
			secret runtimegrant.RuntimeGrantSecrets
			err    error
		}
		ch := make(chan result, 8)
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				p, s, e := grantJournal.MintInteractiveRuntimeGrant(f.ctx, f.ref, keys, guard)
				ch <- result{p, s, e}
			}()
		}
		wg.Wait()
		close(ch)
		var winner result
		for r := range ch {
			if r.err == nil {
				if winner.pin.Generation != uuid.Nil {
					t.Fatal("duplicate interactive grant delivery")
				}
				winner = r
			} else if r.secret != (runtimegrant.RuntimeGrantSecrets{}) || !errors.Is(r.err, runtimegrant.ErrDenied) {
				t.Fatal("failed mint leaked secret", r.err)
			}
		}
		if winner.pin.Generation == uuid.Nil || winner.pin.ExpiresMillis != expiry.UnixMilli() {
			t.Fatal("no exact scoped grant")
		}
		var row model.InteractiveRuntimeGrant
		ok(t, db.Take(&row, "execution_id = ?", f.ref.ExecutionID).Error)
		stored, e := json.Marshal(row)
		ok(t, e)
		for _, canary := range winner.secret.Canaries() {
			if bytes.Contains(stored, canary) {
				t.Fatal("plaintext capability indexed")
			}
		}
		if _, e = grantJournal.AuthorizeInteractiveRuntime(f.ctx, f.ref, keys, guard, winner.secret.InteractiveBearer); e == nil {
			t.Fatal("grant usable before observed workload projection")
		}
		// Observe projection only in this synthetic fixture. Current mode
		// remains non-dispatchable outside the disposable DB.
		ok(t, db.Model(&model.WorkspacePhase{}).Where("execution_id = ? AND phase = ?", f.ref.ExecutionID, Agent).Updates(map[string]any{"secret_create_requested_at": now, "secret_observed_at": now, "secret_uid": uuid.NewString(), "secret_data_digest": strings.Repeat("c", 64)}).Error)
		a, e := grantJournal.AuthorizeInteractiveRuntime(f.ctx, f.ref, keys, guard, winner.secret.InteractiveBearer)
		ok(t, e)
		if a.Pin != winner.pin || len(a.Canaries()) != 4 {
			t.Fatal("wrong trusted authorization")
		}
		for _, wrong := range []string{winner.secret.LocalCapability, winner.secret.ServerPassword, strings.Repeat("a", 43)} {
			if _, e = grantJournal.AuthorizeInteractiveRuntime(f.ctx, f.ref, keys, guard, wrong); e == nil {
				t.Fatal("wrong purpose accepted")
			}
		}
		if _, _, e = grantJournal.MintInteractiveRuntimeGrant(f.ctx, f.ref, keys, guard); e == nil {
			t.Fatal("replacement credential issued")
		}
		if _, e = grantJournal.AuthorizeInteractiveRuntime(f.ctx, f.ref, keys, func(*gorm.DB) (runtimegrant.RuntimeBinding, time.Time, error) {
			return binding, expiry.Add(time.Second), nil
		}, winner.secret.InteractiveBearer); e == nil {
			t.Fatal("different leaf expiry authorized")
		}
		stale := f.ref
		stale.Fence++
		if _, e = grantJournal.AuthorizeInteractiveRuntime(f.ctx, stale, keys, guard, winner.secret.InteractiveBearer); e == nil {
			t.Fatal("stale fence authorized")
		}
		// A second execution in the same logical session must close
		// ordinary runtime authority even if all old proof still looks live.
		extra := model.Execution{ID: uuid.New(), SessionID: f.ref.SessionID, OwnerID: &f.scope.Owner, TeamID: &f.scope.Team, Status: model.Suspended}
		ok(t, db.Create(&extra).Error)
		if _, e = grantJournal.AuthorizeInteractiveRuntime(f.ctx, f.ref, keys, guard, winner.secret.InteractiveBearer); e == nil {
			t.Fatal("ordinary runtime grant accepted mixed execution history")
		}
		ok(t, db.Delete(&extra).Error)
		again, e := grantJournal.AuthorizeInteractiveRuntime(f.ctx, f.ref, keys, guard, winner.secret.InteractiveBearer)
		ok(t, e)
		again.Clear()
		ok(t, db.Model(&model.User{}).Where("id = ?", f.scope.Owner).Update("suspended", true).Error)
		if _, e = grantJournal.AuthorizeInteractiveRuntime(f.ctx, f.ref, keys, guard, winner.secret.InteractiveBearer); e == nil {
			t.Fatal("revoked owner authorized")
		}
	})
}

// Apply the exact operator control grants to a distinct PostgreSQL login.
// A real role (not the fixture owner) must mint and check the scoped grant.
func interactiveControlFixture(t *testing.T, admin *gorm.DB) *gorm.DB {
	t.Helper()
	var schema string
	ok(t, admin.Raw("SELECT current_schema()").Scan(&schema).Error)
	if !regexp.MustCompile("^test_workspace_[a-f0-9]{32}$").MatchString(schema) {
		t.Fatal("not a disposable workspace schema")
	}
	ok(t, model.MigrateManaged(admin))
	role := "interactive_control_fixture_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	pw := strings.ReplaceAll(uuid.NewString(), "-", "")
	ok(t, admin.Exec("CREATE ROLE "+role+" LOGIN PASSWORD '"+pw+"'").Error)
	t.Cleanup(func() {
		if e := admin.Exec("DROP OWNED BY " + role).Error; e != nil {
			t.Error("could not drop synthetic grants")
		}
		if e := admin.Exec("DROP ROLE " + role).Error; e != nil {
			t.Error("could not drop synthetic role")
		}
	})
	ok(t, admin.Exec("GRANT USAGE ON SCHEMA "+schema+" TO "+role).Error)
	raw, e := os.ReadFile("../../../scripts/workspace-control-grants.sql")
	ok(t, e)
	var lines []string
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "--") {
			lines = append(lines, line)
		}
	}
	ok(t, admin.Transaction(func(tx *gorm.DB) error {
		for _, stmt := range strings.Split(strings.Join(lines, "\n"), ";") {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" || stmt == "BEGIN" || stmt == "COMMIT" {
				continue
			}
			if e := tx.Exec(strings.ReplaceAll(stmt, "delegrove_workspace_control", role)).Error; e != nil {
				return e
			}
		}
		return nil
	}))
	u, e := url.Parse(os.Getenv("DELEGROVE_TEST_POSTGRES"))
	ok(t, e)
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	u.User = url.UserPassword(role, pw)
	control, e := gorm.Open(postgres.Open(u.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if e != nil {
		t.Fatal("restricted role connection failed")
	}
	pool, e := control.DB()
	ok(t, e)
	pool.SetMaxOpenConns(8)
	t.Cleanup(func() { _ = pool.Close() })
	ok(t, model.CheckManagedRuntimeRole(control))
	return control
}
