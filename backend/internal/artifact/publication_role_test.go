package artifact

import (
	"errors"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestPublicationManagedRoleSeparation(t *testing.T) {
	rawDSN := os.Getenv("DELEGROVE_TEST_POSTGRES")
	if rawDSN == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	p := makePublicationFixture(t)
	f := p.f
	if e := model.MigrateManaged(f.db); e != nil {
		t.Fatal(e)
	}
	var schema string
	if e := f.db.Raw("SELECT current_schema()").Scan(&schema).Error; e != nil || !regexp.MustCompile(`^result_[a-f0-9]{32}$`).MatchString(schema) {
		t.Fatal("not a disposable schema", e)
	}
	approverName := "publication_approver_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	publisherName := "publication_publisher_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	names := []string{approverName, publisherName}
	roles := []model.PublicationRole{model.PublicationApprover, model.PublicationPublisher}
	passwords := []string{strings.ReplaceAll(uuid.NewString(), "-", ""), strings.ReplaceAll(uuid.NewString(), "-", "")}
	for n, role := range names {
		if e := f.db.Exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + passwords[n] + "' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").Error; e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() {
			if e := f.db.Exec("DROP OWNED BY " + role).Error; e != nil {
				t.Error(e)
			}
			if e := f.db.Exec("DROP ROLE " + role).Error; e != nil {
				t.Error(e)
			}
		})
		if e := f.db.Exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role).Error; e != nil {
			t.Fatal(e)
		}
	}
	raw, e := os.ReadFile("../../../scripts/publication-grants.sql")
	if e != nil {
		t.Fatal(e)
	}
	var lines []string
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "--") {
			lines = append(lines, line)
		}
	}
	if e = f.db.Transaction(func(tx *gorm.DB) error {
		for _, stmt := range strings.Split(strings.Join(lines, "\n"), ";") {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" || stmt == "BEGIN" || stmt == "COMMIT" {
				continue
			}
			stmt = strings.ReplaceAll(strings.ReplaceAll(stmt, "delegrove_publication_approver", approverName), "delegrove_publication_publisher", publisherName)
			if e := tx.Exec(stmt).Error; e != nil {
				return e
			}
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	var stores []*PublicationStore
	var dbs []*gorm.DB
	var dsns []string
	for n, role := range names {
		u, e := url.Parse(rawDSN)
		if e != nil {
			t.Fatal(e)
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		u.User = url.UserPassword(role, passwords[n])
		dsns = append(dsns, u.String())
		db, e := gorm.Open(postgres.Open(u.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
		if e != nil {
			t.Fatal("fixture login failed", e)
		}
		pool, _ := db.DB()
		t.Cleanup(func() { _ = pool.Close() })
		dbs = append(dbs, db)
		if e = model.CheckPublicationRole(db, roles[n], role); e != nil {
			t.Fatal("exact independent role rejected", roles[n], e)
		}
		if model.CheckPublicationRole(db, roles[1-n], role) == nil || model.CheckManagedRuntimeRole(db) == nil || model.CheckPublicationRole(db, roles[n], names[1-n]) == nil {
			t.Fatal("mixed or wrong role admitted")
		}
		result, e := NewResultStore(db, f.keys, f.m, f.resolver, DefaultResultConfig())
		if e != nil {
			t.Fatal(e)
		}
		store, e := NewManagedPublicationStore(result, p.store.writeGitHub, p.creds, roles[n], role)
		if e != nil {
			t.Fatal(e)
		}
		stores = append(stores, store)
		for _, statement := range []string{"SELECT prompt FROM sessions LIMIT 1", "SELECT email FROM users LIMIT 1", "SELECT token_digest FROM browser_sessions LIMIT 1", "SELECT ciphertext FROM interactive_events LIMIT 1", "SELECT secret_ref FROM credentials LIMIT 1", "DELETE FROM publication_approvals WHERE false", "UPDATE publication_operations SET claimed_millis=1 WHERE false", "UPDATE access_policies SET group_policy='{}' WHERE false"} {
			if e := db.Exec(statement).Error; e == nil {
				t.Fatal("unexpected private grant", statement)
			}
		}
		grants := []string{"SELECT (prompt) ON sessions", "SELECT (email) ON users", "SELECT ON browser_sessions", "UPDATE (intent_json) ON publication_approvals", "DELETE ON publication_operations", "UPDATE (request_digest) ON publication_step_intents", "DELETE ON publication_step_receipts", "INSERT ON profiles", "EXECUTE ON FUNCTION prepare_interactive_resume_execution(uuid,uuid,text)"}
		if roles[n] == model.PublicationApprover {
			grants = append(grants, "INSERT ON publication_operations", "SELECT ON publication_plan_pins", "INSERT ON publication_step_intents")
		} else {
			grants = append(grants, "INSERT ON publication_approvals")
		}
		for _, grant := range grants {
			if e = f.db.Exec("GRANT " + grant + " TO " + role).Error; e != nil {
				t.Fatal(e)
			}
			if model.CheckPublicationRole(db, roles[n], role) == nil {
				t.Fatal("broadened publication role accepted", grant)
			}
			if e = f.db.Exec("REVOKE " + grant + " FROM " + role).Error; e != nil {
				t.Fatal(e)
			}
			if e = model.CheckPublicationRole(db, roles[n], role); e != nil {
				t.Fatal("role did not recover after exact revoke", grant, e)
			}
		}
	}
	if _, e = NewManagedPublicationStore(f.store, p.store.writeGitHub, p.creds, model.PublicationApprover, approverName); e == nil {
		t.Fatal("migration role accepted")
	}
	// Dedicated publisher's actual restricted login can coordinate an exact
	// execution on two distinct PostgreSQL sessions. The advisory lock is
	// not used as write authority and never persists after release.
	pubDB, e := dbs[1].DB()
	if e != nil {
		t.Fatal(e)
	}
	unlock, locked, e := publicationWorkerLock(t.Context(), pubDB, f.aliceExec)
	if e != nil || !locked {
		t.Fatal("restricted publisher cannot acquire coordination lock", e)
	}
	if competing, ok, e := publicationWorkerLock(t.Context(), pubDB, f.aliceExec); e != nil || ok {
		if ok {
			competing()
		}
		unlock()
		t.Fatal("competing publisher obtained lock", e)
	}
	unlock()
	reacquired, ok, e := publicationWorkerLock(t.Context(), pubDB, f.aliceExec)
	if e != nil || !ok {
		t.Fatal("publisher lock leaked", e)
	}
	reacquired()
	// Both actors can verify only the narrow login projection, even though
	// direct browser-session reads remain denied by the database itself.
	loginID := uuid.New()
	var accountVersion uint64
	if e := f.db.Model(&model.User{}).Select("session_version").Where("id=?", f.alice.Owner).Scan(&accountVersion).Error; e != nil {
		t.Fatal(e)
	}
	login := model.BrowserSession{TokenDigest: strings.Repeat("c", 64), ManagementID: &loginID, UserID: f.alice.Owner, SessionVersion: accountVersion, ExpiresAt: time.Now().Add(time.Hour)}
	if e := f.db.Create(&login).Error; e != nil {
		t.Fatal(e)
	}
	guarded := withPublicationLogin(t.Context(), publicationLogin{scope: f.alice, id: loginID, version: accountVersion, until: time.Now().Add(time.Minute)})
	for _, store := range stores {
		if e := store.results.tx(guarded, f.alice, func(*gorm.DB) error { return nil }); e != nil {
			t.Fatal("restricted actor cannot check current login", e)
		}
	}
	qualifyPrivatePublicationOwnerHTTP(t, p, stores, login)
	for _, store := range stores {
		if e := store.results.tx(guarded, f.alice, func(*gorm.DB) error { t.Fatal("revoked login reached transaction"); return nil }); !errors.Is(e, ErrArtifactDenied) {
			t.Fatal("revoked login not denied", e)
		}
	}
	request := uuid.New()
	ctx := t.Context()
	digest := p.review.Digest()
	view, e := stores[0].ReviewForOwner(ctx, f.alice, f.aliceExec)
	if e != nil || view.ReviewDigest != digest || !view.Draft {
		t.Fatal("restricted approver cannot read proposed draft", e)
	}
	if _, e = stores[1].ReviewForOwner(ctx, f.alice, f.aliceExec); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("publisher can serve review", e)
	}
	approvalView, e := stores[0].ApproveForOwner(ctx, f.alice, f.aliceExec, request, view.ReviewDigest)
	if e != nil || approvalView.State != "approval_recorded" || approvalView.RequestID != request {
		t.Fatal("restricted approver cannot record owner approval", e)
	}
	if _, e = stores[1].Approve(ctx, f.alice, f.aliceExec, request, digest); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("publisher can approve", e)
	}
	intent, e := stores[0].Approve(ctx, f.alice, f.aliceExec, request, digest)
	if e != nil {
		t.Fatal("actual approver could not persist exact approval", e)
	}
	// The effective database grants also forbid bypass through raw inserts,
	// even though the methods already reject the wrong actor.
	row, e := approvalRow(intent)
	if e != nil {
		t.Fatal(e)
	}
	row.RequestID = uuid.New()
	if e = dbs[1].Create(&row).Error; e == nil {
		t.Fatal("publisher authored approval")
	}
	unauthorized := model.PublicationOperation{ExecutionID: f.aliceExec, RequestID: request, SessionID: intent.Review.SessionID, OwnerID: f.alice.Owner, TeamID: f.alice.Team, IntentDigest: intent.Digest(), ClaimedMillis: intent.CreatedMillis}
	if e = dbs[0].Create(&unauthorized).Error; e == nil {
		t.Fatal("approver authored claim")
	}
	if _, e = stores[0].Claim(ctx, f.alice, f.aliceExec, request); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("approver could consume approval", e)
	}
	claimed, e := stores[1].Claim(ctx, f.alice, f.aliceExec, request)
	if e != nil || claimed != intent {
		t.Fatal("actual publisher could not consume exact approval", e)
	}
	var claim model.PublicationOperation
	if e = f.db.Take(&claim, "execution_id=?", f.aliceExec).Error; e != nil || claim.IntentDigest != intent.Digest() {
		t.Fatal("missing claim", e)
	}
	plan, e := stores[1].prepareClaimedPublication(ctx, f.alice, f.aliceExec, request)
	if e != nil || plan.intent != intent || plan.objects.Review != p.review {
		t.Fatal("restricted publisher could not prepare approved objects", e)
	}
	if _, e = stores[0].prepareClaimedPublication(ctx, f.alice, f.aliceExec, request); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("approver prepared publication", e)
	}
	token := publicationInstallation{token: syntheticInstallationToken, binding: intent.Write, actor: publicationAppIdentity{intent.Write.AppID, intent.Write.UserID + 500, "fixture-publisher"}, until: time.UnixMilli(intent.ExpiresMillis)}
	executionPlan, e := buildPublicationExecutionPlan(plan, token)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = stores[0].pinPublicationPlan(ctx, plan, executionPlan, token); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("approver pinned publication plan", e)
	}
	providerFixture, provider := newPublicationWriteFixture(t, executionPlan, token)
	providerFixture.lose(pubPull)
	published, e := stores[1].executeClaimedPublication(ctx, plan, executionPlan, token, provider)
	if e != nil || published.PullNumber != 42 || published.CommitSHA != executionPlan.commit.SHA {
		t.Fatal("restricted publisher could not execute synthetic TLS publication", e)
	}
	status, e := stores[1].Status(ctx, f.alice, f.aliceExec)
	if e != nil || status.State != "draft_created" || status.PullURL != published.URL {
		t.Fatal("restricted publisher cannot read historical draft", status, e)
	}
	if _, e = stores[0].Status(ctx, f.alice, f.aliceExec); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("approver read publisher status", e)
	}
	posts, unexpected := providerFixture.counts()
	if unexpected != 0 || len(posts) != len(executionPlan.steps) {
		t.Fatal("unexpected synthetic provider requests", posts)
	}
	if e = dbs[1].Exec("UPDATE publication_step_receipts SET observed_millis=1 WHERE false").Error; e == nil {
		t.Fatal("publisher can overwrite provider receipt")
	}
	if _, e = stores[1].Claim(ctx, f.alice, f.aliceExec, request); !errors.Is(e, ErrPublicationClaimed) {
		t.Fatal("replay reacquired claim", e)
	}
	if p.writes.Load() != 0 || p.foreign.Load() != 0 || f.gateway.writes.Load() != 0 {
		t.Fatal("unexpected provider write")
	}
	if binary := os.Getenv("DELEGROVE_TEST_PUBLICATION_FIXTURE_BINARY"); binary != "" {
		qualifyCompiledPublication(t, p, names, dsns, binary)
	}

}
