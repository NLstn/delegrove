package artifact

import (
	"errors"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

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
	for n, role := range names {
		u, e := url.Parse(rawDSN)
		if e != nil {
			t.Fatal(e)
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		u.User = url.UserPassword(role, passwords[n])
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
		grants := []string{"SELECT (prompt) ON sessions", "SELECT (email) ON users", "SELECT ON browser_sessions", "UPDATE (intent_json) ON publication_approvals", "DELETE ON publication_operations", "INSERT ON profiles", "EXECUTE ON FUNCTION prepare_interactive_resume_execution(uuid,uuid,text)"}
		if roles[n] == model.PublicationApprover {
			grants = append(grants, "INSERT ON publication_operations")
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
	request := uuid.New()
	ctx := t.Context()
	digest := p.review.Digest()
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
	if _, e = stores[1].Claim(ctx, f.alice, f.aliceExec, request); !errors.Is(e, ErrPublicationClaimed) {
		t.Fatal("replay reacquired claim", e)
	}
	if p.writes.Load() != 0 || p.foreign.Load() != 0 || f.gateway.writes.Load() != 0 {
		t.Fatal("unexpected provider write")
	}
}
