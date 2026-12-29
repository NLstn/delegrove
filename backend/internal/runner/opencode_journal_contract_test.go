package runner

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// The pinned source test uses actual SQLite journal persistence and fixed
// synthetic guard callbacks. This is not a workload certificate, OIDC or
// production authorization boundary; the independently restricted
// PostgreSQL role and real scope/lease tests are in the broker suite.
type pinnedJournalFixture struct {
	j     *interactive.Journal
	scope interactive.Scope
	owner model.Scope
}

func makePinnedJournal(t *testing.T) pinnedJournalFixture {
	t.Helper()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	db, e := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "journal.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	must(e)
	pool, e := db.DB()
	must(e)
	pool.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = pool.Close() })
	must(model.Migrate(db))
	owner := model.Scope{Owner: uuid.New(), Team: uuid.New()}
	profile := model.Profile{ID: uuid.New(), Name: "Synthetic", Model: "small", Version: 1}
	now := time.Now().UTC()
	scope := interactive.Scope{SessionID: uuid.New(), ExecutionID: uuid.New(), OwnerID: owner.Owner, TeamID: owner.Team, Fence: 1}
	binding := "sha256:" + strings.Repeat("a", 64)
	for _, row := range []any{&model.AccessPolicy{ID: 1}, &model.User{ID: owner.Owner, Issuer: "https://identity.example.test", Subject: "synthetic", Email: "synthetic@example.test"}, &model.Team{ID: owner.Team, Slug: "synthetic", Name: "Synthetic"}, &model.Membership{UserID: owner.Owner, TeamID: owner.Team, ManualRole: model.TeamMember}, &profile} {
		must(db.Create(row).Error)
	}
	must(db.Session(&gorm.Session{SkipHooks: true}).Create(&model.Session{ID: scope.SessionID, OwnerID: &owner.Owner, TeamID: &owner.Team, ProfileID: profile.ID, Status: model.Running, RunnerMode: "shared", ExecutionAdapter: model.WorkspaceAdapter, ExecutionBinding: binding}).Error)
	must(db.Create(&model.Execution{ID: scope.ExecutionID, SessionID: scope.SessionID, OwnerID: &owner.Owner, TeamID: &owner.Team, Status: model.Running, StartedAt: &now}).Error)
	must(db.Create(&model.WorkerLease{ExecutionID: scope.ExecutionID, SessionID: scope.SessionID, OwnerID: &owner.Owner, TeamID: &owner.Team, HolderID: uuid.New(), Fence: scope.Fence, Adapter: model.WorkspaceAdapter, Binding: binding, Phase: "executing", ExpiresAt: now.Add(time.Hour), Deadline: now.Add(time.Hour)}).Error)
	keys, e := interactive.NewKeyring(artifact.ResultKeyring{Active: "fixture", Keys: map[string][]byte{"fixture": bytes.Repeat([]byte{27}, 32)}})
	must(e)
	j, e := interactive.NewJournal(db, keys)
	must(e)
	return pinnedJournalFixture{j, scope, owner}
}
func (f pinnedJournalFixture) live(*gorm.DB) (interactive.Scope, error) { return f.scope, nil }
func (f pinnedJournalFixture) ownerRead(_ *gorm.DB, owner model.Scope, sessionID uuid.UUID) error {
	if owner != f.owner || sessionID != f.scope.SessionID {
		return interactive.ErrDenied
	}
	return nil
}
