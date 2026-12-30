package broker

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func TestManagementLoginRole(t *testing.T) {
	if os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	admin := brokerDB(t)
	control, role := processControlDB(t, admin)
	if CheckManagementLoginRole(control, role) == nil {
		t.Fatal("ordinary control admitted without projection")
	}
	var count int64
	if e := control.Raw("SELECT count(*) FROM management_login_sessions").Scan(&count).Error; e == nil {
		t.Fatal("ordinary control can read login projection")
	}
	raw, e := os.ReadFile("../../../scripts/workspace-management-login-grants.sql")
	combinedMust(t, e)
	for _, stmt := range strings.Split(strings.Join(stripGrantComments(string(raw)), "\n"), ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" || stmt == "BEGIN" || stmt == "COMMIT" {
			continue
		}
		combinedMust(t, admin.Exec(strings.ReplaceAll(stmt, "delegrove_workspace_control", role)).Error)
	}
	combinedMust(t, CheckManagementLoginRole(control, role))
	if CheckManagementLoginRole(admin, role) == nil {
		t.Fatal("admin role admitted")
	}
	for _, query := range []string{"SELECT token_digest FROM browser_sessions LIMIT 1", "SELECT management_id FROM browser_sessions LIMIT 1", "SELECT token_digest FROM management_login_sessions LIMIT 1", "UPDATE management_login_sessions SET session_version=0", "DELETE FROM management_login_sessions"} {
		if e := control.Exec(query).Error; e == nil {
			t.Fatal("forbidden login projection access succeeded", query)
		}
	}
	for _, grant := range []string{"SELECT ON browser_sessions", "UPDATE ON management_login_sessions", "DELETE ON management_login_sessions", "INSERT ON management_login_sessions"} {
		combinedMust(t, admin.Exec("GRANT "+grant+" TO "+role).Error)
		if CheckManagementLoginRole(control, role) == nil {
			t.Fatal("unsafe login grant accepted", grant)
		}
		combinedMust(t, admin.Exec("REVOKE "+grant+" FROM "+role).Error)
		combinedMust(t, CheckManagementLoginRole(control, role))
	}
	combinedMust(t, admin.Create(&model.AccessPolicy{ID: 1, Revision: 1, GroupPolicy: "{}"}).Error)
	owner, other, team := uuid.New(), uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{owner, other} {
		combinedMust(t, admin.Create(&model.User{ID: id, Issuer: "https://fixture.test", Subject: id.String(), Email: "fixture@example.test", SessionVersion: 2}).Error)
	}
	combinedMust(t, admin.Create(&model.Team{ID: team, Slug: "fixture", Name: "Fixture"}).Error)
	for _, id := range []uuid.UUID{owner, other} {
		combinedMust(t, admin.Create(&model.Membership{UserID: id, TeamID: team, ManualRole: model.TeamMember}).Error)
	}
	login := uuid.New()
	combinedMust(t, admin.Create(&model.BrowserSession{TokenDigest: "fixture-opaque-digest", ManagementID: &login, UserID: owner, SessionVersion: 2, ExpiresAt: time.Now().Add(time.Hour)}).Error)
	scope := model.Scope{Owner: owner, Team: team}
	check := func(id uuid.UUID, scope model.Scope, version uint64, expected error) {
		t.Helper()
		err := control.Transaction(func(tx *gorm.DB) error {
			if e := model.LockAccessPolicy(tx); e != nil {
				return e
			}
			return model.CheckManagementLoginLocked(tx, id, scope, version)
		})
		if !errors.Is(err, expected) {
			t.Fatalf("login check returned %v expected %v", err, expected)
		}
	}
	check(login, scope, 2, nil)
	check(login, model.Scope{Owner: other, Team: team}, 2, model.ErrManagementLogin)
	check(login, model.Scope{Owner: owner, Team: uuid.New()}, 2, model.ErrManagementLogin)
	check(uuid.New(), scope, 2, model.ErrManagementLogin)
	check(login, scope, 1, model.ErrManagementLogin)
	combinedMust(t, admin.Model(&model.User{}).Where("id = ?", owner).Update("session_version", 3).Error)
	check(login, scope, 2, model.ErrManagementLogin)
	combinedMust(t, admin.Model(&model.User{}).Where("id = ?", owner).Updates(map[string]any{"session_version": 2, "suspended": true}).Error)
	check(login, scope, 2, model.ErrManagementLogin)
	combinedMust(t, admin.Model(&model.User{}).Where("id = ?", owner).Update("suspended", false).Error)
	combinedMust(t, admin.Model(&model.BrowserSession{}).Where("management_id = ?", login).Update("expires_at", time.Now().Add(-time.Second)).Error)
	check(login, scope, 2, model.ErrManagementLogin)
	combinedMust(t, admin.Model(&model.BrowserSession{}).Where("management_id = ?", login).Update("expires_at", time.Now().Add(time.Hour)).Error)
	combinedMust(t, admin.Model(&model.Membership{}).Where("user_id = ? AND team_id = ?", owner, team).Update("manual_role", "").Error)
	check(login, scope, 2, model.ErrManagementLogin)
}
