package access

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func testStore(t *testing.T) (*Store, *gorm.DB, model.User, model.User, model.User) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "teams.db")), &gorm.Config{})
	must(t, err)
	must(t, model.Migrate(db))
	users := make([]model.User, 3)
	for i, subject := range []string{"alice", "bob", "carol"} {
		users[i] = model.User{ID: model.ID(), Issuer: "https://idp.example.test", Subject: subject, Email: subject + "@example.test"}
		must(t, db.Create(&users[i]).Error)
	}
	s := New(db)
	must(t, s.ConfigureGroups(t.Context(), ""))
	must(t, s.Bootstrap(t.Context(), "test", users[0].Issuer, users[0].Subject))
	return s, db, users[0], users[1], users[2]
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func role(t *testing.T, s *Store, user, team uuid.UUID) TeamAccess {
	t.Helper()
	result, err := s.ForUser(t.Context(), user)
	must(t, err)
	for _, grant := range result.Teams {
		if grant.ID == team {
			return grant
		}
	}
	return TeamAccess{}
}

func TestOverlappingTeamsAndScopedAdministration(t *testing.T) {
	s, db, alice, bob, carol := testStore(t)
	ctx := t.Context()
	engineering, err := s.CreateTeam(ctx, alice.ID, "engineering", "Engineering")
	must(t, err)
	operations, err := s.CreateTeam(ctx, alice.ID, "operations", "Operations")
	must(t, err)
	_, err = s.CreateTeam(ctx, bob.ID, "other-team", "Other team")
	wantError(t, err, ErrDenied)
	_, err = s.CreateTeam(ctx, alice.ID, "engineering", "Duplicate")
	wantError(t, err, ErrConflict)
	wantError(t, s.Bootstrap(ctx, "test", bob.Issuer, bob.Subject), ErrConflict)
	wantError(t, s.SetPlatformAdmin(ctx, alice.ID, alice.ID, false), ErrLastAdmin)

	must(t, s.SetManualRole(ctx, alice.ID, engineering.ID, bob.ID, model.TeamAdmin))
	must(t, s.SetManualRole(ctx, alice.ID, operations.ID, bob.ID, model.TeamMember))
	must(t, s.SetManualRole(ctx, bob.ID, engineering.ID, carol.ID, model.TeamMember))
	wantError(t, s.SetManualRole(ctx, bob.ID, engineering.ID, carol.ID, model.TeamAdmin), ErrDenied)
	wantError(t, s.SetManualRole(ctx, bob.ID, engineering.ID, bob.ID, ""), ErrDenied)
	wantError(t, s.SetManualRole(ctx, bob.ID, operations.ID, carol.ID, model.TeamMember), ErrDenied)
	wantError(t, s.SetPlatformAdmin(ctx, bob.ID, carol.ID, true), ErrDenied)
	must(t, s.SetManualRole(ctx, alice.ID, operations.ID, carol.ID, model.TeamMember))
	must(t, s.SetManualRole(ctx, bob.ID, engineering.ID, carol.ID, ""))
	must(t, s.SetManualRole(ctx, bob.ID, engineering.ID, carol.ID, ""))

	if role(t, s, bob.ID, engineering.ID).Role != model.TeamAdmin ||
		role(t, s, bob.ID, operations.ID).Role != model.TeamMember {
		t.Fatal("administrator authority crossed a team boundary")
	}
	if role(t, s, carol.ID, engineering.ID).Role != "" ||
		role(t, s, carol.ID, operations.ID).Role != model.TeamMember {
		t.Fatal("removal affected the wrong team")
	}

	var events []model.AccessEvent
	must(t, db.Where("revocation = ?", true).Find(&events).Error)
	if len(events) != 1 || events[0].Actor != bob.ID.String() || *events[0].TeamID != engineering.ID ||
		*events[0].UserID != carol.ID || events[0].Before != string(model.TeamMember) ||
		events[0].Sequence == 0 || events[0].CreatedAt.IsZero() {
		t.Fatalf("expected one durable, attributed revocation: %#v", events)
	}
}

func TestManagedGrantRefreshAndSuspension(t *testing.T) {
	s, db, alice, bob, carol := testStore(t)
	ctx := t.Context()
	engineering, err := s.CreateTeam(ctx, alice.ID, "engineering", "Engineering")
	must(t, err)
	operations, err := s.CreateTeam(ctx, alice.ID, "operations", "Operations")
	must(t, err)
	const mapping = `[{"group":"ops-owners","team":"operations","role":"team_admin"},{"group":"employees","team":"engineering","role":"member"}]`
	must(t, s.ConfigureGroups(ctx, mapping))
	must(t, s.SetManualRole(ctx, alice.ID, operations.ID, bob.ID, model.TeamMember))
	must(t, s.SetManualRole(ctx, alice.ID, engineering.ID, carol.ID, model.TeamAdmin))
	now := time.Now().UTC()
	must(t, s.ReconcileGroups(ctx, bob, []string{"employees", "ops-owners", "unknown"}, now, now.Add(time.Hour)))
	grant := role(t, s, bob.ID, operations.ID)
	if grant.Role != model.TeamAdmin || grant.ManualRole != model.TeamMember || grant.ManagedRole != model.TeamAdmin {
		t.Fatalf("manual and managed grants were not independently preserved: %#v", grant)
	}
	wantError(t, s.SetManualRole(ctx, carol.ID, engineering.ID, bob.ID, ""), ErrDenied)
	must(t, s.SetManualRole(ctx, bob.ID, operations.ID, carol.ID, model.TeamMember))

	must(t, s.ReconcileGroups(ctx, bob, []string{"employees"}, now.Add(time.Second), now.Add(time.Hour)))
	must(t, s.ReconcileGroups(ctx, bob, []string{"employees", "ops-owners"}, now, now.Add(time.Hour)))
	if role(t, s, bob.ID, operations.ID).Role != model.TeamMember {
		t.Fatal("an older sign-in restored an administrator role")
	}
	wantError(t, s.SetManualRole(ctx, bob.ID, operations.ID, carol.ID, ""), ErrDenied)

	must(t, s.ReconcileGroups(ctx, bob, []string{"employees"}, now.Add(2*time.Second), now.Add(-time.Second)))
	current, err := s.ForUser(ctx, bob.ID)
	must(t, err)
	if len(current.Teams) != 1 || current.Teams[0].ID != operations.ID || !current.RefreshGroups {
		t.Fatalf("expired managed grant affected the wrong team: %#v", current)
	}

	must(t, s.ReconcileGroups(ctx, bob, []string{"employees"}, now.Add(3*time.Second), now.Add(time.Hour)))
	must(t, s.SetSuspended(ctx, "test", bob.Issuer, bob.Subject, true))
	_, err = s.ForUser(ctx, bob.ID)
	wantError(t, err, ErrNotFound)
	wantError(t, s.SetManualRole(ctx, bob.ID, operations.ID, carol.ID, ""), ErrNotFound)
	must(t, s.SetSuspended(ctx, "test", bob.Issuer, bob.Subject, false))
	wantError(t, s.ReconcileGroups(ctx, bob, []string{"employees"}, now.Add(4*time.Second), now.Add(time.Hour)), ErrDenied)
	must(t, db.First(&bob, "id = ?", bob.ID).Error)
	if bob.SessionVersion != 1 || bob.Suspended || role(t, s, bob.ID, engineering.ID).Role != "" ||
		role(t, s, bob.ID, operations.ID).Role != model.TeamMember {
		t.Fatalf("suspension did not invalidate managed claims and preserve manual grants: %#v", bob)
	}

	must(t, s.ReconcileGroups(ctx, bob, []string{"employees"}, now.Add(5*time.Second), now.Add(time.Hour)))
	other := New(db)
	must(t, other.ConfigureGroups(ctx, "[]"))
	if role(t, other, bob.ID, engineering.ID).Role != "" || role(t, other, bob.ID, operations.ID).Role != model.TeamMember {
		t.Fatal("mapping change failed to remove managed access and preserve manual access")
	}
	wantError(t, s.ReconcileGroups(ctx, bob, []string{"employees"}, now.Add(6*time.Second), now.Add(time.Hour)), ErrStalePolicy)
	var event model.AccessEvent
	must(t, db.Order("sequence DESC").First(&event).Error)
	if event.Actor != "operator:oidc-configuration" || event.Kind != "idp_role" || !event.Revocation {
		t.Fatalf("mapping change did not notify revocation consumers: %#v", event)
	}
}

func TestOperatorCanRecoverFromLastAdminSuspension(t *testing.T) {
	s, _, alice, bob, carol := testStore(t)
	ctx := t.Context()
	must(t, s.SetSuspended(ctx, "test", alice.Issuer, alice.Subject, true))
	results := make(chan error, 2)
	for _, candidate := range []model.User{bob, carol} {
		go func() { results <- s.Bootstrap(ctx, "test", candidate.Issuer, candidate.Subject) }()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	must(t, first)
	wantError(t, second, ErrConflict)
	bobAccess, err := s.ForUser(ctx, bob.ID)
	must(t, err)
	carolAccess, err := s.ForUser(ctx, carol.ID)
	must(t, err)
	if bobAccess.PlatformAdmin == carolAccess.PlatformAdmin {
		t.Fatal("concurrent recovery did not provision exactly one platform administrator")
	}
}
