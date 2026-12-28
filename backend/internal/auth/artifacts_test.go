package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestArtifactHTTPRequiresCurrentBrowserTeam(t *testing.T) {
	f := newFixture(t)
	db, e := ownershipTestDB(t)
	if e != nil {
		t.Fatal(e)
	}
	if e = model.Migrate(db); e != nil {
		t.Fatal(e)
	}
	s := newTestService(t, f, db, f.URL)
	attempt, state := startLogin(t, s.Handler(), f)
	cookie := finishLogin(t, s.Handler(), attempt, state, "valid", "/")
	user := uuid.MustParse(whoAmI(t, s.Handler(), cookie).ID)
	if e = s.access.Bootstrap(t.Context(), "fixture", f.URL, "alice"); e != nil {
		t.Fatal(e)
	}
	team, e := s.access.CreateTeam(t.Context(), user, "artifact", "Fixture")
	if e != nil {
		t.Fatal(e)
	}
	if e = s.access.SetManualRole(t.Context(), user, team.ID, user, model.TeamMember); e != nil {
		t.Fatal(e)
	}
	// No trusted resolver configured: authenticated route remains disabled.
	h := s.ArtifactHandler(nil)
	req := func(c *http.Cookie, teamID uuid.UUID, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/artifacts/"+uuid.NewString()+"/patch", nil)
		if c != nil {
			r.AddCookie(c)
		}
		r.Header.Set("X-Delegrove-Team", teamID.String())
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("expected %d, got %d: %s", want, w.Code, w.Body.String())
		}
	}
	req(nil, team.ID, 401)
	req(cookie, uuid.New(), 403)
	req(cookie, team.ID, 404)
	if e = s.access.SetManualRole(t.Context(), user, team.ID, user, ""); e != nil {
		t.Fatal(e)
	}
	req(cookie, team.ID, 403)
}
