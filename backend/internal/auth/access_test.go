package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestTeamAccessHTTPUsesSignedInActor(t *testing.T) {
	f := newFixture(t)
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "teams.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := model.Migrate(db); err != nil {
		t.Fatal(err)
	}
	service := newTestService(t, f, db, f.URL)
	signIn := func(code string) *http.Cookie {
		t.Helper()
		attempt, state := startLogin(t, service.Handler(), f)
		return finishLogin(t, service.Handler(), attempt, state, code, "/")
	}
	alice, bob := signIn("valid"), signIn("same-email")
	bobID := whoAmI(t, service.Handler(), bob).ID
	if err := service.access.Bootstrap(t.Context(), "test", f.URL, "alice"); err != nil {
		t.Fatal(err)
	}

	call := func(method, path, body, origin string, cookie *http.Cookie, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Origin", origin)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		recorder := httptest.NewRecorder()
		service.AccessHandler().ServeHTTP(recorder, req)
		if recorder.Code != status {
			t.Fatalf("%s %s: got %d, want %d, body %s", method, path, recorder.Code, status, recorder.Body)
		}
		return recorder
	}

	const teamRoute = "/access/teams"
	const teamBody = `{"slug":"operations","name":"Operations"}`
	call(http.MethodPost, teamRoute, teamBody, testOrigin, nil, http.StatusUnauthorized)
	call(http.MethodPost, teamRoute, teamBody, "https://elsewhere.example.test", alice, http.StatusForbidden)
	call(http.MethodPost, teamRoute, teamBody, testOrigin, bob, http.StatusForbidden)
	recorder := call(http.MethodPost, teamRoute, teamBody, testOrigin, alice, http.StatusCreated)
	var team model.Team
	if err := json.Unmarshal(recorder.Body.Bytes(), &team); err != nil {
		t.Fatal(err)
	}
	memberRoute := teamRoute + "/" + team.ID.String() + "/members/" + bobID
	call(http.MethodPut, memberRoute, `{"role":"team_admin","platformCeiling":999}`, testOrigin, alice, http.StatusBadRequest)
	call(http.MethodPut, memberRoute, `{"role":"team_admin"}`, testOrigin, alice, http.StatusNoContent)
	access := whoAmI(t, service.Handler(), bob).Access
	if access.PlatformAdmin || len(access.Teams) != 1 || access.Teams[0].Role != model.TeamAdmin {
		t.Fatalf("unexpected scope for team administrator: %#v", access)
	}
	call(http.MethodPut, "/access/users/"+bobID+"/platform-admin", `{"enabled":true}`, testOrigin, bob, http.StatusForbidden)
	call(http.MethodPut, memberRoute, `{"role":""}`, testOrigin, bob, http.StatusForbidden)
	call(http.MethodPut, memberRoute, `{"role":""}`, testOrigin, alice, http.StatusNoContent)
	if access := whoAmI(t, service.Handler(), bob).Access; len(access.Teams) != 0 {
		t.Fatalf("signed-in session retained team access after removal: %#v", access)
	}
}
