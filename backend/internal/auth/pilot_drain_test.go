package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/api"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// The existing global quota provides a durable, atomic stop-admissions switch.
// Exercise the same OIDC-authenticated routes used by the browser dashboard.
func TestPilotPauseAdmissions(t *testing.T) {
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
	must(model.Migrate(db))
	service, e := newService(t.Context(), db, Config{Issuer: f.URL, ClientID: "delegrove-client", ClientSecret: "development-test", Origin: testOrigin, AllowEmails: "alice@example.test,bob@example.test"}, f.Client())
	must(e)
	signIn := func(code string) (*http.Cookie, uuid.UUID) {
		attempt, state := startLogin(t, service.Handler(), f)
		c := finishLogin(t, service.Handler(), attempt, state, code, "/")
		return c, uuid.MustParse(whoAmI(t, service.Handler(), c).ID)
	}
	alice, aid := signIn("valid")
	bob, bid := signIn("bob")
	must(service.access.Bootstrap(t.Context(), "test", f.URL, "alice"))
	alpha, e := service.access.CreateTeam(t.Context(), aid, "alpha", "Alpha")
	must(e)
	beta, e := service.access.CreateTeam(t.Context(), aid, "beta", "Beta")
	must(e)
	must(service.access.SetManualRole(t.Context(), aid, alpha.ID, aid, model.TeamMember))
	must(service.access.SetManualRole(t.Context(), aid, beta.ID, bid, model.TeamAdmin))
	must(model.SeedShared(db, "Synthetic drain", "fixture"))
	var profile model.Profile
	must(db.Take(&profile, "shared_default = ?", true).Error)
	tasks, e := api.NewShared(db)
	must(e)
	handler := service.Tasks(tasks)
	call := func(h http.Handler, c *http.Cookie, team uuid.UUID, method, path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("Content-Type", "application/json")
		if team != uuid.Nil {
			r.Header.Set("X-Delegrove-Team", team.String())
		}
		r.AddCookie(c)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s => %d (want %d): %s", method, path, w.Code, status, w.Body.String())
		}
		return w
	}
	admin := service.AccessHandler()
	path := "/access/quotas/platform"
	var original model.PlatformQuotaConfig
	must(json.Unmarshal(call(admin, alice, uuid.Nil, "GET", path, "", 200).Body.Bytes(), &original))
	create := func(c *http.Cookie, team uuid.UUID, title string, status int) *httptest.ResponseRecorder {
		body, e := json.Marshal(map[string]string{"Title": title, "Repository": "https://github.com/example/synthetic", "Prompt": "Synthetic fixture only", "TeamID": team.String(), "ProfileID": profile.ID.String(), "RunnerSize": "small"})
		must(e)
		return call(handler, c, team, "POST", "/odata/Sessions", string(body), status)
	}
	scopeEpoch := func(owner, team uuid.UUID) uint64 {
		t.Helper()
		var epoch uint64
		e := db.Transaction(func(tx *gorm.DB) error {
			scope := model.Scope{Owner: owner, Team: team}
			if e := scope.CheckMembership(tx, true); e != nil {
				return e
			}
			var err error
			epoch, err = scope.AccessEpoch(tx)
			return err
		})
		must(e)
		return epoch
	}
	var prior model.Session
	must(json.Unmarshal(create(alice, alpha.ID, "Already queued", 201).Body.Bytes(), &prior))
	if prior.ID == uuid.Nil {
		t.Fatal("missing existing task")
	}
	aliceEpoch, bobEpoch := scopeEpoch(aid, alpha.ID), scopeEpoch(bid, beta.ID)
	paused := original
	zero := int64(0)
	paused.UserCeiling.Queued = &zero
	raw, e := json.Marshal(paused)
	must(e)
	// Team admins cannot pause the platform. Platform admins can and the
	// setting acts on every replica through the shared policy transaction.
	call(admin, bob, uuid.Nil, "PUT", path, string(raw), 403)
	call(admin, alice, uuid.Nil, "PUT", path, string(raw), 204)
	if scopeEpoch(aid, alpha.ID) != aliceEpoch || scopeEpoch(bid, beta.ID) != bobEpoch {
		t.Fatal("drain incorrectly revoked existing authorization")
	}
	count := func() [3]int64 {
		var n [3]int64
		for i, v := range []any{&model.Session{}, &model.Execution{}, &model.SessionEvent{}} {
			must(db.Model(v).Count(&n[i]).Error)
		}
		return n
	}
	before := count()
	for _, v := range []struct {
		c    *http.Cookie
		team uuid.UUID
	}{{alice, alpha.ID}, {bob, beta.ID}} {
		w := create(v.c, v.team, "Rejected while paused", 403)
		if !strings.Contains(w.Body.String(), "SubmissionDisabled") {
			t.Fatalf("unhelpful pause error: %s", w.Body)
		}
	}
	if count() != before {
		t.Fatal("paused submission created rows")
	}
	taskPath := "/odata/Sessions(" + prior.ID.String() + ")"
	call(handler, alice, alpha.ID, "GET", taskPath, "", 200)
	call(handler, alice, alpha.ID, "POST", taskPath+"/Delegrove.Cancel", "{}", 204)
	raw, e = json.Marshal(original)
	must(e)
	call(admin, bob, uuid.Nil, "PUT", path, string(raw), 403)
	call(admin, alice, uuid.Nil, "PUT", path, string(raw), 204)
	create(bob, beta.ID, "Accepted after restoration", 201)
	if scopeEpoch(aid, alpha.ID) != aliceEpoch || scopeEpoch(bid, beta.ID) != bobEpoch {
		t.Fatal("resume incorrectly revoked existing authorization")
	}
}
