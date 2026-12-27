package auth

import (
	"encoding/json"
	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/model"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestQuotaAdministration(t *testing.T) {
	f := newFixture(t)
	db, err := ownershipTestDB(t)
	if err != nil {
		t.Fatal(err)
	}
	if err = model.Migrate(db); err != nil {
		t.Fatal(err)
	}
	service, err := newService(t.Context(), db, Config{Issuer: f.URL, ClientID: "delegrove-client", ClientSecret: "development-test", Origin: testOrigin, AllowEmails: "alice@example.test,bob@example.test,eve@example.test"}, f.Client())
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(code string) (*http.Cookie, uuid.UUID) {
		t.Helper()
		attempt, state := startLogin(t, service.Handler(), f)
		cookie := finishLogin(t, service.Handler(), attempt, state, code, "/")
		return cookie, uuid.MustParse(whoAmI(t, service.Handler(), cookie).ID)
	}
	alice, aid := signIn("valid")
	bob, bid := signIn("bob")
	eve, eid := signIn("eve")
	if err = service.access.Bootstrap(t.Context(), "test", f.URL, "alice"); err != nil {
		t.Fatal(err)
	}
	a, err := service.access.CreateTeam(t.Context(), aid, "a", "Team A")
	if err != nil {
		t.Fatal(err)
	}
	b, err := service.access.CreateTeam(t.Context(), aid, "b", "Team B")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []model.Membership{{UserID: bid, TeamID: a.ID, ManualRole: model.TeamAdmin}, {UserID: eid, TeamID: a.ID, ManualRole: model.TeamMember}, {UserID: eid, TeamID: b.ID, ManualRole: model.TeamMember}} {
		if err = service.access.SetManualRole(t.Context(), aid, g.TeamID, g.UserID, g.ManualRole); err != nil {
			t.Fatal(err)
		}
	}
	call := func(cookie *http.Cookie, method, path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/access/quotas/"+path, strings.NewReader(body))
		r.Header.Set("Origin", testOrigin)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		service.AccessHandler().ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s => %d (want %d): %s", method, path, w.Code, status, w.Body)
		}
		return w
	}
	call(bob, "GET", "platform", "", 403)
	call(eve, "GET", "teams/"+a.ID.String(), "", 403)
	call(bob, "GET", "teams/"+b.ID.String(), "", 403)
	call(bob, "PUT", "users/"+eid.String(), `{"active":1}`, 403)
	call(bob, "PUT", "teams/"+a.ID.String(), `{"memberDefault":{"active":99}}`, 400)
	call(bob, "PUT", "teams/"+a.ID.String(), `{"memberDefault":{"active":-1}}`, 400)
	call(bob, "PUT", "teams/"+a.ID.String(), `{"memberDefault":{"active":1,"allowedSizes":["small"]},"ceiling":{"active":4}}`, 204)
	call(alice, "PUT", "users/"+eid.String(), `{"active":2}`, 204)
	path := "teams/" + a.ID.String() + "/members/" + eid.String()
	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	call(bob, "PUT", path, `{"limits":{"active":3},"expiresAt":"`+expires+`"}`, 204)
	call(bob, "PUT", path, `{"limits":{"active":3}}`, 400)
	effective := func(team uuid.UUID) access.EffectiveQuota {
		t.Helper()
		var r access.EffectiveQuota
		if err := json.Unmarshal(call(eve, "GET", "effective?team="+team.String(), "", 200).Body.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	first, second := effective(a.ID), effective(b.ID)
	if first.Member.Limits["active"].Value != 3 || first.User.Limits["active"].Value != 2 || first.Binding["active"].Value != 2 || first.Sizes[1].Allowed || second.User.Limits["active"].Value != 2 || second.Member.Limits["active"].Value != 2 {
		t.Fatalf("scope resolution incorrect: %+v %+v", first, second)
	}
	call(bob, "PUT", path, `{"limits":{},"expiresAt":null}`, 204)
	if r := effective(a.ID); r.Member.Limits["active"].Value != 1 {
		t.Fatal("exception did not clear")
	}
	call(bob, "PUT", "teams/"+a.ID.String(), `{"memberDefault":{"allowedSizes":[]}}`, 204)
	if r := effective(a.ID); r.Sizes[0].Allowed || r.Sizes[1].Allowed {
		t.Fatal("explicit empty list did not deny sizes")
	}
	call(bob, "PUT", "teams/"+b.ID.String(), `{"memberDefault":{"active":1}}`, 403)
	call(bob, "GET", "effective?team="+b.ID.String(), "", 403)
	var count int64
	if err = db.Model(&model.AccessEvent{}).Where("kind IN ?", []string{"team_quota", "user_quota", "member_quota"}).Count(&count).Error; err != nil || count != 5 {
		t.Fatalf("audit count %d %v", count, err)
	}
	// Persist platform tightening and prove the same cross-team cap applies
	// independently in both memberships, even if a member default is higher.
	var platform model.PlatformQuotaConfig
	if err = json.Unmarshal(call(alice, "GET", "platform", "", 200).Body.Bytes(), &platform); err != nil {
		t.Fatal(err)
	}
	one := int64(1)
	platform.UserCeiling.Active = &one
	data, _ := json.Marshal(platform)
	call(alice, "PUT", "platform", string(data), 204)
	for _, team := range []uuid.UUID{a.ID, b.ID} {
		if r := effective(team); r.User.Limits["active"].Value != 1 || r.Binding["active"].Value != 1 {
			t.Fatal("platform tightening not applied")
		}
	}
	call(bob, "PUT", path, `{"limits":{"active":1},"expiresAt":"`+expires+`"}`, 204)
	if err = service.access.SetManualRole(t.Context(), aid, a.ID, eid, ""); err != nil {
		t.Fatal(err)
	}
	if err = service.access.SetManualRole(t.Context(), aid, a.ID, eid, model.TeamMember); err != nil {
		t.Fatal(err)
	}
	var exception model.MemberQuotaConfig
	if err = json.Unmarshal(call(bob, "GET", path, "", 200).Body.Bytes(), &exception); err != nil || exception.ExpiresAt != nil {
		t.Fatal("old exception reappeared after membership removal")
	}

}
