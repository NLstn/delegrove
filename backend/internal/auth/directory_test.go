package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestAdminDirectoryAndSuspension(t *testing.T) {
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
	a, err := service.access.CreateTeam(t.Context(), aid, "engineering", "Engineering")
	if err != nil {
		t.Fatal(err)
	}
	b, err := service.access.CreateTeam(t.Context(), aid, "finance", "Finance")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []model.Membership{{UserID: aid, TeamID: a.ID, ManualRole: model.TeamMember}, {UserID: bid, TeamID: a.ID, ManualRole: model.TeamAdmin}, {UserID: eid, TeamID: b.ID, ManualRole: model.TeamMember}} {
		if err = service.access.SetManualRole(t.Context(), aid, g.TeamID, g.UserID, g.ManualRole); err != nil {
			t.Fatal(err)
		}
	}
	call := func(cookie *http.Cookie, method, path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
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
	call(nil, "GET", "/access/users", "", 401)
	call(bob, "GET", "/access/users", "", 403)
	call(eve, "GET", "/access/users", "", 403)
	var users access.Page[access.UserSummary]
	if err = json.Unmarshal(call(alice, "GET", "/access/users?q=BOB", "", 200).Body.Bytes(), &users); err != nil || len(users.Items) != 1 || users.Items[0].ID != bid {
		t.Fatalf("unexpected directory: %+v %v", users, err)
	}
	result := call(alice, "GET", "/access/users?q=%25", "", 200)
	if strings.Contains(result.Body.String(), "@example.test") {
		t.Fatal("wildcard not escaped")
	}
	for _, account := range []struct {
		cookie *http.Cookie
		want   []string
	}{{alice, []string{"Engineering", "Finance"}}, {bob, []string{"Engineering"}}, {eve, nil}} {
		var teams access.Page[model.Team]
		if err = json.Unmarshal(call(account.cookie, "GET", "/access/teams", "", 200).Body.Bytes(), &teams); err != nil || len(teams.Items) != len(account.want) {
			t.Fatalf("wrong teams: %+v, %v", teams, err)
		}
		for i, name := range account.want {
			if teams.Items[i].Name != name {
				t.Fatalf("unexpected team: %+v", teams)
			}
		}
	}
	membersA := "/access/teams/" + a.ID.String() + "/members"
	membersB := "/access/teams/" + b.ID.String() + "/members"
	var members access.Page[access.MemberSummary]
	if err = json.Unmarshal(call(bob, "GET", membersA, "", 200).Body.Bytes(), &members); err != nil || len(members.Items) != 2 || members.Items[1].EffectiveRole != model.TeamAdmin {
		t.Fatalf("wrong members: %+v %v", members, err)
	}
	call(bob, "GET", membersB, "", 403)
	call(eve, "GET", membersB, "", 403)
	call(alice, "GET", membersB, "", 200)
	call(alice, "GET", "/access/users?offset=-1", "", 400)
	// The directory never contains identity subjects, credentials or session content.
	body := call(alice, "GET", "/access/users", "", 200).Body.String()
	for _, forbidden := range []string{"subject", "issuer", "token", "Prompt", "SessionVersion"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("directory exposed %s", forbidden)
		}
	}
	suspend := func(id uuid.UUID) string { return "/access/users/" + id.String() + "/suspension" }
	call(bob, "PUT", suspend(eid), `{"suspended":true}`, 403)
	call(alice, "PUT", suspend(aid), `{"suspended":true}`, 409)
	call(alice, "PUT", suspend(eid), `{"suspended":true,"platformAdmin":true}`, 400)
	call(alice, "PUT", suspend(eid), `{"suspended":true}`, 204)
	call(eve, "GET", "/access/teams", "", 401)
	call(alice, "PUT", suspend(eid), `{"suspended":false}`, 204)
	call(eve, "GET", "/access/teams", "", 401)
	var audit []model.AccessEvent
	if err = db.Where("user_id = ? AND kind = ?", eid, "account_status").Order("sequence").Find(&audit).Error; err != nil || len(audit) != 2 || audit[0].Actor != aid.String() || !audit[0].Revocation || audit[1].Revocation {
		t.Fatalf("incorrect suspension audit: %+v %v", audit, err)
	}
	call(alice, "PUT", membersA+"/"+bid.String(), `{"role":"member"}`, 204)
	call(bob, "GET", membersA, "", 403)
}
