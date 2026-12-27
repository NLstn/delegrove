package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/api"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestProfileEditor(t *testing.T) {
	f := newFixture(t)
	db, err := ownershipTestDB(t)
	if err != nil {
		t.Fatal(err)
	}
	if err = model.Migrate(db); err != nil {
		t.Fatal(err)
	}
	service := newTestService(t, f, db, f.URL)
	signIn := func(code string) (*http.Cookie, uuid.UUID) {
		attempt, state := startLogin(t, service.Handler(), f)
		cookie := finishLogin(t, service.Handler(), attempt, state, code, "/")
		return cookie, uuid.MustParse(whoAmI(t, service.Handler(), cookie).ID)
	}
	alice, aid := signIn("valid")
	bob, bid := signIn("same-email")
	if err = service.access.Bootstrap(t.Context(), "fixture", f.URL, "alice"); err != nil {
		t.Fatal(err)
	}
	a, err := service.access.CreateTeam(t.Context(), aid, "editor-a", "Editor A")
	if err != nil {
		t.Fatal(err)
	}
	b, err := service.access.CreateTeam(t.Context(), aid, "editor-b", "Editor B")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []model.Membership{{UserID: aid, TeamID: a.ID, ManualRole: model.TeamMember}, {UserID: bid, TeamID: a.ID, ManualRole: model.TeamAdmin}, {UserID: aid, TeamID: b.ID, ManualRole: model.TeamMember}} {
		if err = service.access.SetManualRole(t.Context(), aid, g.TeamID, g.UserID, g.ManualRole); err != nil {
			t.Fatal(err)
		}
	}
	small, large, plan := "small", "large", "plan"
	skill := env.AssetRef{Kind: env.Skill, Name: "review", Digest: "sha256:" + strings.Repeat("a", 64)}
	mcp := env.AssetRef{Kind: env.MCP, Name: "jira", Digest: "sha256:" + strings.Repeat("b", 64)}
	p := env.PlatformPolicy{ID: "platform", Version: 1, Image: "registry.example.test/runner@sha256:" + strings.Repeat("c", 64), CLI: env.OpenCodeVersion, AllowedModels: []string{small, large}, Assets: []env.Approval{{Ref: skill}, {Ref: mcp, Binding: "jira-broker", CredentialName: "jira-personal"}}, Defaults: env.Preferences{Model: &small}}
	pa := model.TeamEnvironment{TeamID: a.ID, Version: 1, Defaults: env.Preferences{Model: &small}}
	pb := model.TeamEnvironment{TeamID: b.ID, Version: 1, AllowedModels: []string{small}, AllowedAssets: []env.AssetRef{}}
	if err = model.InstallEnvironmentBundle(db, model.EnvironmentBundle{Platform: &p, Teams: []model.TeamEnvironment{pa, pb}}); err != nil {
		t.Fatal(err)
	}
	if err = model.SeedShared(db, "Shared demo", "demo/model"); err != nil {
		t.Fatal(err)
	}
	h := service.EnvironmentHandler()
	request := func(cookie *http.Cookie, team uuid.UUID, method, path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if cookie != nil {
			r.AddCookie(cookie)
		}
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("X-Delegrove-Team", team.String())
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Fatalf("%s %s => %d (want %d): %s", method, path, rec.Code, want, rec.Body.String())
		}
		return rec
	}
	request(nil, a.ID, "GET", "/environments/catalog", "", 401)
	request(bob, b.ID, "GET", "/environments/catalog", "", 403)
	req := httptest.NewRequest("POST", "/environments/profiles", strings.NewReader(`{}`))
	req.AddCookie(alice)
	req.Header.Set("Origin", "https://other.example.test")
	req.Header.Set("X-Delegrove-Team", a.ID.String())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatal("cross-origin publish accepted")
	}
	for _, bad := range []string{`{"name":"bad","ownerId":"someone"}`, `{"name":"bad","preferences":{"provider":{"apiKey":"fixture"}}}`, `{"name":"bad","NAME":"other"}`} {
		request(alice, a.ID, "POST", "/environments/profiles", bad, 400)
	}
	var catA, catB model.ProfileEditorCatalog
	if err = json.Unmarshal(request(alice, a.ID, "GET", "/environments/catalog", "", 200).Body.Bytes(), &catA); err != nil || len(catA.Models) != 2 || len(catA.Assets) != 2 {
		t.Fatal("wrong catalog", err)
	}
	if err = json.Unmarshal(request(alice, b.ID, "GET", "/environments/catalog", "", 200).Body.Bytes(), &catB); err != nil || len(catB.Models) != 1 || len(catB.Assets) != 0 {
		t.Fatal("team restrictions not reflected", err)
	}
	prefs := env.Preferences{Model: &large, Skills: []env.AssetRef{skill}, MCP: []env.AssetRef{mcp}}
	marshal := func(v any) string {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	preview := func(team uuid.UUID, prefs env.Preferences) model.ProfileEditorPreview {
		var v model.ProfileEditorPreview
		if e := json.Unmarshal(request(alice, team, "POST", "/environments/preview", marshal(model.ProfilePreviewInput{Preferences: prefs}), 200).Body.Bytes(), &v); e != nil {
			t.Fatal(e)
		}
		return v
	}
	v := preview(a.ID, prefs)
	if v.Resolution == nil || v.Conflict != "" || v.Resolution.Manifest.ModelAlias != large || v.FieldSources["model"] != "user" || v.FieldSources["plugins"] != "builtin" || v.Resolution.Manifest.MCP[0].CredentialName != "jira-personal" {
		t.Fatal("incorrect preview", v)
	}
	inherited := preview(a.ID, env.Preferences{})
	if inherited.Resolution == nil || inherited.FieldSources["model"] != "team" {
		t.Fatal("template source not visible")
	}
	denied := preview(b.ID, prefs)
	if denied.Conflict == "" || denied.Resolution != nil {
		t.Fatal("team conflict not visible")
	}
	draft := model.ProfileDraft{Name: "Alice personal", Preferences: prefs}
	request(alice, b.ID, "POST", "/environments/profiles", marshal(draft), 409)
	var profile model.PersonalProfileView
	if err = json.Unmarshal(request(alice, a.ID, "POST", "/environments/profiles", marshal(draft), 201).Body.Bytes(), &profile); err != nil || profile.ID == uuid.Nil || profile.Version != 1 {
		t.Fatal("publish failed", err)
	}
	path := "/environments/profiles/" + profile.ID.String()
	if body := request(bob, a.ID, "GET", "/environments/catalog", "", 200).Body.String(); strings.Contains(body, profile.ID.String()) || strings.Contains(body, "Alice personal") {
		t.Fatal("personal profile leaked to team admin")
	}
	request(bob, a.ID, "GET", path+"/revisions", "", 404)
	draft.ExpectedVersion = 1
	request(bob, a.ID, "POST", path+"/revisions", marshal(draft), 404)
	request(bob, a.ID, "POST", path+"/rollback", `{"expectedVersion":1,"targetVersion":1}`, 404)
	// Independently clone the same typed settings into a new owned profile; a
	// different user can create their own template without seeing Alice's.
	var clone, bobProfile model.PersonalProfileView
	if err = json.Unmarshal(request(alice, a.ID, "POST", "/environments/profiles", marshal(model.ProfileDraft{Name: "Alice clone", Preferences: profile.Preferences}), 201).Body.Bytes(), &clone); err != nil || clone.ID == profile.ID {
		t.Fatal("clone failed", err)
	}
	if err = json.Unmarshal(request(bob, a.ID, "POST", "/environments/profiles", marshal(model.ProfileDraft{Name: "Bob template", Preferences: env.Preferences{DefaultAgent: &plan}}), 201).Body.Bytes(), &bobProfile); err != nil || bobProfile.ID == profile.ID {
		t.Fatal("second template failed", err)
	}
	draft.Preferences = env.Preferences{DefaultAgent: &plan, Skills: []env.AssetRef{}, MCP: []env.AssetRef{}}
	var newer model.PersonalProfileView
	if err = json.Unmarshal(request(alice, a.ID, "POST", path+"/revisions", marshal(draft), 201).Body.Bytes(), &newer); err != nil || newer.Version != 2 {
		t.Fatal("publish revision failed", err)
	}
	request(alice, a.ID, "POST", path+"/revisions", marshal(draft), 409)
	var restored model.PersonalProfileView
	if err = json.Unmarshal(request(alice, a.ID, "POST", path+"/rollback", `{"expectedVersion":2,"targetVersion":1}`, 201).Body.Bytes(), &restored); err != nil || restored.Version != 3 || restored.Preferences.Model == nil || *restored.Preferences.Model != large {
		t.Fatal("rollback is not new revision", err)
	}
	var history model.PersonalProfileHistory
	if err = json.Unmarshal(request(alice, a.ID, "GET", path+"/revisions", "", 200).Body.Bytes(), &history); err != nil || len(history.Revisions) != 3 || history.Revisions[0].Version != 3 || history.Revisions[1].Version != 2 || history.Revisions[2].Version != 1 {
		t.Fatal("immutable history", err)
	}
	// Native OData admission consumes the actual published revision.
	native, err := api.NewShared(db)
	if err != nil {
		t.Fatal(err)
	}
	task := httptest.NewRequest("POST", "/odata/Sessions", strings.NewReader(marshal(map[string]string{"Title": "Use published profile", "Prompt": "Synthetic", "Repository": "https://github.com/NLstn/delegrove", "TeamID": a.ID.String(), "ProfileID": profile.ID.String()})))
	task.AddCookie(alice)
	task.Header.Set("Origin", testOrigin)
	task.Header.Set("X-Delegrove-Team", a.ID.String())
	task.Header.Set("Content-Type", "application/json")
	taskResult := httptest.NewRecorder()
	service.Tasks(native).ServeHTTP(taskResult, task)
	var session model.Session
	if taskResult.Code != 201 || json.Unmarshal(taskResult.Body.Bytes(), &session) != nil || session.ProfileVersion != 3 || session.EnvironmentDigest == "" || session.Model != large {
		t.Fatalf("native session not bound to publication: %s", taskResult.Body.String())
	}
	// Revocation prevents rolling back to a previously approved profile, but
	// owner can still read their own immutable history.
	revoked := p
	revoked.Version = 2
	revoked.Assets = append([]env.Approval(nil), p.Assets...)
	revoked.Assets[0].Revoked = true
	if err = model.InstallEnvironmentBundle(db, model.EnvironmentBundle{Platform: &revoked}); err != nil {
		t.Fatal(err)
	}
	request(alice, a.ID, "POST", path+"/rollback", `{"expectedVersion":3,"targetVersion":1}`, 409)
	request(alice, a.ID, "GET", path+"/revisions", "", 200)
	if db.Dialector.Name() == "postgres" {
		// Exactly one simultaneous publish at expected version 3 may win.
		start := make(chan struct{})
		results := make(chan error, 2)
		for _, agent := range []string{"build", "plan"} {
			go func(agent string) {
				<-start
				_, e := model.PublishPersonalProfile(db, model.Scope{Owner: aid, Team: a.ID}, profile.ID, model.ProfileDraft{Name: "Alice personal", ExpectedVersion: 3, Preferences: env.Preferences{DefaultAgent: &agent}}, 0)
				results <- e
			}(agent)
		}
		close(start)
		e1, e2 := <-results, <-results
		if !(e1 == nil && errors.Is(e2, model.ErrProfileConflict) || e2 == nil && errors.Is(e1, model.ErrProfileConflict)) {
			t.Fatalf("concurrent stale version accepted: %v %v", e1, e2)
		}
	}
}
