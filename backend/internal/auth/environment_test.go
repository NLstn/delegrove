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
	"gorm.io/gorm"
)

func TestEnvironmentSubmission(t *testing.T) {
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
	if err = service.access.Bootstrap(t.Context(), "test", f.URL, "alice"); err != nil {
		t.Fatal(err)
	}
	a, err := service.access.CreateTeam(t.Context(), aid, "env-a", "Environment A")
	if err != nil {
		t.Fatal(err)
	}
	b, err := service.access.CreateTeam(t.Context(), aid, "env-b", "Environment B")
	if err != nil {
		t.Fatal(err)
	}
	for _, grant := range []model.Membership{{UserID: aid, TeamID: a.ID, ManualRole: model.TeamMember}, {UserID: bid, TeamID: a.ID, ManualRole: model.TeamAdmin}, {UserID: aid, TeamID: b.ID, ManualRole: model.TeamMember}} {
		if err = service.access.SetManualRole(t.Context(), aid, grant.TeamID, grant.UserID, grant.ManualRole); err != nil {
			t.Fatal(err)
		}
	}
	if err = model.SeedShared(db, "Legacy default", "demo/model"); err != nil {
		t.Fatal(err)
	}
	var shared model.Profile
	if err = db.Take(&shared, "shared_default = ?", true).Error; err != nil {
		t.Fatal(err)
	}
	h, err := api.NewShared(db)
	if err != nil {
		t.Fatal(err)
	}
	handler := service.Tasks(h)
	request := func(cookie *http.Cookie, team uuid.UUID, method, path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.AddCookie(cookie)
		req.Header.Set("Origin", testOrigin)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Delegrove-Team", team.String())
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s %s => %d (want %d): %s", method, path, rec.Code, status, rec.Body.String())
		}
		return rec
	}
	const repo = "https://github.com/NLstn/delegrove"
	commit := strings.Repeat("a", 40)
	body := func(team, profile uuid.UUID, revision string) string {
		x := map[string]string{"Title": "Synthetic", "Prompt": "Synthetic prompt", "Repository": repo, "ProfileID": profile.String(), "TeamID": team.String()}
		if revision != "" {
			x["RepositoryCommit"] = revision
		}
		data, _ := json.Marshal(x)
		return string(data)
	}
	create := func(cookie *http.Cookie, team, profile uuid.UUID, revision string) model.Session {
		t.Helper()
		var s model.Session
		if err := json.Unmarshal(request(cookie, team, "POST", "/odata/Sessions", body(team, profile, revision), 201).Body.Bytes(), &s); err != nil || s.ID == uuid.Nil {
			t.Fatal(err)
		}
		return s
	}
	count := func(entity any) int64 {
		t.Helper()
		var n int64
		if err := db.Model(entity).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	legacy := create(alice, a.ID, shared.ID, "")
	if legacy.EnvironmentDigest != "" || count(&model.SessionEnvironment{}) != 0 {
		t.Fatal("legacy demo claimed an environment")
	}
	request(alice, a.ID, "POST", "/odata/Sessions", body(a.ID, shared.ID, "main"), 400)

	small, large, plan := "small", "large", "plan"
	asset := env.AssetRef{Kind: env.MCP, Name: "test-jira", Digest: "sha256:" + strings.Repeat("b", 64)}
	policy := env.PlatformPolicy{ID: "platform", Version: 1, Image: "registry.example.test/runner@sha256:" + strings.Repeat("c", 64), CLI: env.OpenCodeVersion,
		AllowedModels: []string{small, large}, Assets: []env.Approval{{Ref: asset, Binding: "jira-broker", CredentialName: "synthetic-credential-name"}}, Defaults: env.Preferences{Model: &small}}
	profileID := model.ID()
	profile := model.PersonalEnvironment{ProfileID: profileID, OwnerID: aid, Name: "Alice personal", Version: 1, Preferences: env.Preferences{DefaultAgent: &plan, MCP: []env.AssetRef{asset}}}
	teamA := model.TeamEnvironment{TeamID: a.ID, Version: 1, AllowedModels: []string{small, large}}
	teamB := model.TeamEnvironment{TeamID: b.ID, Version: 1, AllowedModels: []string{small}, AllowedAssets: []env.AssetRef{}}
	repository := model.RepositoryEnvironment{TeamID: a.ID, Repository: "https://github.com/nlstn/Delegrove.git", Commit: commit, Version: 1, Preferences: env.Preferences{Model: &large}}
	bundle := model.EnvironmentBundle{Platform: &policy, Teams: []model.TeamEnvironment{teamA, teamB}, Profiles: []model.PersonalEnvironment{profile}, Repositories: []model.RepositoryEnvironment{repository}}
	if err = model.InstallEnvironmentBundle(db, bundle); err != nil {
		t.Fatal(err)
	}
	if err = model.InstallEnvironmentBundle(db, bundle); err != nil {
		t.Fatal("exact replay", err)
	}
	if count(&model.EnvironmentRevision{}) != 5 {
		t.Fatal("revision replay duplicated records")
	}
	metadata := request(alice, a.ID, "GET", "/odata/$metadata", "", 200).Body.String()
	for _, forbidden := range []string{"SessionEnvironments", "EnvironmentRevisions", "AccessEpochs", "AccessEpoch", "environmentSnapshot", "CredentialName"} {
		if strings.Contains(metadata, forbidden) {
			t.Fatal("private environment metadata exposed")
		}
	}
	request(alice, a.ID, "GET", "/odata/AccessEpochs", "", 405)
	profiles := request(bob, a.ID, "GET", "/odata/Profiles", "", 200).Body.String()
	if strings.Contains(profiles, profileID.String()) || strings.Contains(profiles, "Alice personal") {
		t.Fatal("personal profile leaked to team admin")
	}
	request(bob, a.ID, "GET", "/odata/Profiles("+profileID.String()+")", "", 404)
	request(bob, a.ID, "POST", "/odata/Sessions", body(a.ID, profileID, commit), 400)
	if !strings.Contains(request(alice, b.ID, "GET", "/odata/Profiles", "", 200).Body.String(), profileID.String()) {
		t.Fatal("personal profile not reusable across teams")
	}
	request(alice, b.ID, "POST", "/odata/Sessions", body(b.ID, profileID, commit), 409)
	request(alice, a.ID, "POST", "/odata/Sessions", strings.Replace(body(a.ID, profileID, commit), "{", `{"EnvironmentDigest":"forged",`, 1), 400)
	s := create(alice, a.ID, profileID, commit)
	if s.EnvironmentDigest == "" || s.Model != large || s.ProfileVersion != 1 || s.RepositoryCommit != commit {
		t.Fatalf("bad submission snapshot %+v", s)
	}
	var frozen model.SessionEnvironment
	if err = db.Take(&frozen, "session_id = ?", s.ID).Error; err != nil {
		t.Fatal(err)
	}
	if frozen.ManifestDigest != s.EnvironmentDigest || frozen.ProfileID != profileID || frozen.OwnerID != aid || frozen.TeamID != a.ID {
		t.Fatal("wrong receipt identity")
	}
	check := func(s model.Session, scope model.Scope) (env.Resolution, error) {
		var r env.Resolution
		err := db.Transaction(func(tx *gorm.DB) error {
			if e := model.LockAccessPolicy(tx); e != nil {
				return e
			}
			var e error
			r, e = model.CheckSessionEnvironment(tx, s.ID, scope)
			return e
		})
		return r, err
	}
	r, err := check(s, model.Scope{Owner: aid, Team: a.ID})
	if err != nil || len(r.Sources) != 4 || r.Manifest.ModelAlias != large || r.Manifest.Settings.DefaultAgent != plan || r.Sources[3].Commit != commit || r.Manifest.MCP[0].CredentialName != "synthetic-credential-name" {
		t.Fatalf("invalid persisted provenance: %v %+v", err, r)
	}
	if _, err = check(s, model.Scope{Owner: bid, Team: a.ID}); err == nil {
		t.Fatal("other owner could read snapshot")
	}
	view := request(alice, a.ID, "GET", "/odata/Sessions("+s.ID.String()+")?$expand=Profile", "", 200).Body.String()
	if strings.Contains(view, "synthetic-credential-name") || !strings.Contains(view, s.EnvironmentDigest) {
		t.Fatal("snapshot private data leaked or digest missing")
	}
	request(bob, a.ID, "GET", "/odata/Sessions("+s.ID.String()+")", "", 404)
	withoutRepo := create(alice, a.ID, profileID, "")
	if _, err = check(withoutRepo, model.Scope{Owner: aid, Team: a.ID}); err == nil {
		t.Fatal("unpinned repository accepted for prelaunch")
	}
	if withoutRepo.Model != small || withoutRepo.EnvironmentDigest == s.EnvironmentDigest {
		t.Fatal("commit-specific repository preference applied without pinned commit")
	}
	request(alice, a.ID, "POST", "/odata/Sessions", strings.Replace(body(a.ID, profileID, ""), "{", `{"RepositoryCommit":null,`, 1), 400)
	request(alice, a.ID, "POST", "/odata/Sessions", strings.Replace(body(a.ID, profileID, commit), "{", `{"RepositoryCommit":"main",`, 1), 400)
	request(alice, a.ID, "PATCH", "/odata/Sessions("+s.ID.String()+")", `{"RepositoryCommit":"`+strings.Repeat("b", 40)+`"}`, 400)

	// A corrupted immutable source must fail closed even when the current
	// policy is unchanged. Roll back the deliberately corrupted test row.
	rollback := errors.New("rollback synthetic tamper")
	if e := db.Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		if e := tx.Model(&model.EnvironmentRevision{}).Where("scope = ? AND source_id = ? AND version = ?", "user", profileID.String(), 1).Update("digest", "corrupted").Error; e != nil {
			return e
		}
		if _, e := model.CheckSessionEnvironment(tx, s.ID, model.Scope{Owner: aid, Team: a.ID}); e == nil {
			t.Error("corrupted source accepted")
		}
		return rollback
	}); !errors.Is(e, rollback) {
		t.Fatal(e)
	}

	// A failure after receipt creation must roll back the entire native
	// go-odata transaction, including receipt, execution and event.
	before := []int64{count(&model.Session{}), count(&model.SessionEnvironment{}), count(&model.Execution{}), count(&model.SessionEvent{})}
	for _, table := range []string{"session_environments", "session_events"} {
		if err = db.Callback().Create().Before("gorm:create").Register("test:fail-env-create", func(tx *gorm.DB) {
			if tx.Statement.Table == table {
				tx.AddError(errors.New("synthetic create failure"))
			}
		}); err != nil {
			t.Fatal(err)
		}
		request(alice, a.ID, "POST", "/odata/Sessions", body(a.ID, profileID, commit), 500)
		if err = db.Callback().Create().Remove("test:fail-env-create"); err != nil {
			t.Fatal(err)
		}
		after := []int64{count(&model.Session{}), count(&model.SessionEnvironment{}), count(&model.Execution{}), count(&model.SessionEvent{})}
		for i := range before {
			if before[i] != after[i] {
				t.Fatal("partial transaction after failure")
			}
		}
	}

	// New revisions never mutate an accepted receipt. Same-version edits
	// and ownership rebinding fail atomically, including preceding changes.
	teamA2 := teamA
	teamA2.Version = 2
	teamA2.Defaults.Model = &large
	profile2 := profile
	profile2.Version = 2
	profile2.Preferences.DefaultAgent = nil
	if err = model.InstallEnvironmentBundle(db, model.EnvironmentBundle{Teams: []model.TeamEnvironment{teamA2}, Profiles: []model.PersonalEnvironment{profile2}}); err != nil {
		t.Fatal(err)
	}
	changed := create(alice, a.ID, profileID, "")
	if changed.ProfileVersion != 2 || changed.Model != large || changed.EnvironmentDigest == withoutRepo.EnvironmentDigest {
		t.Fatal("new revisions not used")
	}
	afterChange, err := check(s, model.Scope{Owner: aid, Team: a.ID})
	if err != nil || afterChange.ResolutionDigest != r.ResolutionDigest || afterChange.Manifest.Settings.DefaultAgent != plan {
		t.Fatal("changed defaults rewrote accepted snapshot", err)
	}
	forged := profile2
	forged.OwnerID = bid
	forged.Version = 3
	teamA3 := teamA2
	teamA3.Version = 3
	n := count(&model.EnvironmentRevision{})
	if err = model.InstallEnvironmentBundle(db, model.EnvironmentBundle{Teams: []model.TeamEnvironment{teamA3}, Profiles: []model.PersonalEnvironment{forged}}); err == nil || count(&model.EnvironmentRevision{}) != n {
		t.Fatal("non-atomic ownership rebind")
	}
	mutated := profile2
	mutated.Preferences.DefaultAgent = &plan
	if err = model.InstallEnvironmentBundle(db, model.EnvironmentBundle{Profiles: []model.PersonalEnvironment{mutated}}); err == nil {
		t.Fatal("same version content changed")
	}

	// Exercise conflicting operator updates against the same immutable
	// team revision. One wins; the other cannot rewrite that version.
	if db.Dialector.Name() == "postgres" {
		left, right := teamA3, teamA3
		left.Defaults.Model = &small
		right.Defaults.Model = &large
		start := make(chan struct{})
		results := make(chan error, 2)
		for _, candidate := range []model.TeamEnvironment{left, right} {
			go func(v model.TeamEnvironment) {
				<-start
				results <- model.InstallEnvironmentBundle(db, model.EnvironmentBundle{Teams: []model.TeamEnvironment{v}})
			}(candidate)
		}
		close(start)
		e1, e2 := <-results, <-results
		if (e1 == nil) == (e2 == nil) {
			t.Fatalf("expected one winning immutable revision: %v %v", e1, e2)
		}
	}

	// A current asset revocation blocks new submissions and a previously
	// accepted resolution. The immutable snapshot still exists unchanged.
	revoked := policy
	revoked.Version = 2
	revoked.Assets = append([]env.Approval(nil), policy.Assets...)
	revoked.Assets[0].Revoked = true
	if err = model.InstallEnvironmentBundle(db, model.EnvironmentBundle{Platform: &revoked}); err != nil {
		t.Fatal(err)
	}
	if _, err = check(s, model.Scope{Owner: aid, Team: a.ID}); err == nil {
		t.Fatal("revocation not enforced")
	}
	request(alice, a.ID, "POST", "/odata/Sessions", body(a.ID, profileID, commit), 409)
	var stillFrozen model.SessionEnvironment
	if err = db.Take(&stillFrozen, "session_id = ?", s.ID).Error; err != nil || string(stillFrozen.Payload) != string(frozen.Payload) {
		t.Fatal("revocation mutated the stored receipt")
	}
}
