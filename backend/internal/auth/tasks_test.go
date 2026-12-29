package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/api"
	"github.com/nlstn/delegrove/backend/internal/model"
	odatasqlite "github.com/nlstn/go-odata/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestSharedTaskOwnership(t *testing.T) {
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
		t.Helper()
		attempt, state := startLogin(t, service.Handler(), f)
		cookie := finishLogin(t, service.Handler(), attempt, state, code, "/")
		return cookie, uuid.MustParse(whoAmI(t, service.Handler(), cookie).ID)
	}
	alice, aid := signIn("valid")
	bob, bid := signIn("same-email")
	eve, eid := signIn("outsider")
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
	for _, grant := range []model.Membership{{UserID: aid, TeamID: a.ID, ManualRole: model.TeamMember}, {UserID: bid, TeamID: a.ID, ManualRole: model.TeamAdmin}, {UserID: eid, TeamID: b.ID, ManualRole: model.TeamMember}, {UserID: aid, TeamID: b.ID, ManualRole: model.TeamMember}} {
		if err = service.access.SetManualRole(t.Context(), aid, grant.TeamID, grant.UserID, grant.ManualRole); err != nil {
			t.Fatal(err)
		}
	}
	if err = model.SeedShared(db, "SharedDefault", "test/model"); err != nil {
		t.Fatal(err)
	}
	if err = model.Seed(db, "LegacyProfile", "test/local"); err != nil {
		t.Fatal(err)
	}
	var shared, legacy model.Profile
	db.Take(&shared, "shared_default = ?", true)
	db.Take(&legacy, "shared_default = ?", false)
	private := model.Profile{ID: model.ID(), Name: "PrivateTeamB", Model: "test/private", Version: 1, TeamID: &b.ID}
	if err = db.Create(&private).Error; err != nil {
		t.Fatal(err)
	}
	legacySession := model.Session{ProfileID: legacy.ID, Title: "LegacySecret", Repository: "https://github.com/NLstn/delegrove", Prompt: "LegacyPrompt", RunnerMode: "demo"}
	if err = db.Create(&legacySession).Error; err != nil {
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
		if cookie != nil {
			req.AddCookie(cookie)
		}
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
	createBody := func(team, profile uuid.UUID, title string) string {
		p, _ := json.Marshal(map[string]string{"Title": title, "Repository": "https://github.com/NLstn/delegrove", "Prompt": title + "-prompt", "ProfileID": profile.String(), "TeamID": team.String()})
		return string(p)
	}
	create := func(cookie *http.Cookie, team, profile uuid.UUID, title string) model.Session {
		t.Helper()
		res := request(cookie, team, "POST", "/odata/Sessions", createBody(team, profile, title), 201)
		var s model.Session
		if err := json.Unmarshal(res.Body.Bytes(), &s); err != nil || s.ID == uuid.Nil {
			t.Fatalf("invalid created row: %s (%v)", res.Body, err)
		}
		return s
	}
	request(nil, a.ID, "GET", "/odata/Sessions", "", 401)
	request(eve, a.ID, "GET", "/odata/Sessions", "", 403)
	request(alice, a.ID, "GET", "/odata/$metadata", "", 200)
	forged := httptest.NewRequest("POST", "/odata/Sessions", strings.NewReader("{}"))
	forged.AddCookie(alice)
	forged.Header.Set("Origin", "https://elsewhere.example.test")
	forged.Header.Set("X-Delegrove-Team", a.ID.String())
	bad := httptest.NewRecorder()
	handler.ServeHTTP(bad, forged)
	if bad.Code != 403 {
		t.Fatalf("cross-origin mutation accepted: %d", bad.Code)
	}
	request(alice, a.ID, "POST", "/odata/Sessions", createBody(b.ID, shared.ID, "WrongTeam"), 400)
	request(alice, a.ID, "POST", "/odata/Sessions", strings.Replace(createBody(a.ID, shared.ID, "Spoof"), "{", `{"OwnerID":"`+bid.String()+`",`, 1), 400)
	request(alice, a.ID, "POST", "/odata/Sessions", createBody(a.ID, private.ID, "InaccessibleProfile"), 400)
	request(alice, a.ID, "POST", "/odata/Sessions", createBody(a.ID, legacy.ID, "LegacyProfile"), 400)
	if err = db.Callback().Create().Before("gorm:create").Register("test:fail-shared-event", func(tx *gorm.DB) {
		if tx.Statement.Table == "session_events" {
			tx.AddError(errors.New("injected event failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	request(alice, a.ID, "POST", "/odata/Sessions", createBody(a.ID, shared.ID, "RolledBack"), 500)
	if err = db.Callback().Create().Remove("test:fail-shared-event"); err != nil {
		t.Fatal(err)
	}
	for _, set := range []string{"Sessions", "Executions", "SessionEvents"} {
		res := request(alice, a.ID, "GET", "/odata/"+set+"/$count", "", 200)
		if strings.TrimSpace(res.Body.String()) != "0" {
			t.Fatalf("partial shared create leaked: %s %s", set, res.Body)
		}
	}
	sa := create(alice, a.ID, shared.ID, "AliceSecret")
	sb := create(bob, a.ID, shared.ID, "BobSecret")
	se := create(eve, b.ID, private.ID, "EveSecret")
	sother := create(alice, b.ID, private.ID, "AliceOtherTeam")
	if sa.OwnerID == nil || *sa.OwnerID != aid || sa.TeamID == nil || *sa.TeamID != a.ID || sa.RunnerMode != "shared" {
		t.Fatalf("invalid owner, team or mode: %+v", sa)
	}
	if err = db.Where("id = ?", sa.ID).First(&sa).Error; err != nil || sa.OwnerID == nil || *sa.OwnerID != aid {
		t.Fatalf("persisted owner invalid: %+v (%v)", sa, err)
	}
	var execution model.Execution
	var event model.SessionEvent
	if err = db.Take(&execution, "session_id = ?", sa.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err = db.Take(&event, "session_id = ?", sa.ID).Error; err != nil {
		t.Fatal(err)
	}
	if execution.OwnerID == nil || *execution.OwnerID != aid || event.OwnerID == nil || *event.OwnerID != aid || execution.TeamID == nil || *execution.TeamID != a.ID || event.TeamID == nil || *event.TeamID != a.ID {
		t.Fatal("child ownership not inherited")
	}
	for _, path := range []string{"/odata/Sessions", "/odata/Sessions?$expand=Profile,Executions,Events", "/odata/Sessions?$filter=" + url.QueryEscape("Title eq 'AliceSecret' or Title ne 'AliceSecret'"), "/odata/Sessions?$count=true", "/odata/Sessions?$apply=aggregate($count%20as%20Total)"} {
		res := request(alice, a.ID, "GET", path, "", 200)
		body := res.Body.String()
		for _, forbidden := range []string{"BobSecret", "EveSecret", "AliceOtherTeam", "LegacySecret", sb.ID.String(), se.ID.String(), sother.ID.String()} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("%s leaked %q: %s", path, forbidden, body)
			}
		}
		if strings.Contains(path, "$apply") {
			if !strings.Contains(body, `"Total":1`) {
				t.Fatalf("aggregate not scoped: %s", body)
			}
		} else if !strings.Contains(body, "AliceSecret") {
			t.Fatalf("owner record missing: %s", body)
		}
	}
	for _, set := range []string{"Sessions", "Executions", "SessionEvents"} {
		res := request(alice, a.ID, "GET", "/odata/"+set+"/$count", "", 200)
		if strings.TrimSpace(res.Body.String()) != "1" {
			t.Fatalf("wrong %s count: %s", set, res.Body)
		}
	}
	path := "/odata/Sessions(" + sa.ID.String() + ")"
	for _, p := range []string{path, path + "/Profile", path + "/Events", path + "/Executions", path + "/Events/$count", "/odata/Executions(" + execution.ID.String() + ")", "/odata/SessionEvents(" + event.ID.String() + ")"} {
		request(alice, a.ID, "GET", p, "", 200)
		request(bob, a.ID, "GET", p, "", 404)
	}
	// The retained result UI discovers only the selected session's latest
	// successful execution through this exact navigation query. Even with
	// a guessed UUID, the second user cannot discover an execution ID.
	resultQuery := path + "/Executions?" + (url.Values{"$filter": {"Status eq 'succeeded'"}, "$orderby": {"CreatedAt desc,ID desc"}, "$top": {"1"}}).Encode()
	request(bob, a.ID, "GET", resultQuery, "", 404)
	request(alice, b.ID, "GET", resultQuery, "", 404)
	if err = db.Model(&model.Execution{}).Where("id = ?", execution.ID).Update("status", model.Succeeded).Error; err != nil {
		t.Fatal(err)
	}
	found := request(alice, a.ID, "GET", resultQuery, "", 200)
	var resultRows struct {
		Value []model.Execution `json:"value"`
	}
	if err = json.Unmarshal(found.Body.Bytes(), &resultRows); err != nil || len(resultRows.Value) != 1 || resultRows.Value[0].ID != execution.ID || resultRows.Value[0].SessionID != sa.ID {
		t.Fatalf("retained result execution lookup failed: %v %s", err, found.Body.String())
	}
	if err = db.Model(&model.Execution{}).Where("id = ?", execution.ID).Update("status", model.Queued).Error; err != nil {
		t.Fatal(err)
	}
	request(alice, a.ID, "GET", "/odata/Sessions("+sb.ID.String()+")", "", 404)
	request(alice, a.ID, "GET", "/odata/Sessions("+legacySession.ID.String()+")", "", 404)
	request(alice, b.ID, "GET", path, "", 404)
	profiles := request(alice, a.ID, "GET", "/odata/Profiles", "", 200).Body.String()
	if !strings.Contains(profiles, "SharedDefault") || strings.Contains(profiles, "LegacyProfile") || strings.Contains(profiles, "PrivateTeamB") {
		t.Fatalf("incorrect profile listing: %s", profiles)
	}
	request(alice, a.ID, "GET", "/odata/Profiles("+private.ID.String()+")", "", 404)
	request(alice, a.ID, "GET", "/odata/Profiles("+legacy.ID.String()+")", "", 404)
	request(bob, a.ID, "PATCH", path, `{"Title":"No"}`, 404)
	request(bob, a.ID, "POST", path+"/Delegrove.Cancel", `{}`, 404)
	request(alice, a.ID, "PATCH", path, `{"TeamID":"`+b.ID.String()+`"}`, 400)
	// Simulate a revocation after middleware authorization but before the
	// transaction writes the title. The update must fail and roll back.
	if err = db.Callback().Update().Before("gorm:before_update").Register("test:revoke-before-title", func(tx *gorm.DB) {
		if tx.Statement.Table == "sessions" {
			if e := tx.Session(&gorm.Session{NewDB: true}).Model(&model.User{}).Where("id = ?", aid).UpdateColumn("suspended", true).Error; e != nil {
				tx.AddError(e)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	request(alice, a.ID, "PATCH", path, `{"Title":"ShouldNotPersist"}`, 500)
	if err = db.Callback().Update().Remove("test:revoke-before-title"); err != nil {
		t.Fatal(err)
	}
	var unchanged model.Session
	if err = db.Take(&unchanged, "id = ?", sa.ID).Error; err != nil || unchanged.Title != "AliceSecret" {
		t.Fatalf("title mutation was not rolled back: %+v %v", unchanged, err)
	}
	request(alice, a.ID, "PATCH", path, `{"Title":"Renamed"}`, 204)
	request(alice, a.ID, "POST", path+"/Delegrove.Cancel", `{}`, 204)
	request(alice, a.ID, "POST", path+"/Delegrove.Cancel", `{}`, 204)
	for _, p := range []string{"/odata/$all", "/odata/$crossjoin(Sessions,Executions)", "/odata/$entity?id=" + sa.ID.String(), path + "/Executions(" + execution.ID.String() + ")"} {
		request(alice, a.ID, "GET", p, "", 405)
	}
	async := httptest.NewRequest("GET", "/odata/Sessions", nil)
	async.AddCookie(alice)
	async.Header.Set("X-Delegrove-Team", a.ID.String())
	async.Header.Set("Prefer", "respond-async")
	ar := httptest.NewRecorder()
	handler.ServeHTTP(ar, async)
	if ar.Code != 405 {
		t.Fatalf("async unexpectedly allowed: %d", ar.Code)
	}
	request(alice, a.ID, "POST", "/odata/$batch", `{}`, 405)
	// An expired managed grant must not restore access after removal.
	if err = service.access.SetManualRole(t.Context(), aid, a.ID, bid, ""); err != nil {
		t.Fatal(err)
	}
	request(bob, a.ID, "GET", "/odata/Sessions", "", 403)
	expires := time.Now().Add(-time.Minute)
	if err = db.Create(&model.Membership{UserID: bid, TeamID: a.ID, ManagedRole: model.TeamAdmin, ManagedUntil: &expires}).Error; err != nil {
		t.Fatal(err)
	}
	request(bob, a.ID, "GET", "/odata/Sessions", "", 403)
	// The old loopback API cannot see shared sessions even on the same database.
	local, err := api.New(db, "demo")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	local.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	if rec.Code != 404 {
		t.Fatalf("local path exposed shared session: %d %s", rec.Code, rec.Body)
	}
}

// Opt in only with a disposable PostgreSQL test database; use a unique schema
// so repeats and parallel test runs cannot modify other test records.
func ownershipTestDB(t *testing.T) (*gorm.DB, error) {
	t.Helper()
	dsn := os.Getenv("DELEGROVE_TEST_POSTGRES")
	if dsn == "" {
		db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "ownership.db")), &gorm.Config{})
		if err != nil {
			return nil, err
		}
		pool, err := db.DB()
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { _ = pool.Close() })
		return db, odatasqlite.Configure(db)
	}
	admin, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		return nil, err
	}
	pool, err := admin.DB()
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = pool.Close() })
	schema := "test_ownership_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if err = admin.Exec("CREATE SCHEMA " + schema).Error; err != nil {
		return nil, err
	}
	t.Cleanup(func() {
		if err := admin.Exec("DROP SCHEMA " + schema + " CASCADE").Error; err != nil {
			t.Error(err)
		}
	})
	parsed, err := url.Parse(dsn)
	if err != nil {
		return nil, err
	}
	q := parsed.Query()
	q.Set("search_path", schema)
	parsed.RawQuery = q.Encode()
	db, err := gorm.Open(postgres.Open(parsed.String()), &gorm.Config{})
	if err != nil {
		return nil, err
	}
	testPool, err := db.DB()
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = testPool.Close() })
	return db, nil
}
