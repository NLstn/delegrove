package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestUsageHTTPScopes(t *testing.T) {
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
	eve, eid := signIn("outsider")
	if err = service.access.Bootstrap(t.Context(), "fixture", f.URL, "alice"); err != nil {
		t.Fatal(err)
	}
	a, err := service.access.CreateTeam(t.Context(), aid, "usage-a", "Usage A")
	if err != nil {
		t.Fatal(err)
	}
	b, err := service.access.CreateTeam(t.Context(), aid, "usage-b", "Usage B")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []model.Membership{{UserID: aid, TeamID: a.ID, ManualRole: model.TeamMember}, {UserID: bid, TeamID: a.ID, ManualRole: model.TeamAdmin}, {UserID: eid, TeamID: a.ID, ManualRole: model.TeamMember}, {UserID: aid, TeamID: b.ID, ManualRole: model.TeamMember}} {
		if err = service.access.SetManualRole(t.Context(), aid, g.TeamID, g.UserID, g.ManualRole); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Add(-time.Minute)
	start := now.Add(-10 * time.Minute)
	size := model.RunnerSize{Name: "medium", CPUMilli: 1000, MemoryMiB: 2048, ScratchMiB: 4096, Processes: 128, WeightMilli: 2000}
	s := model.Session{OwnerID: &eid, TeamID: &a.ID, RunnerMode: "shared", RunnerSize: "medium", RunnerSizeRevision: size.RevisionDigest(), RunnerWeightMilli: 2000}
	s.ID = uuid.New()
	s.CreatedAt = start.Add(-5 * time.Minute)
	e := model.Execution{OwnerID: &eid, TeamID: &a.ID, SessionID: s.ID, StartedAt: &start, CreatedAt: s.CreatedAt}
	e.ID = uuid.New()
	if err = model.RecordExecutionUsage(db, s, e, model.UsageEnd{Reserved: true, At: now, WorkStartedAt: &start, Outcome: model.Succeeded, Reason: model.UsageCompleted}); err != nil {
		t.Fatal(err)
	}
	call := func(cookie *http.Cookie, team uuid.UUID, status int) access.UsageView {
		t.Helper()
		req := httptest.NewRequest("GET", "/access/usage?team="+team.String(), nil)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		service.AccessHandler().ServeHTTP(rec, req)
		if rec.Code != status || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("usage status/header: %d %v %s", rec.Code, rec.Header(), rec.Body.String())
		}
		var view access.UsageView
		if status == 200 {
			if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
				t.Fatal(err)
			}
		}
		return view
	}
	call(nil, a.ID, 401)
	call(bob, b.ID, 403)
	personal := call(eve, a.ID, 200)
	if personal.Team != nil || len(personal.Recent) != 1 || personal.Recent[0].ExecutionID != e.ID || personal.Personal.WeightedMinutes == nil || *personal.Personal.WeightedMinutes != 20 || personal.Personal.MeasuredCPUSeconds != nil {
		t.Fatalf("invalid personal view: %#v", personal)
	}
	admin := call(bob, a.ID, 200)
	if admin.Team == nil || admin.Team.Executions != 1 || admin.Team.WeightedMinutes == nil || *admin.Team.WeightedMinutes != 20 || len(admin.Recent) != 0 || admin.Personal.Executions != 0 {
		t.Fatalf("invalid admin view: %#v", admin)
	}
	if err = service.access.SetManualRole(t.Context(), aid, a.ID, bid, model.TeamMember); err != nil {
		t.Fatal(err)
	}
	if v := call(bob, a.ID, 200); v.Team != nil {
		t.Fatal("demoted administrator retained team receipt access")
	}
	if v := call(alice, b.ID, 200); v.Team == nil || v.Team.Executions != 0 {
		t.Fatal("other team receipts leaked")
	}
}
