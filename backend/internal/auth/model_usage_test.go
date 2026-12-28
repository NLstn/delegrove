package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func TestModelUsageHTTPScopesAndExactTotals(t *testing.T) {
	f := newFixture(t)
	db, e := ownershipTestDB(t)
	if e != nil {
		t.Fatal(e)
	}
	if e = model.Migrate(db); e != nil {
		t.Fatal(e)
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
	if e = service.access.Bootstrap(t.Context(), "fixture", f.URL, "alice"); e != nil {
		t.Fatal(e)
	}
	a, e := service.access.CreateTeam(t.Context(), aid, "model-usage-a", "Usage A")
	if e != nil {
		t.Fatal(e)
	}
	b, e := service.access.CreateTeam(t.Context(), aid, "model-usage-b", "Usage B")
	if e != nil {
		t.Fatal(e)
	}
	for _, grant := range []model.Membership{{UserID: aid, TeamID: a.ID, ManualRole: model.TeamMember}, {UserID: bid, TeamID: a.ID, ManualRole: model.TeamAdmin}, {UserID: eid, TeamID: a.ID, ManualRole: model.TeamMember}, {UserID: aid, TeamID: b.ID, ManualRole: model.TeamMember}} {
		if e = service.access.SetManualRole(t.Context(), aid, grant.TeamID, grant.UserID, grant.ManualRole); e != nil {
			t.Fatal(e)
		}
	}
	now := time.Now().UTC().Add(-time.Minute)
	profile := model.Profile{ID: uuid.New(), Name: "fixture", Model: "small", SharedDefault: true}
	if e = db.Create(&profile).Error; e != nil {
		t.Fatal(e)
	}
	session := func(owner, team uuid.UUID) uuid.UUID {
		t.Helper()
		s := model.Session{ID: uuid.New(), OwnerID: &owner, TeamID: &team, RunnerMode: "shared", ProfileID: profile.ID, CreatedAt: now.Add(-time.Hour), Status: model.Succeeded}
		if e := db.Session(&gorm.Session{SkipHooks: true}).Create(&s).Error; e != nil {
			t.Fatal(e)
		}
		return s.ID
	}
	own, foreign, other := session(eid, a.ID), session(bid, a.ID), session(aid, b.ID)
	receipt := func(owner, team, sid uuid.UUID, amount *string, status string, at time.Time) {
		t.Helper()
		execID := uuid.New()
		callID := uuid.New()
		attempt := model.InferenceAttempt{ID: uuid.New(), OwnerID: owner, TeamID: team, SessionID: sid, ExecutionID: execID, ModelAlias: "small", State: "completed", GatewayCallID: &callID, StartedAt: at.Add(-time.Second), FinishedAt: &at, GatewayKeyDigest: "private-gateway-key-hash", GatewayUser: "private-upstream-identity", GatewayTeam: "private-upstream-team"}
		if e := db.Create(&attempt).Error; e != nil {
			t.Fatal(e)
		}
		if status == "" {
			return
		}
		row := model.InferenceUsage{AttemptID: attempt.ID, OwnerID: owner, TeamID: team, SessionID: sid, ExecutionID: execID, ModelAlias: "small", SpendUSD: amount, CheckStatus: status, LastCheckedAt: now, CheckCount: 1}
		if amount != nil {
			p, c, n := int64(12), int64(8), int64(20)
			row.PromptTokens = &p
			row.CompletionTokens = &c
			row.TotalTokens = &n
			row.ObservedAt = &at
		}
		if e := db.Create(&row).Error; e != nil {
			t.Fatal(e)
		}
	}
	v1, v2, v3, zero := "0.00000000000000000000123", "2e-8", "0.1", "0"
	receipt(eid, a.ID, own, &v1, model.ModelUsageObserved, now)
	receipt(eid, a.ID, own, &v2, model.ModelUsageMissing, now.Add(-time.Second))
	receipt(eid, a.ID, own, nil, "", now.Add(-2*time.Second))
	receipt(bid, a.ID, foreign, &v3, model.ModelUsageObserved, now)
	receipt(aid, b.ID, other, &zero, model.ModelUsageObserved, now)
	receipt(eid, a.ID, own, &v3, model.ModelUsageObserved, now.Add(-31*24*time.Hour))
	call := func(cookie *http.Cookie, team, sid uuid.UUID, want int) access.ModelUsageView {
		t.Helper()
		path := "/access/model-usage?team=" + team.String()
		if sid != uuid.Nil {
			path += "&session=" + sid.String()
		}
		r := httptest.NewRequest("GET", path, nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		service.AccessHandler().ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected response %d: %s", w.Code, w.Body.String())
		}
		for _, private := range []string{"private-gateway-key-hash", "private-upstream-identity", "private-upstream-team", "gatewayCallId"} {
			if strings.Contains(w.Body.String(), private) {
				t.Fatal("private receipt information leaked")
			}
		}
		var view access.ModelUsageView
		if want == 200 {
			if e := json.Unmarshal(w.Body.Bytes(), &view); e != nil {
				t.Fatal(e)
			}
		}
		return view
	}
	call(nil, a.ID, uuid.Nil, 401)
	call(bob, b.ID, uuid.Nil, 403)
	call(bob, a.ID, own, 403)
	personal := call(eve, a.ID, own, 200)
	if personal.Team != nil || personal.SessionID == nil || *personal.SessionID != own || personal.Personal.Attempts != 3 || personal.Personal.Known != 2 || personal.Personal.Unknown != 1 || personal.Personal.StaleKnown != 1 || personal.Personal.SpendUSD == nil || *personal.Personal.SpendUSD != "0.00000002000000000000123" || personal.Personal.TotalTokens == nil || *personal.Personal.TotalTokens != "40" || len(personal.Recent) != 3 {
		t.Fatal("incorrect bounded exact personal/session report", personal.Personal)
	}
	if personal.Recent[2].SpendUSD != nil || personal.Recent[2].CheckStatus != "not_checked" {
		t.Fatal("missing value reported as observed zero")
	}
	admin := call(bob, a.ID, uuid.Nil, 200)
	if admin.Team == nil || admin.Team.Attempts != 4 || admin.Team.Known != 3 || admin.Team.SpendUSD == nil || *admin.Team.SpendUSD != "0.10000002000000000000123" || len(admin.Recent) != 1 || admin.Recent[0].SessionID != foreign {
		t.Fatal("team admin aggregate or private recent access wrong", admin.Team)
	}
	empty := call(alice, a.ID, uuid.Nil, 200)
	if empty.Personal.SpendUSD != nil || empty.Personal.Known != 0 || len(empty.Recent) != 0 {
		t.Fatal("unknown empty personal spend not null")
	}
	free := call(alice, b.ID, uuid.Nil, 200)
	if free.Personal.SpendUSD == nil || *free.Personal.SpendUSD != "0" || free.Personal.Known != 1 {
		t.Fatal("verified zero spend lost")
	}
	if e = service.access.SetManualRole(t.Context(), aid, a.ID, bid, model.TeamMember); e != nil {
		t.Fatal(e)
	}
	if demoted := call(bob, a.ID, uuid.Nil, 200); demoted.Team != nil {
		t.Fatal("demoted admin retained aggregate")
	}
	if e = service.access.SetManualRole(t.Context(), aid, a.ID, eid, ""); e != nil {
		t.Fatal(e)
	}
	call(eve, a.ID, uuid.Nil, 403)
}
