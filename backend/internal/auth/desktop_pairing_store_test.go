package auth

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/api"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Uses separate non-DDL login/pools for two API replicas in the exact
// disposable schema. They have only the managed API pairing permissions,
// not the private journal, management view, worker or provider credentials.
func desktopPairingReplica(t *testing.T, admin *gorm.DB) *desktopPairingStore {
	t.Helper()
	var schema string
	if e := admin.Raw("SELECT current_schema()").Scan(&schema).Error; e != nil ||
		!strings.HasPrefix(schema, "test_ownership_") {
		t.Fatal("not a disposable fixture schema")
	}
	role := "desktop_fixture_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	password := strings.ReplaceAll(uuid.NewString(), "-", "")
	must := func(q string) {
		t.Helper()
		if e := admin.Exec(q).Error; e != nil {
			t.Fatal("synthetic role provisioning failed")
		}
	}
	must("CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "'")
	t.Cleanup(func() {
		must("DROP OWNED BY " + role)
		must("DROP ROLE " + role)
	})
	must("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
	must("GRANT SELECT ON schema_revisions,access_policies,access_epochs,users,memberships,browser_sessions,sessions,executions,execution_workspaces TO " + role)
	must("GRANT UPDATE(revision) ON access_policies TO " + role)
	must("GRANT SELECT,INSERT,UPDATE,DELETE ON desktop_pairing_attempts,owner_stream_leases TO " + role)
	dsn, e := url.Parse(os.Getenv("DELEGROVE_TEST_POSTGRES"))
	if e != nil {
		t.Fatal(e)
	}
	dsn.User = url.UserPassword(role, password)
	q := dsn.Query()
	q.Set("search_path", schema)
	dsn.RawQuery = q.Encode()
	db, e := gorm.Open(postgres.Open(dsn.String()), &gorm.Config{Logger: logger.Discard})
	if e != nil {
		t.Fatal("fixture role login failed")
	}
	pool, e := db.DB()
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = pool.Close() })
	store, e := newDesktopPairingStore(db)
	if e != nil {
		t.Fatal("exact API pairing role denied")
	}
	return store
}

func TestDesktopPairingPostgreSQL(t *testing.T) {
	if os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	db, e := ownershipTestDB(t)
	if e != nil {
		t.Fatal(e)
	}
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(model.MigrateManaged(db))
	if _, e = newDesktopPairingStore(db); !errors.Is(e, errDesktopPairing) {
		t.Fatal("schema owner accepted as API runtime")
	}
	a, b := desktopPairingReplica(t, db), desktopPairingReplica(t, db)
	f := newFixture(t)
	service := newTestService(t, f, db, f.URL)
	h := service.Handler()
	signIn := func(code string) (*http.Cookie, uuid.UUID) {
		t.Helper()
		attempt, state := startLogin(t, h, f)
		cookie := finishLogin(t, h, attempt, state, code, "/")
		return cookie, uuid.MustParse(whoAmI(t, h, cookie).ID)
	}
	alice, aid := signIn("valid")
	bob, bid := signIn("same-email")
	must(service.access.Bootstrap(t.Context(), "test", f.URL, "alice"))
	team, e := service.access.CreateTeam(t.Context(), aid, "desktop-a", "Desktop A")
	must(e)
	other, e := service.access.CreateTeam(t.Context(), aid, "desktop-b", "Desktop B")
	must(e)
	for _, id := range []uuid.UUID{aid, bid} {
		must(service.access.SetManualRole(t.Context(), aid, team.ID, id, model.TeamMember))
		must(service.access.SetManualRole(t.Context(), aid, other.ID, id, model.TeamMember))
	}
	as, bs, wrongTeam := model.Scope{Owner: aid, Team: team.ID}, model.Scope{Owner: bid, Team: team.ID}, model.Scope{Owner: aid, Team: other.ID}
	// The login projections are from actual fixture OIDC cookie authentication,
	// not synthetic login IDs supplied by the socket.
	login := func(cookie *http.Cookie, teamID uuid.UUID) model.ManagementLogin {
		t.Helper()
		var result model.ManagementLogin
		proxy := service.Tasks(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var e error
			result, e = service.CurrentManagementLogin(r)
			if e != nil {
				w.WriteHeader(401)
				return
			}
			w.WriteHeader(204)
		}))
		r := httptest.NewRequest("GET", "/synthetic-pairing-fixture", nil)
		r.Header.Set("X-Delegrove-Team", teamID.String())
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, r)
		if w.Code != 204 {
			t.Fatal("fixture browser login denied")
		}
		return result
	}
	al, bl := login(alice, team.ID), login(bob, team.ID)
	// Pairing rows are not an OData entity or metadata surface.
	apiHandler, e := api.NewShared(db)
	must(e)
	for _, path := range []string{"/odata/$metadata", "/odata/DesktopPairingAttempts", "/odata/desktop_pairing_attempts", "/odata/OwnerStreamLeases", "/odata/owner_stream_leases"} {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("X-Delegrove-Team", team.ID.String())
		r.AddCookie(alice)
		w := httptest.NewRecorder()
		service.Tasks(apiHandler).ServeHTTP(w, r)
		if path == "/odata/$metadata" {
			body := strings.ToLower(w.Body.String())
			if w.Code != 200 || strings.Contains(body, "desktoppairing") || strings.Contains(body, "desktop_pairing") || strings.Contains(body, "socketdigest") || strings.Contains(body, "codedigest") || strings.Contains(body, "ownerstreamlease") || strings.Contains(body, "owner_stream_lease") {
				t.Fatal("pairing metadata exposed")
			}
		} else if w.Code != 404 && w.Code != 405 {
			t.Fatal("private pairing route exposed", w.Code)
		}
	}
	binding := "sha256:" + strings.Repeat("a", 64)
	profile := model.Profile{ID: uuid.New(), Name: "fixture", Model: "fixture", Version: 1, SharedDefault: true}
	rows := db.Session(&gorm.Session{SkipHooks: true})
	must(rows.Create(&profile).Error)
	session, execution := uuid.New(), uuid.New()
	must(rows.Create(&model.Session{ID: session, ProfileID: profile.ID, ProfileVersion: 1, OwnerID: &aid, TeamID: &team.ID, RunnerMode: "shared", ExecutionAdapter: model.WorkspaceAdapter, ExecutionBinding: binding, Title: "fixture", Status: model.Running}).Error)
	makeExecution := func(id uuid.UUID, at time.Time, fence int64) {
		t.Helper()
		must(rows.Create(&model.Execution{ID: id, SessionID: session, OwnerID: &aid, TeamID: &team.ID, Status: model.Running, CreatedAt: at}).Error)
		must(rows.Create(&model.ExecutionWorkspace{ExecutionID: id, SessionID: session, OwnerID: aid, TeamID: team.ID, Binding: binding, LaunchHolderID: uuid.New(), LaunchFence: fence, AgentRunMode: env.WorkspaceInteractiveV1, ClaimName: "fixture-" + id.String(), NamespaceUID: "fixture"}).Error)
	}
	makeExecution(execution, time.Now(), 3)
	ctx := t.Context()
	denied := func(e error) {
		t.Helper()
		if !errors.Is(e, errDesktopPairing) {
			t.Fatal("pairing should fail with generic denial")
		}
	}
	pending := func(id uuid.UUID) desktopPending {
		t.Helper()
		p, e := a.start(ctx, id, 42)
		must(e)
		return p
	}
	review := func(p desktopPending, scope model.Scope, current model.ManagementLogin) string {
		t.Helper()
		v, e := b.preview(ctx, p.id, scope, current, binding)
		must(e)
		if v.SessionID != session || v.ExecutionID == uuid.Nil || v.Title != "fixture" || len(v.ReviewDigest) != 64 || v.ExpiresMillis <= time.Now().UnixMilli() {
			t.Fatal("invalid owner review")
		}
		raw, e := json.Marshal(v)
		must(e)
		if strings.Contains(string(raw), current.ID.String()) || strings.Contains(string(raw), p.code) || strings.Contains(string(raw), "socket") {
			t.Fatal("private pairing data in browser preview")
		}
		return v.ReviewDigest
	}
	approve := func(p desktopPending) {
		t.Helper()
		must(b.approve(ctx, p.id, p.code, review(p, as, al), as, al, binding))
	}
	claim := func(p desktopPending) desktopPairingGrant {
		t.Helper()
		g, e := a.claim(ctx, p.id, p.proof)
		must(e)
		return g
	}

	unknown := pending(uuid.New())
	_, e = b.preview(ctx, unknown.id, as, al, binding)
	denied(e)
	denied(b.approve(ctx, unknown.id, unknown.code, "", as, al, binding))
	must(a.cancel(ctx, unknown.id, unknown.proof))
	p := pending(session)
	var stored model.DesktopPairingAttempt
	must(db.Take(&stored, "id=?", p.id).Error)
	if stored.OwnerID != nil || stored.LoginID != nil || stored.CodeDigest == p.code || stored.SocketDigest == hex.EncodeToString(p.proof[:]) ||
		len(stored.CodeDigest) != 64 || len(stored.SocketDigest) != 64 {
		t.Fatal("preapproval row includes identity or raw proof/code")
	}
	raw, e := json.Marshal(stored)
	if e != nil || string(raw) != "{}" {
		t.Fatal("pairing state has a public JSON projection")
	}
	_, e = a.claim(ctx, p.id, p.proof)
	denied(e)
	_, e = a.check(ctx, p.id, p.proof)
	denied(e)
	_, e = b.preview(ctx, p.id, bs, bl, binding)
	denied(e)
	_, e = b.preview(ctx, p.id, wrongTeam, al, binding)
	denied(e)
	denied(b.approve(ctx, p.id, p.code, review(p, as, al), bs, bl, binding))
	denied(b.approve(ctx, p.id, p.code, review(p, as, al), wrongTeam, al, binding))
	denied(b.approve(ctx, p.id, p.code, review(p, as, al), as, bl, binding))
	denied(b.approve(ctx, p.id, p.code, review(p, as, al), as, al, "sha256:"+strings.Repeat("b", 64)))

	wrong := "00000000"
	if p.code == wrong {
		wrong = "11111111"
	}
	denied(a.approve(ctx, p.id, wrong, review(p, as, al), as, al, binding))
	must(db.Take(&stored, "id=?", p.id).Error)
	if stored.Attempts != 1 {
		t.Fatal("correct owner wrong code did not commit attempt, or foreign intent charged")
	}
	// Concurrent approval/claim from independent API-role pools must
	// produce exactly one committed proof, never a transferable bearer.
	race := func(fn func(*desktopPairingStore) error) {
		t.Helper()
		var wg sync.WaitGroup
		results := make(chan error, 2)
		for _, replica := range []*desktopPairingStore{a, b} {
			wg.Add(1)
			go func(s *desktopPairingStore) { defer wg.Done(); results <- fn(s) }(replica)
		}
		wg.Wait()
		close(results)
		success := 0
		for e := range results {
			if e == nil {
				success++
			} else {
				denied(e)
			}
		}
		if success != 1 {
			t.Fatal("expected exactly one committed transition")
		}
	}
	pendingDeadline := stored.ExpiresAt
	reviewed := review(p, as, al)
	race(func(s *desktopPairingStore) error { return s.approve(ctx, p.id, p.code, reviewed, as, al, binding) })
	must(db.Take(&stored, "id=?", p.id).Error)
	if !stored.ExpiresAt.Equal(pendingDeadline) || stored.ClaimedAt != nil {
		t.Fatal("unclaimed approval extended the challenge lifetime")
	}
	otherSocket := pending(session)
	_, e = b.claim(ctx, p.id, otherSocket.proof)
	denied(e)
	denied(b.cancel(ctx, p.id, otherSocket.proof))
	must(a.cancel(ctx, otherSocket.id, otherSocket.proof))
	race(func(s *desktopPairingStore) error { _, e := s.claim(ctx, p.id, p.proof); return e })
	grant, e := a.check(ctx, p.id, p.proof)
	must(e)
	if grant.scope.OwnerID != aid || grant.scope.TeamID != team.ID || grant.scope.SessionID != session ||
		grant.scope.ExecutionID != execution || grant.scope.Fence != 3 || grant.login.ID != al.ID || grant.after != 42 || grant.binding != binding {
		t.Fatal("grant differs from exact original bound target")
	}
	must(db.Take(&stored, "id=?", p.id).Error)
	if stored.ClaimedAt == nil || !stored.ExpiresAt.Equal(grant.expiresAt) ||
		stored.ExpiresAt.Sub(*stored.ClaimedAt) > desktopLiveLifetime ||
		!stored.ExpiresAt.After(pendingDeadline) || stored.ExpiresAt.After(al.ExpiresAt) {
		t.Fatal("one-use claim did not establish the bounded active deadline")
	}
	secondCheck, e := b.check(ctx, p.id, p.proof)
	must(e)
	if !secondCheck.expiresAt.Equal(grant.expiresAt) {
		t.Fatal("a replay check refreshed the deadline")
	}
	// Remove then regrant before the next check: the access-epoch tombstone
	// prevents a disconnected/stale native stream from silently reauthorizing.
	must(service.access.SetManualRole(ctx, aid, team.ID, aid, ""))
	must(service.access.SetManualRole(ctx, aid, team.ID, aid, model.TeamMember))
	_, e = b.check(ctx, p.id, p.proof)
	denied(e)
	must(a.cancel(ctx, p.id, p.proof))

	// The longer native window never outlives the original browser login.
	// Only this disposable fixture shortens/restores the login timestamp.
	must(db.Exec("UPDATE browser_sessions SET expires_at=clock_timestamp()+interval '60 seconds' WHERE management_id=?", al.ID).Error)
	p = pending(session)
	approve(p)
	shortGrant := claim(p)
	if shortGrant.expiresAt.After(shortGrant.login.ExpiresAt) ||
		shortGrant.expiresAt.Sub(shortGrant.observedAt) > time.Minute {
		t.Fatal("native lifetime exceeded original login")
	}
	must(db.Exec("UPDATE browser_sessions SET expires_at=? WHERE management_id=?", al.ExpiresAt, al.ID).Error)
	unchanged, e := a.check(ctx, p.id, p.proof)
	must(e)
	if !unchanged.expiresAt.Equal(shortGrant.expiresAt) {
		t.Fatal("browser login extension refreshed native lifetime")
	}
	must(db.Model(&model.DesktopPairingAttempt{}).Where("id=?", p.id).UpdateColumn("expires_at", gorm.Expr("clock_timestamp()-interval '1 second'")).Error)
	_, e = b.check(ctx, p.id, p.proof)
	denied(e)
	must(a.cancel(ctx, p.id, p.proof))

	// Model automatic managed-membership expiry without an epoch update.
	// Only the disposable fixture moves this timestamp; real expiry is
	// checked against current time on every authorization.
	must(db.Model(&model.Membership{}).Where("user_id=? AND team_id=?", aid, team.ID).Updates(map[string]any{
		"manual_role": "", "managed_role": model.TeamMember, "managed_until": gorm.Expr("clock_timestamp()+interval '1 minute'"),
	}).Error)
	p = pending(session)
	approve(p)
	_ = claim(p)
	must(db.Model(&model.Membership{}).Where("user_id=? AND team_id=?", aid, team.ID).UpdateColumn("managed_until", gorm.Expr("clock_timestamp()-interval '1 second'")).Error)
	_, e = a.check(ctx, p.id, p.proof)
	denied(e)
	must(a.cancel(ctx, p.id, p.proof))
	must(service.access.SetManualRole(ctx, aid, team.ID, aid, model.TeamMember))
	p = pending(session)
	cancelledReview := review(p, as, al)
	must(a.cancel(ctx, p.id, p.proof))
	denied(b.approve(ctx, p.id, p.code, cancelledReview, as, al, binding))

	p = pending(session)
	exhaustedReview := review(p, as, al)
	for range desktopAttemptLimit {
		wrong := "00000000"
		if p.code == wrong {
			wrong = "11111111"
		}
		denied(a.approve(ctx, p.id, wrong, exhaustedReview, as, al, binding))
	}
	denied(b.approve(ctx, p.id, p.code, exhaustedReview, as, al, binding))
	must(a.cancel(ctx, p.id, p.proof))
	p = pending(session)
	expiredReview := review(p, as, al)
	must(db.Model(&model.DesktopPairingAttempt{}).Where("id=?", p.id).UpdateColumn("expires_at", gorm.Expr("clock_timestamp()-interval '1 second'")).Error)
	denied(b.approve(ctx, p.id, p.code, expiredReview, as, al, binding))
	_, e = a.claim(ctx, p.id, p.proof)
	denied(e)
	// Expired state is swept on next bounded start; losing a socket cannot
	// preserve authority or require a cleanup receipt from the worker.
	p = pending(session)
	approve(p)
	_ = claim(p)
	stalePreview := pending(session)
	staleReview := review(stalePreview, as, al)
	newExecution := uuid.New()
	makeExecution(newExecution, time.Now().Add(time.Second), 4)
	denied(b.approve(ctx, stalePreview.id, stalePreview.code, staleReview, as, al, binding))
	must(a.cancel(ctx, stalePreview.id, stalePreview.proof))
	_, e = a.check(ctx, p.id, p.proof)
	denied(e)
	must(a.cancel(ctx, p.id, p.proof))

	p = pending(session)
	approve(p)
	g := claim(p)
	if g.scope.ExecutionID != newExecution {
		t.Fatal("new approval did not bind latest execution")
	}
	// Logout exact original cookie, then sign in again as the same account.
	// An approved/claimed socket cannot silently switch to that new login.
	res := authRequest(h, http.MethodPost, "/auth/logout", service.origin, alice)
	res.Body.Close()
	if res.StatusCode != 303 {
		t.Fatal("fixture logout failed")
	}
	fresh, _ := signIn("valid")
	freshLogin := login(fresh, team.ID)
	if freshLogin.ID == al.ID {
		t.Fatal("fixture reused login")
	}
	_, e = a.check(ctx, p.id, p.proof)
	denied(e)
	must(a.cancel(ctx, p.id, p.proof))
	// Actual OIDC fixture cookies, same-origin POST and selected effective
	// team at the unmounted browser approval adapter. No browser cookie or
	// provider token enters the native protocol; preview is not approval.
	handoff, e := service.desktopPairingBrowserHandler(binding, b)
	must(e)
	handoffRequest := func(path, method, origin, teamHeader, body string, cookie *http.Cookie, duplicateOrigin bool, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if cookie != nil {
			r.AddCookie(cookie)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if duplicateOrigin {
			r.Header.Add("Origin", origin)
		}
		r.Header.Set("X-Delegrove-Team", teamHeader)
		w := httptest.NewRecorder()
		handoff.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("unexpected browser pairing response", w.Code, want)
		}
		return w
	}
	p = pending(session)
	previewPath, approvePath := "/desktop/pairing/preview", "/desktop/pairing/approve"
	previewBody := `{"challengeId":"` + p.id.String() + `"}`
	origin := service.origin
	th := team.ID.String()
	handoffRequest(previewPath, "POST", origin, th, previewBody, nil, false, 401)
	handoffRequest(previewPath, "POST", "https://foreign.example.test", th, previewBody, fresh, false, 403)
	handoffRequest(previewPath, "POST", origin, th, previewBody, fresh, true, 403)
	handoffRequest(previewPath, "POST", origin, th, previewBody, bob, false, 403)
	handoffRequest(previewPath, "POST", origin, other.ID.String(), previewBody, fresh, false, 403)
	handoffRequest(previewPath+"?challenge="+p.id.String(), "POST", origin, th, previewBody, fresh, false, 403)
	handoffRequest("/desktop//pairing/preview", "POST", origin, th, previewBody, fresh, false, 404)
	handoffRequest(previewPath, "POST", origin, th, `{"challengeId":"`+p.id.String()+`","ownerId":"someone"}`, fresh, false, 400)
	handoffRequest(previewPath, "POST", origin, th, `{"challengeId":"`+p.id.String()+`","challengeId":"`+p.id.String()+`"}`, fresh, false, 400)
	handoffRequest(previewPath, "POST", origin, th, strings.Repeat("x", 1025), fresh, false, 400)
	w := handoffRequest(previewPath, "POST", origin, th, previewBody, fresh, false, 200)
	var browserPreview desktopPairingPreview
	must(json.Unmarshal(w.Body.Bytes(), &browserPreview))
	if browserPreview.SessionID != session || browserPreview.ExecutionID != newExecution || browserPreview.Title != "fixture" || len(browserPreview.ReviewDigest) != 64 || strings.Contains(w.Body.String(), freshLogin.ID.String()) {
		t.Fatal("mis-scoped browser approval preview")
	}
	_, e = a.claim(ctx, p.id, p.proof)
	denied(e)
	approvalBody, _ := json.Marshal(map[string]string{"challengeId": p.id.String(), "comparisonCode": p.code, "reviewDigest": browserPreview.ReviewDigest})
	handoffRequest(approvePath, "POST", origin, th, string(approvalBody), bob, false, 403)
	handoffRequest(approvePath, "POST", origin, th, string(approvalBody), fresh, false, 204)
	handoffRequest(approvePath, "POST", origin, th, string(approvalBody), fresh, false, 403)
	g = claim(p)
	if g.scope.ExecutionID != newExecution || g.login.ID != freshLogin.ID {
		t.Fatal("browser approval did not bind exact login/target")
	}
	must(a.cancel(ctx, p.id, p.proof))
	testDesktopSocketGateway(t, db, a, b, service, as, freshLogin, fresh, bob, binding, session, newExecution)

	p = pending(session)
	freshReview := review(p, as, freshLogin)
	denied(a.approve(ctx, p.id, p.code, freshReview, as, al, binding))
	must(b.approve(ctx, p.id, p.code, freshReview, as, freshLogin, binding))
	_ = claim(p)
	// Account suspension advances the login version and epoch. Restoring
	// the account cannot revive the connection-bound authorization.
	must(service.access.SetSuspended(ctx, "fixture", f.URL, "alice", true))
	must(service.access.SetSuspended(ctx, "fixture", f.URL, "alice", false))
	_, e = a.check(ctx, p.id, p.proof)
	denied(e)
	must(a.cancel(ctx, p.id, p.proof))
	// Installation-wide pending cap, across two independent API pools.
	var pairings []desktopPending
	for i := 0; i < desktopPairLimit-1; i++ {
		replica := a
		if i%2 == 1 {
			replica = b
		}
		p, e := replica.start(ctx, uuid.New(), 0)
		must(e)
		pairings = append(pairings, p)
	}
	// Race for the last available slot, in two actual connections.
	type startResult struct {
		p desktopPending
		e error
	}
	starts := make(chan startResult, 2)
	for _, replica := range []*desktopPairingStore{a, b} {
		go func(s *desktopPairingStore) { p, e := s.start(ctx, uuid.New(), 0); starts <- startResult{p, e} }(replica)
	}
	for range 2 {
		res := <-starts
		if res.e == nil {
			pairings = append(pairings, res.p)
		} else {
			denied(res.e)
		}
	}
	if len(pairings) != desktopPairLimit {
		t.Fatal("pairing capacity race violated bound")
	}
	_, e = b.start(ctx, uuid.New(), 0)
	denied(e)
	for _, p := range pairings {
		must(a.cancel(ctx, p.id, p.proof))
	}
}
