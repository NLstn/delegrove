package auth

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/broker"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const connectionCanary = "SYNTHETIC_BROWSER_ONLY_CONNECTION_CANARY"
const rotatedCanary = "SYNTHETIC_BROWSER_ROTATED_CANARY"

type authVaultFixture struct {
	mu     sync.Mutex
	values map[uuid.UUID]string
}

func (v *authVaultFixture) Binding() string { return "auth-test-vault" }
func (v *authVaultFixture) Put(_ context.Context, id uuid.UUID, key string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.values[id] != "" {
		return broker.ErrUnavailable
	}
	v.values[id] = key
	return nil
}
func (v *authVaultFixture) Read(_ context.Context, id uuid.UUID) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.values[id] == "" {
		return "", broker.ErrUnavailable
	}
	return v.values[id], nil
}
func (v *authVaultFixture) Delete(_ context.Context, id uuid.UUID) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.values, id)
	return nil
}

func TestConnectionHTTPScopes(t *testing.T) {
	f := newFixture(t)
	db, e := ownershipTestDB(t)
	if e != nil {
		t.Fatal(e)
	}
	if e = model.Migrate(db); e != nil {
		t.Fatal(e)
	}
	var sqlLogs bytes.Buffer
	db = db.Session(&gorm.Session{Logger: logger.New(log.New(&sqlLogs, "", 0), logger.Config{LogLevel: logger.Info})})
	service := newTestService(t, f, db, f.URL)
	signIn := func(code string) (*http.Cookie, uuid.UUID) {
		attempt, state := startLogin(t, service.Handler(), f)
		cookie := finishLogin(t, service.Handler(), attempt, state, code, "/")
		return cookie, uuid.MustParse(whoAmI(t, service.Handler(), cookie).ID)
	}
	alice, aid := signIn("valid")
	bob, bid := signIn("same-email")
	if e = service.access.Bootstrap(t.Context(), "fixture", f.URL, "alice"); e != nil {
		t.Fatal(e)
	}
	a, e := service.access.CreateTeam(t.Context(), aid, "connections-a", "Connections A")
	if e != nil {
		t.Fatal(e)
	}
	b, e := service.access.CreateTeam(t.Context(), aid, "connections-b", "Connections B")
	if e != nil {
		t.Fatal(e)
	}
	for _, g := range []model.Membership{{UserID: aid, TeamID: a.ID, ManualRole: model.TeamMember}, {UserID: aid, TeamID: b.ID, ManualRole: model.TeamMember}, {UserID: bid, TeamID: a.ID, ManualRole: model.TeamAdmin}} {
		if e = service.access.SetManualRole(t.Context(), aid, g.TeamID, g.UserID, g.ManualRole); e != nil {
			t.Fatal(e)
		}
	}
	var upstream *httptest.Server
	upstream = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if (key != connectionCanary && key != rotatedCanary) || r.URL.Path != "/identity" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(key))
			return
		}
		_ = json.NewEncoder(w).Encode(broker.Identity{Subject: "alice-upstream", Team: "alpha", Audience: upstream.URL})
	}))
	defer upstream.Close()
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	var vault broker.Store = &authVaultFixture{values: map[uuid.UUID]string{}}
	if addr := os.Getenv("DELEGROVE_TEST_VAULT_ADDR"); addr != "" {
		pem, err := os.ReadFile(os.Getenv("DELEGROVE_TEST_VAULT_CA"))
		if err != nil || !roots.AppendCertsFromPEM(pem) {
			t.Fatal("invalid fixture CA")
		}
		vault, err = broker.NewKV2WithRoots(addr, "secret", os.Getenv("DELEGROVE_TEST_VAULT_TOKEN_FILE"), roots)
		if err != nil {
			t.Fatal(err)
		}
	}
	policy := broker.Policy{Bindings: []broker.Binding{{Name: "jira-personal", MCPBinding: "jira-broker", Label: "Jira personal", Audience: upstream.URL, IdentityPath: "/identity", Operations: map[string]string{"read-check": "/read-check"}, Mappings: []broker.Mapping{{OwnerID: aid, TeamID: a.ID, Subject: "alice-upstream", Team: "alpha"}}}}}
	engine, e := broker.NewWithRoots(db, vault, policy, roots)
	if e != nil {
		t.Fatal(e)
	}
	h := service.ConnectionHandler(engine)
	call := func(cookie *http.Cookie, team uuid.UUID, method, path, body, origin string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if cookie != nil {
			req.AddCookie(cookie)
		}
		req.Header.Set("X-Delegrove-Team", team.String())
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != status || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("connection HTTP: %s %s => %d (want %d)", method, path, rec.Code, status)
		}
		for _, secret := range []string{connectionCanary, rotatedCanary, "WHOOPS_SYNTHETIC_CANARY"} {
			if strings.Contains(rec.Body.String(), secret) {
				t.Fatal("credential canary returned")
			}
		}
		return rec
	}
	const list = "/connections/"
	const conn = "/connections/jira-personal"
	call(nil, a.ID, "GET", list, "", testOrigin, 401)
	call(bob, b.ID, "GET", list, "", testOrigin, 403)
	call(alice, a.ID, "PUT", conn, `{"revision":0,"credential":"`+connectionCanary+`"}`, "https://wrong.example.test", 403)
	call(alice, b.ID, "PUT", conn, `{"revision":0,"credential":"`+connectionCanary+`"}`, testOrigin, 403)
	call(bob, a.ID, "PUT", conn, `{"revision":0,"credential":"`+connectionCanary+`"}`, testOrigin, 403)
	for _, bad := range []string{`{"revision":0,"credential":"x","ownerId":"someone"}`, `{"revision":0,"credential":"x","destination":"https://evil.example.test"}`, `{"revision":0,"credential":"x","Credential":"y"}`, `{"credential":"x"}`} {
		call(alice, a.ID, "PUT", conn, bad, testOrigin, 400)
	}
	call(alice, a.ID, "PUT", conn, `{"revision":0,"credential":"WHOOPS_SYNTHETIC_CANARY"}`, testOrigin, 422)
	call(alice, a.ID, "PUT", conn, `{"revision":0,"credential":"`+connectionCanary+`"}`, testOrigin, 200)
	var v broker.ConnectionView
	result := call(alice, a.ID, "POST", conn+"/test", `{"revision":1}`, testOrigin, 200)
	if json.Unmarshal(result.Body.Bytes(), &v) != nil || v.Revision != 1 || v.State != "connected" {
		t.Fatal("wrong test metadata")
	}
	if raw := call(bob, a.ID, "GET", list, "", testOrigin, 200).Body.String(); strings.Contains(raw, "jira-personal") {
		t.Fatal("team admin saw another owner's connection")
	}
	if raw := call(alice, b.ID, "GET", list, "", testOrigin, 200).Body.String(); strings.Contains(raw, "jira-personal") {
		t.Fatal("other team connection visible")
	}
	call(alice, a.ID, "POST", conn+"/test", `{"revision":0}`, testOrigin, 400)
	call(alice, a.ID, "PUT", conn, `{"revision":0,"credential":"`+rotatedCanary+`"}`, testOrigin, 409)
	call(alice, a.ID, "PUT", conn, `{"revision":1,"credential":"`+rotatedCanary+`"}`, testOrigin, 200)
	call(alice, a.ID, "POST", conn+"/disconnect", `{"revision":2}`, testOrigin, 200)
	call(alice, a.ID, "POST", conn+"/test", `{"revision":3}`, testOrigin, 403)
	call(bob, a.ID, "POST", conn+"/disconnect", `{"revision":3}`, testOrigin, 403)
	var generations []model.VaultGeneration
	if e = db.Where("state = ?", "retired").Find(&generations).Error; e != nil {
		t.Fatal(e)
	}
	for _, g := range generations {
		if g.PurgedAt == nil {
			t.Fatal("verified or abandoned generation not purged")
		}
	}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", list, nil)
	r.AddCookie(alice)
	r.Header.Set("X-Delegrove-Team", a.ID.String())
	service.ConnectionHandler(nil).ServeHTTP(rec, r)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatal("disabled broker not safe")
	}
	for _, secret := range []string{connectionCanary, rotatedCanary, "WHOOPS_SYNTHETIC_CANARY"} {
		if strings.Contains(sqlLogs.String(), secret) {
			t.Fatal("credential canary in captured SQL logs")
		}
	}
}
