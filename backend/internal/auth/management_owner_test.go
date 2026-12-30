package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

type managementProxyCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func managementProxyRoot(t *testing.T) managementProxyCA {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	raw, e := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if e != nil {
		t.Fatal(e)
	}
	c, e = x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	return managementProxyCA{c, k}
}
func (c managementProxyCA) identity(t *testing.T, binding string) tls.Certificate {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(binding, "sha256:") + "/management/v1")
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(5 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{u}}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, c.cert, &k.PublicKey, c.key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{raw, c.cert.Raw}, PrivateKey: k}
}

// The actual OIDC browser cookie and the actual signed management client
// meet at a local typed private TLS endpoint. Its response is synthetic;
// actual journal and pinned-native qualification lives in broker tests.
func TestInteractiveOwnerBrowserProxy(t *testing.T) {
	f := newFixture(t)
	db, e := ownershipTestDB(t)
	if e != nil {
		t.Fatal(e)
	}
	if db.Dialector.Name() == "postgres" {
		e = model.MigrateManaged(db)
	} else {
		e = model.Migrate(db)
	}
	if e != nil {
		t.Fatal(e)
	}
	s := newTestService(t, f, db, f.URL)
	authHandler := s.Handler()
	login := func(code string) (*http.Cookie, uuid.UUID) {
		t.Helper()
		a, state := startLogin(t, authHandler, f)
		cookie := finishLogin(t, authHandler, a, state, code, "/")
		return cookie, uuid.MustParse(whoAmI(t, authHandler, cookie).ID)
	}
	alice, aid := login("valid")
	bob, bid := login("same-email")
	if e = s.access.Bootstrap(t.Context(), "test", f.URL, "alice"); e != nil {
		t.Fatal(e)
	}
	team, e := s.access.CreateTeam(t.Context(), aid, "fixture", "Fixture")
	if e != nil {
		t.Fatal(e)
	}
	for _, id := range []uuid.UUID{aid, bid} {
		if e = s.access.SetManualRole(t.Context(), aid, team.ID, id, model.TeamMember); e != nil {
			t.Fatal(e)
		}
	}
	binding := "sha256:" + strings.Repeat("a", 64)
	session, execution := uuid.New(), uuid.New()
	rows := db.Session(&gorm.Session{SkipHooks: true})
	profile := model.Profile{ID: uuid.New(), Name: "fixture", Model: "fixture", Version: 1, SharedDefault: true}
	if e = rows.Create(&profile).Error; e != nil {
		t.Fatal(e)
	}
	if e = rows.Create(&model.Session{ID: session, ProfileID: profile.ID, ProfileVersion: 1, OwnerID: &aid, TeamID: &team.ID, RunnerMode: "shared", ExecutionAdapter: model.WorkspaceAdapter, ExecutionBinding: binding, Title: "fixture", Status: model.Running}).Error; e != nil {
		t.Fatal(e)
	}
	if e = rows.Create(&model.Execution{ID: execution, SessionID: session, OwnerID: &aid, TeamID: &team.ID, Status: model.Running}).Error; e != nil {
		t.Fatal(e)
	}
	if e = rows.Create(&model.ExecutionWorkspace{ExecutionID: execution, SessionID: session, OwnerID: aid, TeamID: team.ID, Binding: binding, LaunchHolderID: uuid.New(), LaunchFence: 3, AgentRunMode: env.WorkspaceInteractiveV1, ClaimName: "fixture", NamespaceUID: "fixture"}).Error; e != nil {
		t.Fatal(e)
	}
	management, controller, oneShot, transfer, runtime := managementProxyRoot(t), managementProxyRoot(t), managementProxyRoot(t), managementProxyRoot(t), managementProxyRoot(t)
	v, e := mw.NewVerifier(binding, management.cert, controller.cert, oneShot.cert, transfer.cert, runtime.cert)
	if e != nil {
		t.Fatal(e)
	}
	var calls atomic.Int64
	var logoutOnReply atomic.Bool
	command := uuid.New()
	wanted := mw.Scope{OwnerID: aid, TeamID: team.ID, SessionID: session, ExecutionID: execution, Fence: 3}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proof, value, err := v.Verify(r)
		if err != nil || proof.Scope() != wanted || proof.Installation() != binding {
			w.WriteHeader(403)
			return
		}
		if db.Dialector.Name() == "postgres" {
			err = db.Transaction(func(tx *gorm.DB) error {
				if e := model.LockAccessPolicy(tx); e != nil {
					return e
				}
				return model.CheckManagementLoginLocked(tx, proof.LoginID(), model.Scope{Owner: aid, Team: team.ID}, proof.SessionVersion())
			})
			if err != nil {
				w.WriteHeader(403)
				return
			}
		}
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		var result any
		switch proof.Path() {
		case mw.ReplayPath:
			p := value.(mw.ReplayRequest)
			if p.After != 0 {
				w.WriteHeader(400)
				return
			}
			result = mw.ReplayResponse{ReplayFloor: 0, LastSequence: 1, Items: []mw.ReplayItem{{Sequence: 1, Kind: "assistant.completed", Text: "private synthetic reply"}}}
		case mw.MessagePath:
			p := value.(mw.MessageRequest)
			if p.ID != command || p.Text != "synthetic follow-up" {
				w.WriteHeader(400)
				return
			}
			result = mw.MessageStatus{ID: command, Sequence: 2, State: "queued", ExpiresMillis: time.Now().Add(time.Minute).UnixMilli()}
		default:
			w.WriteHeader(400)
			return
		}
		if logoutOnReply.Swap(false) {
			resp := authRequest(authHandler, http.MethodPost, "/auth/logout", testOrigin, alice)
			resp.Body.Close()
			if resp.StatusCode != 303 {
				w.WriteHeader(500)
				return
			}
		}
		raw, err := json.Marshal(result)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write(raw)
	}))
	roots := x509.NewCertPool()
	roots.AddCert(management.cert)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(server.Certificate())
	client, e := mw.NewClient(server.URL, binding, serverRoots, management.identity(t, binding))
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	handler, e := s.InteractiveOwnerHandler(binding, client)
	if e != nil {
		t.Fatal(e)
	}
	base := "/interactive/sessions/" + session.String() + "/executions/" + execution.String()
	request := func(cookie *http.Cookie, method, path, body, origin string, code int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if cookie != nil {
			req.AddCookie(cookie)
		}
		req.Header.Set("X-Delegrove-Team", team.ID.String())
		req.Header.Set("Origin", origin)
		if method == "POST" {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != code {
			t.Fatalf("%s %s => %d want %d: %s", method, path, w.Code, code, w.Body.String())
		}
		return w
	}
	if !strings.Contains(request(alice, "GET", base+"/replay?after=0", "", testOrigin, 200).Body.String(), "private synthetic reply") {
		t.Fatal("owner content missing")
	}
	msg := `{ "text": "synthetic follow-up", "id": "` + command.String() + `" }`
	if !strings.Contains(request(alice, "POST", base+"/messages", msg, testOrigin, 200).Body.String(), "queued") {
		t.Fatal("typed message not forwarded")
	}
	before := calls.Load()
	request(nil, "GET", base+"/replay", "", testOrigin, 401)
	request(bob, "GET", base+"/replay", "", testOrigin, 403)
	request(alice, "POST", base+"/messages", msg, "https://wrong.test", 403)
	request(alice, "POST", base+"/messages", `{"id":"`+command.String()+`","text":"x","ownerId":"`+bid.String()+`"}`, testOrigin, 400)
	request(alice, "POST", base+"/messages", `{"id":"`+command.String()+`","text":"x","text":"y"}`, testOrigin, 400)
	request(alice, "GET", base+"/replay?after=0&after=1", "", testOrigin, 400)
	request(alice, "GET", base+"/replay?after=0&scope=foreign", "", testOrigin, 400)
	request(alice, "GET", strings.Replace(base, execution.String(), uuid.NewString(), 1)+"/replay", "", testOrigin, 403)
	if calls.Load() != before {
		t.Fatal("denied browser requests touched private control")
	}
	if e = db.Model(&model.ExecutionWorkspace{}).Where("execution_id = ?", execution).Update("agent_run_mode", "").Error; e != nil {
		t.Fatal(e)
	}
	request(alice, "GET", base+"/replay", "", testOrigin, 403)
	if e = db.Model(&model.ExecutionWorkspace{}).Where("execution_id = ?", execution).Update("agent_run_mode", env.WorkspaceInteractiveV1).Error; e != nil {
		t.Fatal(e)
	}
	if calls.Load() != before {
		t.Fatal("one-shot target touched management control")
	}
	// A response that was authorized by control just before browser logout
	// must still be withheld by the API before delivery.
	logoutOnReply.Store(true)
	w := request(alice, "GET", base+"/replay", "", testOrigin, 401)
	if strings.Contains(w.Body.String(), "private synthetic reply") {
		t.Fatal("logged-out browser received private output")
	}
	request(alice, "GET", base+"/replay", "", testOrigin, 401)
}
