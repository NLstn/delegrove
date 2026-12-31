package auth

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/api"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/testbrowser"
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
	var blockResume atomic.Bool
	var replayLast, replayFloor atomic.Int64
	replayLast.Store(1)
	var holdAfterTwo atomic.Bool
	var browserExercise atomic.Bool
	holdEntered, holdRelease := make(chan struct{}, 1), make(chan struct{})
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
			if browserExercise.Load() && p.After == 1 {
				replayLast.Store(2)
			}
			if browserExercise.Load() && p.After == 2 {
				select {
				case <-time.After(750 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
				w.WriteHeader(403)
				raw, _ := json.Marshal(mw.Failure{Code: "denied"})
				_, _ = w.Write(raw)
				return
			}
			last, floor := replayLast.Load(), replayFloor.Load()
			if p.After > last {
				w.WriteHeader(400)
				return
			}
			if p.After == 2 && holdAfterTwo.Swap(false) {
				holdEntered <- struct{}{}
				select {
				case <-holdRelease:
				case <-r.Context().Done():
					return
				}
			}
			page := mw.ReplayResponse{ReplayFloor: floor, LastSequence: last, Gap: p.After < floor, Items: []mw.ReplayItem{}}
			if !page.Gap {
				for seq := p.After + 1; seq <= last; seq++ {
					text := "private synthetic reply"
					if seq > 1 {
						text = fmt.Sprintf("private synthetic reply %d", seq)
					}
					page.Items = append(page.Items, mw.ReplayItem{Sequence: seq, Kind: "assistant.completed", Text: text})
				}
			}
			result = page
		case mw.PendingPermissionsPath:
			result = mw.PendingPermissions{Items: []mw.Permission{}}
		case mw.FinishStatusPath:
			result = mw.FinishResponse{}
		case mw.SuspendPath:
			p := value.(mw.FinishRequest)
			result = mw.SuspendAccepted{ID: p.ID, State: "requested"}
		case mw.ResumePath:
			if blockResume.Swap(false) {
				w.WriteHeader(429)
				raw, _ := json.Marshal(mw.Failure{Code: mw.ResumeQueueFull})
				_, _ = w.Write(raw)
				return
			}
			p := value.(mw.IDRequest)
			result = mw.ResumeAccepted{ID: p.ID, ExecutionID: uuid.New(), State: "queued"}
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
	gate := newOwnerStreamGate(250*time.Millisecond, 60*time.Second)
	handler, e := s.interactiveOwnerHandler(binding, client, gate)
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
	availabilityPath := "/interactive/sessions/" + session.String() + "/availability"
	w := request(alice, "GET", availabilityPath, "", testOrigin, 200)
	if !strings.Contains(w.Body.String(), execution.String()) || calls.Load() != 0 {
		t.Fatal("local discovery failed or contacted control")
	}
	request(bob, "GET", availabilityPath, "", testOrigin, 403)
	// Ordinary installation cannot opt into lifecycle operations through a
	// browser request; the explicitly composed restorable handler can.
	request(alice, "POST", base+"/suspend", `{"id":"`+command.String()+`","readyId":"`+uuid.NewString()+`"}`, testOrigin, 404)
	request(alice, "POST", base+"/resume", `{"id":"`+command.String()+`"}`, testOrigin, 404)
	ordinaryHandler := handler
	handler, e = s.RestorableInteractiveOwnerHandler(binding, client)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(request(alice, "GET", availabilityPath, "", testOrigin, 200).Body.String(), `"canSuspend":true`) {
		t.Fatal("restorable running discovery missing")
	}
	suspendBody := `{"id":"` + command.String() + `","readyId":"` + uuid.NewString() + `"}`
	resumeBody := `{"id":"` + command.String() + `"}`
	previous := calls.Load()
	request(bob, "POST", base+"/suspend", suspendBody, testOrigin, 403)
	request(alice, "POST", base+"/resume", resumeBody, "https://wrong.test", 403)
	request(alice, "POST", base+"/resume", `{"id":"`+command.String()+`","executionId":"`+uuid.NewString()+`"}`, testOrigin, 400)
	if calls.Load() != previous {
		t.Fatal("denied lifecycle request touched control")
	}
	if !strings.Contains(request(alice, "POST", base+"/suspend", suspendBody, testOrigin, 200).Body.String(), `"state":"requested"`) {
		t.Fatal("suspend not forwarded")
	}
	if e = rows.Model(&model.Session{}).Where("id=?", session).Update("status", model.Suspended).Error; e != nil {
		t.Fatal(e)
	}
	if e = rows.Model(&model.Execution{}).Where("id=?", execution).Update("status", model.Suspended).Error; e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(request(alice, "GET", availabilityPath, "", testOrigin, 200).Body.String(), `"canResume":true`) {
		t.Fatal("restorable suspended discovery missing")
	}
	blockResume.Store(true)
	if !strings.Contains(request(alice, "POST", base+"/resume", resumeBody, testOrigin, 429).Body.String(), mw.ResumeQueueFull) {
		t.Fatal("safe resume policy reason not forwarded")
	}
	if !strings.Contains(request(alice, "POST", base+"/resume", resumeBody, testOrigin, 200).Body.String(), `"state":"queued"`) {
		t.Fatal("resume not forwarded")
	}
	// A never-admitted abandoned pending row is not a newer conversation.
	// Exact owner may still discover the historical root after cancellation.
	abandoned := uuid.New()
	if e = rows.Create(&model.Execution{ID: abandoned, SessionID: session, OwnerID: &aid, TeamID: &team.ID, Status: model.ResumeAbandoned, CreatedAt: time.Now().Add(time.Minute)}).Error; e != nil {
		t.Fatal(e)
	}
	if e = rows.Model(&model.Session{}).Where("id=?", session).Update("status", model.Cancelled).Error; e != nil {
		t.Fatal(e)
	}
	rawAvailability := request(alice, "GET", availabilityPath, "", testOrigin, 200).Body.String()
	if !strings.Contains(rawAvailability, execution.String()) || strings.Contains(rawAvailability, "canResume") || strings.Contains(rawAvailability, abandoned.String()) {
		t.Fatal("abandoned unadmitted row hid retained root or exposed resume")
	}
	if e = rows.Delete(&model.Execution{}, "id=?", abandoned).Error; e != nil {
		t.Fatal(e)
	}

	if e = rows.Model(&model.Session{}).Where("id=?", session).Update("status", model.Running).Error; e != nil {
		t.Fatal(e)
	}
	if e = rows.Model(&model.Execution{}).Where("id=?", execution).Update("status", model.Running).Error; e != nil {
		t.Fatal(e)
	}
	handler = ordinaryHandler

	// A newer queued execution must not expose an older retained transcript as
	// the current conversation, even before its workspace record exists.
	newest := uuid.New()
	if e = rows.Create(&model.Execution{ID: newest, SessionID: session, OwnerID: &aid, TeamID: &team.ID, Status: model.Queued, CreatedAt: time.Now().Add(time.Minute)}).Error; e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(request(alice, "GET", availabilityPath, "", testOrigin, 200).Body.String(), `"available":false`) {
		t.Fatal("fell back to older execution")
	}
	if e = rows.Delete(&model.Execution{}, "id = ?", newest).Error; e != nil {
		t.Fatal(e)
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
	if !strings.Contains(request(alice, "GET", availabilityPath, "", testOrigin, 200).Body.String(), `"available":false`) {
		t.Fatal("one-shot target available")
	}
	if e = db.Model(&model.ExecutionWorkspace{}).Where("execution_id = ?", execution).Update("agent_run_mode", env.WorkspaceInteractiveV1).Error; e != nil {
		t.Fatal(e)
	}
	if calls.Load() != before {
		t.Fatal("one-shot target touched management control")
	}
	// Real HTTP connection with an authenticated cookie, distinct owner and
	// scoped team header. A browser can reconnect using only the last
	// Delegrove journal ID, not re-deliver an acknowledged item.
	streamServer := httptest.NewServer(handler)
	defer streamServer.Close()
	open := func(cookie *http.Cookie, after, header string, want int) (*http.Response, context.CancelFunc) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, streamServer.URL+base+"/stream"+after, nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		req.Header.Set("X-Delegrove-Team", team.ID.String())
		req.Header.Set("Accept", "text/event-stream")
		if header != "" {
			req.Header.Set("Last-Event-ID", header)
		}
		resp, err := streamServer.Client().Do(req)
		if err != nil || resp.StatusCode != want {
			cancel()
			if resp != nil {
				resp.Body.Close()
			}
			t.Fatalf("unexpected stream status: %v", err)
		}
		if want == 200 && (resp.Header.Get("Content-Type") != "text/event-stream; charset=utf-8" || resp.Header.Get("Cache-Control") != "no-store") {
			resp.Body.Close()
			cancel()
			t.Fatal("wrong SSE headers")
		}
		return resp, cancel
	}
	readFrame := func(rd *bufio.Reader) string {
		t.Helper()
		var frame strings.Builder
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				t.Fatal("incomplete SSE frame", err)
			}
			if line == "\n" {
				return frame.String()
			}
			frame.WriteString(line)
		}
	}
	waitReleased := func() {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			gate.mu.Lock()
			_, active := gate.owners[aid]
			gate.mu.Unlock()
			if !active {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("stream slot not released")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	closeResponse := func(resp *http.Response, cancel context.CancelFunc) { cancel(); resp.Body.Close() }
	for _, bad := range []struct {
		cookie        *http.Cookie
		after, header string
		status        int
	}{{nil, "", "", 401}, {bob, "", "", 403}, {alice, "?after=0", "1", 400}, {alice, "?after=01", "", 400}, {alice, "", "-1", 400}, {alice, "?after=0&other=1", "", 400}} {
		resp, cancel := open(bad.cookie, bad.after, bad.header, bad.status)
		closeResponse(resp, cancel)
	}
	resp, cancel := open(alice, "?after=0", "", 200)
	frame := readFrame(bufio.NewReader(resp.Body))
	if !strings.Contains(frame, "id: 1\nevent: replay\n") || !strings.Contains(frame, "private synthetic reply") {
		t.Fatal("first SSE page missing")
	}
	duplicate, stopDuplicate := open(alice, "", "1", 429)
	closeResponse(duplicate, stopDuplicate)
	closeResponse(resp, cancel)
	waitReleased()
	replayLast.Store(2)
	holdAfterTwo.Store(true)
	resp, cancel = open(alice, "", "1", 200)
	rd := bufio.NewReader(resp.Body)
	frame = readFrame(rd)
	if !strings.Contains(frame, "id: 2\nevent: replay\n") || !strings.Contains(frame, "private synthetic reply 2") || strings.Contains(frame, `"sequence":1`) {
		t.Fatal("reconnect duplicated or skipped a journal item")
	}
	select {
	case <-holdEntered:
	case <-time.After(4 * time.Second):
		closeResponse(resp, cancel)
		t.Fatal("next private reauthorization did not start")
	}
	// Revoke membership while the private controller reply is held. The
	// API's post-replay scope/login recheck must close without any new
	// private bytes, heartbeat or normal-success end marker.
	if e = s.access.SetManualRole(t.Context(), aid, team.ID, aid, ""); e != nil {
		close(holdRelease)
		closeResponse(resp, cancel)
		t.Fatal(e)
	}
	close(holdRelease)
	rest, err := io.ReadAll(rd)
	if err != nil || len(rest) != 0 {
		t.Fatal("revoked stream delivered bytes", err)
	}
	closeResponse(resp, cancel)
	waitReleased()
	resp, cancel = open(alice, "", "2", 403)
	closeResponse(resp, cancel)
	if e = s.access.SetManualRole(t.Context(), aid, team.ID, aid, model.TeamMember); e != nil {
		t.Fatal(e)
	}
	// A gap is an explicit event with no replacement ID; continuing below
	// the floor requires the client to make a new authorized request.
	replayFloor.Store(1)
	resp, cancel = open(alice, "?after=0", "", 200)
	frame = readFrame(bufio.NewReader(resp.Body))
	if !strings.Contains(frame, "event: gap") || strings.Contains(frame, "id:") {
		t.Fatal("SSE gap not explicit")
	}
	closeResponse(resp, cancel)
	waitReleased()
	replayFloor.Store(0)
	replayLast.Store(1)
	resp, cancel = open(alice, "", "1", 200)
	rd = bufio.NewReader(resp.Body)
	frame = readFrame(rd)
	if !strings.Contains(frame, "event: heartbeat") || strings.Contains(frame, "private") {
		t.Fatal("authorized heartbeat invalid")
	}
	rest, err = io.ReadAll(rd)
	if err != nil || !strings.Contains(string(rest), "event: end") {
		t.Fatal("bounded stream did not finish normally", err)
	}
	closeResponse(resp, cancel)
	waitReleased()
	// Optional local product smoke. It uses the actual compiled dashboard,
	// scoped OData API, OIDC cookie and private mTLS owner SSE route, not a
	// mocked frontend fetch. The control response remains synthetic.
	if chrome := os.Getenv("DELEGROVE_TEST_CHROME"); chrome != "" {
		frontend, err := filepath.Abs("../../../frontend/dist")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = os.Stat(filepath.Join(frontend, "index.html")); err != nil {
			t.Fatal("build frontend before synthetic browser smoke")
		}
		tasks, err := api.NewShared(db)
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		mux.Handle("/auth/", authHandler)
		mux.Handle("/access/", s.AccessHandler())
		mux.Handle("/interactive/", handler)
		mux.Handle("/odata/", s.Tasks(tasks))
		mux.Handle("/", http.FileServer(http.Dir(frontend)))
		browserExercise.Store(true)
		testbrowser.Run(t, t.Context(), mux, chrome, alice, team.ID, session, []string{"private synthetic reply", "private synthetic reply 2"}, "live-revocation")
		browserExercise.Store(false)
		waitReleased()
		// The retained test additionally goes through the same loopback
		// reverse-proxy gateway as the installed Helm fixture.
		if err = db.Model(&model.Session{}).Where("id = ?", session).Update("status", model.Succeeded).Error; err != nil {
			t.Fatal(err)
		}
		if err = db.Model(&model.Execution{}).Where("id = ?", execution).Update("status", model.Succeeded).Error; err != nil {
			t.Fatal(err)
		}
		// The installed pilot can have a newer interactive session selected
		// by default. Exercise switching to the older target rather than
		// treating any visible conversation panel as the requested one.
		decoy, decoyExecution := uuid.New(), uuid.New()
		if err = rows.Create(&model.Session{ID: decoy, ProfileID: profile.ID, ProfileVersion: 1, OwnerID: &aid, TeamID: &team.ID, RunnerMode: "shared", ExecutionAdapter: model.WorkspaceAdapter, ExecutionBinding: binding, Title: "newer synthetic session", Status: model.Succeeded}).Error; err != nil {
			t.Fatal(err)
		}
		if err = rows.Create(&model.Execution{ID: decoyExecution, SessionID: decoy, OwnerID: &aid, TeamID: &team.ID, Status: model.Succeeded}).Error; err != nil {
			t.Fatal(err)
		}
		if err = rows.Create(&model.ExecutionWorkspace{ExecutionID: decoyExecution, SessionID: decoy, OwnerID: aid, TeamID: team.ID, Binding: binding, LaunchHolderID: uuid.New(), LaunchFence: 3, AgentRunMode: env.WorkspaceInteractiveV1, ClaimName: "decoy-fixture", NamespaceUID: "fixture"}).Error; err != nil {
			t.Fatal(err)
		}
		up := httptest.NewServer(mux)
		defer up.Close()
		target, err := url.Parse(up.URL)
		if err != nil {
			t.Fatal(err)
		}
		testbrowser.Run(t, t.Context(), httputil.NewSingleHostReverseProxy(target), chrome, alice, team.ID, session, []string{"private synthetic reply", "private synthetic reply 2"}, "retained")
		// A browser link is a navigation hint, not an authorization grant.
		// Force the requested older session off the first page, then use
		// identical UUID links from the owner and another actual OIDC login.
		older := make([]model.Session, 100)
		for index := range older {
			older[index] = model.Session{ID: uuid.New(), ProfileID: profile.ID, ProfileVersion: 1, OwnerID: &aid, TeamID: &team.ID, RunnerMode: "shared", Title: "newer synthetic list fixture", Status: model.Succeeded, CreatedAt: time.Now().Add(time.Hour)}
		}
		if err = rows.Create(&older).Error; err != nil {
			t.Fatal(err)
		}
		testbrowser.Run(t, t.Context(), httputil.NewSingleHostReverseProxy(target), chrome, alice, team.ID, session, []string{"private synthetic reply", "private synthetic reply 2"}, "linked-retained")
		testbrowser.Run(t, t.Context(), httputil.NewSingleHostReverseProxy(target), chrome, bob, team.ID, session, []string{"private synthetic reply", "private synthetic reply 2"}, "foreign-link")

		if err = db.Model(&model.Session{}).Where("id = ?", session).Update("status", model.Running).Error; err != nil {
			t.Fatal(err)
		}
		if err = db.Model(&model.Execution{}).Where("id = ?", execution).Update("status", model.Running).Error; err != nil {
			t.Fatal(err)
		}
		replayLast.Store(1)
	}
	// A response that was authorized by control just before browser logout
	// must still be withheld by the API before delivery.
	logoutOnReply.Store(true)
	w = request(alice, "GET", base+"/replay", "", testOrigin, 401)
	if strings.Contains(w.Body.String(), "private synthetic reply") {
		t.Fatal("logged-out browser received private output")
	}
	request(alice, "GET", base+"/replay", "", testOrigin, 401)
}
