package auth

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/desktopwire"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/testbrowser"
	"gorm.io/gorm"
)

// The dormant native gateway is exercised over real loopback TLS, using the
// existing signed private control client/verifier and exact fixture OIDC
// browser account. The private journal contents are synthetic.
func testDesktopSocketGateway(t *testing.T, db *gorm.DB, store, browser *desktopPairingStore, service *Service, scope model.Scope, login model.ManagementLogin, cookie, foreignCookie *http.Cookie, binding string, session, execution uuid.UUID) {
	t.Helper()
	chrome := os.Getenv("DELEGROVE_TEST_CHROME")
	budget := 20 * time.Second
	if chrome != "" {
		budget = 90 * time.Second
		if os.Getenv("DELEGROVE_TEST_DESKTOP") != "" {
			budget = 120 * time.Second
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	management, controller, oneShot, transfer, runtime := managementProxyRoot(t), managementProxyRoot(t), managementProxyRoot(t), managementProxyRoot(t), managementProxyRoot(t)
	verifier, e := mw.NewVerifier(binding, management.cert, controller.cert, oneShot.cert, transfer.cert, runtime.cert)
	if e != nil {
		t.Fatal(e)
	}
	wanted := mw.Scope{OwnerID: scope.Owner, TeamID: scope.Team, SessionID: session, ExecutionID: execution, Fence: 4}
	entered, release := make(chan struct{}, 1), make(chan struct{})
	var calls atomic.Int64
	var released, fullNative, holdLease atomic.Bool
	leaseEntered, leaseRelease := make(chan struct{}, 1), make(chan struct{})
	releaseHeld := func() {
		if released.CompareAndSwap(false, true) {
			close(release)
		}
	}
	defer releaseHeld()
	private := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proof, value, e := verifier.Verify(r)
		if e != nil || proof.Scope() != wanted || proof.LoginID() != login.ID || proof.Path() != mw.ReplayPath {
			w.WriteHeader(403)
			return
		}
		if e = db.Transaction(func(tx *gorm.DB) error {
			if e := model.LockAccessPolicy(tx); e != nil {
				return e
			}
			return model.CheckManagementLoginLocked(tx, proof.LoginID(), scope, proof.SessionVersion())
		}); e != nil {
			w.WriteHeader(403)
			return
		}
		callNumber := calls.Add(1)
		after := value.(mw.ReplayRequest).After
		page := mw.ReplayResponse{ReplayFloor: 0, LastSequence: 1, Items: []mw.ReplayItem{}}
		switch after {
		case 0:
			page.Items = append(page.Items, mw.ReplayItem{Sequence: 1, Kind: "assistant.completed", Text: "private synthetic desktop reply"})
		case 1:
			if holdLease.Load() {
				select {
				case leaseEntered <- struct{}{}:
				default:
				}
				select {
				case <-leaseRelease:
				case <-r.Context().Done():
					return
				}
				page.LastSequence = 2
				page.Items = append(page.Items, mw.ReplayItem{Sequence: 2, Kind: "assistant.completed", Text: "held reply must not cross lease loss"})
				break
			}
			// More than the old eight-page SSE budget, without waiting
			// minutes: only the disposable gate poll is accelerated.
			if callNumber <= 10 || fullNative.Load() {
				break
			}
			select {
			case entered <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			page.LastSequence = 2
			page.Items = append(page.Items, mw.ReplayItem{Sequence: 2, Kind: "assistant.completed", Text: "held reply must not cross revocation"})
		default:
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		raw, e := json.Marshal(page)
		if e != nil {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write(raw)
	}))
	roots := x509.NewCertPool()
	roots.AddCert(management.cert)
	private.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	private.StartTLS()
	defer func() { releaseHeld(); cancel(); private.Close() }()
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(private.Certificate())
	client, e := mw.NewClient(private.URL, binding, serverRoots, management.identity(t, binding))
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	// The same owner-stream gate would be passed to the existing SSE
	// adapter; this fixture holds an owner slot to exercise shared capacity.
	gate := newOwnerStreamGate(50*time.Millisecond, 10*time.Second)
	gate.store, e = newOwnerStreamStore(store.db)
	if e != nil {
		t.Fatal(e)
	}
	// Independent API replica, distinct narrow login/pool and local gate.
	otherGate := newOwnerStreamGate(ownerStreamPoll, ownerStreamLifetime)
	otherGate.store, e = newOwnerStreamStore(browser.db)
	if e != nil {
		t.Fatal(e)
	}
	otherService := *service
	otherService.db = browser.db
	otherHandler, e := otherService.interactiveOwnerHandler(binding, client, otherGate)
	if e != nil {
		t.Fatal(e)
	}
	otherAPI := httptest.NewTLSServer(otherHandler)
	defer otherAPI.Close()
	otherStream := func() *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", otherAPI.URL+"/interactive/sessions/"+session.String()+"/executions/"+execution.String()+"/stream", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(cookie)
		req.Header.Set("X-Delegrove-Team", scope.Team.String())
		req.Header.Set("Accept", "text/event-stream")
		res, err := otherAPI.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	outer := httptest.NewUnstartedServer(nil)
	gateway, e := newDesktopSocketGateway(ctx, "https://"+outer.Listener.Addr().String(), binding, store, client, gate)
	if e != nil {
		t.Fatal(e)
	}
	outer.Config.Handler = gateway
	outer.StartTLS()
	defer outer.Close()
	transport := outer.Client().Transport.(*http.Transport).Clone()
	transport.MaxResponseHeaderBytes = 8192
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	address := "wss://" + strings.TrimPrefix(outer.URL, "https://") + "/desktop/conversation"
	dial := func(headers http.Header) (*websocket.Conn, *http.Response, error) {
		return websocket.Dial(ctx, address, &websocket.DialOptions{HTTPClient: httpClient, HTTPHeader: headers, Subprotocols: []string{desktopSubprotocol}, CompressionMode: websocket.CompressionDisabled})
	}
	for _, headers := range []http.Header{{"Origin": []string{"https://foreign.example.test"}}, {"Cookie": []string{"synthetic=only"}}, {"Authorization": []string{"Bearer synthetic-only"}}} {
		c, res, e := dial(headers)
		if c != nil {
			_ = c.CloseNow()
		}
		if e == nil || res == nil || res.StatusCode != 403 {
			t.Fatal("browser/credential upgrade accepted")
		}
	}
	var challengeIDs []uuid.UUID
	start := func() (*websocket.Conn, desktopwire.Challenge) {
		t.Helper()
		c, _, e := dial(nil)
		if e != nil {
			t.Fatal("native fixture TLS handshake failed", e)
		}
		t.Cleanup(func() { _ = c.CloseNow() })
		raw, e := json.Marshal(desktopwire.PairRequest{Version: 1, Type: "pair", SessionID: session, After: 0})
		if e != nil || c.Write(ctx, websocket.MessageText, raw) != nil {
			t.Fatal("fixture pair request failed")
		}
		kind, raw, e := c.Read(ctx)
		var ch desktopwire.Challenge
		if e != nil || kind != websocket.MessageText || json.Unmarshal(raw, &ch) != nil || ch.Type != "challenge" || ch.ChallengeID == uuid.Nil || len(ch.Code) != 8 {
			t.Fatal("no bounded pairing challenge")
		}
		challengeIDs = append(challengeIDs, ch.ChallengeID)
		return c, ch
	}
	handoff, e := service.desktopPairingBrowserHandler(binding, browser)
	if e != nil {
		t.Fatal(e)
	}
	approve := func(ch desktopwire.Challenge) {
		t.Helper()
		request := func(path string, data map[string]string, want int) []byte {
			t.Helper()
			payload, _ := json.Marshal(data)
			r := httptest.NewRequest("POST", path, strings.NewReader(string(payload)))
			r.AddCookie(cookie)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", service.origin)
			r.Header.Set("X-Delegrove-Team", scope.Team.String())
			w := httptest.NewRecorder()
			handoff.ServeHTTP(w, r)
			if w.Code != want {
				t.Fatal("browser handoff failed", w.Code)
			}
			return w.Body.Bytes()
		}
		raw := request("/desktop/pairing/preview", map[string]string{"challengeId": ch.ChallengeID.String()}, 200)
		var reviewed desktopPairingPreview
		if json.Unmarshal(raw, &reviewed) != nil || reviewed.SessionID != session || reviewed.ExecutionID != execution {
			t.Fatal("wrong preview")
		}
		request("/desktop/pairing/approve", map[string]string{"challengeId": ch.ChallengeID.String(), "comparisonCode": ch.Code, "reviewDigest": reviewed.ReviewDigest}, 204)
	}
	// A browser SSE owner slot prevents the native chat from opening an
	// additional private management stream, even after valid approval.
	held, e := otherGate.reserve(ctx, scope.Owner)
	if e != nil {
		t.Fatal("fixture replica gate unavailable", e)
	}
	blocked, ch := start()
	approve(ch)
	if _, _, e = blocked.Read(ctx); e == nil {
		t.Fatal("native stream bypassed shared owner capacity")
	}
	_ = blocked.CloseNow()
	held.release()
	if calls.Load() != 0 {
		t.Fatal("unapproved/capacity-blocked private replay")
	}
	c, ch := start()
	if calls.Load() != 0 {
		t.Fatal("preapproval private replay")
	}
	if chrome != "" {
		frontend, err := filepath.Abs("../../../frontend/dist")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = os.Stat(filepath.Join(frontend, "index.html")); err != nil {
			t.Fatal("build frontend before synthetic browser smoke")
		}
		mux := http.NewServeMux()
		mux.Handle("/auth/", service.Handler())
		mux.Handle("/access/", service.AccessHandler())
		mux.Handle("/desktop/pairing/", handoff)
		mux.Handle("/", http.FileServer(http.Dir(frontend)))
		testbrowser.Run(t, ctx, mux, chrome, foreignCookie, scope.Team, ch.ChallengeID, []string{"fixture", session.String(), execution.String(), ch.Code}, "desktop-pairing-foreign")
		if calls.Load() != 0 {
			t.Fatal("foreign browser reached the private replay")
		}
		testbrowser.Run(t, ctx, mux, chrome, cookie, scope.Team, ch.ChallengeID, []string{"fixture", session.String(), execution.String(), ch.Code}, "desktop-pairing-owner")
	} else {
		approve(ch)
	}
	_, raw, e := c.Read(ctx)
	var approval desktopwire.Approval
	if e != nil || json.Unmarshal(raw, &approval) != nil || approval.Type != "approved" || approval.SessionID != session || approval.ExecutionID != execution || approval.ExpiresIn < 60 || approval.ExpiresIn > desktopwire.MaxLiveSeconds {
		t.Fatal("native approval not exact")
	}
	_, raw, e = c.Read(ctx)
	var frame desktopwire.Replay
	if e != nil || json.Unmarshal(raw, &frame) != nil || frame.Type != "replay" || frame.After != 0 || len(frame.Page.Items) != 1 || frame.Page.Items[0].Text != "private synthetic desktop reply" {
		t.Fatal("native authorized replay missing")
	}
	// Native holds the owner slot in replica A; a real browser SSE request
	// on replica B must be refused without a second private stream.
	res := otherStream()
	res.Body.Close()
	if res.StatusCode != http.StatusTooManyRequests {
		t.Fatal("other replica admitted browser SSE", res.StatusCode)
	}
	for range 9 {
		_, raw, e = c.Read(ctx)
		if e != nil || string(raw) != `{"version":1,"type":"heartbeat"}` {
			t.Fatal("same native connection ended at the old SSE page budget")
		}
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("second signed replay not entered")
	}
	// Revocation happens while the private service holds a successful
	// response. The final API authorization check must withhold every byte.
	if e = service.access.SetManualRole(ctx, scope.Owner, scope.Team, scope.Owner, ""); e != nil {
		t.Fatal(e)
	}
	releaseHeld()
	_, raw, e = c.Read(ctx)
	if e == nil || ctx.Err() != nil || len(raw) != 0 {
		t.Fatal("held response crossed revocation")
	}
	_ = c.CloseNow()
	if e = service.access.SetManualRole(ctx, scope.Owner, scope.Team, scope.Owner, model.TeamMember); e != nil {
		t.Fatal(e)
	}
	if calls.Load() != 11 {
		t.Fatal("unexpected signed replay count", calls.Load())
	}
	// Native client is read-only. Another application frame immediately
	// terminates unapproved connection, never hitting the signed client.
	c, _ = start()
	_ = c.Write(ctx, websocket.MessageText, []byte(`{"version":1,"type":"message"}`))
	if _, _, e = c.Read(ctx); e == nil {
		t.Fatal("native mutation frame accepted")
	}
	_ = c.CloseNow()
	if calls.Load() != 11 {
		t.Fatal("unapproved native operation reached private control")
	}
	// Wait for the scoped cancellation defers before the larger test
	// exercises the capacity bound.
	deadline := time.Now().Add(7 * time.Second)
	for {
		var n int64
		if e = db.Model(&model.DesktopPairingAttempt{}).Where("id IN ?", challengeIDs).Count(&n).Error; e != nil {
			t.Fatal(e)
		}
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			var remaining []model.DesktopPairingAttempt
			_ = db.Select("id", "claimed_at").Where("id IN ?", challengeIDs).Find(&remaining).Error
			for i, id := range challengeIDs {
				for _, r := range remaining {
					if r.ID == id {
						t.Log("remaining synthetic socket index", i, "claimed", r.ClaimedAt != nil)
					}
				}
			}
			t.Fatal("socket pairing cleanup not observed", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Log("Native loopback TLS: browser approval, shared SSE capacity, signed owner replay, held response revocation and cleanup verified")
	// Simulate capacity expiry while the private service holds a successful
	// reply. The original owner is still authorized, but a second replica
	// now owns the slot. The old response must not be sent or renew/delete it.
	holdLease.Store(true)
	c, ch = start()
	approve(ch)
	if _, _, e = c.Read(ctx); e != nil {
		t.Fatal("lease-loss fixture approval missing", e)
	}
	if _, _, e = c.Read(ctx); e != nil {
		t.Fatal("lease-loss fixture first replay missing", e)
	}
	select {
	case <-leaseEntered:
	case <-ctx.Done():
		t.Fatal("lease-loss private response not held")
	}
	if e = db.Exec("UPDATE owner_stream_leases SET expires_at=clock_timestamp()-interval '1 second' WHERE owner_id=?", scope.Owner).Error; e != nil {
		t.Fatal(e)
	}
	replacement, e := otherGate.reserve(ctx, scope.Owner)
	if e != nil {
		t.Fatal("expired capacity not replaced", e)
	}
	defer func() {
		if replacement != nil {
			replacement.release()
		}
	}()
	close(leaseRelease)
	if _, raw, e = c.Read(ctx); e == nil || ctx.Err() != nil || len(raw) != 0 {
		t.Fatal("held response crossed replacement capacity")
	}
	_ = c.CloseNow()
	untilReplacement := time.Now().Add(5 * time.Second)
	for {
		var n int64
		if e = db.Model(&model.DesktopPairingAttempt{}).Where("id=?", ch.ChallengeID).Count(&n).Error; e != nil {
			t.Fatal(e)
		}
		if n == 0 {
			break
		}
		if time.Now().After(untilReplacement) {
			t.Fatal("expired holder pairing not retired")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if e = replacement.renew(ctx); e != nil {
		t.Fatal("old holder retired another replica", e)
	}
	replacement.release()
	replacement = nil
	holdLease.Store(false)
	fullNative.Store(true)
	res = otherStream()
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		t.Fatal("other replica owner slot not returned", res.StatusCode)
	}
	firstLine, err := bufio.NewReader(res.Body).ReadString('\n')
	if err != nil || firstLine != "id: 1\n" {
		res.Body.Close()
		t.Fatal("other replica signed SSE replay missing")
	}
	// Prove the reverse transport direction with an actual live SSE response,
	// not simply a manually reserved slot in the other replica.
	blocked, ch = start()
	approve(ch)
	if _, _, e = blocked.Read(ctx); e == nil {
		res.Body.Close()
		t.Fatal("native admitted while another replica had browser SSE")
	}
	_ = blocked.CloseNow()
	res.Body.Close()
	until := time.Now().Add(5 * time.Second)
	for {
		var n int64
		if e = db.Model(&model.OwnerStreamLease{}).Where("owner_id=?", scope.Owner).Count(&n).Error; e != nil {
			t.Fatal(e)
		}
		if n == 0 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("other replica owner capacity not returned")
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Log("Independent PostgreSQL-backed API replica denied competing native/SSE in both directions, fenced a held reply after lease replacement and reacquired after cleanup")
	// The full UI proof runs with normal poll cadence: the accelerated
	// 50ms fixture poll would consume 120 pages before the headless
	// snapshot and correctly end the conversation.
	qualifyNativeGateway(t, ctx, store, service, scope, cookie, foreignCookie, binding, session, execution, client, calls.Load)
}
