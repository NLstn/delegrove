package auth

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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
)

// Fixture-only recording of the first server frame, performed after the
// real TLS upgrade. The native plugin and gateway are unmodified. The
// bytes go to the actual native connection first and the synthetic
// comparison challenge is relayed in memory to the Chromium fixture,
// never logged, persisted or added to real server code.
type nativeChallengeTap struct {
	out  chan<- desktopwire.Challenge
	buf  []byte
	done bool
}

func (t *nativeChallengeTap) Write(p []byte) (int, error) {
	if t.done {
		return len(p), nil
	}
	if len(t.buf)+len(p) > 512 {
		t.done = true
		clear(t.buf)
		t.buf = nil
		return len(p), nil
	}
	t.buf = append(t.buf, p...)
	if len(t.buf) < 2 {
		return len(p), nil
	}
	if t.buf[0] != 0x81 || t.buf[1]&0x80 != 0 {
		t.done = true
		clear(t.buf)
		t.buf = nil
		return len(p), nil
	}
	n, offset := int(t.buf[1]), 2
	if n == 127 {
		t.done = true
		clear(t.buf)
		t.buf = nil
		return len(p), nil
	}
	if n == 126 {
		if len(t.buf) < 4 {
			return len(p), nil
		}
		n, offset = int(binary.BigEndian.Uint16(t.buf[2:4])), 4
	}
	if n > desktopwire.MaxPairFrame {
		t.done = true
		clear(t.buf)
		t.buf = nil
		return len(p), nil
	}
	if len(t.buf) < offset+n {
		return len(p), nil
	}
	var ch desktopwire.Challenge
	if json.Unmarshal(t.buf[offset:offset+n], &ch) == nil && ch.Type == "challenge" && ch.ChallengeID != uuid.Nil && len(ch.Code) == 8 {
		select {
		case t.out <- ch:
		default:
		}
	}
	t.done = true
	clear(t.buf)
	t.buf = nil
	return len(p), nil
}

type nativeTapWriter struct {
	http.ResponseWriter
	out chan<- desktopwire.Challenge
}

func (w nativeTapWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, b, e := http.NewResponseController(w.ResponseWriter).Hijack()
	if e != nil {
		return c, b, e
	}
	if b.Writer.Buffered() != 0 {
		_ = c.Close()
		return nil, nil, io.ErrUnexpectedEOF
	}
	b.Writer.Reset(io.MultiWriter(c, &nativeChallengeTap{out: w.out}))
	return c, b, nil
}

func nativeFixtureTLS(t *testing.T) (tls.Certificate, string, string) {
	t.Helper()
	root := managementProxyRoot(t)
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(27), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, e := x509.CreateCertificate(rand.Reader, cert, root.cert, &k.PublicKey, root.key)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	digest := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
	path := filepath.Join(t.TempDir(), "fixture-ca.pem")
	e = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.cert.Raw}), 0600)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{raw, root.cert.Raw}, PrivateKey: k}, path, base64.StdEncoding.EncodeToString(digest[:])
}

func qualifyNativeGateway(t *testing.T, ctx context.Context, store *desktopPairingStore, service *Service, scope model.Scope, cookie, foreignCookie *http.Cookie, binding string, session, execution uuid.UUID, client *mw.Client, replayCalls func() int64) {
	t.Helper()
	binary, icd, chrome := os.Getenv("DELEGROVE_TEST_DESKTOP"), os.Getenv("DELEGROVE_TEST_DESKTOP_ICD"), os.Getenv("DELEGROVE_TEST_CHROME")
	if binary == "" {
		return
	}
	if !filepath.IsAbs(binary) || !filepath.IsAbs(icd) || !filepath.IsAbs(chrome) {
		t.Fatal("native fixture requires absolute pinned Desktop, Vulkan and Chromium paths")
	}
	cert, ca, pin := nativeFixtureTLS(t)
	outer := httptest.NewUnstartedServer(nil)
	_, p, e := net.SplitHostPort(outer.Listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	port, e := strconv.Atoi(p)
	if e != nil {
		t.Fatal(e)
	}
	origin := "https://localhost:" + p
	// This service, cookies and database have been created exclusively for
	// this test. Use the same exact loopback origin on both native and Chromium.
	qualified := *service
	qualified.origin = origin
	qualified.db = store.db
	ownerHandler, nativeHandler, drain, e := qualified.DesktopQualificationHandlers(ctx, binding, client, false)
	if e != nil {
		t.Fatal("actual native assembly rejected the restricted API fixture", e)
	}
	defer func() {
		d, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if e := drain(d); e != nil {
			t.Error("assembled native fixture failed to drain")
		}
	}()
	frontend, e := filepath.Abs("../../../frontend/dist")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(frontend, "index.html")); e != nil {
		t.Fatal("build frontend before native product fixture")
	}
	challenges := make(chan desktopwire.Challenge, 1)
	mux := http.NewServeMux()
	mux.Handle("/auth/", qualified.Handler())
	mux.Handle("/access/", qualified.AccessHandler())
	mux.Handle("/interactive/", ownerHandler)
	mux.Handle("/desktop/pairing/", nativeHandler)
	var tapped atomic.Bool
	mux.HandleFunc("/desktop/conversation", func(w http.ResponseWriter, r *http.Request) {
		if tapped.CompareAndSwap(false, true) {
			nativeHandler.ServeHTTP(nativeTapWriter{w, challenges}, r)
			return
		}
		nativeHandler.ServeHTTP(w, r)
	})
	mux.Handle("/", http.FileServer(http.Dir(frontend)))
	outer.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "localhost:"+p {
			w.WriteHeader(403)
			return
		}
		mux.ServeHTTP(w, r)
	})
	outer.Config.MaxHeaderBytes = 8 * 1024
	outer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	outer.StartTLS()
	defer outer.Close()
	python, e := exec.LookPath("python3")
	if e != nil {
		t.Fatal("native fixture requires Python")
	}
	script, e := filepath.Abs("../../../experiments/opencode-desktop/native_gateway_probe.py")
	if e != nil {
		t.Fatal(e)
	}
	// The native 22-second scene can require more wall time under hosted
	// software rendering. Keep the actual authentication, replay and drain
	// deadlines unchanged; only the outer synthetic process budget grows.
	nativeCtx, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	cmd := exec.CommandContext(nativeCtx, python, script, "--desktop", binary, "--vulkan-icd", icd, "--ca", ca, "--origin", origin, "--session", session.String(), "--expected", "private synthetic desktop reply")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + os.TempDir(), "LANG=C.UTF-8", "PYTHONDONTWRITEBYTECODE=1"}
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var ch desktopwire.Challenge
	select {
	case ch = <-challenges:
	case e = <-done:
		t.Fatalf("native fixture ended before challenge: %v: %.1024s", e, output.String())
	case <-nativeCtx.Done():
		t.Fatal("native fixture did not connect")
	}
	before := replayCalls()
	expected := []string{"fixture", session.String(), execution.String(), ch.Code}
	testbrowser.RunDesktopAt(t, nativeCtx, chrome, port, pin, foreignCookie, scope.Team, ch.ChallengeID, expected, true)
	testbrowser.RunDesktopAt(t, nativeCtx, chrome, port, pin, cookie, scope.Team, ch.ChallengeID, expected, false)
	expected[3] = ""
	ch.Code = ""
	// Observe a real signed private replay already started; the same
	// assembly's browser SSE must then deny a second stream for this owner.
	until := time.Now().Add(8 * time.Second)
	for replayCalls() == before {
		if time.Now().After(until) {
			t.Fatal("native assembly has no signed replay witness")
		}
		time.Sleep(20 * time.Millisecond)
	}
	root := x509.NewCertPool()
	caPEM, e := os.ReadFile(ca)
	if e != nil || !root.AppendCertsFromPEM(caPEM) {
		t.Fatal("fixture TLS trust missing")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: root}}
	defer transport.CloseIdleConnections()
	streamClient := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	stream := func() *http.Response {
		t.Helper()
		req, e := http.NewRequestWithContext(nativeCtx, "GET", origin+"/interactive/sessions/"+session.String()+"/executions/"+execution.String()+"/stream", nil)
		if e != nil {
			t.Fatal(e)
		}
		req.AddCookie(cookie)
		req.Header.Set("X-Delegrove-Team", scope.Team.String())
		req.Header.Set("Accept", "text/event-stream")
		response, e := streamClient.Do(req)
		if e != nil {
			t.Fatal("assembled browser SSE failed", e)
		}
		return response
	}
	blocked := stream()
	blocked.Body.Close()
	if blocked.StatusCode != 429 {
		t.Fatal("actual assembled native and SSE do not share capacity", blocked.StatusCode)
	}
	select {
	case e = <-done:
		if e != nil || !strings.Contains(output.String(), "PASS actual Desktop UI rendered signed owner replay") {
			t.Fatalf("native/browser end-to-end fixture failed: %v: %.1024s", e, output.String())
		}
	case <-nativeCtx.Done():
		t.Fatal("native fixture deadline")
	}
	cleanup, stop := context.WithTimeout(ctx, 8*time.Second)
	defer stop()
	for {
		var n int64
		if e = store.db.WithContext(cleanup).Model(&model.DesktopPairingAttempt{}).Where("id=?", ch.ChallengeID).Count(&n).Error; e != nil {
			t.Fatal("native pairing cleanup not observed")
		}
		if n == 0 {
			break
		}
		if !desktopWait(cleanup, 20*time.Millisecond) {
			t.Fatal("native pairing cleanup deadline")
		}
	}
	returned := stream()
	defer returned.Body.Close()
	if returned.StatusCode != 200 {
		t.Fatal("owner SSE slot not returned after actual native exit", returned.StatusCode)
	}
	reader := bufio.NewReader(returned.Body)
	frame, e := reader.ReadString('\n')
	if e != nil || !strings.HasPrefix(frame, "id: 1") {
		t.Fatal("actual assembled owner SSE did not reopen")
	}
	returned.Body.Close()
	// Exercise active authorized drain as well, using a fresh synthetic
	// same-origin socket with the assembled production handlers. The GUI
	// exit above proved normal reclamation; lifecycle close must interrupt
	// an already approved connection and prevent subsequent pairings.
	socket, _, e := websocket.Dial(nativeCtx, "wss://"+strings.TrimPrefix(origin, "https://")+"/desktop/conversation", &websocket.DialOptions{HTTPClient: streamClient, Subprotocols: []string{desktopSubprotocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		t.Fatal("assembled drain socket denied", e)
	}
	defer socket.CloseNow()
	pair, e := json.Marshal(desktopwire.PairRequest{Version: 1, Type: "pair", SessionID: session, After: 0})
	if e != nil || socket.Write(nativeCtx, websocket.MessageText, pair) != nil {
		t.Fatal("assembled drain pair failed")
	}
	_, raw, e := socket.Read(nativeCtx)
	var active desktopwire.Challenge
	if e != nil || json.Unmarshal(raw, &active) != nil || active.ChallengeID == uuid.Nil {
		t.Fatal("assembled drain challenge missing")
	}
	clear(raw)
	post := func(path string, data map[string]string, want int) []byte {
		t.Helper()
		payload, _ := json.Marshal(data)
		defer clear(payload)
		req, e := http.NewRequestWithContext(nativeCtx, "POST", origin+path, bytes.NewReader(payload))
		if e != nil {
			t.Fatal(e)
		}
		req.AddCookie(cookie)
		req.Header.Set("X-Delegrove-Team", scope.Team.String())
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		res, e := streamClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		body, e := io.ReadAll(io.LimitReader(res.Body, 4096))
		if e != nil || res.StatusCode != want {
			t.Fatal("assembled drain browser request denied", res.StatusCode)
		}
		return body
	}
	raw = post("/desktop/pairing/preview", map[string]string{"challengeId": active.ChallengeID.String()}, 200)
	var reviewed desktopPairingPreview
	if json.Unmarshal(raw, &reviewed) != nil || reviewed.SessionID != session || reviewed.ExecutionID != execution {
		t.Fatal("assembled drain target not exact")
	}
	clear(raw)
	post("/desktop/pairing/approve", map[string]string{"challengeId": active.ChallengeID.String(), "comparisonCode": active.Code, "reviewDigest": reviewed.ReviewDigest}, 204)
	active.Code = ""
	_, raw, e = socket.Read(nativeCtx)
	var approval desktopwire.Approval
	if e != nil || json.Unmarshal(raw, &approval) != nil || approval.Type != "approved" {
		t.Fatal("assembled drain was not authorized")
	}
	clear(raw)
	_, raw, e = socket.Read(nativeCtx)
	var replay desktopwire.Replay
	if e != nil || json.Unmarshal(raw, &replay) != nil || replay.Type != "replay" {
		t.Fatal("assembled drain signed replay missing")
	}
	clear(raw)
	drainCtx, stopDrain := context.WithTimeout(nativeCtx, 8*time.Second)
	defer stopDrain()
	if e = drain(drainCtx); e != nil {
		t.Fatal("active assembled socket failed drain", e)
	}
	if _, _, e = socket.Read(nativeCtx); e == nil || nativeCtx.Err() != nil {
		t.Fatal("active assembled socket survived lifecycle close")
	}
	var remaining int64
	if e = store.db.WithContext(drainCtx).Model(&model.DesktopPairingAttempt{}).Where("id=?", active.ChallengeID).Count(&remaining).Error; e != nil || remaining != 0 {
		t.Fatal("active native pairing not retired on drain")
	}
	if again, res, e := websocket.Dial(nativeCtx, "wss://"+strings.TrimPrefix(origin, "https://")+"/desktop/conversation", &websocket.DialOptions{HTTPClient: streamClient, Subprotocols: []string{desktopSubprotocol}}); e == nil || res == nil || res.StatusCode != 403 {
		if again != nil {
			_ = again.CloseNow()
		}
		t.Fatal("closed assembly accepted a new native socket")
	}
	t.Log("Actual assembled direct TLS active socket drained; new pairing refused")
	t.Log("Actual pinned Desktop and Chromium used the same scoped TLS gateway; the native panel rendered the signed owner reply and cleanup returned the owner slot")
}
