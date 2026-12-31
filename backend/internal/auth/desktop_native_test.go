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
	"testing"
	"time"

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

func qualifyNativeGateway(t *testing.T, ctx context.Context, store, browser *desktopPairingStore, service *Service, scope model.Scope, cookie, foreignCookie *http.Cookie, binding string, session, execution uuid.UUID, client *mw.Client, gate *ownerStreamGate) {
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
	previous := service.origin
	service.origin = origin
	defer func() { service.origin = previous }()
	gateway, e := newDesktopSocketGateway(ctx, origin, binding, store, client, gate)
	if e != nil {
		t.Fatal(e)
	}
	browserHandler, e := service.desktopPairingBrowserHandler(binding, browser)
	if e != nil {
		t.Fatal(e)
	}
	frontend, e := filepath.Abs("../../../frontend/dist")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(frontend, "index.html")); e != nil {
		t.Fatal("build frontend before native product fixture")
	}
	challenges := make(chan desktopwire.Challenge, 1)
	mux := http.NewServeMux()
	mux.Handle("/auth/", service.Handler())
	mux.Handle("/access/", service.AccessHandler())
	mux.Handle("/desktop/pairing/", browserHandler)
	mux.HandleFunc("/desktop/conversation", func(w http.ResponseWriter, r *http.Request) { gateway.ServeHTTP(nativeTapWriter{w, challenges}, r) })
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
	nativeCtx, cancel := context.WithTimeout(ctx, 75*time.Second)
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
	expected := []string{"fixture", session.String(), execution.String(), ch.Code}
	testbrowser.RunDesktopAt(t, nativeCtx, chrome, port, pin, foreignCookie, scope.Team, ch.ChallengeID, expected, true)
	testbrowser.RunDesktopAt(t, nativeCtx, chrome, port, pin, cookie, scope.Team, ch.ChallengeID, expected, false)
	expected[3] = ""
	ch.Code = ""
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
	if !gate.acquire(scope.Owner) {
		t.Fatal("native owner stream slot not released")
	}
	gate.release(scope.Owner)
	t.Log("Actual pinned Desktop and Chromium used the same scoped TLS gateway; the native panel rendered the signed owner reply and cleanup returned the owner slot")
}
