// Package testbrowser is a test-only smoke driver for the synthetic owner UI.
// It never uses a real account, production URL or browser profile.
package testbrowser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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

	"github.com/google/uuid"
)

// Run serves the supplied synthetic test handler over loopback TLS. The
// browser maps only the fixed fixture hostname, pins the exact certificate's
// public key, and has no access to the user's browser state. The cookie came
// from the fixture's actual OIDC flow; it is passed only through stdin.
func Run(t testing.TB, ctx context.Context, handler http.Handler, chrome string, cookie *http.Cookie, team, session uuid.UUID, expected []string, mode string) {
	t.Helper()
	if handler == nil || !filepath.IsAbs(chrome) || cookie == nil || cookie.Name != "__Host-delegrove-session" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Domain != "" || cookie.Path != "/" || team == uuid.Nil || session == uuid.Nil {
		t.Fatal("invalid synthetic browser smoke input")
	}
	node, e := exec.LookPath("node")
	if e != nil {
		t.Fatal("synthetic browser fixture requires Node")
	}
	script, e := filepath.Abs("../../../scripts/interactive-browser-smoke.mjs")
	if e != nil {
		t.Fatal("synthetic browser fixture script path invalid")
	}
	var rootHits, authHits, wrongHost atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "delegrove.example.test" {
			wrongHost.Add(1)
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/" {
			rootHits.Add(1)
		}
		if r.URL.Path == "/auth/session" {
			authHits.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	host, port, e := net.SplitHostPort(server.Listener.Addr().String())
	if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		t.Fatal("synthetic browser gateway must be loopback")
	}
	n, e := strconv.Atoi(port)
	if e != nil {
		t.Fatal("invalid synthetic browser port")
	}
	digest := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	raw, e := json.Marshal(map[string]any{"chrome": chrome, "port": n, "pin": base64.StdEncoding.EncodeToString(digest[:]), "cookie": cookie.Value, "team": team, "session": session, "expected": expected, "mode": mode})
	if e != nil {
		t.Fatal("synthetic browser input encode failed")
	}
	defer clear(raw)
	deadline, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(deadline, node, script)
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + os.TempDir(), "LANG=C.UTF-8"}
	out, e := cmd.CombinedOutput()
	if e != nil || !strings.Contains(string(out), "PASS synthetic owner browser conversation") {
		t.Fatalf("synthetic browser smoke failed: %v: %.1024s; root=%d auth=%d wrongHost=%d", e, out, rootHits.Load(), authHits.Load(), wrongHost.Load())
	}
	if mode == "foreign-link" {
		t.Log("Actual Chromium denied another account’s linked session without loading a transcript")
	} else if mode == "linked-retained" {
		t.Log("Actual Chromium opened an authorized linked session outside the first page")
	} else if mode == "live-revocation" {
		t.Log("Actual Chromium rendered live scoped output and cleared it after revocation")
	} else {
		t.Log("Actual Chromium rendered retained scoped output and cleared it on close")
	}
}
