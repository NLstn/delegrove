package runner

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestJiraBridgeOptInAndHeaderAllowlist(t *testing.T) {
	local := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	ticket := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	var calls, reads atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+ticket || r.Header.Get("MCP-Protocol-Version") != "2025-11-25" || r.Header.Get("X-Untrusted") != "" || r.Header.Get("Cookie") != "" {
			t.Error("wrong upstream security headers")
		}
		if r.Method == "GET" {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Unsafe-Upstream", ticket)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(upstream.Close)
	handler := func(enabled bool) http.Handler {
		t.Helper()
		h, e := InferenceBridge(upstream.URL, upstream.Client().Transport, BridgeCredentials{LocalCapability: local, JiraFixture: enabled, Ticket: func(context.Context) (string, error) { reads.Add(1); return ticket, nil }})
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	request := func(h http.Handler, method, remote, host string, headers map[string]string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		r.RemoteAddr = remote
		r.Host = host
		r.Header.Set("Authorization", "Bearer "+local)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("MCP-Protocol-Version", "2025-11-25")
		r.Header.Set("X-Untrusted", "forged")
		r.Header.Set("Cookie", "private")
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("got %d want %d", w.Code, want)
		}
		if strings.Contains(w.Body.String(), ticket) || w.Header().Get("X-Unsafe-Upstream") != "" {
			t.Fatal("protected ticket in response")
		}
		if method == "GET" && want == 405 && w.Header().Get("Allow") != "POST" {
			t.Fatal("legacy MCP Allow header lost")
		}
	}
	request(handler(false), "POST", "127.0.0.1:1234", "127.0.0.1:8081", nil, 404)
	h := handler(true)
	request(h, "POST", "192.0.2.1:1234", "127.0.0.1:8081", nil, 403)
	request(h, "POST", "127.0.0.1:1234", "untrusted.example.test:8081", nil, 400)
	request(h, "POST", "127.0.0.1:1234", "127.0.0.1:8081", map[string]string{"Origin": ""}, 400)
	request(h, "POST", "127.0.0.1:1234", "127.0.0.1:8081", map[string]string{"Mcp-Session-Id": "foreign"}, 400)
	request(h, "POST", "127.0.0.1:1234", "127.0.0.1:8081", map[string]string{"Authorization": "Bearer wrong"}, 401)
	if calls.Load() != 0 || reads.Load() != 0 {
		t.Fatal("denied requests reached ticket or broker")
	}
	request(h, "POST", "127.0.0.1:1234", "127.0.0.1:8081", nil, 200)
	request(h, "GET", "127.0.0.1:1234", "127.0.0.1:8081", nil, 405)
	if calls.Load() != 2 || reads.Load() != 2 {
		t.Fatal("approved requests not forwarded")
	}
}
func TestFixtureJiraConnectedStatus(t *testing.T) {
	if !jiraConnected("✓ delegrove_jira   connected\n") {
		t.Fatal("connected status unrecognized")
	}
	for _, s := range []string{"delegrove_jira disconnected", "delegrove_jira needs authentication", "other connected", "delegrove_jira connecting"} {
		if jiraConnected(s) {
			t.Fatal("premature readiness")
		}
	}
}
