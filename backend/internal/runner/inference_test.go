package runner

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInferenceConfigAndLoopbackBridge(t *testing.T) {
	raw, e := RenderOpenCodeInferenceConfig("small", "http://127.0.0.1:8081")
	if e != nil || !strings.Contains(string(raw), "{env:DELEGROVE_INFERENCE_TOKEN}") || !strings.Contains(string(raw), "provider.use") {
		t.Fatal("invalid rendered config", e)
	}
	if _, e = RenderOpenCodeInferenceConfig("small", "https://external.example.test"); e == nil {
		t.Fatal("direct provider URL accepted")
	}
	local := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	ticket := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" || r.Header.Get("Authorization") != "Bearer "+ticket || r.Header.Get("X-LiteLLM-Team-ID") != "" {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("X-Unsafe-Upstream", "synthetic")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	h, e := InferenceBridge(upstream.URL, upstream.Client().Transport, BridgeCredentials{LocalCapability: local, Ticket: func(context.Context) (string, error) { return ticket, nil }})
	if e != nil {
		t.Fatal(e)
	}
	bridge := httptest.NewServer(h)
	defer bridge.Close()
	for _, path := range []string{"/v1/models", "/key/info", "/v1/models?key=synthetic"} {
		req, _ := http.NewRequestWithContext(t.Context(), "GET", bridge.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+local)
		req.Header.Set("X-LiteLLM-Team-ID", "forged")
		res, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		data, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if path == "/v1/models" {
			if res.StatusCode != 200 || string(data) != "ok" || res.Header.Get("X-Unsafe-Upstream") != "" {
				t.Fatal("proxy passthrough unsafe")
			}
		} else if res.StatusCode < 400 {
			t.Fatal("unsupported route accepted")
		}
	}
}

func TestBridgeRenewedTicket(t *testing.T) {
	local := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	first := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	second := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	dir := t.TempDir()
	path := filepath.Join(dir, "ticket")
	if e := os.WriteFile(path, []byte(first), 0600); e != nil {
		t.Fatal(e)
	}
	received := make(chan string, 2)
	endpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header.Get("Authorization")
		_, _ = w.Write([]byte("ok"))
	}))
	defer endpoint.Close()
	h, e := InferenceBridge(endpoint.URL, endpoint.Client().Transport, BridgeCredentials{LocalCapability: local, Ticket: func(context.Context) (string, error) { return ReadInferenceCapabilityFile(path) }})
	if e != nil {
		t.Fatal(e)
	}
	bridge := httptest.NewServer(h)
	defer bridge.Close()
	request := func(value string, want int) {
		req, _ := http.NewRequestWithContext(t.Context(), "GET", bridge.URL+"/v1/models", nil)
		req.Header.Set("Authorization", "Bearer "+value)
		res, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("status %d want %d", res.StatusCode, want)
		}
	}
	request(first, 401)
	request(local, 200)
	if got := <-received; got != "Bearer "+first {
		t.Fatal("wrong first ticket")
	}
	replacement := filepath.Join(dir, "replacement")
	if e = os.WriteFile(replacement, []byte(second), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(replacement, path); e != nil {
		t.Fatal(e)
	}
	request(local, 200)
	if got := <-received; got != "Bearer "+second {
		t.Fatal("rotation did not reach broker")
	}
	if e = os.Chmod(path, 0440); e != nil {
		t.Fatal(e)
	}
	if value, e := ReadInferenceCapabilityFile(path); e != nil || value != second {
		t.Fatal("sidecar read-only FSGroup mode refused", e)
	}
	if e = os.Chmod(path, 0660); e != nil {
		t.Fatal(e)
	}
	request(local, 503)
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	request(local, 503)
}
