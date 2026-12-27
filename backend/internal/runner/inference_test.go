package runner

import (
	"io"
	"net/http"
	"net/http/httptest"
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
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" || r.Header.Get("Authorization") != "Bearer synthetic" || r.Header.Get("X-LiteLLM-Team-ID") != "" {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("X-Unsafe-Upstream", "synthetic")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	h, e := InferenceBridge(upstream.URL, upstream.Client().Transport)
	if e != nil {
		t.Fatal(e)
	}
	bridge := httptest.NewServer(h)
	defer bridge.Close()
	for _, path := range []string{"/v1/models", "/key/info", "/v1/models?key=synthetic"} {
		req, _ := http.NewRequestWithContext(t.Context(), "GET", bridge.URL+path, nil)
		req.Header.Set("Authorization", "Bearer synthetic")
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
