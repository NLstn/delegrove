package runner

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var modelAliasPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// RenderOpenCodeInferenceConfig generates the pinned CLI's configuration
// without writing a credential into the manifest or file. The runtime
// receives only its short-lived Delegrove capability in its isolated env.
func RenderOpenCodeInferenceConfig(alias, bridgeOrigin string) ([]byte, error) {
	u, e := url.Parse(bridgeOrigin)
	if e != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || !modelAliasPattern.MatchString(alias) {
		return nil, errors.New("invalid loopback inference configuration")
	}
	return json.Marshal(map[string]any{
		"model": "delegrove/" + alias,
		"providers": map[string]any{"delegrove": map[string]any{
			"name": "Delegrove", "env": []string{"DELEGROVE_INFERENCE_TOKEN"},
			"package":   "@opencode/ai/providers/openai-compatible",
			"settings":  map[string]string{"baseURL": bridgeOrigin + "/v1", "apiKey": "{env:DELEGROVE_INFERENCE_TOKEN}", "encoding": "none"},
			"models":    map[string]any{alias: map[string]any{"name": alias, "capabilities": map[string]bool{"tools": true}, "limit": map[string]int{"context": 32000, "output": 2000}}},
			"discovery": map[string]string{"format": "openai"},
		}},
		"policies": []map[string]string{{"action": "provider.use", "resource": "*", "effect": "deny"}, {"action": "provider.use", "resource": "delegrove", "effect": "allow"}},
	})
}

// InferenceBridge is the narrow loopback transport from a workload to the
// trusted mTLS inference broker. Only a separate bridge container receives
// the workload client certificate/private key. The agent sees a scoped
// ticket, not the gateway credential or the certificate key. Network
// isolation must prevent all direct provider access; config is not a
// security boundary by itself.
func InferenceBridge(brokerOrigin string, transport http.RoundTripper) (http.Handler, error) {
	target, e := url.Parse(brokerOrigin)
	if e != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.Path != "" || target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || transport == nil {
		return nil, errors.New("invalid trusted inference broker endpoint")
	}
	rp := &httputil.ReverseProxy{Transport: transport, FlushInterval: -1,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Header = make(http.Header)
			for _, name := range []string{"Authorization", "Accept", "Content-Type"} {
				if value := r.In.Header.Get(name); value != "" {
					r.Out.Header.Set(name, value)
				}
			}
		},
		ModifyResponse: func(r *http.Response) error {
			if r.StatusCode >= 300 && r.StatusCode < 400 {
				return errors.New("inference redirect denied")
			}
			allowed := make(http.Header)
			for _, name := range []string{"Content-Type", "Cache-Control", "Retry-After", "X-Accel-Buffering", "X-Content-Type-Options"} {
				if v := r.Header.Get(name); v != "" {
					allowed.Set(name, v)
				}
			}
			r.Header = allowed
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "Inference broker unavailable.", 503)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		remote, _, e := net.SplitHostPort(r.RemoteAddr)
		if e != nil || net.ParseIP(remote) == nil || !net.ParseIP(remote).IsLoopback() {
			http.Error(w, "Loopback only.", 403)
			return
		}
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Upgrade") != "" {
			http.Error(w, "Invalid inference request.", 400)
			return
		}
		auth := r.Header.Values("Authorization")
		if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") {
			http.Error(w, "Missing execution capability.", 401)
			return
		}
		if !(r.Method == "GET" && r.URL.Path == "/v1/models" || r.Method == "POST" && r.URL.Path == "/v1/chat/completions") {
			http.NotFound(w, r)
			return
		}
		if r.ContentLength > 1024*1024 || r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity" {
			http.Error(w, "Invalid inference request.", 400)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024*1024)
		rp.ServeHTTP(w, r)
	}), nil
}

// Explicit private workload trust; no system proxy or ambient client
// identity, and no TLS verification bypass.
func InferenceTransport(roots *x509.CertPool, certificate tls.Certificate) (*http.Transport, error) {
	if roots == nil || len(certificate.Certificate) == 0 || certificate.PrivateKey == nil {
		return nil, errors.New("workload certificate and broker CA required")
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.TLSClientConfig = &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	t.ResponseHeaderTimeout = 10 * time.Second
	return t, nil
}
