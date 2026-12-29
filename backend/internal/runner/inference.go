package runner

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var modelAliasPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// RenderOpenCodeInferenceConfig generates the pinned CLI's configuration
// without writing a credential into the manifest or file. The runtime
// receives only its per-attempt local capability in its isolated env.
func RenderOpenCodeInferenceConfig(alias, bridgeOrigin string) ([]byte, error) {
	return renderOpenCodeConfig(alias, bridgeOrigin, false)
}
func RenderOpenCodeJiraFixtureConfig(alias, bridgeOrigin string) ([]byte, error) {
	return renderOpenCodeConfig(alias, bridgeOrigin, true)
}
func renderOpenCodeConfig(alias, bridgeOrigin string, jira bool) ([]byte, error) {
	u, e := url.Parse(bridgeOrigin)
	if e != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || !modelAliasPattern.MatchString(alias) {
		return nil, errors.New("invalid loopback inference configuration")
	}
	config := map[string]any{
		"model": "delegrove/" + alias,
		"providers": map[string]any{"delegrove": map[string]any{
			"name": "Delegrove", "env": []string{"DELEGROVE_INFERENCE_TOKEN"},
			"package":   "@opencode/ai/providers/openai-compatible",
			"settings":  map[string]string{"baseURL": bridgeOrigin + "/v1", "apiKey": "{env:DELEGROVE_INFERENCE_TOKEN}", "encoding": "none"},
			"models":    map[string]any{alias: map[string]any{"name": alias, "capabilities": map[string]bool{"tools": true}, "limit": map[string]int{"context": 32000, "output": 2000}}},
			"discovery": map[string]string{"format": "openai"},
		}},
		"policies": []map[string]string{{"action": "provider.use", "resource": "*", "effect": "deny"}, {"action": "provider.use", "resource": "delegrove", "effect": "allow"}},
	}
	if jira {
		config["permissions"] = []map[string]string{{"action": "delegrove_jira_jira_get_issue", "resource": "*", "effect": "allow"}}
		config["mcp"] = map[string]any{"servers": map[string]any{"delegrove_jira": map[string]any{"type": "remote", "url": bridgeOrigin + "/mcp", "oauth": false, "codemode": false, "protocol": "legacy", "pool": false, "headers": map[string]string{"Authorization": "Bearer {env:DELEGROVE_INFERENCE_TOKEN}"}}}}
	}
	return json.Marshal(config)
}

// InferenceBridge is the narrow loopback transport from a workload to the
// trusted mTLS inference broker. Only a separate bridge container receives
// the workload client certificate/private key. The agent sees a local
// capability, not the broker ticket, gateway credential or certificate key. Network
// isolation must prevent all direct provider access; config is not a
// security boundary by itself.
// BridgeCredentials keep the renewable broker ticket on the sidecar only.
// The agent receives a different fixed per-attempt local capability. Renew
// the protected sidecar's ticket file atomically without restarting OpenCode.
type BridgeCredentials struct {
	LocalCapability string
	JiraFixture     bool
	Ticket          func(context.Context) (string, error)
}

func validCapability(value string) bool {
	if len(value) != 43 {
		return false
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(value)
	return e == nil && len(raw) == 32
}
func ReadInferenceCapabilityFile(path string) (string, error) {
	file, e := os.Open(path)
	if e != nil {
		return "", errors.New("inference capability unavailable")
	}
	defer file.Close()
	st, e := file.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0037 != 0 {
		return "", errors.New("invalid inference capability file")
	}
	data, e := io.ReadAll(io.LimitReader(file, 128))
	if e != nil {
		return "", errors.New("inference capability unavailable")
	}
	value := strings.TrimSpace(string(data))
	if !validCapability(value) {
		return "", errors.New("invalid inference capability")
	}
	return value, nil
}

type ticketContextKey struct{}

// InteractiveInferenceBridge selects the fixed private runtime listener.
// It never enables MCP or accepts an ordinary renewable ticket. The
// independently isolated trusted sidecar owns the distinct purpose bearer.
func InteractiveInferenceBridge(origin string, transport http.RoundTripper, local, bearer string) (http.Handler, error) {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.Port() == "" || !validCapability(local) || !validCapability(bearer) || local == bearer {
		return nil, errors.New("invalid private interactive inference origin")
	}
	ip := net.ParseIP(u.Hostname())
	port, pe := strconv.Atoi(u.Port())
	if ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) || pe != nil || port < 1 || port > 65535 || u.Host != net.JoinHostPort(ip.String(), strconv.Itoa(port)) {
		return nil, errors.New("invalid private interactive inference origin")
	}
	return InferenceBridge(origin, transport, BridgeCredentials{LocalCapability: local, Ticket: func(context.Context) (string, error) { return bearer, nil }})
}
func InferenceBridge(brokerOrigin string, transport http.RoundTripper, credentials BridgeCredentials) (http.Handler, error) {
	target, e := url.Parse(brokerOrigin)
	if e != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.Path != "" || target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || transport == nil || !validCapability(credentials.LocalCapability) || credentials.Ticket == nil {
		return nil, errors.New("invalid trusted inference broker endpoint")
	}
	rp := &httputil.ReverseProxy{Transport: transport, FlushInterval: -1,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Header = make(http.Header)
			headers := []string{"Accept", "Content-Type"}
			if r.In.URL.Path == "/mcp" {
				headers = append(headers, "MCP-Protocol-Version")
			}
			for _, name := range headers {
				if value := r.In.Header.Get(name); value != "" {
					r.Out.Header.Set(name, value)
				}
			}
			ticket, _ := r.In.Context().Value(ticketContextKey{}).(string)
			r.Out.Header.Set("Authorization", "Bearer "+ticket)
		},
		ModifyResponse: func(r *http.Response) error {
			if r.StatusCode >= 300 && r.StatusCode < 400 {
				return errors.New("inference redirect denied")
			}
			allowed := make(http.Header)
			for _, name := range []string{"Content-Type", "Cache-Control", "Retry-After", "Allow", "X-Accel-Buffering", "X-Content-Type-Options"} {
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
		if len(auth) != 1 || subtle.ConstantTimeCompare([]byte(auth[0]), []byte("Bearer "+credentials.LocalCapability)) != 1 {
			http.Error(w, "Missing execution capability.", 401)
			return
		}
		mcp := credentials.JiraFixture && r.URL.Path == "/mcp" && (r.Method == "POST" || r.Method == "GET" || r.Method == "DELETE")
		if mcp {
			host, port, e := net.SplitHostPort(r.Host)
			if e != nil || host != "127.0.0.1" || port == "" || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Mcp-Session-Id")) != 0 || len(r.Header.Values("MCP-Protocol-Version")) > 1 {
				http.Error(w, "Invalid MCP request.", 400)
				return
			}
		}
		if !(r.Method == "GET" && r.URL.Path == "/v1/models" || r.Method == "POST" && r.URL.Path == "/v1/chat/completions" || mcp) {
			http.NotFound(w, r)
			return
		}
		if r.ContentLength > 1024*1024 || r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity" {
			http.Error(w, "Invalid inference request.", 400)
			return
		}
		var bodyLimit int64 = 1024 * 1024
		if mcp {
			bodyLimit = 16 << 10
		}
		if r.ContentLength > bodyLimit {
			http.Error(w, "Request too large.", 400)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
		ticket, e := credentials.Ticket(r.Context())
		if e != nil || !validCapability(ticket) {
			http.Error(w, "Inference authorization unavailable.", 503)
			return
		}
		rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ticketContextKey{}, ticket)))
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

// InteractiveInferenceTransport uses the same dedicated TLS trust as the
// existing sidecar, with a separate bounded response-header budget for the
// independently reauthorized source and model preflight. This does not
// extend the server-side inference or lease deadline.
func InteractiveInferenceTransport(roots *x509.CertPool, certificate tls.Certificate) (*http.Transport, error) {
	tr, e := InferenceTransport(roots, certificate)
	if e != nil {
		return nil, e
	}
	tr.ResponseHeaderTimeout = 30 * time.Second
	return tr, nil
}
