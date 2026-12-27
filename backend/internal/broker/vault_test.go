package broker

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestKV2Protocol(t *testing.T) {
	id := uuid.New()
	const token = "synthetic-vault-service-token"
	const key = "SYNTHETIC_KV_CANARY"
	var stored string
	var redirected int
	var target *httptest.Server
	target = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected++; w.WriteHeader(200) }))
	defer target.Close()
	vault := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != token {
			w.WriteHeader(403)
			return
		}
		switch {
		case r.URL.Path == "/v1/secret/data/delegrove/connections/"+id.String() && r.Method == "POST":
			var payload struct {
				Options map[string]int    `json:"options"`
				Data    map[string]string `json:"data"`
			}
			if json.NewDecoder(r.Body).Decode(&payload) != nil || payload.Options["cas"] != 0 || len(payload.Data) != 1 || stored != "" {
				w.WriteHeader(400)
				return
			}
			stored = payload.Data["credential"]
			w.WriteHeader(200)
		case r.URL.Path == "/v1/secret/data/delegrove/connections/"+id.String() && r.Method == "GET" && r.URL.Query().Get("version") == "1":
			if stored == "" {
				w.WriteHeader(404)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": map[string]string{"credential": stored}, "metadata": map[string]any{"version": 1, "destroyed": false, "deletion_time": ""}}})
		case r.URL.Path == "/v1/secret/metadata/delegrove/connections/"+id.String() && r.Method == "DELETE":
			stored = ""
			w.WriteHeader(204)
		default:
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		}
	}))
	defer vault.Close()
	roots := x509.NewCertPool()
	roots.AddCert(vault.Certificate())
	roots.AddCert(target.Certificate())
	tokenFile := filepath.Join(t.TempDir(), "token")
	if e := os.WriteFile(tokenFile, []byte(token), 0600); e != nil {
		t.Fatal(e)
	}
	v, e := NewKV2WithRoots(vault.URL, "secret", tokenFile, roots)
	if e != nil {
		t.Fatal(e)
	}
	if e = v.Put(t.Context(), id, key); e != nil {
		t.Fatal(e)
	}
	if got, e := v.Read(t.Context(), id); e != nil || got != key {
		t.Fatal("read failed")
	}
	if e = v.Put(t.Context(), id, key); !errors.Is(e, ErrUnavailable) {
		t.Fatal("CAS overwrite accepted", e)
	}
	if _, e = v.Read(t.Context(), uuid.New()); !errors.Is(e, ErrUnavailable) || redirected != 0 {
		t.Fatal("redirect forwarded vault authority", e)
	}
	if e = v.Delete(t.Context(), id); e != nil || stored != "" {
		t.Fatal("delete failed", e)
	}
	if _, e = v.Read(t.Context(), id); !errors.Is(e, ErrUnavailable) {
		t.Fatal("deleted secret still retrievable", e)
	}
	if e = os.Chmod(tokenFile, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = v.Read(t.Context(), id); !errors.Is(e, ErrUnavailable) {
		t.Fatal("world-readable vault token accepted", e)
	}
	if _, e = NewKV2("http://127.0.0.1:8200", "secret", tokenFile); !errors.Is(e, ErrInvalid) {
		t.Fatal("insecure vault accepted", e)
	}
}
func TestKV2Live(t *testing.T) {
	addr := os.Getenv("DELEGROVE_TEST_VAULT_ADDR")
	if addr == "" {
		t.Skip("provide disposable TLS KV-v2 fixture")
	}
	ca, e := os.ReadFile(os.Getenv("DELEGROVE_TEST_VAULT_CA"))
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid fixture CA")
	}
	v, e := NewKV2WithRoots(addr, "secret", os.Getenv("DELEGROVE_TEST_VAULT_TOKEN_FILE"), roots)
	if e != nil {
		t.Fatal(e)
	}
	id := uuid.MustParse("1a98a021-244f-488f-999a-95699e3572f2")
	const canary = "SYNTHETIC_OPENBAO_LIVE_CANARY"
	if e = v.Put(t.Context(), id, canary); e != nil {
		t.Fatal(e)
	}
	defer v.Delete(context.Background(), id)
	if got, e := v.Read(t.Context(), id); e != nil || got != canary {
		t.Fatal("exact live vault read failed")
	}
	if e = v.Put(t.Context(), id, "OTHER_SYNTHETIC"); !errors.Is(e, ErrUnavailable) {
		t.Fatal("live CAS overwrite accepted", e)
	}
	// Service token may not list keys or read system data; the adapter has
	// no such API, so exercise the actual restricted token with an isolated request.
	secret, e := v.token()
	if e != nil {
		t.Fatal(e)
	}
	req, _ := http.NewRequestWithContext(t.Context(), "GET", addr+"/v1/sys/mounts", nil)
	req.Header.Set("X-Vault-Token", secret)
	res, e := v.http.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("fixture vault role could enumerate mounts: %d", res.StatusCode)
	}
	if e = v.Delete(t.Context(), id); e != nil {
		t.Fatal(e)
	}
	if _, e = v.Read(t.Context(), id); !errors.Is(e, ErrUnavailable) {
		t.Fatal("live deleted value accessible", e)
	}
	if e = v.Delete(t.Context(), id); e != nil {
		t.Fatal("live delete not idempotent", e)
	}
	t.Log("Real OpenBao TLS KV-v2: restricted token, CAS=0, exact read, permanent deletion and idempotent retry verified.")
}
func TestPolicyRejectsUntrustedRoutes(t *testing.T) {
	user, team := uuid.New(), uuid.New()
	original := Binding{Name: "jira-personal", MCPBinding: "jira-broker", Label: "Jira", Audience: "https://upstream.example.test", IdentityPath: "/identity", Operations: map[string]string{"read": "/read"}, Mappings: []Mapping{{OwnerID: user, TeamID: team, Subject: "alice", Team: "alpha"}}}
	for _, bad := range []string{"http://upstream.example.test", "https://user@upstream.example.test", "https://upstream.example.test/path", "https://upstream.example.test?", "https://upstream.example.test#x"} {
		b := original
		b.Audience = bad
		if (Policy{Bindings: []Binding{b}}).validate() == nil {
			t.Fatal("invalid origin accepted")
		}
	}
	for _, bad := range []string{"//other", "/../escape", "/a%2fb", "/a?secret=x", "/identity"} {
		b := original
		b.Operations = map[string]string{"read": bad}
		if (Policy{Bindings: []Binding{b}}).validate() == nil {
			t.Fatal("invalid route accepted")
		}
	}
	var hit int
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit++; w.WriteHeader(200) }))
	defer target.Close()
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer upstream.Close()
	roots := x509.NewCertPool()
	roots.AddCert(target.Certificate())
	roots.AddCert(upstream.Certificate())
	b := original
	b.Audience = upstream.URL
	p := Policy{Bindings: []Binding{b}}
	a, e := p.approval(model.Scope{Owner: user, Team: team}, b.Name)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyIdentity(t.Context(), client(trustedTransport(roots)), a, strings.Repeat("X", 20)); !errors.Is(e, ErrIdentity) || hit != 0 {
		t.Fatal("redirect forwarded bearer", e)
	}
}

// Exercise the entire trusted connection/grant path using the real isolated
// vault, native OData environment snapshot and synthetic fenced workload rows.
func TestBrokerLiveKVGrant(t *testing.T) {
	addr := os.Getenv("DELEGROVE_TEST_VAULT_ADDR")
	if addr == "" {
		t.Skip("provide disposable TLS KV-v2 fixture")
	}
	ca, e := os.ReadFile(os.Getenv("DELEGROVE_TEST_VAULT_CA"))
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid fixture CA")
	}
	vault, e := NewKV2WithRoots(addr, "secret", os.Getenv("DELEGROVE_TEST_VAULT_TOKEN_FILE"), roots)
	if e != nil {
		t.Fatal(e)
	}
	f := makeBrokerFixture(t)
	f.b.vault = vault
	mustPut(t, f.b, f.alice, 0, aliceKey)
	ref := f.execution(t, f.alice)
	token := mustMint(t, f.b, ref)
	if e = f.b.Use(t.Context(), ref, token, "read-check"); e != nil || f.operations.Load() != 1 {
		t.Fatal("live vault broker did not execute approved probe", e)
	}
	if e = f.b.Use(t.Context(), ref, token, "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("live grant replay accepted", e)
	}
	old := mustMint(t, f.b, ref)
	mustPut(t, f.b, f.alice, 1, rotatedKey)
	if e = f.b.Use(t.Context(), ref, old, "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("rotation did not invalidate grant", e)
	}
	token = mustMint(t, f.b, ref)
	if e = f.b.Use(t.Context(), ref, token, "read-check"); e != nil || f.operations.Load() != 2 {
		t.Fatal("rotated credential not used", e)
	}
	token = mustMint(t, f.b, ref)
	if v, e := f.b.Disconnect(t.Context(), f.alice, "jira-personal", 2); e != nil || v.CleanupPending || v.State != "disconnected" {
		t.Fatal("real vault disconnect not purged", e)
	}
	if e = f.b.Use(t.Context(), ref, token, "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("disconnected grant remained usable", e)
	}
	t.Log("Real OpenBao broker: native environment, fenced synthetic execution, one-use grant, rotation and disconnection verified.")
}
