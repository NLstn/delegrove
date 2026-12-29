package broker

// Provider topology for the *disposable* installed-pilot fixture. The real
// private control binary still uses its fixed native adapters and TLS rules.
import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func installedProviderServer(t *testing.T, host string, dnsName string, ca workloadCA, h http.Handler) (*httptest.Server, *x509.Certificate) {
	t.Helper()
	ip := net.ParseIP(host)
	if ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
		t.Fatal("not a private synthetic provider address")
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	combinedMust(t, e)
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	combinedMust(t, e)
	leaf := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if dnsName != "" {
		if dnsName != "api.github.com" {
			t.Fatal("unexpected synthetic official hostname")
		}
		leaf.DNSNames = []string{dnsName}
	} else {
		leaf.IPAddresses = []net.IP{ip}
	}
	der, e := x509.CreateCertificate(rand.Reader, leaf, ca.cert, &key.PublicKey, ca.key)
	combinedMust(t, e)
	l, e := net.Listen("tcp", net.JoinHostPort(host, "0"))
	combinedMust(t, e)
	srv := httptest.NewUnstartedServer(h)
	combinedMust(t, srv.Listener.Close())
	srv.Listener = l
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, ca.cert
}

// Run the actual checksum-pinned OpenBao dev TLS executable on loopback.
// A fixed, tightly scoped TLS fixture relay exposes *only* KV-v2 credential
// operations to the isolated bridge. The root token never leaves loopback.
func installedVaultFixture(t *testing.T, host string, ca workloadCA, binary string) (*KV2, string, *httptest.Server) {
	t.Helper()
	if !filepath.IsAbs(binary) {
		t.Fatal("explicit verified OpenBao executable required")
	}
	dir := t.TempDir()
	tlsDir := filepath.Join(dir, "tls")
	combinedMust(t, os.Mkdir(tlsDir, 0700))
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	combinedMust(t, e)
	address := listener.Addr().String()
	combinedMust(t, listener.Close())
	vaultOrigin := "https://" + address
	rootToken := "synthetic-installed-root-" + uuid.NewString()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, binary, "server", "-dev", "-dev-tls", "-dev-tls-cert-dir="+tlsDir, "-dev-listen-address="+address, "-dev-root-token-id="+rootToken, "-dev-no-store-token")
	cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH")}
	// Do not log the dev root token, startup environment or any raw secret.
	log, e := os.OpenFile(filepath.Join(dir, "openbao.log"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	combinedMust(t, e)
	t.Cleanup(func() { _ = log.Close() })
	cmd.Stdout, cmd.Stderr = log, log
	combinedMust(t, cmd.Start())
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	caPath := filepath.Join(tlsDir, "vault-ca.pem")
	var caPEM []byte
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		caPEM, e = os.ReadFile(caPath)
		if e == nil && len(caPEM) > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("disposable OpenBao TLS CA unavailable")
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext}
	t.Cleanup(transport.CloseIdleConnections)
	statusClient := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ready := false
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, vaultOrigin+"/v1/sys/health", nil)
		combinedMust(t, e)
		res, e := statusClient.Do(req)
		if e == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				ready = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("verified loopback OpenBao did not become ready")
	}
	run := func(args ...string) []byte {
		t.Helper()
		c := exec.CommandContext(ctx, binary, args...)
		c.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "BAO_ADDR=" + vaultOrigin, "BAO_CACERT=" + caPath, "BAO_TOKEN=" + rootToken}
		out, e := c.Output()
		if e != nil {
			t.Fatalf("disposable OpenBao CLI operation failed: %v", e)
		}
		return out
	}
	policy := `path "secret/data/delegrove/connections/*" { capabilities = ["create", "update", "read"] }
path "secret/metadata/delegrove/connections/*" { capabilities = ["delete"] }
`
	policyPath := filepath.Join(dir, "policy.hcl")
	combinedMust(t, os.WriteFile(policyPath, []byte(policy), 0600))
	_ = run("policy", "write", "installed-fixture", policyPath)
	raw := run("token", "create", "-policy=installed-fixture", "-no-default-policy", "-ttl=30m", "-format=json")
	var tokenDoc struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	combinedMust(t, json.Unmarshal(raw, &tokenDoc))
	clear(raw)
	token := tokenDoc.Auth.Token
	if !validSecret(token) || token == rootToken {
		t.Fatal("invalid scoped OpenBao token")
	}
	tokenPath := filepath.Join(dir, "scoped.token")
	combinedMust(t, os.WriteFile(tokenPath, []byte(token), 0600))
	upstream, e := url.Parse(vaultOrigin)
	combinedMust(t, e)
	proxy := &httputil.ReverseProxy{Transport: transport, Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(upstream)
		p.Out.Header.Del("X-Forwarded-For")
		p.Out.Header.Del("X-Forwarded-Host")
		p.Out.Header.Del("X-Forwarded-Proto")
	}, ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) }}
	pathPattern := regexp.MustCompile(`^/v1/secret/(data|metadata)/delegrove/connections/([a-f0-9-]{36})$`)
	srv, _ := installedProviderServer(t, host, "", ca, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := pathPattern.FindStringSubmatch(r.URL.Path)
		if len(m) != 3 || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Vault-Token")), []byte(token)) != 1 {
			w.WriteHeader(403)
			return
		}
		id, e := uuid.Parse(m[2])
		if e != nil || id == uuid.Nil || id.String() != m[2] {
			w.WriteHeader(400)
			return
		}
		ok := m[1] == "data" && ((r.Method == http.MethodGet && r.URL.RawQuery == "version=1") || (r.Method == http.MethodPost && r.URL.RawQuery == "")) || m[1] == "metadata" && r.Method == http.MethodDelete && r.URL.RawQuery == ""
		if !ok {
			w.WriteHeader(405)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	store, e := NewKV2WithRoots(srv.URL, "secret", tokenPath, ca.pool)
	combinedMust(t, e)
	// Prove the exact real scoped relay can write/read/remove a version-one
	// disposable generation, not merely return a mock response.
	id := uuid.New()
	combinedMust(t, store.Put(ctx, id, "SYNTHETIC_KV2_QUALIFICATION"))
	actual, e := store.Read(ctx, id)
	combinedMust(t, e)
	if actual != "SYNTHETIC_KV2_QUALIFICATION" {
		t.Fatal("real KV2 fixture value mismatch")
	}
	combinedMust(t, store.Delete(ctx, id))
	if _, e = store.Read(ctx, id); !errors.Is(e, ErrUnavailable) {
		t.Fatal("permanent KV2 deletion not observed")
	}
	return store, tokenPath, srv
}

type installedProviders struct {
	root           workloadCA
	vault          *KV2
	vaultTokenPath string
	vaultEndpoint  *httptest.Server
	githubEndpoint *httptest.Server
	oidc           *installedOIDC
	migrationDSN   string
}

// The current broker's fixture-only localhost materializer still verifies
// the initial GitHub connection. The installed control uses the *same* mock
// handler/state on a separately reachable HTTPS endpoint, with the fixed
// official hostname and an exact DNS/Service mapping in the fixture cluster.
func makeInstalledProviders(t *testing.T, host, binary string) (*mcpFixture, *githubBrokerFixture, *installedProviders) {
	t.Helper()
	root := makeWorkloadCA(t)
	vault, tokenPath, vaultEndpoint := installedVaultFixture(t, host, root, binary)
	factory := func(t *testing.T, h http.Handler) (*httptest.Server, *x509.Certificate) {
		return installedProviderServer(t, host, "", root, h)
	}
	oidc := makeInstalledOIDC(t, host, root)
	db, migrationDSN := brokerDBWithOwner(t, os.Getenv("DELEGROVE_WORKSPACE_LIVE_INSTALLED") == "1")
	base := makeBrokerFixtureWithDB(t, vault, db, oidc.server.URL)
	x := makeInferenceFixtureOn(t, base, factory)
	m := makeMCPFixtureOn(t, x, factory)
	m.f.b = m.broker
	f := makeGitHubBrokerFixtureOn(t, m.f)
	handler := f.provider.Config.Handler
	github, _ := installedProviderServer(t, host, "api.github.com", root, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "api.github.com" {
			f.unexpected.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	return m, f, &installedProviders{root: root, vault: vault, vaultTokenPath: tokenPath, vaultEndpoint: vaultEndpoint, githubEndpoint: github, oidc: oidc, migrationDSN: migrationDSN}
}

func TestInstalledProviderFactoryWithRealOpenBao(t *testing.T) {
	binary := os.Getenv("DELEGROVE_TEST_INSTALLED_BAO")
	if binary == "" {
		t.Skip("requires checksum-verified local synthetic OpenBao binary")
	}
	m, f, p := makeInstalledProviders(t, "127.0.0.1", binary)
	f.put(t, f.f.alice, 0, githubAliceToken)
	f.put(t, f.f.bob, 0, githubBobToken)
	if m.f.secretStore() != p.vault {
		t.Fatal("fixture did not use real KV2")
	}
	for _, scope := range []model.Scope{f.f.alice, f.f.bob} {
		var count int64
		combinedMust(t, f.f.db.Model(&model.VaultGeneration{}).Where("owner_id = ? AND team_id = ? AND store_binding = ?", scope.Owner, scope.Team, p.vault.Binding()).Count(&count).Error)
		if count != 3 {
			t.Fatal("three actual vault-backed connections required for each actor", count)
		}
	}
	// The native fixed-host test route rejects a different hostname. Dialing
	// this fixture by IP with the reviewed CA also must not pass DNS TLS.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: p.root.pool, MinVersion: tls.VersionTLS12}}}
	if res, e := client.Get(p.githubEndpoint.URL + "/user"); e == nil {
		res.Body.Close()
		t.Fatal("official-source fixture accepted IP hostname")
	}
}
