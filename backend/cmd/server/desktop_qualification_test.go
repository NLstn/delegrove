package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/desktopwire"
	"gorm.io/gorm"
)

type desktopTestCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newDesktopTestCA(t *testing.T) desktopTestCA {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	raw, e := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if e != nil {
		t.Fatal(e)
	}
	c, e = x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	return desktopTestCA{c, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})}
}
func (ca desktopTestCA) issue(t *testing.T, leaf *x509.Certificate) (cert, key []byte) {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, ca.cert, &k.PublicKey, ca.key)
	if e != nil {
		t.Fatal(e)
	}
	kder, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), ca.pem...), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
}
func desktopTestCredentials(t *testing.T, host string) (map[string]string, *x509.CertPool) {
	t.Helper()
	dir := t.TempDir()
	put := func(name string, raw []byte, mode os.FileMode) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, raw, mode); e != nil {
			t.Fatal(e)
		}
		return p
	}
	binding := "sha256:" + strings.Repeat("a", 64)
	clientURI, e := url.Parse("spiffe://delegrove/installation/" + strings.Repeat("a", 64) + "/management/v1")
	if e != nil {
		t.Fatal(e)
	}
	public, privateClient, privateServer := newDesktopTestCA(t), newDesktopTestCA(t), newDesktopTestCA(t)
	leaf := func() *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	}
	publicLeaf := leaf()
	publicLeaf.DNSNames = []string{host}
	publicLeaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	pubCert, pubKey := public.issue(t, publicLeaf)
	defer clear(pubKey)
	privLeaf := leaf()
	privLeaf.URIs = []*url.URL{clientURI}
	privLeaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	privCert, privKey := privateClient.issue(t, privLeaf)
	defer clear(privKey)
	out := map[string]string{
		desktopConfirmEnv: "1", desktopCertEnv: put("desktop.pem", pubCert, 0644), desktopKeyEnv: put("desktop.key", pubKey, 0600),
		managementConfirmEnv: "1", managementOriginEnv: "https://127.0.0.1:19445", managementBindingEnv: binding,
		managementCertEnv: put("management.pem", privCert, 0644), managementKeyEnv: put("management.key", privKey, 0600), managementRootEnv: put("management-ca.pem", privateServer.pem, 0644),
		"PUBLIC_ORIGIN": "https://" + host, "DATABASE_URL": "postgres://synthetic", "SCHEMA_MANAGED_EXTERNALLY": "1", "OIDC_ISSUER_URL": "https://fixture.test",
	}
	roots := x509.NewCertPool()
	roots.AddCert(public.cert)
	return out, roots
}

func TestConfiguredDesktopQualification(t *testing.T) {
	if c, e := configuredDesktopQualification(func(string) string { return "" }); e != nil || c != nil {
		t.Fatal("desktop enabled by default", e)
	}
	// Canonical exact origin; reserved suffix or localhost only.
	for _, raw := range []string{"https://localhost", "https://localhost:18443", "https://delegrove.example.test"} {
		if _, e := desktopFixtureHost(raw); e != nil {
			t.Fatal("qualified fixture origin rejected", raw)
		}
	}
	for _, raw := range []string{"http://localhost", "https://localhost:443", "https://localhost:08080", "https://localhost:65536", "https://localhost/", "https://localhost?x=y", "https://localhost#", "https://localhost:", "https://example.com", "https://127.0.0.1", "https://example.test.example.com", "https://user@localhost", "https://UPPER.test", "https://x..test", "https://.test"} {
		if _, e := desktopFixtureHost(raw); e == nil {
			t.Fatal("non-fixture origin accepted", raw)
		}
	}
	values, _ := desktopTestCredentials(t, "localhost")
	get := func(k string) string { return values[k] }
	c, e := configuredDesktopQualification(get)
	if e != nil || c == nil || c.tls.MinVersion != tls.VersionTLS12 {
		t.Fatal("valid direct TLS qualification denials", e)
	}
	mgmt, _, e := configuredOwnerManagement(get)
	if e != nil || mgmt == nil {
		t.Fatal("independent owner client rejected", e)
	}
	mgmt.Close()
	for _, bad := range []struct{ k, v string }{
		{desktopConfirmEnv, ""}, {desktopConfirmEnv, "true"}, {desktopKeyEnv, ""}, {desktopCertEnv, "relative.pem"},
		{desktopKeyEnv, values[managementKeyEnv]}, {desktopCertEnv, values[managementCertEnv]},
		{managementConfirmEnv, "0"}, {managementCertEnv, ""}, {managementRootEnv, values[desktopCertEnv]},
		{"SCHEMA_MANAGED_EXTERNALLY", "0"}, {"DATABASE_URL", ""}, {"OIDC_ISSUER_URL", ""}, {"OIDC_ISSUER_URL", "https://login.example.com"}, {"OIDC_ISSUER_URL", "http://localhost"}, {"OIDC_ISSUER_URL", "https://fixture.test?x=y"}, {"ALLOW_LOCAL_DEV", "1"}, {"ALLOW_LOCAL_DEV", "true"},
		{"RUNNER_MODE", "docker"}, {"SHARED_EXECUTION_ADAPTER", "kubernetes-probe"}, {"SHARED_EXECUTION_ADAPTER", "kubernetes-opencode"}, {"SHARED_EXECUTION_BINDING", "sha256:" + strings.Repeat("a", 64)}, {"SHARED_CONFIRM_SYNTHETIC_PROBE", "1"},
		{"PUBLIC_ORIGIN", "https://delegrove.example.test"}, {"PUBLIC_ORIGIN", "https://example.com"},
	} {
		old := values[bad.k]
		values[bad.k] = bad.v
		if c, e := configuredDesktopQualification(get); e == nil || c != nil {
			t.Fatal("unsafe qualification accepted", bad.k)
		}
		values[bad.k] = old
	}
	// Copy the same public cert to a differently named private-management
	// root or client location. Path inequality is not a sufficient boundary.
	raw, e := os.ReadFile(values[desktopCertEnv])
	if e != nil {
		t.Fatal(e)
	}
	duplicate := filepath.Join(t.TempDir(), "different-name.pem")
	if e = os.WriteFile(duplicate, raw, 0644); e != nil {
		t.Fatal(e)
	}
	for _, k := range []string{managementCertEnv, managementRootEnv} {
		old := values[k]
		values[k] = duplicate
		if c, e := configuredDesktopQualification(get); e == nil || c != nil {
			t.Fatal("reused TLS identity accepted")
		}
		values[k] = old
	}
	if e = os.Chmod(values[desktopKeyEnv], 0644); e != nil {
		t.Fatal(e)
	}
	if c, e := configuredDesktopQualification(get); e == nil || c != nil {
		t.Fatal("unprotected fixture private key accepted")
	}
}

// Exercise the real compiled shared API startup and signal-driven shutdown
// using the existing disposable managed role and synthetic OIDC endpoint.
// The socket deliberately remains unapproved; no real target is discovered.
func qualifyDesktopPreviewProcess(t *testing.T, admin *gorm.DB, schema string, command func([]string, ...string) *exec.Cmd, params []string) {
	t.Helper()
	values, roots := desktopTestCredentials(t, "localhost")
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	listen := listener.Addr().String()
	_, port, e := net.SplitHostPort(listen)
	if e != nil {
		t.Fatal(e)
	}
	listener.Close()
	origin := "https://localhost:" + port
	// Preserve the genuine existing fixture's DB and issuer. No duplicate
	// environment names; override only this synthetic listener's settings.
	delete(values, "DATABASE_URL")
	delete(values, "OIDC_ISSUER_URL")
	values["PUBLIC_ORIGIN"] = origin
	values["LISTEN_ADDR"] = listen
	env := make([]string, 0, len(params)+len(values))
	for _, entry := range params {
		key, _, _ := strings.Cut(entry, "=")
		if _, ok := values[key]; !ok {
			env = append(env, entry)
		}
	}
	for k, v := range values {
		env = append(env, k+"="+v)
	}
	c := command(env)
	logFile, e := os.CreateTemp(t.TempDir(), "desktop-server-")
	if e != nil {
		t.Fatal(e)
	}
	defer logFile.Close()
	c.Stdout = logFile
	c.Stderr = logFile
	if e = c.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	finished := false
	defer func() {
		if !finished {
			_ = c.Process.Kill()
			<-done
		}
	}()
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, MaxResponseHeaderBytes: 8192}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ready := false
	for until := time.Now().Add(20 * time.Second); time.Now().Before(until); {
		r, e := client.Get(origin + "/readyz")
		if e == nil {
			r.Body.Close()
			if r.StatusCode == 204 {
				ready = true
				break
			}
		}
		select {
		case e := <-done:
			finished = true
			t.Fatalf("direct TLS fixture exited before readiness: %v", e)
		default:
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("direct TLS fixture readiness failed")
	}
	check := func(method, path, host string, headers http.Header, status int) {
		t.Helper()
		req, e := http.NewRequest(method, origin+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		req.Host = host
		req.Header = headers
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 8192))
		if res.StatusCode != status {
			t.Fatalf("fixture route %s status %d want %d", path, res.StatusCode, status)
		}
	}
	check("GET", "/healthz", "", nil, 204)
	check("GET", "/odata/Sessions", "", nil, 401)
	check("POST", "/desktop/pairing/preview", "", http.Header{"Origin": []string{origin}}, 401)
	check("POST", "/desktop/pairing/preview", "elsewhere.test", http.Header{"Origin": []string{origin}}, 403)
	check("GET", "/desktop/conversation?x=1", "", nil, 403)
	check("GET", "/desktop/conversation", "", http.Header{"X-Forwarded-Proto": []string{"https"}}, 403)
	plain := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", "http://"+listen+"/desktop/conversation", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	if r, e := plain.Do(req); e == nil {
		r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatal("plaintext reached TLS route")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	dial := func(headers http.Header) (*websocket.Conn, *http.Response, error) {
		return websocket.Dial(ctx, "wss://localhost:"+port+"/desktop/conversation", &websocket.DialOptions{HTTPClient: client, HTTPHeader: headers, Subprotocols: []string{"delegrove.desktop.v1"}, CompressionMode: websocket.CompressionDisabled})
	}
	for _, header := range []http.Header{{"Origin": []string{origin}}, {"Cookie": []string{"synthetic=only"}}, {"Authorization": []string{"Bearer synthetic-only"}}} {
		c, res, e := dial(header)
		if c != nil {
			_ = c.CloseNow()
		}
		if e == nil || res == nil || res.StatusCode != 403 {
			t.Fatal("unscoped upgrade header accepted")
		}
	}
	socket, _, e := dial(nil)
	if e != nil {
		t.Fatal("actual compiled server TLS socket rejected", e)
	}
	defer socket.CloseNow()
	// A second socket waiting for its first frame must also drain on signal.
	idle, _, e := dial(nil)
	if e != nil {
		t.Fatal("idle fixture socket denied", e)
	}
	defer idle.CloseNow()
	raw, _ := json.Marshal(desktopwire.PairRequest{Version: 1, Type: "pair", SessionID: uuid.New(), After: 0})
	if e = socket.Write(ctx, websocket.MessageText, raw); e != nil {
		t.Fatal(e)
	}
	_, raw, e = socket.Read(ctx)
	var challenge desktopwire.Challenge
	if e != nil || json.Unmarshal(raw, &challenge) != nil || challenge.Type != "challenge" || challenge.ChallengeID == uuid.Nil {
		t.Fatal("no installed synthetic pairing challenge")
	}
	clear(raw)
	count := func() int64 {
		var n int64
		if e := admin.Raw("SELECT count(*) FROM "+schema+".desktop_pairing_attempts WHERE id=?", challenge.ChallengeID).Scan(&n).Error; e != nil {
			t.Fatal("fixture pairing lookup failed")
		}
		return n
	}
	if count() != 1 {
		t.Fatal("compiled API did not create its private pending row")
	}
	if e = c.Process.Signal(os.Interrupt); e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-done:
		finished = true
		if e != nil {
			t.Fatalf("direct TLS API failed graceful shutdown: %v", e)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("direct TLS API did not drain hijacked sockets")
	}
	if _, _, e = socket.Read(ctx); e == nil || ctx.Err() != nil {
		t.Fatal("pending socket remained open after signal")
	}
	if _, _, e = idle.Read(ctx); e == nil || ctx.Err() != nil {
		t.Fatal("idle socket remained open after signal")
	}
	if count() != 0 {
		t.Fatal("compiled API exited without retiring pairing row")
	}
	t.Log("Actual compiled API direct TLS accepted only exact native handshake; SIGINT drained pending and idle hijacked sockets and retired the pairing")
}
