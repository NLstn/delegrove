package artifact

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Validate the real fixed-host materializer's system trust behavior in a
// fresh subprocess (Go caches system certificates). Only the test's dialer
// redirects the fixed api.github.com TCP destination to a loopback fixture;
// the production origin and TLS hostname remain unchanged.
func TestOfficialGitHubOperatorSystemTrust(t *testing.T) {
	rootKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, e := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &rootKey.PublicKey, rootKey)
	if e != nil {
		t.Fatal(e)
	}
	ca, e := x509.ParseCertificate(caDER)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	trust := filepath.Join(dir, "trusted.pem")
	if e = os.WriteFile(trust, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); e != nil {
		t.Fatal(e)
	}
	otherKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	otherDER, e := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &otherKey.PublicKey, otherKey)
	if e != nil {
		t.Fatal(e)
	}
	wrongTrust := filepath.Join(dir, "other.pem")
	if e = os.WriteFile(wrongTrust, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherDER}), 0600); e != nil {
		t.Fatal(e)
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, tt := range []struct {
		name, san, trustFile string
		success              bool
	}{
		{"approved root and hostname", "api.github.com", trust, true},
		{"unapproved root", "api.github.com", wrongTrust, false},
		{"wrong hostname", "foreign.synthetic.invalid", trust, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute), DNSNames: []string{tt.san}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			der, e := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, rootKey)
			if e != nil {
				t.Fatal(e)
			}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host != "api.github.com" || r.URL.Path != "/fixture" || r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+aliceGitHubToken {
					t.Error("unexpected fixture request")
					w.WriteHeader(403)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true}`))
			}))
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der, caDER}, PrivateKey: key}}}
			srv.StartTLS()
			defer srv.Close()
			address := srv.Listener.Addr().String()
			cmd := exec.CommandContext(t.Context(), exe, "-test.run", "^TestOfficialGitHubSystemTrustSubprocess$")
			want := "denied"
			if tt.success {
				want = "allowed"
			}
			cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+tt.trustFile, "SSL_CERT_DIR="+dir+"/no-system-roots", "DELEGROVE_GITHUB_SYSTEM_TRUST_FIXTURE="+address, "DELEGROVE_GITHUB_SYSTEM_TRUST_EXPECT="+want)
			if out, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("fixed-host trust subprocess: %v %s", e, out)
			}
		})
	}
}

func TestOfficialGitHubSystemTrustSubprocess(t *testing.T) {
	address := os.Getenv("DELEGROVE_GITHUB_SYSTEM_TRUST_FIXTURE")
	if address == "" {
		t.Skip("requires parent synthetic TLS fixture")
	}
	host, _, e := net.SplitHostPort(address)
	if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		t.Fatal("not a loopback synthetic fixture")
	}
	materializer := NewGitHubMaterializer()
	if materializer.origin != githubOrigin {
		t.Fatal("official provider origin changed")
	}
	defer materializer.Close()
	transport, ok := materializer.client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("unexpected materializer transport")
	}
	transport.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
		if target != "api.github.com:443" {
			return nil, errors.New("unexpected destination")
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, address)
	}
	var output struct {
		OK bool `json:"ok"`
	}
	e = materializer.get(t.Context(), aliceGitHubToken, "/fixture", 4096, &output)
	switch os.Getenv("DELEGROVE_GITHUB_SYSTEM_TRUST_EXPECT") {
	case "allowed":
		if e != nil || !output.OK {
			t.Fatal("approved system root rejected", e)
		}
	case "denied":
		if e == nil {
			t.Fatal("unapproved TLS root or hostname accepted")
		}
	default:
		t.Fatal("missing fixture expectation")
	}
}
