package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/broker"
	"github.com/nlstn/delegrove/backend/internal/model"
)

type fixtureCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	path string
}

func putFixtureFile(t *testing.T, dir, name string, data []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if e := os.WriteFile(p, data, mode); e != nil {
		t.Fatal(e)
	}
	return p
}
func pemBytes(typ string, raw []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: raw})
}
func makeFixtureCA(t *testing.T, dir, name string) fixtureCA {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(4 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	raw, e := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	c, e = x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	return fixtureCA{c, key, putFixtureFile(t, dir, name+".pem", pemBytes("CERTIFICATE", raw), 0644)}
}
func makePublicationConfig(t *testing.T, serviceIPs ...net.IP) config {
	t.Helper()
	dir := t.TempDir()
	cas := make([]fixtureCA, 9)
	for i, name := range []string{"publication-approver", "publication-publisher", "management", "controller", "oneshot", "transfer", "interactive", "server", "vault"} {
		cas[i] = makeFixtureCA(t, dir, name)
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(3 * time.Hour), IPAddresses: append([]net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("10.23.0.9")}, serviceIPs...), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, cas[7].cert, &key.PublicKey, cas[7].key)
	if e != nil {
		t.Fatal(e)
	}
	priv, e := x509.MarshalECPrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	scope := model.Scope{Owner: uuid.New(), Team: uuid.New()}
	source := artifact.GitHubBinding{UserID: 1, AppID: 2, InstallationID: 3, OwnerID: 4, RepositoryID: 5, Owner: "fixture", Repository: "project", Branch: "main"}
	write := source
	write.AppID, write.InstallationID = 20, 30
	mapping := func(r artifact.GitHubBinding) []broker.Mapping {
		return []broker.Mapping{{OwnerID: scope.Owner, TeamID: scope.Team, Subject: "1", GitHubRepositories: []artifact.GitHubBinding{r}}}
	}
	policy := broker.Policy{Bindings: []broker.Binding{{Provider: "github-app", Name: "source", Label: "source", Audience: "https://api.github.com", Mappings: mapping(source)}, {Provider: "github-publication-app", Name: "publish", Label: "publish", Audience: "https://api.github.com", Mappings: mapping(write)}}}
	policyJSON, _ := json.Marshal(policy)
	keyJSON, _ := json.Marshal(artifact.ResultKeyring{Active: "fixture", Keys: map[string][]byte{"fixture": []byte(strings.Repeat("x", 32))}})
	app, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	return config{
		Role: model.PublicationPublisher, DatabaseRole: "delegrove_publication_publisher", Binding: "sha256:" + strings.Repeat("a", 64), Address: "127.0.0.1:9444",
		ServerCertificateFile: putFixtureFile(t, dir, "server-leaf.pem", pemBytes("CERTIFICATE", raw), 0644), ServerKeyFile: putFixtureFile(t, dir, "server-key.pem", pemBytes("EC PRIVATE KEY", priv), 0600), ServerCAFile: cas[7].path,
		ClientCAFile: cas[1].path, OppositePublicationCAFile: cas[0].path, ManagementCAFile: cas[2].path, ControllerCAFile: cas[3].path, OneShotCAFile: cas[4].path, TransferCAFile: cas[5].path, InteractiveCAFile: cas[6].path,
		VaultOrigin: "https://127.0.0.1:8200", VaultMount: "secret", VaultCAFile: cas[8].path, VaultTokenFile: putFixtureFile(t, dir, "vault-token", []byte("synthetic-vault-not-real"), 0600), PolicyFile: putFixtureFile(t, dir, "policy.json", policyJSON, 0600), ResultKeyringFile: putFixtureFile(t, dir, "keys.json", keyJSON, 0600),
		AppKeys: map[string]string{"20": putFixtureFile(t, dir, "github-app.pem", pemBytes("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(app)), 0600)},
	}
}
func TestDedicatedPublicationConfigRejectsMixedRolesAndTrust(t *testing.T) {
	c := makePublicationConfig(t)
	out, e := c.load()
	if e != nil || len(out.appKeys) != 1 || out.verifier.Role() != model.PublicationPublisher {
		t.Fatal("valid disposable publisher config refused", e)
	}
	out.clearKeys()
	approver := c
	approver.Role = model.PublicationApprover
	approver.DatabaseRole = "delegrove_publication_approver"
	approver.ClientCAFile, approver.OppositePublicationCAFile = c.OppositePublicationCAFile, c.ClientCAFile
	approver.AppKeys = nil
	out, e = approver.load()
	if e != nil || len(out.appKeys) != 0 || out.verifier.Role() != model.PublicationApprover {
		t.Fatal("valid approver config refused", e)
	}
	out.clearKeys()
	for _, mutate := range []func(*config){
		func(x *config) { x.Role = model.PublicationApprover }, func(x *config) { x.AppKeys = nil }, func(x *config) { x.AppKeys = map[string]string{"21": c.AppKeys["20"]} },
		func(x *config) { x.Address = "0.0.0.0:9444" }, func(x *config) { x.Address = "127.0.0.2:9444" }, func(x *config) { x.VaultOrigin = "https://public.example.test" }, func(x *config) { x.ManagementCAFile = x.ClientCAFile },
		func(x *config) { x.ServerKeyFile = x.AppKeys["20"] }, func(x *config) { x.Role = "control" },
	} {
		bad := c
		mutate(&bad)
		if got, e := bad.load(); e == nil {
			got.clearKeys()
			t.Fatal("unsafe publication configuration accepted")
		}
	}
	key := c.AppKeys["20"]
	if e = os.Chmod(key, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = c.load(); e == nil {
		t.Fatal("broad private key mode accepted")
	}
	if e = os.Chmod(key, 0600); e != nil {
		t.Fatal(e)
	}
	// A second file holding the same issuer key must not satisfy separation.
	raw, e := os.ReadFile(c.ClientCAFile)
	if e != nil {
		t.Fatal(e)
	}
	bad := c
	bad.ManagementCAFile = putFixtureFile(t, filepath.Dir(c.PolicyFile), "duplicate-key.pem", raw, 0644)
	if _, e = bad.load(); e == nil {
		t.Fatal("distinct file sharing client CA key accepted")
	}
	raw, e = json.Marshal(c)
	if e != nil {
		t.Fatal(e)
	}
	path := putFixtureFile(t, filepath.Dir(c.PolicyFile), "publisher.json", raw, 0600)
	if _, e = readConfig(path); e != nil {
		t.Fatal(e)
	}
	if binary := os.Getenv("DELEGROVE_TEST_PUBLICATION_BINARY"); binary != "" {
		cmd := exec.CommandContext(t.Context(), binary, "--config", path, "--confirm-disposable", "--check-config")
		output, e := cmd.CombinedOutput()
		if e != nil || !strings.Contains(string(output), "no listener or provider started") {
			t.Fatal("compiled config-only check failed", e, string(output))
		}
		cmd = exec.CommandContext(t.Context(), binary, "--config", path, "--check-config")
		output, e = cmd.CombinedOutput()
		if e == nil || !strings.Contains(string(output), "confirm-disposable") {
			t.Fatal("unconfirmed binary ran", e, string(output))
		}
	}
}

func TestPublicationPodBindUsesSeparateServiceCertificate(t *testing.T) {
	c := makePublicationConfig(t)
	c.Address = ""
	c.Origin = "https://10.23.0.9:9444"
	raw, _ := json.Marshal(c)
	p := putFixtureFile(t, filepath.Dir(c.PolicyFile), "pod.json", raw, 0600)
	pod, e := readPodConfig(p, "10.23.1.7")
	if e != nil || pod.Address != "10.23.1.7:9444" {
		t.Fatal("private Pod address not injected", e)
	}
	out, e := pod.load()
	if e != nil {
		t.Fatal("certificate must match Service origin, not ephemeral Pod IP", e)
	}
	out.clearKeys()
	for _, bad := range []string{"127.0.0.1", "0.0.0.0", "8.8.8.8", "10.23.1.7:9444", ""} {
		if _, e := readPodConfig(p, bad); e == nil {
			t.Fatal("invalid Pod address accepted", bad)
		}
	}
	c.Origin = "https://10.23.0.8:9444"
	c.Address = "10.23.1.7:9444"
	if _, e = c.load(); e == nil {
		t.Fatal("wrong Service SAN accepted")
	}
	c.Origin = "https://10.23.0.9:9445"
	if _, e = c.load(); e == nil {
		t.Fatal("different Service port accepted")
	}
}

// Export only disposable, freshly generated local test material. No provider
// credential or authorization endpoint is contacted by this fixture.
func TestExportPublicationPackageFixtures(t *testing.T) {
	root := os.Getenv("DELEGROVE_PUBLICATION_PACKAGE_FIXTURES_DIR")
	if root == "" {
		t.Skip("explicit disposable fixture destination required")
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		t.Fatal("absolute fixture root required")
	}
	for _, role := range []model.PublicationRole{model.PublicationApprover, model.PublicationPublisher} {
		ip := "10.96.1.42"
		if role == model.PublicationPublisher {
			ip = "10.96.1.43"
		}
		c := makePublicationConfig(t, net.ParseIP(ip))
		c.Role = role
		if role == model.PublicationApprover {
			c.DatabaseRole = "delegrove_publication_approver"
			c.ClientCAFile, c.OppositePublicationCAFile = c.OppositePublicationCAFile, c.ClientCAFile
			c.AppKeys = nil
		}
		dir := filepath.Join(root, string(role))
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		files := map[string]*string{
			"server-cert.pem": &c.ServerCertificateFile, "server-key.pem": &c.ServerKeyFile,
			"server-ca.pem": &c.ServerCAFile, "client-ca.pem": &c.ClientCAFile,
			"opposite-publication-ca.pem": &c.OppositePublicationCAFile, "management-ca.pem": &c.ManagementCAFile,
			"controller-ca.pem": &c.ControllerCAFile, "one-shot-ca.pem": &c.OneShotCAFile,
			"transfer-ca.pem": &c.TransferCAFile, "interactive-ca.pem": &c.InteractiveCAFile,
			"vault-ca.pem": &c.VaultCAFile, "vault-token": &c.VaultTokenFile,
			"policy.json": &c.PolicyFile, "result-keyring.json": &c.ResultKeyringFile,
		}
		for name, path := range files {
			raw, e := os.ReadFile(*path)
			if e != nil {
				t.Fatal(e)
			}
			putFixtureFile(t, dir, name, raw, 0600)
			*path = filepath.Join("/publication-config", name)
		}
		if role == model.PublicationPublisher {
			raw, e := os.ReadFile(c.AppKeys["20"])
			if e != nil {
				t.Fatal(e)
			}
			putFixtureFile(t, dir, "app-20.pem", raw, 0600)
			c.AppKeys = map[string]string{"20": "/publication-config/app-20.pem"}
		}
		c.Address = ""
		c.Origin = "https://" + ip + ":9444"
		raw, e := json.Marshal(c)
		if e != nil {
			t.Fatal(e)
		}
		putFixtureFile(t, dir, "config.json", raw, 0600)
	}
}
