package broker

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestBrokerWorkspacePrivateDataListeners(t *testing.T) {
	x := makeInferenceFixture(t)
	x.f.b = x.broker
	f := makeGitHubBrokerFixtureOn(t, x.f)
	b := f.f.b
	phaseCA, workloadCA := makeWorkloadCA(t), makeWorkloadCA(t)
	id, roots := workspaceControlTestIdentity(t)
	key := make([]byte, 32)
	_, e := rand.Read(key)
	combinedMust(t, e)
	defer clear(key)
	result, e := artifact.NewResultStore(f.f.db, artifact.ResultKeyring{Active: "fixture", Keys: map[string][]byte{"fixture": key}}, b.github, b.GitHubCredentials(), artifact.DefaultResultConfig())
	combinedMust(t, e)
	parent := t.TempDir()
	combinedMust(t, os.Chmod(parent, 0700))
	transfer, e := NewWorkspaceTransferServer("127.0.0.1:0", id, phaseCA.cert, b, parent, result)
	combinedMust(t, e)
	inference, e := NewPrivateInferenceServer("127.0.0.1:0", id, workloadCA.cert, b)
	combinedMust(t, e)
	for _, s := range []*http.Server{transfer, inference} {
		if s.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || s.TLSConfig.MinVersion < tls.VersionTLS12 || s.ReadHeaderTimeout <= 0 || s.MaxHeaderBytes <= 0 {
			t.Fatal("listener bounds missing")
		}
	}
	start := func(s *http.Server) string {
		t.Helper()
		l, e := net.Listen("tcp", s.Addr)
		combinedMust(t, e)
		done := make(chan error, 1)
		go func() { done <- s.ServeTLS(l, "", "") }()
		t.Cleanup(func() { _ = s.Close(); <-done })
		return "https://" + l.Addr().String()
	}
	phaseURL, infURL := start(transfer), start(inference)
	ref := f.f.executionAdapter(t, f.f.alice, model.KubernetesOpenCodeAdapter)
	mk := func(cert tls.Certificate) *http.Client {
		return &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}}
	}
	phaseClient, workClient := mk(phaseCA.credential(t, ref)), mk(workloadCA.credential(t, ref))
	check := func(client *http.Client, base, path string, want int) {
		t.Helper()
		req, e := http.NewRequestWithContext(context.Background(), http.MethodGet, base+path, nil)
		combinedMust(t, e)
		r, e := client.Do(req)
		if want == 0 {
			if e == nil {
				r.Body.Close()
				t.Fatal("cross-CA TLS accepted")
			}
			return
		}
		combinedMust(t, e)
		r.Body.Close()
		if r.StatusCode != want {
			t.Fatalf("%s: %d want %d", path, r.StatusCode, want)
		}
	}
	check(workClient, phaseURL, workspaceStagePath, 0)
	check(phaseClient, infURL, "/v1/models", 0)
	check(phaseClient, phaseURL, "/odata/Sessions", 404)
	check(phaseClient, phaseURL, "/v1/models", 404)
	check(phaseClient, phaseURL, "/internal/workloads/provision", 404)
	// The phase CA alone is insufficient: this is a workload URI, not a phase grant.
	check(phaseClient, phaseURL, workspaceStagePath, 401)
	check(workClient, infURL, "/v1/models", 401)
}
