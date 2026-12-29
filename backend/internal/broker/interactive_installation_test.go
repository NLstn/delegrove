package broker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"k8s.io/apimachinery/pkg/types"
)

func TestPrivateInteractiveInstallationSeparation(t *testing.T) {
	if os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires disposable PostgreSQL controller")
	}
	x := makeInferenceFixture(t)
	x.f.b = x.broker
	f := makeGitHubBrokerFixtureOn(t, x.f)
	b := f.f.b
	controller, phase, legacy, dedicated := makeWorkloadCA(t), makeWorkloadCA(t), makeWorkloadCA(t), makeWorkloadCA(t)
	a, e := workspace.NewPhaseAuthority(phase.cert, phase.key)
	combinedMust(t, e)
	j := workspace.New(f.f.db)
	binding := "sha256:" + strings.Repeat("a", 64)
	caps, e := workspace.NewCapabilityController(workspace.CapabilityManager{Journal: j, Provider: kube.WorkspaceCapabilityProvider{}, Audience: "fixture"}, binding, "delegrove-workspace-control-fixture", types.UID(uuid.NewString()), func(context.Context) error { return nil })
	combinedMust(t, e)
	resultKeys := artifact.ResultKeyring{Active: "result", Keys: map[string][]byte{"result": bytes.Repeat([]byte{22}, 32)}}
	store, e := artifact.NewResultStore(f.f.db, resultKeys, b.github, b.GitHubCredentials(), artifact.DefaultResultConfig())
	combinedMust(t, e)
	roots, e := runtimegrant.NewRuntimeCapabilityKeyring("control", map[string][]byte{"control": bytes.Repeat([]byte{33}, 32)})
	combinedMust(t, e)
	cTLS, _ := workspaceControlTestIdentity(t)
	tTLS, _ := workspaceControlTestIdentity(t)
	rTLS, _ := workspaceControlTestIdentity(t)
	services := WorkspaceControlServices{Binding: binding, ControllerCA: controller.cert, PhaseAuthority: a, Journal: j, Broker: b, ResultStore: store, Capabilities: caps}
	o := PrivateInteractiveInstallation{Controller: PrivateListener{"127.0.0.1:9444", cTLS}, Transfer: PrivateListener{"127.0.0.1:9443", tTLS}, Runtime: PrivateListener{"127.0.0.1:8443", rTLS}, PhaseCA: phase.cert, LegacyWorkloadCA: legacy.cert, InteractiveCA: dedicated.cert, InteractiveKey: dedicated.key, RuntimeKeys: roots, ResultKeys: resultKeys, ModelConnection: "litellm-personal", TransferParent: t.TempDir()}
	combinedMust(t, os.Chmod(o.TransferParent, 0700))
	servers, e := NewPrivateInteractiveServers(services, o)
	combinedMust(t, e)
	if len(servers) != 3 {
		t.Fatal("missing private listeners")
	}
	for _, bad := range []func(*PrivateInteractiveInstallation){
		func(x *PrivateInteractiveInstallation) {
			x.InteractiveCA = controller.cert
			x.InteractiveKey = controller.key
		},
		func(x *PrivateInteractiveInstallation) { x.InteractiveCA = phase.cert; x.InteractiveKey = phase.key },
		func(x *PrivateInteractiveInstallation) { x.InteractiveCA = legacy.cert; x.InteractiveKey = legacy.key },
		func(x *PrivateInteractiveInstallation) { x.Runtime.TLS = x.Controller.TLS },
		func(x *PrivateInteractiveInstallation) { x.Runtime.Address = x.Controller.Address },
		func(x *PrivateInteractiveInstallation) {
			x.ResultKeys = artifact.ResultKeyring{Active: "alias", Keys: map[string][]byte{"alias": bytes.Repeat([]byte{33}, 32)}}
		},
	} {
		changed := o
		bad(&changed)
		if _, e = NewPrivateInteractiveServers(services, changed); e == nil {
			t.Fatal("shared or ambiguous private authority accepted")
		}
	}
	ordinary, e := NewProvisioner(b, legacy.cert, legacy.key, "litellm-personal")
	combinedMust(t, e)
	mixed := services
	mixed.WorkloadProvisioner = ordinary
	if _, e = NewPrivateInteractiveServers(mixed, o); e == nil {
		t.Fatal("mixed controller mode accepted")
	}
	serve := func(s *http.Server) *httptest.Server {
		h := httptest.NewUnstartedServer(s.Handler)
		h.TLS = s.TLSConfig.Clone()
		h.StartTLS()
		t.Cleanup(h.Close)
		return h
	}
	c, r := serve(servers[0]), serve(servers[2])
	controllerCred := controllerCredential(t, controller, binding, uuid.New())
	controlClient := inferenceClient(t, c, controllerCred)
	request := func(client *http.Client, origin, path string, want int) {
		t.Helper()
		req, e := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+path, strings.NewReader("{}"))
		combinedMust(t, e)
		req.Header.Set("Content-Type", "application/json")
		res, e := client.Do(req)
		combinedMust(t, e)
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("private path=%s status=%d want=%d", path, res.StatusCode, want)
		}
	}
	for _, path := range []string{workspaceAgentInputPath, "/internal/workloads/provision", "/internal/workloads/renew", "/v1/chat/completions", "/odata/Sessions"} {
		request(controlClient, c.URL, path, 404)
	}
	request(controlClient, c.URL, privateInteractiveInputPath, 400)
	request(controlClient, c.URL, privateInteractiveIssuePath, 400)
	// The runtime accepts a different direct authority (controller/legacy
	// roots do not appear in its TLS trust even if their leaf is well formed).
	if !servers[2].TLSConfig.ClientCAs.Equal(dedicated.pool) || !servers[0].TLSConfig.ClientCAs.Equal(controller.pool) || !servers[1].TLSConfig.ClientCAs.Equal(phase.pool) {
		t.Fatal("mixed client trust")
	}
	for _, cred := range []tls.Certificate{controllerCred, legacy.credential(t, ExecutionRef{ExecutionID: uuid.New(), PodUID: uuid.NewString(), Binding: binding})} {
		roots := x509.NewCertPool()
		roots.AddCert(r.Certificate())
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cred}, MinVersion: tls.VersionTLS12}}
		client := &http.Client{Transport: tr}
		res, e := client.Get(r.URL + "/v1/models")
		tr.CloseIdleConnections()
		if e == nil {
			res.Body.Close()
			t.Fatal("non-interactive certificate reached runtime")
		}
	}
}
