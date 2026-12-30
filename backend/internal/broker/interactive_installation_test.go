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
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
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
	request(controlClient, c.URL, privateResumeInputPath, 404)
	request(controlClient, c.URL, privateRestoredInteractiveIssuePath, 404)
	restored, e := NewPrivateRestorableInteractiveServers(services, o)
	combinedMust(t, e)
	if len(restored) != 3 || !restored[0].TLSConfig.ClientCAs.Equal(controller.pool) || !restored[1].TLSConfig.ClientCAs.Equal(phase.pool) || !restored[2].TLSConfig.ClientCAs.Equal(dedicated.pool) {
		t.Fatal("restore-capable listeners mixed trust")
	}
	restoredControl, restoredTransfer, restoredRuntime := serve(restored[0]), serve(restored[1]), serve(restored[2])
	restoreClient := inferenceClient(t, restoredControl, controllerCred)
	for _, path := range []string{privateResumeInputPath, privateRestoredInteractiveIssuePath, privateInteractiveInputPath, privateInteractiveIssuePath} {
		request(restoreClient, restoredControl.URL, path, 400)
	}
	for _, path := range []string{workspaceAgentInputPath, "/internal/workloads/provision", "/odata/Sessions", wire.NativeResumeTransferPath} {
		request(restoreClient, restoredControl.URL, path, 404)
	}
	// The controller identity is still rejected by both other real TLS
	// servers before any route can disclose source or native bytes.
	for _, target := range []*httptest.Server{restoredTransfer, restoredRuntime} {
		roots := x509.NewCertPool()
		roots.AddCert(target.Certificate())
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{controllerCred}, MinVersion: tls.VersionTLS12}}
		client := &http.Client{Transport: tr}
		response, err := client.Get(target.URL + "/v1/models")
		tr.CloseIdleConnections()
		if err == nil {
			response.Body.Close()
			t.Fatal("controller reached restored non-control listener")
		}
	}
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
	// Optional fourth listener is purpose-separated, only after the
	// restricted management projection grant has explicitly been made.
	controlDB, role := processControlDB(t, f.f.db)
	private, e := newBroker(controlDB, b.vault, b.policy, b.http.Transport)
	combinedMust(t, e)
	private.github = b.github
	managementCA := makeWorkloadCA(t)
	mTLS, _ := workspaceControlTestIdentity(t)
	withManagement := o
	withManagement.OwnerManagement = &PrivateOwnerManagement{Listener: PrivateListener{"127.0.0.1:9445", mTLS}, ClientCA: managementCA.cert, DatabaseRole: role}
	managedServices := services
	managedServices.Broker = private
	if _, e := NewPrivateInteractiveServers(managedServices, withManagement); e == nil {
		t.Fatal("management listener started without dedicated login projection")
	}
	combinedMust(t, f.f.db.Exec("GRANT SELECT ON management_login_sessions TO "+role).Error)
	four, e := NewPrivateInteractiveServers(managedServices, withManagement)
	combinedMust(t, e)
	if len(four) != 4 || !four[3].TLSConfig.ClientCAs.Equal(managementCA.pool) {
		t.Fatal("management listener has wrong or shared trust")
	}
	for _, bad := range []func(*PrivateOwnerManagement){
		func(x *PrivateOwnerManagement) { x.ClientCA = controller.cert },
		func(x *PrivateOwnerManagement) { x.ClientCA = dedicated.cert },
		func(x *PrivateOwnerManagement) { x.Listener.Address = o.Runtime.Address },
		func(x *PrivateOwnerManagement) { x.Listener.TLS = o.Transfer.TLS },
		func(x *PrivateOwnerManagement) { x.DatabaseRole = "wrong_role" },
		func(x *PrivateOwnerManagement) { x.Listener.Address = "0.0.0.0:9445" },
	} {
		m := *withManagement.OwnerManagement
		bad(&m)
		changed := withManagement
		changed.OwnerManagement = &m
		if _, e = NewPrivateInteractiveServers(managedServices, changed); e == nil {
			t.Fatal("ambiguous management authority accepted")
		}
	}
	restoredFour, e := NewPrivateRestorableInteractiveServers(managedServices, withManagement)
	combinedMust(t, e)
	if len(restoredFour) != 4 || !restoredFour[3].TLSConfig.ClientCAs.Equal(managementCA.pool) {
		t.Fatal("restored management mixed trust")
	}
	restoredManagement := serve(restoredFour[3])
	restoredMgmtClient := inferenceClient(t, restoredManagement, managementTestIdentity(t, managementCA, binding))
	for _, path := range []string{privateResumeInputPath, privateRestoredInteractiveIssuePath, "/v1/models", "/odata/Sessions"} {
		request(restoredMgmtClient, restoredManagement.URL, path, 400)
	}
	mServer := serve(four[3])
	mCred := managementTestIdentity(t, managementCA, binding)
	mClient := inferenceClient(t, mServer, mCred)
	for _, path := range []string{"/v1/models", "/internal/workloads/provision", "/odata/Sessions", wire.ClaimPath} {
		request(mClient, mServer.URL, path, 400)
	}
	for _, cred := range []tls.Certificate{controllerCred, mCred} {
		// In either direction, a purpose-specific certificate must fail
		// TLS before accessing the other listener.
		target := mServer
		if bytes.Equal(cred.Certificate[0], mCred.Certificate[0]) {
			target = r
		}
		roots := x509.NewCertPool()
		roots.AddCert(target.Certificate())
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cred}, MinVersion: tls.VersionTLS12}}
		client := &http.Client{Transport: tr}
		resp, e := client.Post(target.URL+"/internal/management/v1/replay", "application/json", strings.NewReader("{}"))
		tr.CloseIdleConnections()
		if e == nil {
			resp.Body.Close()
			t.Fatal("cross-purpose certificate authorized by TLS")
		}
	}

}
