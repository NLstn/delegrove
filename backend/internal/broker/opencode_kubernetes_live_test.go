package broker

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	sandbox "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

func fixtureBrokerServer(t *testing.T, b *Broker, workloadCA workloadCA, bind string, relayIP net.IP) (*httptest.Server, []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(917), Subject: pkix.Name{CommonName: "Disposable synthetic broker"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{relayIP}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewUnstartedServer(b.InferenceHandler())
	server.Listener.Close()
	server.Listener, e = net.Listen("tcp", bind)
	if e != nil {
		t.Fatal(e)
	}
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: workloadCA.pool}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Called only by the disposable kind/Calico/gVisor hosted CI fixture. This
// drives the actual Pod and Secrets APIs with a scoped controller identity;
// it does not dispatch a user task or install on a real cluster. The DB
// coordinator steps below are synthetic, NOT the production worker path.
func TestOpenCodeFixtureLiveSandbox(t *testing.T) {
	path := os.Getenv("DELEGROVE_TEST_OPENCODE_KUBECONFIG")
	if path == "" {
		t.Skip("requires disposable hosted kind fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Fatal("not disposable hosted runner")
	}
	raw, e := clientcmd.LoadFromFile(path)
	if e != nil {
		t.Fatal(e)
	}
	expected := "kind-delegrove-sandbox-ci-" + os.Getenv("GITHUB_RUN_ID") + "-" + os.Getenv("GITHUB_RUN_ATTEMPT")
	if raw.CurrentContext != expected || len(raw.Contexts) != 1 {
		t.Fatal("unexpected kubeconfig context")
	}
	cfg, e := clientcmd.NewNonInteractiveClientConfig(*raw, expected, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
	if e != nil || len(cfg.CAData) == 0 || cfg.Insecure || cfg.BearerToken == "" {
		t.Fatal("trusted scoped fixture client required", e)
	}
	dbURL, e := url.Parse(os.Getenv("DELEGROVE_TEST_POSTGRES"))
	if e != nil || dbURL.Hostname() != os.Getenv("DELEGROVE_TEST_LIVE_PG_IP") || net.ParseIP(dbURL.Hostname()) == nil || !net.ParseIP(dbURL.Hostname()).IsPrivate() {
		t.Fatal("disposable private PostgreSQL required")
	}
	var policy sandbox.OpenCodeFixturePolicy
	rawPolicy, e := os.ReadFile(os.Getenv("DELEGROVE_TEST_OPENCODE_POLICY"))
	if e != nil || json.Unmarshal(rawPolicy, &policy) != nil || policy.Sandbox.Namespace != "delegrove-sandbox-opencode-ci" || policy.Validate() != nil {
		t.Fatal("incorrect fixture policy", e)
	}
	apiURL, e := url.Parse(cfg.Host)
	if e != nil || apiURL.Scheme != "https" || net.ParseIP(apiURL.Hostname()) == nil || !net.ParseIP(apiURL.Hostname()).IsLoopback() {
		t.Fatal("disposable local kind API required")
	}
	client, e := kubernetes.NewForConfig(cfg)
	if e != nil {
		t.Fatal(e)
	}
	ns, e := client.CoreV1().Namespaces().Get(ctx, policy.Sandbox.Namespace, meta.GetOptions{})
	if e != nil {
		t.Fatal(e)
	}
	pods := client.CoreV1().Pods(ns.Name)
	secrets := client.CoreV1().Secrets(ns.Name)
	sa, e := client.CoreV1().ServiceAccounts(ns.Name).Get(ctx, sandbox.ServiceAccount, meta.GetOptions{})
	if e != nil {
		t.Fatal(e)
	}
	netpol, e := client.NetworkingV1().NetworkPolicies(ns.Name).List(ctx, meta.ListOptions{})
	if e != nil {
		t.Fatal(e)
	}
	class, e := client.NodeV1().RuntimeClasses().Get(ctx, policy.Sandbox.RuntimeClass, meta.GetOptions{})
	if e != nil {
		t.Fatal(e)
	}
	priority, e := client.SchedulingV1().PriorityClasses().Get(ctx, policy.Sandbox.PriorityClass().Name, meta.GetOptions{})
	if e != nil || policy.Sandbox.CheckStatic(ns, sa, netpol.Items, class, priority) != nil {
		t.Fatal("fixture installation validation failed", e)
	}
	controller, e := sandbox.NewOpenCodeFixtureController(pods, secrets, policy, class, string(ns.UID), cfg.CAData)
	if e != nil {
		t.Fatal(e)
	}
	var f *inferenceFixture
	var jira *mcpFixture
	if policy.JiraFixture {
		jira = makeMCPFixture(t)
		f = jira.inferenceFixture
		f.mode.Store(6)
	} else {
		f = makeInferenceFixture(t)
		f.mode.Store(5)
	}
	f.f.bind = controller.Binding()
	ref := f.f.executionAdapter(t, f.f.alice, model.KubernetesOpenCodeAdapter)
	attempt := sandbox.Attempt{ExecutionID: ref.ExecutionID, Fence: ref.Fence, CPUMilli: 1000, MemoryMiB: 768, ScratchMiB: 512, Processes: 128, Seconds: 180}
	name, plan, e := controller.PlanIdentity(attempt)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	if e = f.f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", ref.ExecutionID).Updates(map[string]any{"phase": "starting", "expires_at": now.Add(4 * time.Minute), "deadline": now.Add(4 * time.Minute)}).Error; e != nil {
		t.Fatal(e)
	}
	if e = f.f.db.Model(&model.ExternalWorkload{}).Where("execution_id = ?", ref.ExecutionID).Updates(map[string]any{"namespace": ns.Name, "namespace_uid": string(ns.UID), "name": name, "pod_uid": "", "plan_digest": plan, "bound_at": nil, "activated_at": nil}).Error; e != nil {
		t.Fatal(e)
	}
	h, e := controller.Prepare(ctx, attempt)
	if e != nil {
		t.Fatal("gated fixture admission failed", e)
	}
	ref.PodUID = string(h.UID)
	if e = f.f.db.Model(&model.ExternalWorkload{}).Where("execution_id = ?", ref.ExecutionID).Updates(map[string]any{"pod_uid": ref.PodUID, "bound_at": time.Now().UTC()}).Error; e != nil {
		t.Fatal(e)
	}
	if e = controller.Activate(ctx, h, attempt); e != nil {
		t.Fatal("gated fixture activation failed", e)
	}
	if e = f.f.db.Model(&model.ExternalWorkload{}).Where("execution_id = ?", ref.ExecutionID).Update("activated_at", time.Now().UTC()).Error; e != nil {
		t.Fatal(e)
	}
	if e = f.f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", ref.ExecutionID).Update("phase", "executing").Error; e != nil {
		t.Fatal(e)
	}
	workloadCA, controllerCA := makeWorkloadCA(t), makeWorkloadCA(t)
	provision, e := NewProvisioner(f.broker, workloadCA.cert, workloadCA.key, "litellm-personal")
	if policy.JiraFixture {
		provision, e = NewJiraFixtureProvisioner(f.broker, workloadCA.cert, workloadCA.key, "litellm-personal")
	}
	if e != nil {
		t.Fatal(e)
	}
	controlServer := httptest.NewUnstartedServer(provision.Handler())
	controlServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: controllerCA.pool}
	controlServer.StartTLS()
	t.Cleanup(controlServer.Close)
	controlRoots := x509.NewCertPool()
	controlRoots.AddCert(controlServer.Certificate())
	trusted, e := NewControllerClient(controlServer.URL, controlRoots, workloadCA.pool, controllerCredential(t, controllerCA, ref.Binding, ref.HolderID))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(trusted.Close)
	bind := os.Getenv("DELEGROVE_TEST_OPENCODE_RELAY_TARGET")
	host, _, e := net.SplitHostPort(bind)
	if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsPrivate() {
		t.Fatal("invalid private fixture relay target")
	}
	relay, e := url.Parse(policy.BrokerOrigin)
	if e != nil {
		t.Fatal(e)
	}
	_, brokerCA := fixtureBrokerServer(t, f.broker, workloadCA, bind, net.ParseIP(relay.Hostname()))
	issued, e := trusted.Provision(ctx, ref)
	if e != nil {
		t.Fatal("controller provisioning failed", e)
	}
	var localBytes [32]byte
	if _, e = rand.Read(localBytes[:]); e != nil {
		t.Fatal(e)
	}
	local := base64.RawURLEncoding.EncodeToString(localBytes[:])
	if e = controller.InstallCredentials(ctx, h, attempt, sandbox.FixtureCredentials{LocalCapability: local, Ticket: issued.Ticket, BrokerCA: brokerCA, Certificate: issued.CertificatePEM, PrivateKey: issued.PrivateKeyPEM}); e != nil {
		t.Fatal("credential injection failed", e)
	}
	renewed, e := trusted.Renew(ctx, ref)
	if e != nil || renewed == issued.Ticket {
		t.Fatal("ticket renewal failed", e)
	}
	if e = controller.RenewTicket(ctx, h, attempt, renewed); e != nil {
		t.Fatal("secret rotation failed", e)
	}
	var pod *core.Pod
	for {
		pod, e = controller.Observe(ctx, h)
		if e != nil {
			t.Fatal(e)
		}
		if sandbox.OpenCodeFixtureTerminated(pod) {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("fixture terminal evidence unavailable")
		case <-time.After(500 * time.Millisecond):
		}
	}
	logs, e := pods.GetLogs(h.Name, &core.PodLogOptions{Container: "opencode", LimitBytes: func() *int64 { v := int64(16384); return &v }()}).DoRaw(ctx)
	if e != nil {
		t.Fatal("fixture log unavailable", e)
	}
	if pod.Status.Phase != core.PodSucceeded || !strings.Contains(string(logs), "Synthetic OpenCode fixture completed:") {
		t.Fatalf("actual OpenCode fixture did not complete (phase %s, approved stage markers %t/%t/%t)", pod.Status.Phase, strings.Contains(string(logs), "models ready"), strings.Contains(string(logs), "network canaries passed"), strings.Contains(string(logs), "provider denial passed"))
	}
	for _, secret := range []string{issued.Ticket, renewed, local, aliceKey, bobKey, jiraAliceFixturePAT, jiraBobFixturePAT} {
		if strings.Contains(string(logs), secret) {
			t.Fatal("credential appeared in agent output")
		}
	}
	if policy.JiraFixture {
		if !strings.Contains(string(logs), "Synthetic Jira catalog ready.") || !strings.Contains(string(logs), "Synthetic Jira fixture passed.") || jira.calls.Load() != 1 || jira.unexpected.Load() != 0 {
			t.Fatal("actual isolated OpenCode Jira MCP request did not complete exactly once")
		}
		var budget model.MCPBudget
		if e = f.f.db.Take(&budget, "execution_id = ?", ref.ExecutionID).Error; e != nil || budget.Calls != 1 || budget.ActiveID != nil {
			t.Fatal("missing bounded Jira tool receipt", e)
		}
		t.Log("Actual pinned OpenCode Jira MCP catalog readiness and one approved native TLS Jira call verified inside isolated gVisor workload; no real user credential.")
	}
	var receipts []model.InferenceAttempt
	if e = f.f.db.Where("execution_id = ? AND state = ?", ref.ExecutionID, "completed").Find(&receipts).Error; e != nil || len(receipts) < 2 {
		t.Fatal("missing actual synthetic OpenCode receipts", e)
	}
	ids := map[string]bool{}
	for _, r := range receipts {
		if r.OwnerID != f.f.alice.Owner || r.TeamID != f.f.alice.Team || r.SessionID != ref.SessionID || r.GatewayCallID == nil || ids[r.GatewayCallID.String()] {
			t.Fatal("misattributed gateway receipt")
		}
		ids[r.GatewayCallID.String()] = true
	}
	if done, e := controller.ReleaseTerminated(ctx, h); e != nil || !done {
		t.Fatal("fixture cleanup failed", e)
	}
	t.Logf("Actual fixed OpenCode tool call, %d distinct attributed broker receipts, controller mTLS, native sidecar and per-attempt Secret cleanup verified.", len(receipts))
}
