package broker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	admission "k8s.io/api/admissionregistration/v1"
	auth "k8s.io/api/authentication/v1"
	authz "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	storage "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const combinedFixtureProbe = "registry.k8s.io/e2e-test-images/busybox@sha256:a9155b13325b2abef48e71de77bb8ac015412a566829f621d06bfae5c699b1b9"

func combinedMust(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func combinedPtr[T any](v T) *T { return &v }

// The bounded fixture-only provisioning wait is not used by a real worker
// or control startup. A missing resource, transport failure or pin mismatch
// is not a transient authorization error and must fail immediately.
func waitForNewInspectorRBAC(ctx context.Context, check func(context.Context) error) error {
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		e := check(c)
		if e == nil || !apierrors.IsForbidden(e) {
			return e
		}
		select {
		case <-c.Done():
			return fmt.Errorf("new inspector RBAC not observed: %w", e)
		case <-ticker.C:
		}
	}
}

func TestNewInspectorFixtureWaitOnlyRetriesForbidden(t *testing.T) {
	calls := 0
	forbidden := apierrors.NewForbidden(schema.GroupResource{Group: "storage.k8s.io", Resource: "storageclasses"}, "fixture", errors.New("fixture cache not ready"))
	e := waitForNewInspectorRBAC(t.Context(), func(context.Context) error {
		calls++
		if calls == 1 {
			return fmt.Errorf("scoped GET: %w", forbidden)
		}
		return nil
	})
	if e != nil || calls != 2 {
		t.Fatal("transient exact GET was not retried", e, calls)
	}
	calls = 0
	missing := apierrors.NewNotFound(schema.GroupResource{Resource: "namespaces"}, "fixture")
	e = waitForNewInspectorRBAC(t.Context(), func(context.Context) error { calls++; return missing })
	if !apierrors.IsNotFound(e) || calls != 1 {
		t.Fatal("non-forbidden failure was retried", e, calls)
	}
	c, cancel := context.WithCancel(t.Context())
	cancel()
	calls = 0
	e = waitForNewInspectorRBAC(c, func(context.Context) error { calls++; return forbidden })
	if !apierrors.IsForbidden(e) || calls != 1 {
		t.Fatal("persistent forbidden did not fail closed", e, calls)
	}
}

// fixtureManagerDenialsObserved requires the precise admission denial
// from all three dry-runs; a successful or generic RBAC/transport response
// cannot qualify a manager fixture.
func fixtureManagerDenialsObserved(roleCreate, roleDelete, bindingCreate error) bool {
	for _, e := range []error{roleCreate, roleDelete, bindingCreate} {
		if e == nil || !strings.Contains(e.Error(), "workspace manager may only mutate the installation's reclaim reader") {
			return false
		}
	}
	return true
}

func TestFixtureManagerDenialsNeedBothPolicies(t *testing.T) {
	denied := errors.New("workspace manager may only mutate the installation's reclaim reader")
	generic := errors.New("forbidden by RBAC")
	if !fixtureManagerDenialsObserved(denied, denied, denied) {
		t.Fatal("all exact denials not accepted")
	}
	for _, got := range [][3]error{{nil, denied, denied}, {denied, nil, denied}, {denied, denied, nil}, {denied, denied, generic}} {
		if fixtureManagerDenialsObserved(got[0], got[1], got[2]) {
			t.Fatal("incomplete or wrong denial qualified manager fixture")
		}
	}
}

// Dedicated TLS server behind a fixed TCP relay on the disposable kind
// bridge. The TLS peer is the phase or workload, never the relay.
func combinedFixtureServer(t *testing.T, target string, ip net.IP, factory func(string, tls.Certificate) (*http.Server, error)) []byte {
	t.Helper()
	host, _, e := net.SplitHostPort(target)
	if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsPrivate() || ip == nil || !ip.IsPrivate() {
		t.Fatal("not a private fixture relay")
	}
	ca := makeWorkloadCA(t)
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	combinedMust(t, e)
	cert := &x509.Certificate{SerialNumber: big.NewInt(919), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{ip}, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, cert, ca.cert, &key.PublicKey, ca.key)
	combinedMust(t, e)
	s, e := factory(target, tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key})
	combinedMust(t, e)
	l, e := net.Listen("tcp", target)
	combinedMust(t, e)
	done := make(chan error, 1)
	go func() { done <- s.ServeTLS(l, "", "") }()
	t.Cleanup(func() {
		_ = s.Close()
		if e := <-done; e != nil && !errors.Is(e, http.ErrServerClosed) {
			t.Error("private data fixture listener failed")
		}
	})
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
}

// Run the real three-phase provider and broker protocols together on the
// disposable hosted CSI/Calico/gVisor fixture. The fixture reserves a
// synthetic lease; this is not the public dispatcher or production worker
// process. Every subsequent Kubernetes, TLS, journal and artifact receipt
// is real. Only synthetic GitHub and model gateways are contacted.
func TestWorkspaceLiveCombinedSession(t *testing.T) { testWorkspaceLiveSession(t, false, false) }

func TestWorkspaceLiveWorkerProcess(t *testing.T) {
	if os.Getenv("DELEGROVE_WORKSPACE_LIVE_PROCESS_NODE") == "" {
		t.Skip("requires disposable worker process fixture")
	}
	testWorkspaceLiveSession(t, true, false)
}

func TestWorkspaceLiveInstalledPilot(t *testing.T) {
	if os.Getenv("DELEGROVE_WORKSPACE_LIVE_INSTALLED") != "1" {
		t.Skip("requires disposable installed pilot fixture")
	}
	testWorkspaceLiveSession(t, true, true)
}

func TestWorkspaceLiveMultiWorkerPilot(t *testing.T) {
	if os.Getenv("DELEGROVE_WORKSPACE_LIVE_INSTALLED") != "1" || os.Getenv("DELEGROVE_WORKSPACE_LIVE_MULTI") != "1" {
		t.Skip("requires disposable independently provisioned multi-worker fixture")
	}
	if os.Getenv("DELEGROVE_WORKSPACE_LIVE_INTERACTIVE") != "" {
		t.Fatal("multi-worker fixture uses the independent one-shot path")
	}
	testWorkspaceLiveSession(t, true, true)
}

func TestWorkspaceLiveInstalledInteractive(t *testing.T) {
	if os.Getenv("DELEGROVE_WORKSPACE_LIVE_INSTALLED") != "1" || os.Getenv("DELEGROVE_WORKSPACE_LIVE_INTERACTIVE") != "1" {
		t.Skip("requires disposable installed interactive pilot fixture")
	}
	testWorkspaceLiveSession(t, true, true, true)
}
func testWorkspaceLiveSession(t *testing.T, process, installed bool, options ...bool) {
	private := len(options) == 1 && options[0]
	if len(options) > 1 || private && (!process || !installed) {
		t.Fatal("illegal private qualification mode")
	}

	path := os.Getenv("DELEGROVE_WORKSPACE_FIXTURE_KUBECONFIG")
	receiptsPath := os.Getenv("DELEGROVE_WORKSPACE_LIVE_RECEIPTS")
	if receiptsPath == "" {
		t.Skip("requires disposable combined fixture")
	}
	run := os.Getenv("GITHUB_RUN_ID") + "-" + os.Getenv("GITHUB_RUN_ATTEMPT")
	expected := "kind-delegrove-workspace-ci-" + run
	if path == "" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("GITHUB_RUN_ID") == "" || os.Getenv("GITHUB_RUN_ATTEMPT") == "" || !filepath.IsAbs(receiptsPath) {
		t.Fatal("only disposable hosted fixture")
	}
	raw, e := clientcmd.LoadFromFile(path)
	combinedMust(t, e)
	if raw.CurrentContext != expected || len(raw.Contexts) != 1 {
		t.Fatal("unexpected kubeconfig context")
	}
	cfg, e := clientcmd.NewNonInteractiveClientConfig(*raw, expected, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
	combinedMust(t, e)
	apiURL, e := url.Parse(cfg.Host)
	if e != nil || apiURL.Scheme != "https" || net.ParseIP(apiURL.Hostname()) == nil || !net.ParseIP(apiURL.Hostname()).IsLoopback() || cfg.Insecure || len(cfg.CAData) == 0 {
		t.Fatal("not the pinned disposable API")
	}
	pg, e := url.Parse(os.Getenv("DELEGROVE_TEST_POSTGRES"))
	if e != nil {
		t.Fatal("invalid fixture database URL")
	}
	pgHost := "127.0.0.1"
	if process {
		pgHost = os.Getenv("DELEGROVE_WORKSPACE_LIVE_PG_IP")
		if ip := net.ParseIP(pgHost); ip == nil || !ip.IsPrivate() || pg.Port() != "5432" {
			t.Fatal("unexpected disposable postgres bridge")
		}
	}
	if e != nil || pg.Scheme != "postgres" || pg.Hostname() != pgHost || pg.Path != "/delegrove_test" || pg.User == nil || pg.User.Username() != "delegrove_test" {
		t.Fatal("only the disposable postgres service is allowed")
	}
	pw, ok := pg.User.Password()
	if !ok || pw != "ephemeral-ci-only" {
		t.Fatal("unexpected fixture database identity")
	}
	cfg.Timeout = 10 * time.Second
	// Benchmark an explicit bounded shared process budget on the same
	// disposable cluster and identical lifecycle/authorization checks.
	budget, e := kube.NewWorkspaceAPIBudget(20, 40)
	combinedMust(t, e)
	cfg, e = budget.Apply(cfg)
	combinedMust(t, e)
	t.Log("Shared trusted Kubernetes API budget: 20 QPS, burst 40; management concurrency 4")
	timeout := 8 * time.Minute
	if process {
		timeout = 28 * time.Minute
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	admin, e := kubernetes.NewForConfig(cfg)
	combinedMust(t, e)
	nodes, e := admin.CoreV1().Nodes().List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	if len(nodes.Items) != 1 || nodes.Items[0].Name != "delegrove-workspace-ci-"+run+"-control-plane" || nodes.Items[0].Labels["delegrove.io/workspace-ci"] != "true" {
		t.Fatal("unexpected disposable node")
	}
	gatewayNS := "delegrove-workspace-gateways"
	gatewayIP := func(route, expected string) net.IP {
		t.Helper()
		p, e := admin.CoreV1().Pods(gatewayNS).Get(ctx, route+"-relay", meta.GetOptions{})
		combinedMust(t, e)
		ip := net.ParseIP(expected)
		if ip == nil || !ip.IsPrivate() || p.Status.PodIP != expected || p.Labels[kube.RouteLabel] != route || p.Status.Phase != core.PodRunning {
			t.Fatal("gateway not exact verified fixture")
		}
		return ip
	}
	var phaseIP, inferenceIP net.IP
	if installed {
		phaseIP, inferenceIP = installedChartRelays(t, ctx, admin, gatewayNS, run)
	} else {
		phaseIP = gatewayIP("artifact", os.Getenv("DELEGROVE_WORKSPACE_LIVE_PHASE_IP"))
		inferenceIP = gatewayIP("broker", os.Getenv("DELEGROVE_WORKSPACE_LIVE_INFERENCE_IP"))
	}
	if phaseIP.Equal(inferenceIP) {
		t.Fatal("distinct gateway endpoints required")
	}
	transferImage := os.Getenv("DELEGROVE_WORKSPACE_LIVE_TRANSFER_IMAGE")
	agentImage := os.Getenv("DELEGROVE_WORKSPACE_LIVE_AGENT_IMAGE")
	bridgeImage := os.Getenv("DELEGROVE_WORKSPACE_LIVE_BRIDGE_IMAGE")
	expectedRegistry := "delegrove-workspace-ci-" + run + "-registry:5000/"
	for _, image := range []string{transferImage, agentImage, bridgeImage} {
		if !strings.HasPrefix(image, expectedRegistry) || !strings.Contains(image, "@sha256:") {
			t.Fatal("not a pinned local fixture image")
		}
	}
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	probeImage := combinedFixtureProbe
	if process {
		probeImage = os.Getenv("DELEGROVE_WORKSPACE_LIVE_PROBE_IMAGE")
		if !strings.HasPrefix(probeImage, expectedRegistry) || !strings.Contains(probeImage, "@sha256:") {
			t.Fatal("not a pinned local probe image")
		}
	}
	policy := kube.Policy{Namespace: "delegrove-sandbox-combined-" + suffix, RuntimeClass: "delegrove-workspace-gvisor", Handler: "runsc", Pool: "workspace-ci", ProbeImage: probeImage, PIDLimit: 128, Routes: []kube.Route{{Name: "artifact", Namespace: gatewayNS, Port: 8443}, {Name: "broker", Namespace: gatewayNS, Port: 8443}}}
	combinedMust(t, policy.Validate())
	ns, e := admin.CoreV1().Namespaces().Create(ctx, policy.NamespaceObject(), meta.CreateOptions{})
	combinedMust(t, e)
	_, e = admin.CoreV1().ServiceAccounts(ns.Name).Create(ctx, policy.WorkloadAccount(), meta.CreateOptions{})
	combinedMust(t, e)
	for _, p := range policy.NetworkPolicies() {
		_, e = admin.NetworkingV1().NetworkPolicies(ns.Name).Create(ctx, p, meta.CreateOptions{})
		combinedMust(t, e)
	}
	_, e = admin.SchedulingV1().PriorityClasses().Create(ctx, policy.PriorityClass(), meta.CreateOptions{})
	combinedMust(t, e)
	rc, e := admin.NodeV1().RuntimeClasses().Get(ctx, policy.RuntimeClass, meta.GetOptions{})
	combinedMust(t, e)
	combinedMust(t, policy.ValidateRuntimeClass(rc))
	controllerNS := "delegrove-workspace-control-" + suffix
	trustedNS := "delegrove-workspace-manager-" + suffix
	if installed {
		trustedNS = "delegrove-trusted-installed-" + suffix
		_, e = admin.CoreV1().Namespaces().Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: trustedNS, Labels: map[string]string{"pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/enforce-version": "v1.35"}}}, meta.CreateOptions{})
		combinedMust(t, e)
	}
	actorNS := controllerNS
	if installed {
		actorNS = trustedNS
	}
	controlNS, e := admin.CoreV1().Namespaces().Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: controllerNS, Labels: map[string]string{"delegrove.io/workspace-control": "true"}}}, meta.CreateOptions{})
	combinedMust(t, e)
	as := func(account string) *kubernetes.Clientset {
		t.Helper()
		_, e := admin.CoreV1().ServiceAccounts(actorNS).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: account}}, meta.CreateOptions{})
		combinedMust(t, e)
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:" + actorNS + ":" + account, Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + actorNS, "system:authenticated"}}
		client, e := kubernetes.NewForConfig(c)
		combinedMust(t, e)
		return client
	}
	createRole := func(o any) {
		t.Helper()
		var e error
		switch v := o.(type) {
		case *rbac.Role:
			_, e = admin.RbacV1().Roles(ns.Name).Create(ctx, v, meta.CreateOptions{})
		case *rbac.RoleBinding:
			_, e = admin.RbacV1().RoleBindings(ns.Name).Create(ctx, v, meta.CreateOptions{})
		case *rbac.ClusterRole:
			_, e = admin.RbacV1().ClusterRoles().Create(ctx, v, meta.CreateOptions{})
		case *rbac.ClusterRoleBinding:
			_, e = admin.RbacV1().ClusterRoleBindings().Create(ctx, v, meta.CreateOptions{})
		default:
			t.Fatal("unexpected reviewed role type")
		}
		combinedMust(t, e)
	}
	workspaceAPI := func(c *kubernetes.Clientset) kube.WorkspaceAPI {
		return kube.WorkspaceAPI{Namespaces: c.CoreV1().Namespaces(), Claims: c.CoreV1().PersistentVolumeClaims(ns.Name), Volumes: c.CoreV1().PersistentVolumes(), Classes: c.StorageV1().StorageClasses(), Drivers: c.StorageV1().CSIDrivers()}
	}
	sc, e := admin.StorageV1().StorageClasses().Create(ctx, &storage.StorageClass{ObjectMeta: meta.ObjectMeta{Name: "delegrove-combined-" + suffix}, Provisioner: "hostpath.csi.k8s.io", Parameters: map[string]string{"csi.storage.k8s.io/fstype": "ext4"}, ReclaimPolicy: combinedPtr(core.PersistentVolumeReclaimDelete), VolumeBindingMode: combinedPtr(storage.VolumeBindingImmediate), AllowVolumeExpansion: combinedPtr(false)}, meta.CreateOptions{})
	combinedMust(t, e)
	driver, e := admin.StorageV1().CSIDrivers().Get(ctx, sc.Provisioner, meta.GetOptions{})
	combinedMust(t, e)
	pin, e := kube.InspectWorkspaceStorage(sc, driver, "ext4", 1024)
	combinedMust(t, e)

	// Same database, scope and vault for the synthetic provider adapters.
	var x *inferenceFixture
	var m *mcpFixture
	var f *githubBrokerFixture
	var upstreams *installedProviders
	if installed {
		host, _, e := net.SplitHostPort(os.Getenv("DELEGROVE_WORKSPACE_LIVE_PHASE_TARGET"))
		combinedMust(t, e)
		if ip := net.ParseIP(host); ip == nil || !ip.IsPrivate() {
			t.Fatal("wrong installed fixture bridge")
		}
		m, f, upstreams = makeInstalledProviders(t, host, os.Getenv("DELEGROVE_WORKSPACE_LIVE_BAO"))
		x = m.inferenceFixture
	} else {
		if process {
			m = makeMCPFixture(t)
			x = m.inferenceFixture
		} else {
			x = makeInferenceFixture(t)
		}
		x.f.b = x.broker
		f = makeGitHubBrokerFixtureOn(t, x.f)
	}
	b := f.f.b
	f.put(t, f.f.alice, 0, githubAliceToken)
	f.put(t, f.f.bob, 0, githubBobToken)
	controlDB := f.f.db
	var controlRole, controlDSN string
	if process {
		controlDB, controlRole, controlDSN = processControlDBWithDSN(t, f.f.db)
		private, e := newBroker(controlDB, b.vault, b.policy, b.http.Transport)
		combinedMust(t, e)
		private.github = b.github // same synthetic provider and TLS fixture only
		b = private
	}
	var first, second liveTeamCase
	var textCatalog *twoTeamTextFixture
	var r workspace.Ref
	var session model.Session
	deadline := time.Now().UTC().Add(7 * time.Minute).Truncate(time.Second)
	if process {
		var aliceProfile, bobProfile uuid.UUID
		if private {
			aliceProfile, bobProfile = interactiveTeamProfiles(t, f.f, agentImage)
		} else {
			textCatalog = makeTwoTeamTextFixture(t)
			aliceProfile, bobProfile = twoTeamProfiles(t, f.f, agentImage, textCatalog)
			x.textAssetPilot.Store(true)
		}
		first, second = liveTeamCases(f, aliceProfile, bobProfile)
		x.twoTeamPilot.Store(true)
		binding, e := kube.InstallationBinding(policy, string(ns.UID), cfg.CAData)
		combinedMust(t, e)
		if private {
			first = queueInteractiveLiveTeamCase(t, f, first, binding, uuid.New())
		} else {
			first = queueLiveTeamCase(t, f, first, binding, uuid.New())
		}
		r = first.Ref
		combinedMust(t, f.f.db.Take(&session, "id = ?", r.SessionID).Error)

	} else {
		small := "small"
		platform := env.PlatformPolicy{ID: "platform", Version: 2, Image: agentImage, CLI: env.OpenCodeVersion, AllowedModels: []string{small}, Defaults: env.Preferences{Model: &small}}
		teams := []model.TeamEnvironment{{TeamID: f.f.alice.Team, Version: 2, AllowedModels: []string{small}}, {TeamID: f.f.bob.Team, Version: 2, AllowedModels: []string{small}}}
		combinedMust(t, model.InstallEnvironmentBundle(f.f.db, model.EnvironmentBundle{Platform: &platform, Teams: teams}))
		sourceRef := f.claimPrompt(t, f.f.alice, f.a, f.a.commit, "Read nested/source.txt, replace its contents with DELEGROVE_WORKSPACE_UPDATED followed by a newline, then report the edit.")
		r = workspace.Ref{ExecutionID: sourceRef.ExecutionID, SessionID: sourceRef.SessionID, HolderID: sourceRef.HolderID, Fence: sourceRef.Fence, Binding: sourceRef.Binding}
		combinedMust(t, f.f.db.Take(&session, "id = ?", r.SessionID).Error)
		combinedMust(t, f.f.db.Model(&session).Update("execution_adapter", model.WorkspaceAdapter).Error)
		combinedMust(t, f.f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", r.ExecutionID).Updates(map[string]any{"adapter": model.WorkspaceAdapter, "reserved_size": session.RunnerSize, "reserved_cpu_milli": session.CPUMilli, "reserved_memory_mib": session.MemoryMiB, "expires_at": deadline, "deadline": deadline}).Error)
	}
	frozen, e := model.CheckSessionEnvironment(f.f.db, r.SessionID, f.f.alice)
	combinedMust(t, e)
	x.mode.Store(7)
	if process {
		x.mode.Store(8)
	}
	x.fixturePath.Store("/workspace/source/nested/source.txt")
	j := workspace.New(controlDB)
	allocation := kube.WorkspacePlan{Namespace: ns.Name, NamespaceUID: ns.UID, ExecutionID: r.ExecutionID, LaunchFence: r.Fence, SizeMiB: 64, Storage: pin}
	if !process {
		combinedMust(t, j.PlanAllocation(ctx, r, allocation))
	}
	storageActor := as("provisioner")
	roles, e := kube.WorkspaceAccessObjects(allocation, actorNS, "provisioner")
	combinedMust(t, e)
	for _, o := range roles {
		createRole(o)
	}
	storeAPI := workspaceAPI(storageActor)
	var claim kube.ClaimReceipt
	if !process {
		combinedMust(t, j.RequestClaimCreate(ctx, r))
		claim, e = storeAPI.CreateClaimGuarded(ctx, allocation, func(ctx context.Context) error { return j.CheckAllocationCreate(ctx, r, allocation) })
		combinedMust(t, e)
		combinedMust(t, j.ObserveClaim(ctx, r, claim))
	}
	wait := func(timeout time.Duration, fn func() (bool, error)) {
		t.Helper()
		end := time.Now().Add(timeout)
		for {
			done, e := fn()
			combinedMust(t, e)
			if done {
				return
			}
			if time.Now().After(end) || ctx.Err() != nil {
				t.Fatal("timed out waiting for actual provider state")
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	var bound kube.BoundWorkspace
	if !process {
		wait(90*time.Second, func() (bool, error) {
			c, e := admin.CoreV1().PersistentVolumeClaims(ns.Name).Get(ctx, claim.Name, meta.GetOptions{})
			if e != nil {
				return false, e
			}
			if c.Status.Phase != core.ClaimBound || c.Spec.VolumeName == "" {
				return false, nil
			}
			pv, e := admin.CoreV1().PersistentVolumes().Get(ctx, c.Spec.VolumeName, meta.GetOptions{})
			if e != nil {
				return false, e
			}
			if pv.Status.Phase != core.VolumeBound {
				return false, nil
			}
			bound, e = storeAPI.ObserveBound(ctx, allocation, claim)
			return e == nil, e
		})
		combinedMust(t, j.ObserveBound(ctx, r, bound))
		t.Log("Exact live CSI claim and PV bound")

	}

	issuerLifetime := time.Hour
	if installed {
		// The actual packaged control requires at least one hour of remaining
		// issuer validity at startup. Match the separate chart startup fixture;
		// these are disposable test-only CAs, not production credentials.
		issuerLifetime = 4 * time.Hour
	}
	phaseCA, workloadCA, controllerCA := makeWorkloadCAWithLifetime(t, issuerLifetime), makeWorkloadCAWithLifetime(t, issuerLifetime), makeWorkloadCAWithLifetime(t, issuerLifetime)
	authority, e := workspace.NewPhaseAuthority(phaseCA.cert, phaseCA.key)
	combinedMust(t, e)
	parent := t.TempDir()
	combinedMust(t, os.Chmod(parent, 0700))
	key := make([]byte, 32)
	_, e = rand.Read(key)
	combinedMust(t, e)
	var reserved *installedInteractiveQualification
	if private {
		runtimeRoot := make([]byte, 32)
		_, e = rand.Read(runtimeRoot)
		combinedMust(t, e)
		defer clear(runtimeRoot)
		reserved = &installedInteractiveQualification{restorable: os.Getenv("DELEGROVE_WORKSPACE_LIVE_RESTORABLE") == "1", issuer: makeWorkloadCAWithLifetime(t, issuerLifetime), runtimeRoot: runtimeRoot, controlDB: controlDB}
	}
	resultStore, e := artifact.NewResultStore(controlDB, artifact.ResultKeyring{Active: "combined-fixture", Keys: map[string][]byte{"combined-fixture": key}}, b.github, b.GitHubCredentials(), artifact.DefaultResultConfig())
	combinedMust(t, e)
	var phaseServerCA, inferenceServerCA []byte
	if !installed {
		phaseServerCA = combinedFixtureServer(t, os.Getenv("DELEGROVE_WORKSPACE_LIVE_PHASE_TARGET"), phaseIP,
			func(addr string, identity tls.Certificate) (*http.Server, error) {
				return NewWorkspaceTransferServer(addr, identity, phaseCA.cert, b, parent, resultStore)
			})
		inferenceServerCA = combinedFixtureServer(t, os.Getenv("DELEGROVE_WORKSPACE_LIVE_INFERENCE_TARGET"), inferenceIP,
			func(addr string, identity tls.Certificate) (*http.Server, error) {
				return NewPrivateInferenceServer(addr, identity, workloadCA.cert, b)
			})
	}
	provisioner, e := NewProvisioner(b, workloadCA.cert, workloadCA.key, "litellm-personal")
	combinedMust(t, e)
	// The static provisioning reader above is separate. All actual phase
	// and reclaim operations now use the durable manager and per-execution
	// short-lived tokens, not the fixture's admin impersonation client.
	const apiAudience = "https://kubernetes.default.svc.cluster.local"
	apiPod, e := admin.CoreV1().Pods("kube-system").Get(ctx, "kube-apiserver-"+nodes.Items[0].Name, meta.GetOptions{})
	combinedMust(t, e)
	audienceOK := false
	for _, c := range apiPod.Spec.Containers {
		for _, arg := range append(append([]string{}, c.Command...), c.Args...) {
			if arg == "--service-account-issuer="+apiAudience {
				audienceOK = true
			}
		}
	}
	if !audienceOK {
		t.Fatal("unexpected disposable API token audience")
	}
	managerClient := admin
	var verifyManagementAdmission func(context.Context) error
	if process {
		if !installed {
			_, e = admin.CoreV1().Namespaces().Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: trustedNS}}, meta.CreateOptions{})
			combinedMust(t, e)
		}
		template := allocation
		template.ExecutionID, template.LaunchFence, template.SizeMiB = uuid.Nil, 0, 0
		mgrObjects, e := kube.WorkspaceManagementAccessObjects(template, controllerNS, controlNS.UID, trustedNS, "manager")
		combinedMust(t, e)
		inspectorObjects, e := kube.WorkspaceInspectionAccessObjects(template, trustedNS, "inspector")
		combinedMust(t, e)
		issue := func(account string) *kubernetes.Clientset {
			t.Helper()
			_, e := admin.CoreV1().ServiceAccounts(trustedNS).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: account}}, meta.CreateOptions{})
			combinedMust(t, e)
			token, e := admin.CoreV1().ServiceAccounts(trustedNS).CreateToken(ctx, account, &auth.TokenRequest{Spec: auth.TokenRequestSpec{Audiences: []string{apiAudience}, ExpirationSeconds: combinedPtr(int64(1800))}}, meta.CreateOptions{})
			combinedMust(t, e)
			if token.Status.Token == "" {
				t.Fatal("missing static fixture token")
			}
			// Never copy the fixture administrator credential or impersonation.
			scoped, e := budget.Apply(&rest.Config{Host: cfg.Host, TLSClientConfig: rest.TLSClientConfig{CAData: cfg.CAData}, BearerToken: token.Status.Token, Timeout: 10 * time.Second})
			combinedMust(t, e)
			client, e := kubernetes.NewForConfig(scoped)
			combinedMust(t, e)
			review, e := client.AuthenticationV1().SelfSubjectReviews().Create(ctx, &auth.SelfSubjectReview{}, meta.CreateOptions{})
			combinedMust(t, e)
			if review.Status.UserInfo.Username != "system:serviceaccount:"+trustedNS+":"+account {
				t.Fatal("unexpected static fixture identity")
			}
			return client
		}
		managerClient = issue("manager")
		inspector := issue("inspector")
		for _, o := range append(mgrObjects, inspectorObjects...) {
			switch v := o.(type) {
			case *rbac.Role:
				_, e = admin.RbacV1().Roles(v.Namespace).Create(ctx, v, meta.CreateOptions{})
			case *rbac.RoleBinding:
				_, e = admin.RbacV1().RoleBindings(v.Namespace).Create(ctx, v, meta.CreateOptions{})
			case *rbac.ClusterRole:
				_, e = admin.RbacV1().ClusterRoles().Create(ctx, v, meta.CreateOptions{})
			case *rbac.ClusterRoleBinding:
				_, e = admin.RbacV1().ClusterRoleBindings().Create(ctx, v, meta.CreateOptions{})
			default:
				t.Fatal("unexpected static management object")
			}
			combinedMust(t, e)
		}
		// New RBAC bindings are observed asynchronously by the API authorizer.
		// Wait only for Forbidden on these three exact, read-only inspector
		// requests; never retry an installation pin mismatch or other error.
		combinedMust(t, workspaceAPI(admin).CheckWorkspaceInstallation(ctx, template))
		combinedMust(t, waitForNewInspectorRBAC(ctx, func(c context.Context) error {
			if _, e := inspector.CoreV1().Namespaces().Get(c, template.Namespace, meta.GetOptions{}); e != nil {
				return fmt.Errorf("new inspector namespace GET: %w", e)
			}
			if _, e := inspector.StorageV1().StorageClasses().Get(c, template.Storage.ClassName, meta.GetOptions{}); e != nil {
				return fmt.Errorf("new inspector storage class GET: %w", e)
			}
			if _, e := inspector.StorageV1().CSIDrivers().Get(c, template.Storage.DriverName, meta.GetOptions{}); e != nil {
				return fmt.Errorf("new inspector CSI driver GET: %w", e)
			}
			return nil
		}))
		storeAPI = workspaceAPI(inspector)
		combinedMust(t, storeAPI.CheckWorkspaceInstallation(ctx, template))
		admissionObjects, e := kube.WorkspaceManagementAdmissionObjects(template, controllerNS, controlNS.UID, trustedNS, "manager")
		combinedMust(t, e)
		markedNamespace, e := admin.CoreV1().Namespaces().Get(ctx, ns.Name, meta.GetOptions{})
		combinedMust(t, e)
		if markedNamespace.UID != ns.UID {
			t.Fatal("fixture namespace UID changed")
		}
		markedNamespace.Labels[kube.WorkspaceRuntimeUIDLabel] = string(ns.UID)
		_, e = admin.CoreV1().Namespaces().Update(ctx, markedNamespace, meta.UpdateOptions{})
		combinedMust(t, e)
		runtimeImages := kube.WorkspaceRuntimeImages{Transfer: transferImage, Agent: agentImage, Bridge: bridgeImage}
		if reserved != nil {
			runtimeImages.RunMode = env.WorkspaceInteractiveV1
			runtimeImages.InteractiveInstallation = r.Binding
			runtimeImages.InteractiveIssuerDigest = reserved.issuerDigest()
		}
		runtimeFactory := kube.WorkspaceRuntimeAdmissionObjects
		if reserved != nil && reserved.restorable {
			runtimeFactory = kube.WorkspaceRestoredRuntimeAdmissionObjects
		}
		runtimeObjects, e := runtimeFactory(policy, runtimeImages, template, controllerNS, controlNS.UID, actorNS, "probe")

		combinedMust(t, e)
		admissionObjects = append(admissionObjects, runtimeObjects...)
		for _, o := range admissionObjects {
			switch v := o.(type) {
			case *admission.ValidatingAdmissionPolicy:
				_, e = admin.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, v, meta.CreateOptions{})
			case *admission.ValidatingAdmissionPolicyBinding:
				_, e = admin.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, v, meta.CreateOptions{})
			default:
				t.Fatal("unexpected admission object")
			}
			combinedMust(t, e)
		}
		guardReader := kube.WorkspaceAdmissionReader{Policies: inspector.AdmissionregistrationV1().ValidatingAdmissionPolicies(), Bindings: inspector.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings()}
		verifyManagementAdmission = func(ctx context.Context) error {
			actual, e := inspector.CoreV1().Namespaces().Get(ctx, policy.Namespace, meta.GetOptions{})
			if e != nil || actual == nil || actual.UID != ns.UID || actual.Labels[kube.WorkspaceRuntimeUIDLabel] != string(ns.UID) {
				return kube.ErrUncertain
			}
			return guardReader.Check(ctx, admissionObjects)
		}
		// Both resource-specific policies/bindings are independently cached
		// by the API server. Observing the role-create denial alone cannot
		// prove the binding policy has converged. Require the exact CEL
		// denial for every negative dry-run witness before using the
		// real manager client. Never create or delete these as the manager.
		other, e := admin.RbacV1().ClusterRoles().Create(ctx, &rbac.ClusterRole{ObjectMeta: meta.ObjectMeta{Name: "unrelated-" + suffix}}, meta.CreateOptions{})
		combinedMust(t, e)
		wait(60*time.Second, func() (bool, error) {
			if verifyManagementAdmission(ctx) != nil {
				return false, nil
			}
			for _, action := range []struct{ resource, verb string }{{"clusterroles", "create"}, {"clusterroles", "delete"}, {"clusterrolebindings", "create"}} {
				review, e := managerClient.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authz.SelfSubjectAccessReview{Spec: authz.SelfSubjectAccessReviewSpec{ResourceAttributes: &authz.ResourceAttributes{Group: "rbac.authorization.k8s.io", Resource: action.resource, Verb: action.verb}}}, meta.CreateOptions{})
				if e != nil {
					return false, e
				}
				if !review.Status.Allowed {
					return false, nil
				}
			}
			// Dry-runs must be denied by their actual CEL policy, not RBAC.
			_, roleCreate := managerClient.RbacV1().ClusterRoles().Create(ctx, &rbac.ClusterRole{ObjectMeta: meta.ObjectMeta{Name: "unrelated-create-" + suffix}}, meta.CreateOptions{DryRun: []string{meta.DryRunAll}})
			roleDelete := managerClient.RbacV1().ClusterRoles().Delete(ctx, other.Name, meta.DeleteOptions{DryRun: []string{meta.DryRunAll}})
			_, bindingCreate := managerClient.RbacV1().ClusterRoleBindings().Create(ctx, &rbac.ClusterRoleBinding{ObjectMeta: meta.ObjectMeta{Name: "unrelated-binding-" + suffix}, RoleRef: rbac.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: ns.Name + "-capability-manager"}, Subjects: []rbac.Subject{{Kind: "ServiceAccount", Namespace: trustedNS, Name: "manager"}}}, meta.CreateOptions{DryRun: []string{meta.DryRunAll}})
			return fixtureManagerDenialsObserved(roleCreate, roleDelete, bindingCreate), nil
		})
		t.Log("Separate restricted control DB, actual manager and storage-inspection Kubernetes tokens and active fail-closed RBAC admission guard configured")
	}
	if installed {
		runInstalledWorkspacePilot(t, ctx, admin, policy, allocation, controllerNS, controlNS.UID, actorNS, trustedNS, apiAudience, r, controllerCA, workloadCA, phaseCA, key, controlRole, controlDSN, phaseIP, inferenceIP, transferImage, agentImage, bridgeImage, f, m, resultStore, textCatalog, upstreams, receiptsPath, first, second, reserved)
		return
	}
	manager := workspace.CapabilityManager{Journal: j, Provider: kube.WorkspaceCapabilityProvider{Core: managerClient.CoreV1(), RBAC: managerClient.RbacV1(), Authorization: managerClient.AuthorizationV1()}, Audience: apiAudience}
	// The trusted authority serializes management operations in PostgreSQL
	// independently of the worker and derives the entire plan itself.
	launchGuard := func(ctx context.Context) error {
		return storeAPI.RecheckBound(ctx, allocation, bound)
	}
	if process {
		staticController, e := kube.NewController(admin.CoreV1().Pods(ns.Name), policy, rc)
		combinedMust(t, e)
		reader := kube.InstallationReader{Namespaces: admin.CoreV1().Namespaces(), ServiceAccounts: admin.CoreV1().ServiceAccounts(ns.Name), NetworkPolicies: admin.NetworkingV1().NetworkPolicies(ns.Name), RuntimeClasses: admin.NodeV1().RuntimeClasses(), PriorityClasses: admin.SchedulingV1().PriorityClasses()}
		template := allocation
		template.ExecutionID, template.LaunchFence, template.SizeMiB = uuid.Nil, 0, 0
		launchGuard = func(ctx context.Context) error {
			uid, e := staticController.RecheckInstallation(ctx, reader)
			if e != nil || uid != string(ns.UID) {
				return kube.ErrUncertain
			}
			if e := storeAPI.CheckWorkspaceInstallation(ctx, template); e != nil {
				return e
			}
			return verifyManagementAdmission(ctx)
		}
	}
	capAuthority, e := workspace.NewCapabilityControllerWithConcurrency(manager, r.Binding, controllerNS, controlNS.UID, launchGuard, 4)
	combinedMust(t, e)
	controlIdentity, roots := workspaceControlTestIdentity(t)
	controlAddr := "127.0.0.1:0"
	if process {
		host, _, e := net.SplitHostPort(os.Getenv("DELEGROVE_WORKSPACE_LIVE_PHASE_TARGET"))
		combinedMust(t, e)
		if ip := net.ParseIP(host); ip == nil || !ip.IsPrivate() {
			t.Fatal("invalid control bridge")
		}
		controlIdentity = processControlIdentity(t, net.ParseIP(host))
		controlAddr = net.JoinHostPort(host, "0")
	}
	var catalog *env.WorkspaceTextCatalog
	if textCatalog != nil {
		catalog = textCatalog.catalog
	}
	controlServer, e := NewWorkspaceControlServer(controlAddr, controlIdentity, WorkspaceControlServices{Binding: r.Binding, ControllerCA: controllerCA.cert, PhaseAuthority: authority, Journal: j, Broker: b, ResultStore: resultStore, WorkloadProvisioner: provisioner, Capabilities: capAuthority, TextCatalog: catalog})
	combinedMust(t, e)
	listener, e := net.Listen("tcp", controlServer.Addr)
	combinedMust(t, e)
	stoppedControl := make(chan error, 1)
	go func() { stoppedControl <- controlServer.ServeTLS(listener, "", "") }()
	defer func() {
		_ = controlServer.Close()
		if e := <-stoppedControl; e != nil && !errors.Is(e, http.ErrServerClosed) {
			t.Error("private control listener failed")
		}
	}()
	if process {
		successorHolder := uuid.New()
		runLiveWorkspaceProcess(t, ctx, admin, policy, allocation, controllerNS, controlNS.UID, apiAudience, r, controllerCredential(t, controllerCA, r.Binding, r.HolderID), func() tls.Certificate { return controllerCredential(t, controllerCA, r.Binding, successorHolder) }, successorHolder, controlIdentity.Certificate[1], controllerCA.cert.Raw, workloadCA.cert.Raw, phaseCA.cert.Raw, phaseServerCA, inferenceServerCA, "https://"+listener.Addr().String(), transferImage, bridgeImage, phaseIP, inferenceIP, f, x, resultStore, receiptsPath, first, second)
		if m.calls.Load() != 2 || m.aliceCalls.Load() != 1 || m.bobCalls.Load() != 1 || m.unexpected.Load() != 0 || !x.alphaTextSeen.Load() || !x.betaTextSeen.Load() {
			t.Fatal("expected one authorized Jira read and the matching approved text assets per team, with no unexpected traffic")
		}
		t.Log("Actual two-team gVisor sessions received only their approved instruction and loaded their own approved skill")
		return
	}
	controller, e := NewControllerClient("https://"+listener.Addr().String(), roots, workloadCA.pool, controllerCredential(t, controllerCA, r.Binding, r.HolderID))
	combinedMust(t, e)
	defer controller.Close()
	phaseClient, e := NewWorkspacePhaseClient(controller, phaseCA.cert)
	combinedMust(t, e)

	capabilityClient, e := NewWorkspaceCapabilityControllerClientWithBudget(controller, cfg.Host, cfg.CAData, controllerNS, controlNS.UID, budget)
	combinedMust(t, e)
	defer capabilityClient.Close()
	acquire := func(actor, mode string, generation int64) (kube.WorkspaceCapabilityPlan, *kube.WorkspaceCapabilityClient) {
		t.Helper()
		for i := 0; i < 12; i++ {
			started := time.Now()
			advance, e := capabilityClient.Acquire(ctx, r, allocation, bound, actor, mode)
			if e != nil {
				t.Fatalf("capability acquire %s generation %d step %d after %s: %v", actor, generation, i+1, time.Since(started).Round(time.Millisecond), e)
			}
			t.Logf("capability acquire %s generation %d step %d completed in %s", actor, generation, i+1, time.Since(started).Round(time.Millisecond))
			if advance.RetireDigest != "" || advance.Plan.Generation != generation {
				t.Fatal("unexpected derived generation or required rotation")
			}
			if advance.Client != nil {
				t.Cleanup(advance.Client.Close)
				if !advance.ExpiresAt.After(time.Now()) {
					t.Fatal("missing transient expiry")
				}
				active, e := capabilityClient.Active(ctx, r)
				combinedMust(t, e)
				d, e := advance.Plan.Digest()
				combinedMust(t, e)
				if len(active) != 1 || active[0].Actor != actor || active[0].Digest != d || active[0].HolderID != r.HolderID || active[0].Fence != r.Fence {
					t.Fatal("active capability pointer did not match exact issued grant")
				}
				return advance.Plan, advance.Client
			}
		}
		t.Fatal("capability controller did not issue within bounded steps")
		return kube.WorkspaceCapabilityPlan{}, nil
	}
	retire := func(p kube.WorkspaceCapabilityPlan, client *kube.WorkspaceCapabilityClient) {
		t.Helper()
		client.Close()
		d, e := p.Digest()
		combinedMust(t, e)
		// The witness itself can take longer than a generic controller
		// request. Bound the total fixture retry window independently.
		wait(60*time.Second, func() (bool, error) {
			done, e := capabilityClient.Retire(ctx, r, p.Actor, d)
			if errors.Is(e, ErrUnavailable) || errors.Is(e, workspace.ErrCapabilityBusy) {
				return false, nil
			}
			return done, e
		})
		active, e := capabilityClient.Active(ctx, r)
		combinedMust(t, e)
		if len(active) != 0 {
			t.Fatal("retired capability remained active")
		}
		t.Logf("Private mTLS controller retired durable %s generation %d with exact Kubernetes denial witness", p.Actor, p.Generation)
	}
	phaseClients := func(p kube.WorkspaceCapabilityPlan, client *kube.WorkspaceCapabilityClient, phase string) (kube.PodAPI, kube.PhaseSecretAPI) {
		t.Helper()
		pods, secrets, e := client.Phase(p)
		combinedMust(t, e)
		name := "dg-" + strings.ReplaceAll(r.ExecutionID.String(), "-", "") + "-" + fmt.Sprint(r.Fence)
		switch phase {
		case workspace.Stage:
			name += "-s"
		case workspace.Collector:
			name += "-c"
		case workspace.Agent:
		default:
			t.Fatal("unknown phase")
		}
		// Fresh RBAC bindings may require cache convergence. Read only the
		// exact intended name before the durable external create intent.
		wait(20*time.Second, func() (bool, error) {
			_, e := pods.Get(ctx, name, meta.GetOptions{})
			if apierrors.IsNotFound(e) {
				return true, nil
			}
			if apierrors.IsForbidden(e) {
				return false, nil
			}
			return false, kube.ErrUncertain
		})
		return pods, secrets
	}
	attempt := kube.Attempt{ExecutionID: r.ExecutionID, Fence: r.Fence, CPUMilli: session.CPUMilli, MemoryMiB: session.MemoryMiB, ScratchMiB: session.ScratchMiB, Processes: session.Processes, Seconds: 150}
	transferPolicy := kube.WorkspaceTransferPolicy{Sandbox: policy, HelperImage: transferImage, BrokerOrigin: "https://" + net.JoinHostPort(phaseIP.String(), "8443")}
	agentAttempt := attempt
	agentAttempt.Seconds = 240
	start := func(p *kube.WorkspacePhaseProvider, phase string, seconds int64) (workspace.PhaseIdentity, kube.Handle) {
		t.Helper()
		name, digest := p.PlanIdentity()
		plan := workspace.PhasePlan{Phase: phase, Name: name, Digest: digest, RunSeconds: seconds}
		combinedMust(t, j.PlanPhase(ctx, r, plan))
		combinedMust(t, j.RequestPhaseCreate(ctx, r, plan))
		h, e := p.Prepare(ctx, func(ctx context.Context) error { return j.CheckPhaseCreate(ctx, r, plan) })
		combinedMust(t, e)
		id := workspace.PhaseIdentity{ExecutionID: r.ExecutionID, Binding: r.Binding, LaunchFence: r.Fence, NamespaceUID: string(ns.UID), ClaimUID: string(bound.Claim.UID), PVUID: string(bound.PVUID), VolumeDigest: bound.VolumeDigest, Phase: phase, Name: h.Name, PlanDigest: digest, PodUID: string(h.UID)}
		combinedMust(t, j.CheckPhaseRead(ctx, r, plan))
		combinedMust(t, j.ObservePod(ctx, r, id))
		return id, h
	}
	activate := func(p *kube.WorkspacePhaseProvider, id workspace.PhaseIdentity, h kube.Handle) {
		t.Helper()
		combinedMust(t, j.RequestActivate(ctx, r, id))
		guard := func(ctx context.Context) error { return j.CheckPhaseActivation(ctx, r, id) }
		combinedMust(t, p.Activate(ctx, h, guard))
		combinedMust(t, p.ObserveActivated(ctx, h, guard))
		combinedMust(t, j.ConfirmActivation(ctx, r, id))
	}
	diagnose := func(id workspace.PhaseIdentity, h kube.Handle) {
		p, err := admin.CoreV1().Pods(ns.Name).Get(ctx, h.Name, meta.GetOptions{})
		if err != nil {
			return
		}
		keys := make([]string, 0, len(p.Annotations))
		for k := range p.Annotations {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		t.Logf("fixture phase=%s status=%s reason=%s annotation keys=%v", id.Phase, p.Status.Phase, p.Status.Reason, keys)
		t.Logf("fixture CNI field presence: containerID=%t podIP=%t podIPs=%t statusIP=%t", p.Annotations["cni.projectcalico.org/containerID"] != "", p.Annotations["cni.projectcalico.org/podIP"] != "", p.Annotations["cni.projectcalico.org/podIPs"] != "", p.Status.PodIP != "")
		for _, status := range append(append([]core.ContainerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...) {
			t.Logf("fixture container %s: running=%t waiting=%t terminated=%t restart=%d", status.Name, status.State.Running != nil, status.State.Waiting != nil, status.State.Terminated != nil, status.RestartCount)
		}

		if id.Phase != workspace.Agent {
			stream, err := admin.CoreV1().Pods(ns.Name).GetLogs(h.Name, &core.PodLogOptions{Container: "workspace-" + id.Phase, LimitBytes: combinedPtr(int64(4096))}).Stream(ctx)
			if err == nil {
				raw, _ := io.ReadAll(io.LimitReader(stream, 4096))
				stream.Close()
				line := string(raw)
				if strings.Contains(line, "workspace phase not confirmed:") && !strings.Contains(line, githubAliceToken) && !strings.Contains(line, aliceKey) && !strings.Contains(line, bobKey) {
					t.Logf("fixed helper diagnostic: %s", line)
				}
			}
		}
	}
	var containerIDs []string
	finish := func(p *kube.WorkspacePhaseProvider, id workspace.PhaseIdentity, h kube.Handle, secret kube.WorkspacePhaseSecretReceipt) {
		t.Helper()
		var stopped kube.WorkspacePhaseStopReceipt
		wait(150*time.Second, func() (bool, error) {
			var err error
			stopped, err = p.ObserveStop(ctx, h, kube.WorkspacePhaseTerminated, func(ctx context.Context) error { return j.CheckPhaseStopRead(ctx, r, id, false) })
			if errors.Is(err, kube.ErrNotTerminated) {
				return false, nil
			}
			if err != nil {
				diagnose(id, h)
			}
			return err == nil, err
		})
		if stopped.Phase != "Succeeded" || stopped.ExitCode != 0 {
			diagnose(id, h)
			pod, _ := admin.CoreV1().Pods(ns.Name).Get(ctx, h.Name, meta.GetOptions{})
			if pod != nil {
				t.Logf("fixture phase failed: %s (%s)", id.Phase, pod.Status.Reason)
			}
			t.Fatalf("actual %s failed: %s exit %d", id.Phase, stopped.Reason, stopped.ExitCode)
		}
		pod, e := admin.CoreV1().Pods(ns.Name).Get(ctx, h.Name, meta.GetOptions{})
		combinedMust(t, e)
		containerIDs = append(containerIDs, strings.TrimPrefix(stopped.ContainerID, "containerd://"))
		if id.Phase == workspace.Agent {
			if len(pod.Status.InitContainerStatuses) != 1 || pod.Status.InitContainerStatuses[0].State.Terminated == nil || stopped.SidecarDigest == "" {
				t.Fatal("native bridge not positively terminated")
			}
			containerIDs = append(containerIDs, strings.TrimPrefix(pod.Status.InitContainerStatuses[0].State.Terminated.ContainerID, "containerd://"))
		}
		// The trusted node observer can sample the exact stopped containers
		// before the durable cleanup below removes the Pod.
		time.Sleep(2 * time.Second)
		digest, e := j.ObserveProviderStop(ctx, r, id, stopped)
		combinedMust(t, e)
		combinedMust(t, j.RequestPhaseSecretRemoval(ctx, r, id, stopped, secret))
		wait(40*time.Second, func() (bool, error) {
			return p.ReleaseCredential(ctx, stopped, secret, func(ctx context.Context) error { return j.CheckPhaseSecretRemoval(ctx, r, id, stopped, secret) })
		})
		combinedMust(t, j.ObservePhaseSecretRemoved(ctx, r, id, stopped, secret))
		wait(40*time.Second, func() (bool, error) {
			return p.ReleasePod(ctx, stopped, func(ctx context.Context) error { return j.CheckPhaseRelease(ctx, r, id, stopped) })
		})
		combinedMust(t, j.ObserveAbsent(ctx, r, id, digest))
		t.Logf("Actual %s exited successfully; exact Secret and Pod absent", id.Phase)
	}
	transfer := func(phase string) {
		t.Helper()
		generation := int64(1)
		if phase == workspace.Collector {
			generation = 2
		}
		cap, client := acquire(kube.WorkspaceTransferActor, kube.WorkspaceLaunchCapability, generation)
		pods, secrets := phaseClients(cap, client, phase)
		p, e := kube.NewWorkspacePhaseProvider(pods, secrets, storeAPI, transferPolicy, attempt, allocation, bound, phase, rc)
		combinedMust(t, e)
		id, h := start(p, phase, attempt.Seconds)
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		combinedMust(t, e)
		csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		combinedMust(t, e)
		der, e := x509.MarshalPKCS8PrivateKey(key)
		combinedMust(t, e)
		defer clear(der)
		cert, e := phaseClient.IssueWorkspacePhase(ctx, r, id, csr, deadline)
		combinedMust(t, e)
		fp := sha256.Sum256(cert.DER)
		activate(p, id, h)
		combinedMust(t, j.RequestPhaseSecret(ctx, r, id))
		secret, e := p.InstallCredential(ctx, h, kube.WorkspacePhaseCredentials{BrokerCA: phaseServerCA, Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.DER}), PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})}, hex.EncodeToString(fp[:]), func(ctx context.Context) error { return j.CheckPhaseSecretCreate(ctx, r, id) })
		combinedMust(t, e)
		combinedMust(t, j.ObservePhaseSecret(ctx, r, id, secret))
		finish(p, id, h, secret)
		retire(cap, client)
	}
	if _, e = controller.WorkspaceAgentInput(ctx, r); e == nil {
		t.Fatal("input available before positive stage stop")
	}
	transfer(workspace.Stage)
	input, e := controller.WorkspaceAgentInput(ctx, r)
	combinedMust(t, e)
	defer clear(input)
	w, _, e := j.Inspect(ctx, r)
	combinedMust(t, e)
	inputPin, e := workspace.PinnedAgentInput(w)
	combinedMust(t, e)
	inputDigest := inputPin.Digest
	agentCap, agentClient := acquire(kube.WorkspaceAgentActor, kube.WorkspaceLaunchCapability, 1)
	agentPods, agentSecrets := phaseClients(agentCap, agentClient, workspace.Agent)
	agentProvider, e := kube.NewWorkspaceAgentProvider(agentPods, agentSecrets, storeAPI, kube.WorkspaceAgentPolicy{Sandbox: policy, AgentImage: agentImage, BridgeImage: bridgeImage, BrokerOrigin: "https://" + net.JoinHostPort(inferenceIP.String(), "8443"), ModelAlias: frozen.Manifest.ModelAlias, ManifestDigest: frozen.ManifestDigest, InputDigest: inputDigest}, agentAttempt, allocation, bound, rc)
	combinedMust(t, e)
	agentID, agentHandle := start(agentProvider, workspace.Agent, agentAttempt.Seconds)
	activate(agentProvider, agentID, agentHandle)
	if _, e = controller.WorkspaceAgentInput(ctx, r); e == nil {
		t.Fatal("input available after activation")
	}
	combinedMust(t, j.RequestAgentCredential(ctx, r, agentID.PodUID))
	creds, e := controller.Provision(ctx, ExecutionRef{ExecutionID: r.ExecutionID, SessionID: r.SessionID, HolderID: r.HolderID, Fence: r.Fence, PodUID: agentID.PodUID, Binding: r.Binding})
	combinedMust(t, e)
	defer clear(creds.PrivateKeyPEM)
	leaf, _ := pem.Decode(creds.CertificatePEM)
	if leaf == nil {
		t.Fatal("missing issued leaf")
	}
	fp := sha256.Sum256(leaf.Bytes)
	local := make([]byte, 32)
	_, e = rand.Read(local)
	combinedMust(t, e)
	defer clear(local)
	combinedMust(t, j.RequestPhaseSecret(ctx, r, agentID))
	agentSecret, e := agentProvider.InstallAgentCredential(ctx, agentHandle, kube.WorkspaceAgentCredentials{BrokerCA: inferenceServerCA, Certificate: creds.CertificatePEM, PrivateKey: creds.PrivateKeyPEM, Ticket: creds.Ticket, LocalCapability: base64.RawURLEncoding.EncodeToString(local), Input: input}, hex.EncodeToString(fp[:]), func(ctx context.Context) error { return j.CheckPhaseSecretCreate(ctx, r, agentID) })
	combinedMust(t, e)
	combinedMust(t, j.ObservePhaseSecret(ctx, r, agentID, agentSecret))
	finish(agentProvider, agentID, agentHandle, agentSecret)
	retire(agentCap, agentClient)
	if !x.workspaceWrite.Load() || !x.workspaceEdited.Load() || x.chatCalls.Load() < 3 {
		t.Fatal("actual pinned CLI did not perform both tool round trips")
	}
	var inferenceRows []model.InferenceAttempt
	combinedMust(t, f.f.db.Where("execution_id = ?", r.ExecutionID).Find(&inferenceRows).Error)
	completed := 0
	for _, a := range inferenceRows {
		if a.OwnerID != f.f.alice.Owner || a.TeamID != f.f.alice.Team || a.SessionID != r.SessionID || a.ModelAlias != "small" || a.GatewayUser != "alice-upstream" || a.GatewayTeam != "alpha" {
			t.Fatal("incorrect live inference attribution")
		}
		if a.State == "completed" && a.GatewayCallID != nil {
			completed++
		}
	}
	if completed < 3 {
		t.Fatal("no durable attributed read/write tool round trips")
	}
	transfer(workspace.Collector)
	if _, e = resultStore.Get(ctx, f.f.alice, r.ExecutionID); e == nil {
		t.Fatal("unfinalized candidate visible")
	}
	combinedMust(t, controller.ObserveWorkspaceResult(ctx, r))
	reclaimCap, reclaimClient := acquire(kube.WorkspaceReclaimActor, kube.WorkspaceCleanupCapability, 1)
	reclaimer, e := reclaimClient.Reclaimer(reclaimCap)
	combinedMust(t, e)
	wait(20*time.Second, func() (bool, error) {
		c, e := reclaimer.Reader.Claims.Get(ctx, bound.Claim.Name, meta.GetOptions{})
		if apierrors.IsForbidden(e) {
			return false, nil
		}
		if e != nil || c == nil || c.UID != bound.Claim.UID {
			return false, kube.ErrUncertain
		}
		return true, nil
	})
	proof, e := reclaimer.Prepare(ctx, allocation, bound, func(ctx context.Context) error { return j.CanReclaim(ctx, r, bound) })
	combinedMust(t, e)
	combinedMust(t, j.RequestReclaim(ctx, r, proof))
	wait(90*time.Second, func() (bool, error) {
		return reclaimer.Reconcile(ctx, allocation, proof, func(ctx context.Context) error { return j.CheckReclaim(ctx, r, proof) })
	})
	combinedMust(t, j.ObserveReclaimed(ctx, r, proof))
	if e = controller.FinishWorkspace(ctx, r); e == nil {
		t.Fatal("terminal result accepted before reclaim capability revoked")
	}
	retire(reclaimCap, reclaimClient)
	capabilities, e := j.InspectControllerCapabilities(ctx, r)
	combinedMust(t, e)
	if len(capabilities) != 4 {
		t.Fatal("expected four durable actor grants")
	}
	for _, cap := range capabilities {
		if cap.Grant.RevokedAt == nil || cap.Grant.TokenExpiresAt == nil {
			t.Fatal("missing durable capability revocation or expiry receipt")
		}
	}
	combinedMust(t, controller.FinishWorkspace(ctx, r))
	got, e := resultStore.Get(ctx, f.f.alice, r.ExecutionID)
	combinedMust(t, e)
	if !strings.Contains(got.TestOutput, "Synthetic tool result verified") || strings.Contains(got.TestOutput, githubAliceToken) || strings.Contains(got.TestOutput, aliceKey) {
		t.Fatal("actual bounded output missing or unsafe")
	}
	if got.BaseCommit != f.a.commit || got.BaseTree != f.a.tree || got.ResultTree == f.a.tree || !bytes.Contains(got.Patch, []byte("DELEGROVE_WORKSPACE_UPDATED")) || len(got.Changes) != 1 || got.Changes[0].Path != "nested/source.txt" || got.Changes[0].Kind != "modified" {
		t.Fatal("wrong encrypted patch result")
	}
	// Verify the exact authenticated browser download path, not merely
	// a direct trusted-store read. The fixture injects the authenticated
	// scope as the existing browser middleware would.
	download := func(scope model.Scope, want int) []byte {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/artifacts/"+r.ExecutionID.String()+"/patch", nil)
		req = req.WithContext(model.WithScope(req.Context(), scope))
		response := httptest.NewRecorder()
		resultStore.Handler().ServeHTTP(response, req)
		if response.Code != want {
			t.Fatalf("download status=%d want=%d", response.Code, want)
		}
		return response.Body.Bytes()
	}
	rawPatch := download(f.f.alice, http.StatusOK)
	if !bytes.Equal(rawPatch, got.Patch) {
		t.Fatal("browser patch differs from verified artifact")
	}
	download(f.f.bob, http.StatusNotFound)
	patchFile := filepath.Join(t.TempDir(), "result.patch")
	combinedMust(t, os.WriteFile(patchFile, got.Patch, 0600))
	fixtureGit(t, f.a.root, "apply", "--index", patchFile)
	edited, e := os.ReadFile(filepath.Join(f.a.root, "nested", "source.txt"))
	combinedMust(t, e)
	if string(edited) != "DELEGROVE_WORKSPACE_UPDATED\n" {
		t.Fatal("patch did not apply to pinned base")
	}
	if _, e = resultStore.Get(ctx, f.f.bob, r.ExecutionID); e == nil {
		t.Fatal("another user retrieved result")
	}
	if f.unexpected.Load() != 0 {
		t.Fatal("unexpected upstream GitHub request")
	}
	if _, e = admin.CoreV1().PersistentVolumeClaims(ns.Name).Get(ctx, bound.Claim.Name, meta.GetOptions{}); !apierrors.IsNotFound(e) {
		t.Fatal("PVC retained")
	}
	if _, e = admin.CoreV1().PersistentVolumes().Get(ctx, bound.PVName, meta.GetOptions{}); !apierrors.IsNotFound(e) {
		t.Fatal("PV retained")
	}
	pods, e := admin.CoreV1().Pods(ns.Name).List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	secrets, e := admin.CoreV1().Secrets(ns.Name).List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	if len(pods.Items) != 0 || len(secrets.Items) != 0 {
		t.Fatal("workspace Pods or Secrets retained")
	}
	var terminal model.WorkerLease
	combinedMust(t, f.f.db.Take(&terminal, "execution_id = ?", r.ExecutionID).Error)
	var count int64
	combinedMust(t, f.f.db.Model(&model.ExecutionUsage{}).Where("execution_id = ?", r.ExecutionID).Count(&count).Error)
	if terminal.Phase != "terminal" || terminal.Result != model.Succeeded || count != 1 {
		t.Fatal("terminal commit or exactly-once usage failed")
	}
	// All IDs originate from actual terminated Kubernetes containers.
	if len(containerIDs) != 4 {
		t.Fatal("missing positive container receipts")
	}
	combinedMust(t, os.WriteFile(receiptsPath, []byte(strings.Join(containerIDs, "\n")+"\n"), 0600))
	t.Log("Actual stage → pinned OpenCode read/write → read-only collector → encrypted owner-scoped patch → exact CSI reclaim; no upstream writes")
}

// Fast local preflight of the very same synthetic read/write gateway mode
// using the actual pinned CLI and inference bridge. No Kubernetes claim
// is made here; the separate hosted combined test must verify that.
func TestWorkspaceCombinedInferenceCLI(t *testing.T) {
	binary := os.Getenv("DELEGROVE_TEST_OPENCODE")
	if binary == "" {
		t.Skip("no checksum-verified pinned CLI")
	}
	x := makeInferenceFixture(t)
	small := "small"
	platform := env.PlatformPolicy{ID: "platform", Version: 2, Image: "registry.example.test/runner@sha256:" + strings.Repeat("c", 64), CLI: env.OpenCodeVersion, AllowedModels: []string{small}, Defaults: env.Preferences{Model: &small}}
	combinedMust(t, model.InstallEnvironmentBundle(x.f.db, model.EnvironmentBundle{Platform: &platform, Teams: []model.TeamEnvironment{{TeamID: x.f.alice.Team, Version: 2, AllowedModels: []string{small}}, {TeamID: x.f.bob.Team, Version: 2, AllowedModels: []string{small}}}}))
	ref := x.f.executionAdapter(t, x.f.alice, model.KubernetesOpenCodeAdapter)
	frozen, e := model.CheckSessionEnvironment(x.f.db, ref.SessionID, x.f.alice)
	combinedMust(t, e)
	root, scratch := t.TempDir(), t.TempDir()
	source := filepath.Join(root, "source", "nested")
	combinedMust(t, os.MkdirAll(source, 0700))
	file := filepath.Join(source, "source.txt")
	combinedMust(t, os.WriteFile(file, []byte("private synthetic source alice\n"), 0600))
	x.mode.Store(7)
	x.fixturePath.Store(file)
	ca := makeWorkloadCA(t)
	server := inferenceServer(t, x.broker, ca)
	client := inferenceClient(t, server, ca.credential(t, ref))
	ticket, e := x.broker.IssueInferenceTicket(t.Context(), ref, "litellm-personal")
	combinedMust(t, e)
	var local [32]byte
	_, e = rand.Read(local[:])
	combinedMust(t, e)
	capability := base64.RawURLEncoding.EncodeToString(local[:])
	h, e := runner.InferenceBridge(server.URL, client.Transport, runner.BridgeCredentials{LocalCapability: capability, Ticket: func(context.Context) (string, error) { return ticket, nil }})
	combinedMust(t, e)
	bridge := httptest.NewUnstartedServer(h)
	bridge.Listener.Close()
	bridge.Listener, e = net.Listen("tcp", "127.0.0.1:8081")
	combinedMust(t, e)
	bridge.Start()
	defer bridge.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	var out bytes.Buffer
	e = runner.RunWorkspaceAgent(ctx, runner.WorkspaceAgentInput{Resolution: frozen, Prompt: "Read nested/source.txt and replace it with DELEGROVE_WORKSPACE_UPDATED followed by a newline."}, root, scratch, binary, capability, &out)
	if e != nil || !x.workspaceWrite.Load() || !x.workspaceEdited.Load() || x.chatCalls.Load() < 3 || !strings.Contains(out.String(), "Synthetic tool result verified") || strings.Contains(out.String(), capability) {
		t.Fatalf("actual CLI/bridge write fixture failed (%v, calls=%d)", e, x.chatCalls.Load())
	}
	got, e := os.ReadFile(file)
	combinedMust(t, e)
	if string(got) != "DELEGROVE_WORKSPACE_UPDATED\n" {
		t.Fatal("actual CLI did not edit staged bytes")
	}
}
