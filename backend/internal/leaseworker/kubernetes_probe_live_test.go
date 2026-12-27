package leaseworker

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	sb "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	netclient "k8s.io/client-go/kubernetes/typed/networking/v1"
	nodeclient "k8s.io/client-go/kubernetes/typed/node/v1"
	schedulingclient "k8s.io/client-go/kubernetes/typed/scheduling/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// The actual provider and durable coordinator are tested together only in the
// disposable GitHub-hosted fixture, after sandbox-check passes the live
// runtime/network/resource verification. No synthetic Kubernetes status is
// injected; the only injected failure is a lost response after actual cleanup.
func TestExternalCoordinatorLiveSandbox(t *testing.T) {
	path := os.Getenv("DELEGROVE_TEST_LIVE_SANDBOX_KUBECONFIG")
	if path == "" {
		t.Skip("no disposable live sandbox fixture")
	}
	contextName := "kind-delegrove-sandbox-ci-" + os.Getenv("GITHUB_RUN_ID") + "-" + os.Getenv("GITHUB_RUN_ATTEMPT")
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		!regexp.MustCompile(`^kind-delegrove-sandbox-ci-[0-9]+-[0-9]+$`).MatchString(contextName) {
		t.Fatal("live fixture requires its unique disposable hosted CI context")
	}
	dbURL, err := url.Parse(os.Getenv("DELEGROVE_TEST_POSTGRES"))
	if err != nil || dbURL.Scheme != "postgres" || dbURL.User == nil || dbURL.User.Username() != "delegrove_test" ||
		dbURL.Path != "/delegrove_test" || dbURL.Hostname() != os.Getenv("DELEGROVE_TEST_LIVE_PG_IP") || net.ParseIP(dbURL.Hostname()) == nil || !net.ParseIP(dbURL.Hostname()).IsPrivate() || dbURL.Port() != "5432" || dbURL.Query().Get("sslmode") != "disable" {
		t.Fatal("live fixture requires the exact disposable CI service bridge address")
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(&clientcmd.ClientConfigLoadingRules{ExplicitPath: path}, &clientcmd.ConfigOverrides{CurrentContext: contextName}).ClientConfig()
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(cfg.Host)
	if err != nil || u.Scheme != "https" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() || cfg.TLSClientConfig.Insecure {
		t.Fatal("only fixture TLS loopback API")
	}
	cfg.Timeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	f, err := os.Open(os.Getenv("DELEGROVE_TEST_LIVE_SANDBOX_POLICY"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := env.DecodeStrict[sb.Policy](f)
	if err != nil || p.Validate() != nil || p.Namespace != "delegrove-sandbox-ci" || p.Pool != "sandbox-ci" || p.RuntimeClass != "delegrove-gvisor" || p.Handler != "runsc" || p.PIDLimit != 128 {
		t.Fatal("unexpected disposable policy", err)
	}
	c, err := coreclient.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	n, err := netclient.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r, err := nodeclient.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := schedulingclient.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	namespace := c.Pods(p.Namespace)
	initial, err := namespace.List(ctx, meta.ListOptions{})
	if err != nil || len(initial.Items) != 0 {
		t.Fatal("expected empty verified sandbox namespace", err)
	}
	rc, err := r.RuntimeClasses().Get(ctx, p.RuntimeClass, meta.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	controller, err := sb.NewController(namespace, p, rc)
	if err != nil {
		t.Fatal(err)
	}
	provider := kubernetesProbeProvider{controller: controller, installation: sb.InstallationReader{Namespaces: c.Namespaces(), ServiceAccounts: c.ServiceAccounts(p.Namespace), NetworkPolicies: n.NetworkPolicies(p.Namespace), RuntimeClasses: r.RuntimeClasses(), PriorityClasses: pc.PriorityClasses()}}
	uid, err := controller.RecheckInstallation(ctx, provider.installation)
	if err != nil {
		t.Fatal(err)
	}
	if err = rest.LoadTLSFiles(cfg); err != nil {
		t.Fatal(err)
	}
	binding, err := sb.InstallationBinding(p, uid, cfg.CAData)
	if err != nil || binding != os.Getenv("DELEGROVE_TEST_LIVE_SANDBOX_BINDING") {
		t.Fatal("actual live verification binding mismatch", err)
	}
	provider.binding = binding
	provider.usageObservations = os.Getenv("DELEGROVE_TEST_LIVE_USAGE_OBSERVATIONS")

	db, dsn := pgDB(t)
	fixture := newFixture(t, db)
	setPlatform(t, db, func(q *model.PlatformQuotaConfig) {
		q.Sizes[0] = model.RunnerSize{Name: "small", Enabled: true, CPUMilli: 500, MemoryMiB: 128, ScratchMiB: 64, Processes: 128}
		q.Sizes[1].Enabled = false
		q.UserCeiling.Active = n64(1)
		q.UserCeiling.RuntimeSeconds = n64(120)
	})
	a, b := externalStoreBound(t, db, binding), externalStoreBound(t, db, binding)
	assertReceipt := func(session model.Session, execution model.Execution, want string, wantFence int64) model.ExternalWorkload {
		t.Helper()
		var receipt model.ExternalWorkload
		if err := db.Take(&receipt, "execution_id = ?", execution.ID).Error; err != nil || receipt.SessionID != session.ID || receipt.Binding != binding || receipt.PodUID == "" ||
			receipt.ActivatedAt == nil || receipt.CleanupConfirmedAt == nil || receipt.TerminalObservedAt == nil ||
			!strings.HasPrefix(receipt.ContainerID, "containerd://") {
			t.Fatalf("missing actual terminal/cleanup receipt: %v %+v", err, receipt)
		}
		if _, err := persistedTerminal(&receipt); err != nil {
			t.Fatal(err)
		}
		var lease model.WorkerLease
		if err := db.Take(&lease, "execution_id = ?", execution.ID).Error; err != nil || lease.Phase != Terminal || lease.Result != want || lease.Fence != wantFence || lease.Binding != binding {
			t.Fatal("wrong durable result", err, lease)
		}
		assertStatus(t, db, session.ID, execution.ID, want)
		var usage model.ExecutionUsage
		if err = db.Take(&usage, "execution_id = ?", execution.ID).Error; err != nil || usage.AllocatedMicros == nil {
			t.Fatal("missing actual finalized usage receipt", err)
		}
		t.Logf("Actual allocation receipt: allocated %d microseconds, CPU observed=%t, memory peak observed=%t", *usage.AllocatedMicros, usage.MeasuredCPUUsec != nil, usage.PeakMemoryBytes != nil)
		pods, err := namespace.List(ctx, meta.ListOptions{})
		if err != nil || len(pods.Items) != 0 {
			t.Fatal("unexpected remaining or recreated pod", err)
		}
		t.Logf("actual %s execution %s: Pod UID %s, terminal %s/%s, cleanup confirmed, fence %d", want, execution.ID, receipt.PodUID, receipt.ContainerPhase, receipt.ContainerReason, lease.Fence)
		return receipt
	}

	// Actual native OData submission and real gVisor workload success.
	success, execSuccess := fixture.queueBoundProbe(t, "live synthetic success", binding)
	if err = (probeCoordinator{a, provider}).runOne(ctx); err != nil {
		t.Fatal(err)
	}
	if r := assertReceipt(success, execSuccess, model.Succeeded, 1); r.ContainerPhase != "Succeeded" || r.ContainerExitCode != 0 {
		t.Fatal("fixture did not actually succeed")
	}

	// Actual terminal evidence gets persisted before a real finalizer removal
	// and confirmed absence. Inject only a lost response, not a status.
	lost, execLost := fixture.queueBoundProbe(t, "live lost cleanup acknowledgment", binding)
	wrap := &liveLostCleanup{probeProvider: provider}
	if err = (probeCoordinator{a, wrap}).runOne(ctx); !errors.Is(err, ErrExternalUncertain) || !wrap.lost {
		t.Fatal("expected only lost cleanup response", err)
	}
	var before model.ExternalWorkload
	if err = db.Take(&before, "execution_id = ?", execLost.ID).Error; err != nil || before.TerminalObservedAt == nil || before.CleanupConfirmedAt != nil || before.PodUID == "" {
		t.Fatal("actual cleanup receipt boundary failed", err)
	}
	pods, err := namespace.List(ctx, meta.ListOptions{})
	if err != nil || len(pods.Items) != 0 {
		t.Fatal("actual pod not removed before lost response", err)
	}
	session, execution := fixture.queueBoundProbe(t, "live cancellation", binding)
	c0, g0, e0 := b.claimKubernetesProbe(ctx)
	if g0 != nil {
		g0.Close()
	}
	if c0 != nil || !errors.Is(e0, ErrIdle) {
		t.Fatal("actual absence alone released reserved capacity", e0)
	}
	expireExternal(t, db, &Claim{Execution: execLost})
	if err = (probeCoordinator{b, provider}).recoverOne(ctx); err != nil {
		t.Fatal(err)
	}
	after := assertReceipt(lost, execLost, model.Succeeded, 2)
	if after.PodUID != before.PodUID || after.LaunchFence != before.LaunchFence || after.TerminalDigest != before.TerminalDigest {
		t.Fatal("recovery changed original workload evidence")
	}

	// Cancellation uses a fixed synthetic hold fixture; no user-supplied
	// process or command. Wait for actual Running state before OData Cancel.
	hold := provider
	hold.holdFixture = true
	done := make(chan error, 1)
	joined := false
	defer func() {
		if !joined {
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
		}
	}()
	go func() { done <- (probeCoordinator{a, hold}).runOne(ctx) }()
	running := false
	poll := time.NewTicker(100 * time.Millisecond)
	defer poll.Stop()
	deadline := time.NewTimer(45 * time.Second)
	defer deadline.Stop()
	for !running {
		select {
		case result := <-done:
			joined = true
			t.Fatalf("hold ended before cancellation: %v", result)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-deadline.C:
			t.Fatal("hold did not reach actual running status")
		case <-poll.C:
			list, e := namespace.List(ctx, meta.ListOptions{LabelSelector: sb.ExecutionLabel + "=" + execution.ID.String()})
			if e != nil {
				t.Fatal(e)
			}
			if len(list.Items) == 1 {
				p := list.Items[0]
				running = p.Status.Phase == core.PodRunning && len(p.Status.ContainerStatuses) == 1 && p.Status.ContainerStatuses[0].State.Running != nil
			}
		}
	}
	fixture.request(t, "POST", "/odata/Sessions("+session.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	select {
	case err = <-done:
		joined = true
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	terminated := assertReceipt(session, execution, model.Cancelled, 1)
	if terminated.ContainerPhase != "Failed" || terminated.ContainerExitCode == 0 {
		t.Fatal("cancelled hold did not have actual failed terminal status")
	}
	var count int64
	if err = db.Model(&model.ExternalWorkload{}).Count(&count).Error; err != nil || count != 3 {
		t.Fatal("incorrect number of durable external receipts", err)
	}
	testLiveWorkerCommand(t, ctx, fixture, dsn, binding, contextName)
	pods, err = namespace.List(ctx, meta.ListOptions{})
	if err != nil || len(pods.Items) != 0 {
		t.Fatal("actual worker command left sandbox pods", err)
	}
}
func n64(v int64) *int64 { return &v }

type liveLostCleanup struct {
	probeProvider
	lost bool
}

func (p *liveLostCleanup) cleanup(ctx context.Context, w *model.ExternalWorkload) (CleanupEvidence, error) {
	e, err := p.probeProvider.cleanup(ctx, w)
	if err == nil && !p.lost {
		p.lost = true
		return CleanupEvidence{}, ErrExternalUncertain
	}
	return e, err
}
