// Package verification performs the real, fixed synthetic sandbox checks.
// Only a successful live verification can produce a Verified installation.
package verification

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/sandbox/hostlimits"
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

// Options are trusted operator-supplied configuration, never a request.
// They deliberately require an explicit disposable installation confirmation.
type Options struct {
	Policy              sb.Policy
	Kubeconfig, Context string
	ConfirmDisposable   bool
	Allow, Deny         []string
	HostObservations    string
	ExpectedBinding     string
	// APIBudget optionally shares the already bounded runner API budget of a
	// trusted worker/control process. Standalone probes retain client-go defaults.
	APIBudget *sb.WorkspaceAPIBudget
}

// ReadPolicy reads an explicitly supplied bounded non-secret policy file.
func ReadPolicy(path string) (sb.Policy, error) {
	var p sb.Policy
	if path == "" {
		return p, fmt.Errorf("--policy is required")
	}
	f, err := os.Open(path)
	if err != nil {
		return p, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(raw) > 65536 {
		return p, fmt.Errorf("sandbox policy too large or unreadable")
	}
	p, err = env.DecodeStrict[sb.Policy](strings.NewReader(string(raw)))
	if err != nil {
		return p, err
	}
	return p, p.Validate()
}

// Verified is deliberately opaque outside this package. The binding is an
// identity, while the non-nil verified controller represents completed
// actual network/resource probes from this process, not a JSON attestation.
type Verified struct {
	controller                        *sb.Controller
	reader                            sb.InstallationReader
	binding, namespaceUID, runtimeUID string
	policy                            sb.Policy
}

func (v *Verified) Binding() string {
	if v == nil {
		return ""
	}
	return v.binding
}
func (v *Verified) Recheck(ctx context.Context) (*sb.Controller, sb.InstallationReader, error) {
	if v == nil || v.controller == nil || v.binding == "" {
		return nil, sb.InstallationReader{}, sb.ErrUncertain
	}
	uid, err := v.controller.RecheckInstallation(ctx, v.reader)
	if err != nil || uid != v.namespaceUID {
		return nil, sb.InstallationReader{}, sb.ErrUncertain
	}
	return v.controller, v.reader, nil
}

// WorkspaceLaunchGuard binds future workspace create/activation checks to
// the exact policy and namespace/runtime incarnations that passed real
// verification. Passing a policy or a binding string alone cannot supply
// this capability. A changed installation fails closed. This guard is not
// required for cleanup of a previously verified workload.
func (v *Verified) WorkspaceLaunchGuard(p sb.Policy, namespaceUID, runtimeUID string) (sb.PhaseGuard, error) {
	if v == nil || v.controller == nil || v.binding == "" || namespaceUID == "" || runtimeUID == "" || namespaceUID != v.namespaceUID || runtimeUID != v.runtimeUID || !reflect.DeepEqual(p, v.policy) {
		return nil, sb.ErrUncertain
	}
	return func(ctx context.Context) error {
		_, _, e := v.Recheck(ctx)
		return e
	}, nil
}

// A single trusted process budget also covers the verification client that
// supplies the later launch guard. Do not construct a fresh limiter per typed
// client or silently replace an existing limiter. Standalone verification is
// deliberately unchanged.
func verificationAPIConfig(cfg *rest.Config, budget *sb.WorkspaceAPIBudget) (*rest.Config, error) {
	if budget == nil {
		return cfg, nil
	}
	return budget.Apply(cfg)
}

// Verify refuses missing prerequisites and creates only harmless fixed probes
// in the explicitly confirmed disposable namespace. Verify from the trusted
// controller network so both denied and allowed canaries are independently
// reachable, and provide trusted node observations when needed for gVisor.
func Verify(ctx context.Context, o Options, out io.Writer) (*Verified, error) {
	if !o.ConfirmDisposable || o.Kubeconfig == "" || o.Context == "" || out == nil {
		return nil, fmt.Errorf("verify requires explicit --kubeconfig, --context and --confirm-disposable")
	}
	p := o.Policy
	p.Routes = slices.Clone(p.Routes)
	probe := sb.Probe{Mode: "basics", Allow: o.Allow, Deny: o.Deny}
	if _, err := sb.BuildProbePod(p, attempt(p, 128, 90), probe); err != nil {
		return nil, err
	}
	if len(p.Routes) == 0 || len(o.Allow) < len(p.Routes) {
		return nil, fmt.Errorf("configure at least one approved gateway route and a positive canary per route")
	}
	if o.HostObservations != "" {
		if err := hostlimits.ValidateFile(o.HostObservations); err != nil {
			return nil, fmt.Errorf("trusted host observation channel: %w", err)
		}
	}
	loader := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(&clientcmd.ClientConfigLoadingRules{ExplicitPath: o.Kubeconfig}, &clientcmd.ConfigOverrides{CurrentContext: o.Context})
	cfg, err := loader.ClientConfig()
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(cfg.Host)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || cfg.TLSClientConfig.Insecure || cfg.ExecProvider != nil || cfg.AuthProvider != nil || cfg.Proxy != nil {
		return nil, fmt.Errorf("verified TLS Kubernetes API with static explicit authentication is required")
	}
	if err = rest.LoadTLSFiles(cfg); err != nil || len(cfg.CAData) == 0 {
		return nil, fmt.Errorf("explicit Kubernetes CA bundle required")
	}
	cfg, err = verificationAPIConfig(cfg, o.APIBudget)
	if err != nil {
		return nil, fmt.Errorf("invalid shared verification API budget")
	}
	cfg.Timeout = 10 * time.Second
	// A verified runner API is reached directly, without ambient proxy
	// settings or redirects that could change the authenticated origin.
	cfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	httpClient, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return nil, err
	}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c, err := coreclient.NewForConfigAndClient(cfg, httpClient)
	if err != nil {
		return nil, err
	}
	n, err := netclient.NewForConfigAndClient(cfg, httpClient)
	if err != nil {
		return nil, err
	}
	r, err := nodeclient.NewForConfigAndClient(cfg, httpClient)
	if err != nil {
		return nil, err
	}
	priority, err := schedulingclient.NewForConfigAndClient(cfg, httpClient)
	if err != nil {
		return nil, err
	}
	ns, err := c.Namespaces().Get(ctx, p.Namespace, meta.GetOptions{})
	if err != nil || ns == nil {
		return nil, sb.ErrUncertain
	}
	rc, err := r.RuntimeClasses().Get(ctx, p.RuntimeClass, meta.GetOptions{})
	if err != nil || rc == nil || rc.UID == "" {
		return nil, sb.ErrUncertain
	}
	uid := string(ns.UID)
	binding, err := sb.InstallationBinding(p, uid, cfg.CAData)
	if err != nil {
		return nil, err
	}
	if o.ExpectedBinding != "" && o.ExpectedBinding != binding {
		return nil, fmt.Errorf("sandbox installation binding does not match configured assignment")
	}
	v := verifier{core: c, network: n, node: r, priority: priority, policy: p, out: out, hostObservations: o.HostObservations, expectedNamespaceUID: uid, expectedRuntimeUID: string(rc.UID)}
	controller, err := v.controller(ctx)
	if err != nil {
		return nil, err
	}
	if err = v.verify(ctx, probe); err != nil {
		return nil, err
	}
	reader := sb.InstallationReader{Namespaces: c.Namespaces(), ServiceAccounts: c.ServiceAccounts(p.Namespace), NetworkPolicies: n.NetworkPolicies(p.Namespace), RuntimeClasses: r.RuntimeClasses(), PriorityClasses: priority.PriorityClasses()}
	result := &Verified{controller: controller, reader: reader, binding: binding, namespaceUID: uid, runtimeUID: string(rc.UID), policy: p}
	guard, err := result.WorkspaceLaunchGuard(p, uid, string(rc.UID))
	if err != nil {
		return nil, err
	}
	if err = guard(ctx); err != nil {
		return nil, err
	}
	fmt.Fprintln(out, "Synthetic verification passed for this installation and these canaries. Real agent execution remains disabled.")
	fmt.Fprintf(out, "installation binding: %s\n", binding)
	return result, nil
}
func attempt(p sb.Policy, mem, seconds int64) sb.Attempt {
	return sb.Attempt{ExecutionID: uuid.New(), Fence: 1, CPUMilli: 500, MemoryMiB: mem, ScratchMiB: 64, Processes: p.PIDLimit, Seconds: seconds}
}

type verifier struct {
	core                                     coreclient.CoreV1Interface
	network                                  netclient.NetworkingV1Interface
	node                                     nodeclient.NodeV1Interface
	priority                                 schedulingclient.SchedulingV1Interface
	policy                                   sb.Policy
	out                                      io.Writer
	hostObservations                         string
	expectedNamespaceUID, expectedRuntimeUID string
}

func (v verifier) controller(ctx context.Context) (*sb.Controller, error) {
	ns, err := v.core.Namespaces().Get(ctx, v.policy.Namespace, meta.GetOptions{})
	if err != nil {
		return nil, err
	}
	sa, err := v.core.ServiceAccounts(v.policy.Namespace).Get(ctx, sb.ServiceAccount, meta.GetOptions{})
	if err != nil {
		return nil, err
	}
	ps, err := v.network.NetworkPolicies(v.policy.Namespace).List(ctx, meta.ListOptions{})
	if err != nil {
		return nil, err
	}
	rc, err := v.node.RuntimeClasses().Get(ctx, v.policy.RuntimeClass, meta.GetOptions{})
	if err != nil {
		return nil, err
	}
	pc, err := v.priority.PriorityClasses().Get(ctx, v.policy.PriorityClass().Name, meta.GetOptions{})
	if err != nil {
		return nil, err
	}
	if ns == nil || rc == nil || ps == nil || (v.expectedNamespaceUID != "" && string(ns.UID) != v.expectedNamespaceUID) ||
		(v.expectedRuntimeUID != "" && string(rc.UID) != v.expectedRuntimeUID) {
		return nil, sb.ErrUncertain
	}
	if err = v.policy.CheckStatic(ns, sa, ps.Items, rc, pc); err != nil {
		return nil, err
	}
	return sb.NewController(v.core.Pods(v.policy.Namespace), v.policy, rc)
}

func reachable(ctx context.Context, p sb.Probe) error {
	d := net.Dialer{Timeout: 2 * time.Second}
	for _, ep := range append(append([]string{}, p.Allow...), p.Deny...) {
		c, err := d.DialContext(ctx, "tcp", ep)
		if err != nil {
			return fmt.Errorf("synthetic canary %s not reachable by trusted verifier: %w", ep, err)
		}
		c.Close()
	}
	return nil
}

func (v verifier) verify(ctx context.Context, baseline sb.Probe) error {
	// An allowed and denied canary must both be reachable from the trusted
	// verifier, before and after the sandbox checks. A broken service cannot
	// count as evidence that the CNI blocked a denied route.
	if _, err := v.controller(ctx); err != nil {
		return err
	}
	if err := reachable(ctx, baseline); err != nil {
		return err
	}
	for i := 0; i < 2; i++ {
		if err := v.runProbe(ctx, attempt(v.policy, 128, 90), baseline, "success"); err != nil {
			return err
		}
	}
	if err := reachable(ctx, baseline); err != nil {
		return err
	}
	// Continue the independent resource probes only after a failed fixture's
	// positive termination and cleanup have both been confirmed. The overall
	// verification still fails if any expectation fails.
	var failures []error
	for _, tc := range []struct {
		mem, seconds int64
		mode, expect string
	}{
		{512, 90, "processes", "success"}, {128, 90, "memory", "oom"}, {64, 10, "hold", "deadline"}, {64, 90, "hold", "cancel"},
	} {
		if err := v.runProbe(ctx, attempt(v.policy, tc.mem, tc.seconds), sb.Probe{Mode: tc.mode}, tc.expect); err != nil {
			var cleaned *cleanedProbeFailure
			if !errors.As(err, &cleaned) {
				return errors.Join(append(failures, err)...)
			}
			fmt.Fprintln(v.out, err)
			failures = append(failures, err)
		}
	}
	if len(failures) > 0 {
		return errors.Join(failures...)
	}

	return nil
}

func poll(ctx context.Context, c *sb.Controller, h sb.Handle, check func(*core.Pod) bool) (*core.Pod, error) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		p, err := c.Observe(ctx, h)
		if err != nil {
			return nil, err
		}
		if check(p) {
			return p, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

// A failed expectation is distinguishable from uncertain cleanup. Never
// continue after ambiguous provider state.
type cleanedProbeFailure struct{ cause error }

func (e *cleanedProbeFailure) Error() string {
	return "synthetic fixture failed after confirmed cleanup: " + e.cause.Error()
}
func (e *cleanedProbeFailure) Unwrap() error { return e.cause }

func (v verifier) runProbe(ctx context.Context, a sb.Attempt, probe sb.Probe, expect string) (resultErr error) {
	c, err := v.controller(ctx)
	if err != nil {
		return err
	}
	pctx, stop := context.WithTimeout(ctx, time.Duration(a.Seconds+90)*time.Second)
	defer stop()
	started := time.Now().UTC()
	h, err := c.Prepare(pctx, a, probe)
	if err != nil {
		return fmt.Errorf("probe %s preparation not confirmed (inspect pod %s, do not force-delete): %w", probe.Mode, h.Name, err)
	}
	fmt.Fprintf(v.out, "synthetic %s (%s) pod %s UID %s\n", probe.Mode, expect, h.Name, h.UID)
	cleaned := false
	// Once a pod has been created, always try graceful termination. If
	// positive kubelet evidence is absent, preserve its finalizer and report
	// its identity. Never pretend that disappearance means confirmed cleanup.
	defer func() {
		if resultErr == nil || cleaned {
			return
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		if e := c.Cancel(cleanup, h); e == nil {
			if _, e = poll(cleanup, c, h, sb.Terminated); e == nil {
				if clean, _ := c.ReleaseTerminated(cleanup, h); clean {
					return
				}
			}
		}
		resultErr = fmt.Errorf("%w; cleanup not proven for %s (UID %s), inspect before reusing capacity", resultErr, h.Name, h.UID)
	}()
	if err = c.Activate(pctx, h, a, probe); err != nil {
		return err
	}
	if expect == "cancel" {
		p, err := poll(pctx, c, h, func(p *core.Pod) bool {
			return sb.Terminated(p) || (p.Status.Phase == core.PodRunning && len(p.Status.ContainerStatuses) == 1 && p.Status.ContainerStatuses[0].State.Running != nil)
		})
		if err != nil {
			return err
		}
		if sb.Terminated(p) {
			return fmt.Errorf("cancellation fixture ended before cancellation")
		}
		if err = c.Cancel(pctx, h); err != nil {
			return err
		}
	}
	p, err := poll(pctx, c, h, sb.Terminated)
	if err != nil {
		return err
	}
	t := p.Status.ContainerStatuses[0].State.Terminated
	// Synthetic probe diagnostics only. A generic nonzero exit does not
	// establish PID or memory enforcement, even if cleanup succeeds.
	var probeLogs string
	if (expect == "success" && (p.Status.Phase != core.PodSucceeded || t.ExitCode != 0)) ||
		(expect == "oom" && t.Reason != "OOMKilled") || (v.hostObservations != "" && (probe.Mode == "processes" || probe.Mode == "memory")) {
		limit := int64(4096)
		logs, e := v.core.Pods(v.policy.Namespace).GetLogs(h.Name, &core.PodLogOptions{Container: "probe", LimitBytes: &limit}).DoRaw(pctx)
		if e == nil {
			probeLogs = string(logs)
			fmt.Fprintf(v.out, "synthetic %s exit %d: %s\n", probe.Mode, t.ExitCode, probeLogs)
		}
	}
	var expectationErr error
	switch expect {
	case "success":
		if p.Status.Phase != core.PodSucceeded || t.ExitCode != 0 {
			expectationErr = fmt.Errorf("%s fixture did not succeed (%s/%s)", probe.Mode, p.Status.Phase, t.Reason)
		}
	case "oom":
		if p.Status.Phase != core.PodFailed || t.Reason != "OOMKilled" {
			expectationErr = fmt.Errorf("memory limit did not report OOMKilled (%s/%s)", p.Status.Phase, t.Reason)
		}
	case "deadline":
		if p.Status.Phase != core.PodFailed || p.Status.Reason != "DeadlineExceeded" {
			expectationErr = fmt.Errorf("deadline not enforced (%s/%s)", p.Status.Phase, p.Status.Reason)
		}
	case "cancel":
		if p.DeletionTimestamp == nil || p.Status.Phase != core.PodFailed {
			expectationErr = fmt.Errorf("cancelled fixture did not reach a failed terminal phase")
		}
	default:
		expectationErr = errors.New("unknown probe expectation")
	}
	if v.hostObservations != "" && (probe.Mode == "processes" || probe.Mode == "memory") {
		// With explicit external evidence, match the real node-level cgroup
		// event even when gVisor reports ENOMEM or an ordinary error rather
		// than EAGAIN/OOMKilled. Missing/mismatched evidence never passes.
		expectationErr = v.verifyHostLimit(pctx, a, probe, p, started, probeLogs)
	}
	clean, err := c.ReleaseTerminated(pctx, h)
	if err != nil || !clean {
		return fmt.Errorf("probe termination observed but cleanup not confirmed: %w", err)
	}
	cleaned = true
	if expectationErr != nil {
		return &cleanedProbeFailure{cause: expectationErr}
	}
	fmt.Fprintf(v.out, "%s (%s): passed and cleaned up on node %s\n", probe.Mode, expect, p.Spec.NodeName)
	return nil
}

// verifyHostLimit is specific to the fixed synthetic resource probes.
// In gVisor, guest processes are virtual; the observed pids.max ceiling is
// the actual host-task allowance, not a promise of an exact guest PID count.
func (v verifier) verifyHostLimit(ctx context.Context, a sb.Attempt, probe sb.Probe, p *core.Pod, started time.Time, logs string) error {
	if v.hostObservations == "" || !sb.Terminated(p) || p.Spec.NodeName == "" {
		return fmt.Errorf("missing trusted host resource observation context")
	}
	t := p.Status.ContainerStatuses[0].State.Terminated
	want := hostlimits.Expectation{PodUID: string(p.UID), Node: p.Spec.NodeName, StartedAt: started}
	switch probe.Mode {
	case "processes":
		if strings.Contains(logs, "process fixture exceeded its configured ceiling") ||
			!((p.Status.Phase == core.PodSucceeded && t.ExitCode == 0) || (p.Status.Phase == core.PodFailed && t.ExitCode != 0)) {
			return fmt.Errorf("process fixture exceeded or did not demonstrate resource enforcement")
		}
		want.Resource = "pids"
		want.Event = "max"
		want.Limit = uint64(v.policy.PIDLimit)
	case "memory":
		if p.Status.Phase != core.PodFailed || t.ExitCode == 0 || strings.Contains(logs, "memory cap did not terminate fixture") {
			return fmt.Errorf("memory fixture survived its bounded allocation")
		}
		want.Resource = "memory"
		want.Event = "oom_kill"
		want.Limit = uint64(a.MemoryMiB) * 1024 * 1024
		if overhead, ok := p.Spec.Overhead[core.ResourceMemory]; ok {
			value := overhead.Value()
			if value < 0 || uint64(value) > ^uint64(0)-want.Limit {
				return fmt.Errorf("invalid Pod memory overhead")
			}
			want.Limit += uint64(value)
		}
	default:
		return fmt.Errorf("unknown resource observation")
	}
	evidence, err := hostlimits.Wait(ctx, v.hostObservations, want)
	if err != nil {
		return fmt.Errorf("%s fixture did not prove the configured host limit: %w", probe.Mode, err)
	}
	fmt.Fprintf(v.out, "trusted host %s limit %d: %s=%d for exact Pod UID %s on node %s (container %s, exit %d)\n",
		evidence.Resource, evidence.Limit, evidence.Event, evidence.Count, evidence.PodUID, evidence.Node, t.Reason, t.ExitCode)
	return nil
}
