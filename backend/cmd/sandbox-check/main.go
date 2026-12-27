// sandbox-check renders the installation baseline and runs fixed synthetic
// isolation probes against an explicitly selected, disposable cluster. It
// never enables shared tasks or reads a task, repository or model credential.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/sandbox/hostlimits"
	sb "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	netclient "k8s.io/client-go/kubernetes/typed/networking/v1"
	nodeclient "k8s.io/client-go/kubernetes/typed/node/v1"
	schedulingclient "k8s.io/client-go/kubernetes/typed/scheduling/v1"
	"k8s.io/client-go/tools/clientcmd"
)

type addresses []string

func (a *addresses) String() string     { return fmt.Sprint([]string(*a)) }
func (a *addresses) Set(s string) error { *a = append(*a, s); return nil }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "sandbox check failed:", err)
		os.Exit(1)
	}
}

func readPolicy(path string) (sb.Policy, error) {
	var p sb.Policy
	if path == "" {
		return p, fmt.Errorf("--policy is required")
	}
	f, err := os.Open(path)
	if err != nil {
		return p, err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 65536))
	d.DisallowUnknownFields()
	if err = d.Decode(&p); err != nil {
		return p, err
	}
	var trailing any
	if err = d.Decode(&trailing); err != io.EOF {
		return p, fmt.Errorf("unexpected trailing policy content")
	}
	return p, p.Validate()
}

func run(ctx context.Context, args []string, w io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: sandbox-check render|verify [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	policyPath := fs.String("policy", "", "explicit non-secret policy JSON file")
	switch args[0] {
	case "render":
		ns := fs.String("controller-namespace", "", "trusted controller namespace")
		account := fs.String("controller-account", "", "trusted controller service account")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("unexpected arguments")
		}
		p, err := readPolicy(*policyPath)
		if err != nil {
			return err
		}
		objects, err := p.Objects(*ns, *account)
		if err != nil {
			return err
		}
		list := struct {
			APIVersion string           `json:"apiVersion"`
			Kind       string           `json:"kind"`
			Items      []runtime.Object `json:"items"`
		}{"v1", "List", objects}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	case "verify":
		config := fs.String("kubeconfig", "", "explicit disposable cluster kubeconfig")
		name := fs.String("context", "", "explicit disposable cluster context")
		confirm := fs.Bool("confirm-disposable", false, "confirm this is a disposable cluster, namespace and synthetic canaries")
		hostObs := fs.String("host-limit-observations", "", "protected JSONL from an independent administrator-controlled node observer (never a workload)")
		var allow, deny addresses
		fs.Var(&allow, "allow-canary", "approved synthetic IP:port (repeatable)")
		fs.Var(&deny, "deny-canary", "unapproved synthetic IP:port reachable by trusted verifier (repeatable)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || !*confirm || *config == "" || *name == "" {
			return fmt.Errorf("verify requires explicit --kubeconfig, --context and --confirm-disposable")
		}
		p, err := readPolicy(*policyPath)
		if err != nil {
			return err
		}
		probe := sb.Probe{Mode: "basics", Allow: allow, Deny: deny}
		a := attempt(p, 128, 90)
		if _, err = sb.BuildProbePod(p, a, probe); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, ep := range append(append([]string{}, allow...), deny...) {
			if seen[ep] {
				return fmt.Errorf("duplicate canary endpoint")
			}
			seen[ep] = true
		}
		if len(p.Routes) == 0 || len(allow) < len(p.Routes) {
			return fmt.Errorf("configure at least one approved gateway route and a positive canary per route")
		}
		if *hostObs != "" {
			if err := hostlimits.ValidateFile(*hostObs); err != nil {
				return fmt.Errorf("trusted host observation channel: %w", err)
			}
		}
		loader := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(&clientcmd.ClientConfigLoadingRules{ExplicitPath: *config}, &clientcmd.ConfigOverrides{CurrentContext: *name})
		cfg, err := loader.ClientConfig()
		if err != nil {
			return err
		}
		u, err := url.Parse(cfg.Host)
		if err != nil || u.Scheme != "https" || cfg.TLSClientConfig.Insecure {
			return fmt.Errorf("a verified TLS Kubernetes API endpoint is required")
		}
		cfg.Timeout = 10 * time.Second
		c, err := coreclient.NewForConfig(cfg)
		if err != nil {
			return err
		}
		n, err := netclient.NewForConfig(cfg)
		if err != nil {
			return err
		}
		r, err := nodeclient.NewForConfig(cfg)
		if err != nil {
			return err
		}
		priority, err := schedulingclient.NewForConfig(cfg)
		if err != nil {
			return err
		}
		v := verifier{core: c, network: n, node: r, priority: priority, policy: p, out: w, hostObservations: *hostObs}
		return v.verify(ctx, probe)
	default:
		return fmt.Errorf("usage: sandbox-check render|verify [flags]")
	}
}

func attempt(p sb.Policy, mem, seconds int64) sb.Attempt {
	return sb.Attempt{ExecutionID: uuid.New(), Fence: 1, CPUMilli: 500, MemoryMiB: mem, ScratchMiB: 64, Processes: p.PIDLimit, Seconds: seconds}
}

type verifier struct {
	core             coreclient.CoreV1Interface
	network          netclient.NetworkingV1Interface
	node             nodeclient.NodeV1Interface
	priority         schedulingclient.SchedulingV1Interface
	policy           sb.Policy
	out              io.Writer
	hostObservations string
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
	fmt.Fprintln(v.out, "Synthetic verification passed for this installation and these canaries. Shared execution remains disabled.")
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
