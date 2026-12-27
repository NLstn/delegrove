package leaseworker

import (
	"context"
	"fmt"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/sandbox/hostlimits"
	sb "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// The provider boundary is narrow and internal. Only a fixed synthetic demo
// is supported; no user prompt, repository, credential, or arbitrary command
// is read. The production-style preview uses a live-verified synthetic worker.
type probeProvider interface {
	plan(context.Context, *Claim) (ExternalPlan, error)
	prepare(context.Context, *Claim, *model.ExternalWorkload) (ExternalIdentity, error)
	adopt(context.Context, *Claim, *model.ExternalWorkload) (ExternalIdentity, error)
	activate(context.Context, *Claim, *model.ExternalWorkload) error
	observe(context.Context, *model.ExternalWorkload) (*TerminalEvidence, error)
	cancel(context.Context, *model.ExternalWorkload) error
	cleanup(context.Context, *model.ExternalWorkload) (CleanupEvidence, error)
}

type kubernetesProbeProvider struct {
	controller        *sb.Controller
	installation      sb.InstallationReader
	binding           string
	usageObservations string
	// Only the disposable live integration fixture selects hold. The
	// ordinary fixed synthetic workload is always demo.
	holdFixture bool
}

func (p kubernetesProbeProvider) probeSpec() sb.Probe {
	if p.holdFixture {
		return sb.Probe{Mode: "hold"}
	}
	return sb.Probe{Mode: "demo"}
}

func (p kubernetesProbeProvider) namespace(ctx context.Context) (string, error) {
	if p.controller == nil || p.installation.Namespaces == nil {
		return "", ErrExternalUncertain
	}
	ns, err := p.installation.Namespaces.Get(ctx, p.controller.Namespace(), meta.GetOptions{})
	if err != nil || ns == nil || ns.Name != p.controller.Namespace() || ns.Status.Phase != core.NamespaceActive || ns.DeletionTimestamp != nil || !validIdentity(string(ns.UID)) {
		return "", ErrExternalUncertain
	}
	return string(ns.UID), nil
}
func (p kubernetesProbeProvider) namespaceMatches(ctx context.Context, w *model.ExternalWorkload) error {
	if w == nil || p.controller == nil || !model.ValidExecutionBinding(p.binding) || w.Binding != p.binding || w.Namespace != p.controller.Namespace() {
		return ErrExternalUncertain
	}
	id, err := p.namespace(ctx)
	if err != nil || id != w.NamespaceUID {
		return ErrExternalUncertain
	}
	return nil
}
func attemptFor(c *Claim, fence, seconds int64) sb.Attempt {
	return sb.Attempt{ExecutionID: c.Execution.ID, Fence: fence, CPUMilli: c.Session.CPUMilli, MemoryMiB: c.Session.MemoryMiB,
		ScratchMiB: c.Session.ScratchMiB, Processes: c.Session.Processes, Seconds: seconds}
}
func (p kubernetesProbeProvider) plan(ctx context.Context, c *Claim) (ExternalPlan, error) {
	if p.controller == nil || c == nil || !model.ValidExecutionBinding(p.binding) || c.Lease.Binding != p.binding {
		return ExternalPlan{}, ErrExternalUncertain
	}
	id, err := p.controller.RecheckInstallation(ctx, p.installation)
	if err != nil || !validIdentity(id) {
		return ExternalPlan{}, ErrExternalUncertain
	}
	seconds := int64(c.RunBudget / time.Second)
	if seconds > 3600 {
		seconds = 3600
	}
	a := attemptFor(c, c.Lease.Fence, seconds)
	name, digest, err := p.controller.PlanIdentity(a, p.probeSpec())
	if err != nil {
		return ExternalPlan{}, err
	}
	return ExternalPlan{Binding: p.binding, Namespace: p.controller.Namespace(), NamespaceUID: id, Name: name, Digest: digest, RunSeconds: seconds}, nil
}

func (p kubernetesProbeProvider) verifyPlan(ctx context.Context, c *Claim, w *model.ExternalWorkload) (sb.Attempt, error) {
	if c == nil || c.Lease.Binding != p.binding {
		return sb.Attempt{}, ErrExternalUncertain
	}
	if err := p.namespaceMatches(ctx, w); err != nil {
		return sb.Attempt{}, err
	}
	id, err := p.controller.RecheckInstallation(ctx, p.installation)
	if err != nil || id != w.NamespaceUID {
		return sb.Attempt{}, ErrExternalUncertain
	}
	a := attemptFor(c, w.LaunchFence, w.RunSeconds)
	name, digest, err := p.controller.PlanIdentity(a, p.probeSpec())
	if err != nil || name != w.Name || digest != w.PlanDigest {
		return sb.Attempt{}, ErrExternalUncertain
	}
	return a, nil
}
func (p kubernetesProbeProvider) bind(ctx context.Context, w *model.ExternalWorkload, h sb.Handle, err error) (ExternalIdentity, error) {
	if err != nil || h.Name != w.Name || !validIdentity(string(h.UID)) {
		return ExternalIdentity{}, ErrExternalUncertain
	}
	if err = p.namespaceMatches(ctx, w); err != nil {
		return ExternalIdentity{}, err
	}
	id := identity(w)
	id.PodUID = string(h.UID)
	return id, nil
}
func (p kubernetesProbeProvider) prepare(ctx context.Context, c *Claim, w *model.ExternalWorkload) (ExternalIdentity, error) {
	a, err := p.verifyPlan(ctx, c, w)
	if err != nil {
		return ExternalIdentity{}, err
	}
	h, err := p.controller.Prepare(ctx, a, p.probeSpec())
	return p.bind(ctx, w, h, err)
}
func (p kubernetesProbeProvider) adopt(ctx context.Context, c *Claim, w *model.ExternalWorkload) (ExternalIdentity, error) {
	a, err := p.verifyPlan(ctx, c, w)
	if err != nil {
		return ExternalIdentity{}, err
	}
	h, err := p.controller.AdoptPrepared(ctx, a, p.probeSpec())
	return p.bind(ctx, w, h, err)
}
func podHandle(w *model.ExternalWorkload) sb.Handle {
	return sb.Handle{Name: w.Name, UID: types.UID(w.PodUID)}
}
func (p kubernetesProbeProvider) activate(ctx context.Context, c *Claim, w *model.ExternalWorkload) error {
	a, err := p.verifyPlan(ctx, c, w)
	if err != nil {
		return err
	}
	if err = p.controller.Activate(ctx, podHandle(w), a, p.probeSpec()); err != nil {
		return err
	}
	return p.namespaceMatches(ctx, w)
}
func (p kubernetesProbeProvider) observe(ctx context.Context, w *model.ExternalWorkload) (*TerminalEvidence, error) {
	if err := p.namespaceMatches(ctx, w); err != nil {
		return nil, err
	}
	pod, err := p.controller.Observe(ctx, podHandle(w))
	if err != nil {
		return nil, err
	}
	if err = p.namespaceMatches(ctx, w); err != nil {
		return nil, err
	}
	if !sb.Terminated(pod) {
		return nil, nil
	}
	t := pod.Status.ContainerStatuses[0].State.Terminated
	node := pod.Spec.NodeName
	// Older terminal receipts did not include a node name. Keep their exact
	// digest format on cleanup; never attach retrospective usage.
	if w.TerminalObservedAt != nil && w.ContainerNode == "" {
		node = ""
	}
	e := &TerminalEvidence{Identity: identity(w), ContainerID: t.ContainerID, NodeName: node, StartedAt: t.StartedAt.Time, FinishedAt: t.FinishedAt.Time, Phase: string(pod.Status.Phase), Reason: t.Reason, ExitCode: t.ExitCode}
	// The finalizer retains identity while a trusted observer samples the
	// Pod-level cgroup after terminal observation. Missing telemetry must
	// never obstruct cleanup or fabricate zero. Cleanup revalidation uses
	// the terminal status digest, not a changing sequence of samples.
	if w.TerminalObservedAt == nil && p.usageObservations != "" && pod.Spec.NodeName != "" {
		after := time.Now().UTC()
		bound, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		sample, err := hostlimits.WaitUsageAfter(bound, p.usageObservations, string(pod.UID), pod.Spec.NodeName, after)
		cancel()
		if err == nil {
			e.Usage = &sample
		}
	}
	return e, nil
}
func (p kubernetesProbeProvider) cancel(ctx context.Context, w *model.ExternalWorkload) error {
	if err := p.namespaceMatches(ctx, w); err != nil {
		return err
	}
	return p.controller.Cancel(ctx, podHandle(w))
}
func persistedTerminal(w *model.ExternalWorkload) (TerminalEvidence, error) {
	if w == nil || w.TerminalObservedAt == nil || w.ContainerStartedAt == nil || w.ContainerFinishedAt == nil {
		return TerminalEvidence{}, ErrExternalUncertain
	}
	e := TerminalEvidence{Identity: identity(w), ContainerID: w.ContainerID, NodeName: w.ContainerNode, StartedAt: *w.ContainerStartedAt, FinishedAt: *w.ContainerFinishedAt,
		Phase: w.ContainerPhase, Reason: w.ContainerReason, ExitCode: w.ContainerExitCode}
	d, err := e.digest()
	if err != nil || d != w.TerminalDigest {
		return TerminalEvidence{}, ErrExternalUncertain
	}
	return e, nil
}
func (p kubernetesProbeProvider) cleanup(ctx context.Context, w *model.ExternalWorkload) (CleanupEvidence, error) {
	if _, err := persistedTerminal(w); err != nil {
		return CleanupEvidence{}, err
	}
	if err := p.namespaceMatches(ctx, w); err != nil {
		return CleanupEvidence{}, err
	}
	absent, err := p.controller.Absent(ctx, podHandle(w))
	if err != nil {
		return CleanupEvidence{}, err
	}
	if !absent {
		// If still present, revalidate the exact terminal receipt before
		// removing the finalizer. A changed/unknown receipt fails closed.
		observed, err := p.observe(ctx, w)
		if err != nil || observed == nil {
			return CleanupEvidence{}, ErrExternalUncertain
		}
		d, err := observed.digest()
		if err != nil || d != w.TerminalDigest {
			return CleanupEvidence{}, ErrExternalUncertain
		}
		ok, err := p.controller.ReleaseTerminated(ctx, podHandle(w))
		if err != nil || !ok {
			return CleanupEvidence{}, ErrExternalUncertain
		}
	}
	// The receipt is durable, so disappearance after an earlier crash can
	// prove cleanup; disappearance alone before that receipt never can.
	if err = p.namespaceMatches(ctx, w); err != nil {
		return CleanupEvidence{}, err
	}
	return CleanupEvidence{Identity: identity(w), TerminalDigest: w.TerminalDigest}, nil
}

// probeCoordinator implements only the trusted synthetic loop. It is not
// allowed to run actual user tasks; the synthetic worker is the only command caller.
type probeCoordinator struct {
	store    *Store
	provider probeProvider
}

func (w probeCoordinator) providerContext(ctx context.Context, g *Guard) (context.Context, context.CancelFunc, error) {
	bound, cancel := context.WithTimeout(ctx, w.store.ttl/3)
	if err := g.alive(bound); err != nil {
		cancel()
		return nil, nil, err
	}
	return bound, cancel, nil
}
func (w probeCoordinator) runOne(ctx context.Context) error {
	if w.store == nil || w.provider == nil {
		return ErrExternalUncertain
	}
	c, g, err := w.store.claimKubernetesProbe(ctx)
	if err != nil {
		return err
	}
	defer g.Close()
	pc, done, err := w.providerContext(ctx, g)
	if err != nil {
		return err
	}
	plan, err := w.provider.plan(pc, c)
	done()
	if err != nil {
		if e := w.store.beginExternalCleanup(ctx, c, model.Failed); e == nil {
			_ = w.store.finishExternal(ctx, c)
		}
		return err
	}
	if err = w.store.planExternal(ctx, c, plan); err != nil {
		if e := w.store.beginExternalCleanup(ctx, c, model.Failed); e == nil {
			_ = w.store.finishExternal(ctx, c)
		}
		return err
	}
	// A DB failure/uncertain commit here must never be followed by create.
	if err = w.store.createExternalIntent(ctx, c); err != nil {
		if e := w.store.beginExternalCleanup(ctx, c, model.Failed); e == nil {
			_ = w.store.finishExternal(ctx, c)
		}
		return err
	}
	row, err := w.store.inspectExternal(ctx, c)
	if err != nil || row == nil {
		return ErrExternalUncertain
	}
	pc, done, err = w.providerContext(ctx, g)
	if err != nil {
		return err
	}
	id, err := w.provider.prepare(pc, c, row)
	done()
	if err != nil {
		_ = w.store.beginExternalCleanup(ctx, c, model.Failed)
		// No retry: a recovery owner must read the gated Pod by exact plan.
		return err
	}
	if err = w.store.bindExternalUID(ctx, c, id); err != nil {
		return err
	}
	if err = w.store.activateExternalIntent(ctx, c, id); err != nil {
		if e := w.store.beginExternalCleanup(ctx, c, model.Failed); e != nil {
			return err
		}
		return w.poll(ctx, c, g, true)
	}
	row, err = w.store.inspectExternal(ctx, c)
	if err != nil || row == nil {
		return ErrExternalUncertain
	}
	pc, done, err = w.providerContext(ctx, g)
	if err != nil {
		return err
	}
	err = w.provider.activate(pc, c, row)
	done()
	if err != nil {
		if e := w.store.beginExternalCleanup(ctx, c, model.Failed); e != nil {
			return err
		}
		// The activation may actually have succeeded. Never patch the gate
		// again; cancel or observe the original object.
		return w.poll(ctx, c, g, true)
	}
	if err = w.store.recordExternalActivation(ctx, c, id); err != nil {
		return err
	}
	return w.poll(ctx, c, g, false)
}

func (w probeCoordinator) recoverOne(ctx context.Context) error {
	if w.store == nil || w.provider == nil {
		return ErrExternalUncertain
	}
	c, g, err := w.store.recoverExternal(ctx)
	if err != nil {
		return err
	}
	defer g.Close()
	row, err := w.store.inspectExternal(ctx, c)
	if err != nil {
		return err
	}
	if row == nil || row.CreateRequestedAt == nil {
		return w.store.finishExternal(ctx, c)
	}
	if row.PodUID == "" {
		pc, done, err := w.providerContext(ctx, g)
		if err != nil {
			return err
		}
		id, err := w.provider.adopt(pc, c, row)
		done()
		if err != nil {
			return err
		}
		if err = w.store.bindExternalUID(ctx, c, id); err != nil {
			return err
		}
	}
	return w.poll(ctx, c, g, true)
}

func (w probeCoordinator) poll(ctx context.Context, c *Claim, g *Guard, cleaning bool) error {
	interval := 500 * time.Millisecond
	if w.store.ttl/6 < interval {
		interval = w.store.ttl / 6
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	cancelSent := false
	var cleanupDeadline time.Time
	if cleaning {
		cleanupDeadline = time.Now().Add(30 * time.Second)
	}
	for {
		if cleaning && !time.Now().Before(cleanupDeadline) {
			return ErrExternalUncertain
		}
		stop, err := w.store.heartbeatExternal(ctx, c)
		if err != nil {
			return err
		}
		if stop != "" && !cleaning {
			if err = w.store.beginExternalCleanup(ctx, c, stop); err != nil {
				return err
			}
			cleaning = true
			cleanupDeadline = time.Now().Add(30 * time.Second)
		}
		row, err := w.store.inspectExternal(ctx, c)
		if err != nil || row == nil || row.PodUID == "" {
			return ErrExternalUncertain
		}
		if row.CleanupConfirmedAt != nil {
			return w.store.finishExternal(ctx, c)
		}
		if row.TerminalObservedAt != nil {
			pc, done, err := w.providerContext(ctx, g)
			if err != nil {
				return err
			}
			e, err := w.provider.cleanup(pc, row)
			done()
			if err != nil {
				return err
			}
			if err = w.store.confirmExternalCleanup(ctx, c, e); err != nil {
				return err
			}
			return w.store.finishExternal(ctx, c)
		}
		pc, done, err := w.providerContext(ctx, g)
		if err != nil {
			return err
		}
		e, err := w.provider.observe(pc, row)
		done()
		if err != nil {
			return err
		}
		if e != nil {
			if _, err = w.store.recordExternalTermination(ctx, c, *e); err != nil {
				return err
			}
			continue
		}
		if cleaning && !cancelSent {
			pc, done, err = w.providerContext(ctx, g)
			if err != nil {
				return err
			}
			err = w.provider.cancel(pc, row)
			done()
			if err != nil {
				return fmt.Errorf("external cancellation not confirmed: %w", err)
			}
			cancelSent = true
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
