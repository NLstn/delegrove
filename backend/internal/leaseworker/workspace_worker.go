package leaseworker

import (
	"context"
	"errors"
	"log"
	"reflect"
	"time"

	"github.com/nlstn/delegrove/backend/internal/broker"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/sandbox/verification"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

var errWorkspaceDeferred = errors.New("workspace attempt deferred for fenced recovery")

const (
	workspaceWorkerPoll    = time.Second
	workspaceMaxFastSteps  = 4
	workspaceCleanupWindow = 3 * time.Minute
	workspaceMaxErrors     = 6
	workspaceMaxRuntime    = 24 * time.Hour
)

// workspaceWorker is deliberately private. A later explicitly provisioned
// command may run it in a verified disposable installation; neither the
// existing demo/probe command nor the browser API can select this worker.
// One execution guard is held per worker. Scale by separate worker
// identities/processes, not unbounded goroutines sharing a local bearer.
type workspaceWorker struct {
	store         *Store
	newDriver     func() (*scopedWorkspaceDriver, error)
	newClaimGuard kube.PhaseGuard
	poll          time.Duration
	cleanupWindow time.Duration
}

// newWorkspaceWorker uses the opaque in-process result of actual sandbox
// verification, not a user-provided binding string or static flag. The
// independently pinned storage client, private controller and workload
// broker clients are configured by the trusted installation. This
// constructor does not provide production installation attestation.
func newWorkspaceWorker(ctx context.Context, base workspaceDriver, client *broker.WorkspaceCapabilityControllerClient, verified *verification.Verified) (*workspaceWorker, error) {
	if base.store == nil || client == nil || verified == nil || verified.Binding() == "" || verified.Binding() != base.store.workspaceBinding ||
		base.stage.Runtime == nil || base.agent.Runtime == nil || base.collector.Runtime == nil || !reflect.DeepEqual(base.stage.Runtime, base.agent.Runtime) || !reflect.DeepEqual(base.stage.Runtime, base.collector.Runtime) ||
		!reflect.DeepEqual(base.stage.Policy.Sandbox, base.agent.Sandbox) || !reflect.DeepEqual(base.stage.Policy.Sandbox, base.collector.Policy.Sandbox) ||
		base.stage.Policy.Sandbox.Namespace != base.store.workspacePlan.Namespace ||
		base.issuer == nil || base.result == nil || !validAgentInstallation(base.agent) || len(base.transferCA) == 0 ||
		base.storage.Namespaces == nil || base.storage.Claims == nil || base.storage.Volumes == nil || base.storage.Classes == nil || base.storage.Drivers == nil {
		return nil, workspace.ErrUncertain
	}
	guard, e := verified.WorkspaceLaunchGuard(base.stage.Policy.Sandbox, string(base.store.workspacePlan.NamespaceUID), string(base.stage.Runtime.UID))
	if e != nil {
		return nil, e
	}
	if e = guard(ctx); e != nil {
		return nil, e
	}
	// All phase launches independently recheck the same exact actual
	// installation. Cleanup of a previously bound Pod does not require
	// a drifted installation to become launch-authorized again.
	base.stage.LaunchGuard, base.agent.LaunchGuard, base.collector.LaunchGuard = guard, guard, guard
	return newWorkspaceWorkerWithSource(base, brokerWorkspaceCapabilities{client}, guard)
}

// This seam is private and used by disposable PostgreSQL/provider tests.
// No public command can supply its own authorization or provider source.
func newWorkspaceWorkerWithSource(base workspaceDriver, source workspaceCapabilitySource, guard kube.PhaseGuard) (*workspaceWorker, error) {
	if guard == nil || base.store == nil || !model.ValidExecutionBinding(base.store.workspaceBinding) || base.store.timeout <= 0 || base.store.timeout > workspaceMaxRuntime {
		return nil, workspace.ErrUncertain
	}
	// Check the configuration up front; every claim then receives an
	// entirely fresh driver and in-memory capability cache.
	checked, e := newScopedWorkspaceDriverWithSource(base, source)
	if e != nil {
		return nil, e
	}
	checked.Close()
	return &workspaceWorker{store: base.store, newClaimGuard: guard, newDriver: func() (*scopedWorkspaceDriver, error) {
		return newScopedWorkspaceDriverWithSource(base, source)
	}, poll: workspaceWorkerPoll, cleanupWindow: workspaceCleanupWindow}, nil
}

func (w *workspaceWorker) recoverOne(ctx context.Context) error {
	if w == nil || w.store == nil {
		return workspace.ErrUncertain
	}
	c, g, e := w.store.recoverWorkspace(ctx)
	if e != nil {
		return e
	}
	// Recovery is always allowed to attempt exact positive cleanup even
	// if the current launch policy or canaries have drifted.
	return w.runAttempt(ctx, c, g, true)
}
func (w *workspaceWorker) claimOne(ctx context.Context) error {
	if w == nil || w.store == nil || w.newClaimGuard == nil {
		return workspace.ErrUncertain
	}
	var queued int64
	e := w.store.db.WithContext(ctx).Model(&model.Session{}).Where("runner_mode = ? AND execution_adapter = ? AND execution_binding = ? AND status = ?", "shared", model.WorkspaceAdapter, w.store.workspaceBinding, model.Queued).Count(&queued).Error
	if e != nil {
		return e
	}
	if queued == 0 {
		return ErrIdle
	}
	// Recheck before taking capacity, not on an idle polling cycle.
	started := time.Now()
	if e = w.newClaimGuard(ctx); e != nil {
		return e
	}
	elapsed := time.Since(started).Microseconds()
	c, g, e := w.store.claimWorkspaceMeasured(ctx, &elapsed)
	if e != nil {
		return e
	}
	return w.runAttempt(ctx, c, g, false)
}

func (w *workspaceWorker) runAttempt(ctx context.Context, c *Claim, g *Guard, recovered bool) error {
	if g == nil {
		return ErrStale
	}
	// The guarded reservation is never released by closing a process or
	// seeing an error; only the trusted terminal journal transaction can
	// release quota. An ambiguous attempt is left for its next fence.
	defer g.Close()
	if w == nil || w.store == nil || w.newDriver == nil || w.cleanupWindow <= 0 || w.poll <= 0 || c == nil {
		return workspace.ErrUncertain
	}
	if e := w.store.workspaceGuard(ctx, c, g); e != nil {
		return e
	}
	driver, e := w.newDriver()
	if e != nil {
		return e
	}
	if driver == nil {
		return workspace.ErrUncertain
	}
	defer driver.Close()
	budget := w.cleanupWindow
	if !recovered {
		if c.RunBudget <= 0 || c.RunBudget > w.store.timeout {
			return workspace.ErrUncertain
		}
		budget += c.RunBudget
	}
	// Database time in journal heartbeat/authorization is authoritative;
	// this is a bounded local wait, not an extension of the admitted
	// deadline. Recovery gets a fresh bounded cleanup window each time
	// without reauthorizing an old launch.
	attempt, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	consecutive, fastSteps := 0, 0
	for attempt.Err() == nil {
		done, advanced, e := driver.step(attempt, c, g)
		if done {
			if e != nil {
				return workspace.ErrUncertain
			}
			return nil
		}
		delay := w.poll
		if e != nil {
			fastSteps = 0
			if errors.Is(e, ErrStale) || errors.Is(e, workspace.ErrStale) || errors.Is(e, broker.ErrDenied) {
				return errWorkspaceDeferred
			}
			if alive := w.store.workspaceGuard(attempt, c, g); alive != nil {
				return errWorkspaceDeferred
			}
			if !errors.Is(e, workspace.ErrCapabilityBusy) {
				consecutive++
				if consecutive >= workspaceMaxErrors {
					return errWorkspaceDeferred
				}
			}
			// A temporary busy authority is not a lost lease or instruction
			// to replay a token. Each retry re-reads the exact journal.
			delay = min(5*time.Second, w.poll*time.Duration(1<<min(consecutive, 4)))
		} else {
			consecutive = 0
			delay = workspaceReconcileDelay(w.poll, advanced, &fastSteps)
		}
		timer := time.NewTimer(delay)
		select {
		case <-attempt.Done():
			timer.Stop()
			return errWorkspaceDeferred
		case <-timer.C:
		}
	}
	return errWorkspaceDeferred
}

// Skip only bounded idle waits following a positively acknowledged grant
// step. This never bypasses the next step's fresh authorization or fence.
// Pending provider state and errors always retain the normal delay.
func workspaceReconcileDelay(poll time.Duration, advanced bool, fastSteps *int) time.Duration {
	if advanced && *fastSteps < workspaceMaxFastSteps {
		*fastSteps += 1
		return 0
	}
	*fastSteps = 0
	return poll
}

func (w *workspaceWorker) Run(ctx context.Context) {
	if w == nil || w.store == nil || w.poll <= 0 {
		return
	}
	for ctx.Err() == nil {
		delay := w.poll
		if e := w.recoverOne(ctx); e != nil && !errors.Is(e, ErrIdle) && ctx.Err() == nil {
			delay = max(delay, 5*time.Second)
			// Errors may originate from credentials, Kubernetes request
			// bodies or paths. Log only the fixed operational category.
			log.Print("private workspace worker: recovery deferred")
		}
		if ctx.Err() != nil {
			return
		}
		if e := w.claimOne(ctx); e != nil && !errors.Is(e, ErrIdle) && ctx.Err() == nil {
			delay = max(delay, 5*time.Second)
			log.Print("private workspace worker: claim or attempt deferred")
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
