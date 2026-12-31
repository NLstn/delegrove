package workspace

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
)

// ErrCapabilityBusy means another trusted controller operation is in flight.
// A retry must re-read the durable journal, not repeat a provider create.
var ErrCapabilityBusy = errors.New("workspace capability operation in progress")

// Do not begin a second durable provider step near the controller deadline.
const capabilityBatchSecondStepBudget = 20 * time.Second

// CapabilityController keeps management clients, API audience, control
// namespace and current installation pin on the trusted control plane.
// The worker supplies only its authenticated fenced ref and actor/mode;
// no namespace, role, storage, generation or Kubernetes audience from the
// worker is authoritative. The next adapter will expose this boundary on
// the private controller-only listener, never on a workload route.
type CapabilityController struct {
	manager            CapabilityManager
	binding, namespace string
	namespaceUID       types.UID
	launchGuard        kube.PhaseGuard
	slots              chan struct{}
	acquisitionSteps   int
}

func NewCapabilityController(manager CapabilityManager, binding, namespace string, uid types.UID, guard kube.PhaseGuard) (*CapabilityController, error) {
	return newCapabilityController(manager, binding, namespace, uid, guard, 0)
}

// NewCapabilityControllerWithConcurrency allows an explicitly bounded
// number of simultaneous management operations in one controller process.
// Every operation reserves a dedicated advisory connection plus a separate
// journal connection; prevent this controller from exhausting its pool.
func NewCapabilityControllerWithConcurrency(manager CapabilityManager, binding, namespace string, uid types.UID, guard kube.PhaseGuard, maximum int) (*CapabilityController, error) {
	if maximum < 1 || maximum > 8 {
		return nil, ErrUncertain
	}
	return newCapabilityController(manager, binding, namespace, uid, guard, maximum)
}

// NewCapabilityControllerWithAcquisitionBatch is an explicitly bounded
// latency experiment. It may run two separately committed factory steps
// under one existing advisory operation; default remains one. Each step
// resolves the current journal again and preserves every provider guard,
// token intent and positive receipt. Retirement is unchanged.
func NewCapabilityControllerWithAcquisitionBatch(manager CapabilityManager, binding, namespace string, uid types.UID, guard kube.PhaseGuard, maximum, steps int) (*CapabilityController, error) {
	if steps < 1 || steps > 2 {
		return nil, ErrUncertain
	}
	c, e := NewCapabilityControllerWithConcurrency(manager, binding, namespace, uid, guard, maximum)
	if e != nil {
		return nil, e
	}
	c.acquisitionSteps = steps
	return c, nil
}

func newCapabilityController(manager CapabilityManager, binding, namespace string, uid types.UID, guard kube.PhaseGuard, maximum int) (*CapabilityController, error) {
	if manager.Journal == nil || manager.Journal.db == nil || manager.Journal.db.Dialector.Name() != "postgres" ||
		manager.Provider == nil || manager.Audience == "" || len(manager.Audience) > 512 ||
		!model.ValidExecutionBinding(binding) ||
		!strings.HasPrefix(namespace, "delegrove-workspace-control-") || len(validation.IsDNS1123Label(namespace)) != 0 || !exactID(string(uid)) || guard == nil {
		return nil, ErrUncertain
	}
	pool, e := manager.Journal.db.DB()
	if e != nil || pool.Stats().MaxOpenConnections == 1 {
		// One dedicated advisory connection plus a separate journal
		// transaction connection are mandatory.
		return nil, ErrUncertain
	}
	poolMaximum := pool.Stats().MaxOpenConnections
	if maximum == 0 {
		maximum = 4
		if poolMaximum > 0 {
			maximum = min(maximum, poolMaximum/2)
		}
	}
	if maximum < 1 || maximum > 8 || poolMaximum > 0 && maximum > poolMaximum/2 {
		return nil, ErrUncertain
	}
	return &CapabilityController{manager: manager, binding: binding, namespace: namespace, namespaceUID: uid, launchGuard: guard, slots: make(chan struct{}, maximum), acquisitionSteps: 1}, nil
}

// Use a different lock domain than the long-lived worker execution
// advisory guard. This serializes actual management requests across
// control-plane replicas, including a prior holder whose request was
// already in flight when the worker lost its own database connection.
// Journal fences and exact before/after provider checks still apply.
func (c *CapabilityController) withOperation(ctx context.Context, r Ref, fn func(kube.PhaseGuard) error) (err error) {
	if c == nil || !validRef(r) || r.Binding != c.binding {
		return ErrStale
	}
	// A saturated control plane is retryable, not authority to
	// discard an uncertain grant. Limit lock-holding connections.
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	default:
		return ErrCapabilityBusy
	}
	db, err := c.manager.Journal.db.DB()
	if err != nil {
		return ErrUncertain
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return ErrUncertain
	}
	defer conn.Close()
	sum := sha256.Sum256(append([]byte("delegrove/workspace-capability-operation/v1\x00"), r.ExecutionID[:]...))
	key := int64(binary.BigEndian.Uint64(sum[:8]))
	var acquired bool
	if err = conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", key).Scan(&acquired); err != nil {
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		return ErrUncertain
	}
	if !acquired {
		return ErrCapabilityBusy
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var released bool
		if e := conn.QueryRowContext(cleanup, "SELECT pg_advisory_unlock($1)", key).Scan(&released); e != nil || !released {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			err = ErrUncertain
		}
	}()
	guard := func(ctx context.Context) error {
		if e := conn.PingContext(ctx); e != nil {
			return ErrUncertain
		}
		_, _, e := c.manager.Journal.Inspect(ctx, r)
		return e
	}
	if err = guard(ctx); err != nil {
		return err
	}
	return fn(guard)
}

type CapabilityControllerResult struct {
	Plan         kube.WorkspaceCapabilityPlan
	Ready        bool
	RetireDigest string
	Token        kube.WorkspaceCapabilityToken `json:"-"`
}

func actorMode(actor, mode string) bool {
	switch actor {
	case kube.WorkspaceTransferActor, kube.WorkspaceAgentActor:
		return mode == kube.WorkspaceLaunchCapability || mode == kube.WorkspaceCleanupCapability
	case kube.WorkspaceReclaimActor:
		return mode == kube.WorkspaceCleanupCapability
	default:
		return false
	}
}

// resolve reconstructs the exact nonsecret plan solely inside the locked
// journal. Existing active grants cannot be overwritten or silently handed
// to the wrong generation. A previous token intent means the original
// bearer can never be recovered: require explicit retirement before rotation.
func (c *CapabilityController) resolve(ctx context.Context, r Ref, actor, mode string) (out CapabilityControllerResult, err error) {
	if !actorMode(actor, mode) {
		return out, ErrUncertain
	}
	err = c.manager.Journal.transaction(ctx, r, true, func(l *locked) error {
		b, e := l.bound()
		if e != nil {
			return e
		}
		all, e := l.capabilities()
		if e != nil {
			return e
		}
		var last int64
		var active *CapabilityState
		for i := range all {
			s := &all[i]
			if s.Plan.Actor != actor {
				continue
			}
			if s.Plan.ControlNamespace != c.namespace || s.Plan.ControlNamespaceUID != c.namespaceUID {
				return ErrUncertain
			}
			if s.Plan.HolderID == r.HolderID && s.Plan.Fence == r.Fence && s.Plan.Generation > last {
				last = s.Plan.Generation
			}
			if s.Grant.RevokedAt == nil {
				if active != nil {
					return ErrUncertain
				}
				active = s
			}
		}
		if active != nil {
			s := active
			if s.Plan.HolderID != r.HolderID || s.Plan.Fence != r.Fence || s.Plan.Mode != mode || s.Grant.TokenRequestedAt != nil || s.Grant.RevokeRequestedAt != nil {
				out.RetireDigest = s.Grant.Digest
				return nil
			}
			if e = l.capabilityAuthorized(s.Plan); e != nil {
				return e
			}
			out.Plan = s.Plan
			return nil
		}
		p := kube.WorkspaceCapabilityPlan{Workspace: l.plan, Bound: b, HolderID: r.HolderID, Fence: r.Fence, ControlNamespace: c.namespace, ControlNamespaceUID: c.namespaceUID, Generation: last + 1, Actor: actor, Mode: mode}
		if e = l.capabilityAuthorized(p); e != nil {
			return e
		}
		out.Plan = p
		return nil
	})
	if err != nil {
		return CapabilityControllerResult{}, err
	}
	return out, nil
}

// AcquireStep performs one durable factory step by default, or two in the
// explicit bounded experiment. The successful token
// handoff is one-shot. Callers must never persist the bearer or blindly
// retry a lost token; explicitly revoke the retired generation first.
func (c *CapabilityController) AcquireStep(ctx context.Context, r Ref, actor, mode string) (out CapabilityControllerResult, err error) {
	err = c.withOperation(ctx, r, func(fenced kube.PhaseGuard) error {
		if c.acquisitionSteps < 1 || c.acquisitionSteps > 2 {
			return ErrUncertain
		}
		guard := fenced
		if mode == kube.WorkspaceLaunchCapability {
			guard = func(ctx context.Context) error {
				if e := fenced(ctx); e != nil {
					return e
				}
				if e := c.launchGuard(ctx); e != nil {
					return e
				}
				return fenced(ctx)
			}
		}
		for i := 0; i < c.acquisitionSteps; i++ {
			if i > 0 {
				if e := ctx.Err(); e != nil {
					return e
				}
				if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < capabilityBatchSecondStepBudget {
					// The first durable receipt has committed; return its
					// normal pending response rather than leave a new
					// create intent on an almost-expired request.
					return nil
				}
				if e := fenced(ctx); e != nil {
					return e
				}
			}
			res, e := c.resolve(ctx, r, actor, mode)
			if e != nil {
				return e
			}
			if res.RetireDigest != "" {
				out = res
				return nil
			}
			if i > 0 && res.Plan != out.Plan {
				return ErrUncertain
			}
			step, e := c.manager.ProvisionStep(ctx, r, res.Plan, guard)
			if e != nil {
				return e
			}
			if e = guard(ctx); e != nil {
				return e
			}
			res.Ready, res.Token = step.Ready, step.Token
			out = res
			// A successful token is still one-shot. Never begin a second
			// step after token intent, even if a response may be lost.
			if step.Ready {
				return nil
			}
		}
		return nil
	})
	if err != nil {
		return CapabilityControllerResult{}, err
	}
	return out, nil
}

// RetireStep only acts on the exact journal grant digest of this actor in
// this installation. A repeated request for an already retired generation
// is idempotent and can never revoke a newer generation. Cleanup does not
// rely on the current launch policy being unchanged.
func (c *CapabilityController) RetireStep(ctx context.Context, r Ref, actor, digest string) (done bool, err error) {
	err = c.withOperation(ctx, r, func(guard kube.PhaseGuard) error {
		if !hashValid(digest, 32) {
			return ErrUncertain
		}
		s, e := c.manager.state(ctx, r, digest)
		if e != nil {
			return e
		}
		if s.Plan.Actor != actor || s.Plan.ControlNamespace != c.namespace || s.Plan.ControlNamespaceUID != c.namespaceUID {
			return ErrUncertain
		}
		if s.Grant.RevokedAt != nil {
			done = true
			return nil
		}
		done, e = c.manager.RevokeStep(ctx, r, digest, guard)
		return e
	})
	if err != nil {
		return false, err
	}
	return done, nil
}

// ActiveCapability is a non-secret cleanup pointer. No plan, role, token,
// provider credential or other execution details are returned. The current
// authenticated holder may discover abandoned grants for its own execution
// after losing an in-memory client or recovering a prior fence.
type ActiveCapability struct {
	Actor      string    `json:"actor"`
	Digest     string    `json:"digest"`
	Mode       string    `json:"mode"`
	HolderID   uuid.UUID `json:"holder_id"`
	Fence      int64     `json:"fence"`
	Generation int64     `json:"generation"`
}

func (c *CapabilityController) Active(ctx context.Context, r Ref) (out []ActiveCapability, err error) {
	err = c.withOperation(ctx, r, func(guard kube.PhaseGuard) error {
		all, e := c.manager.Journal.InspectControllerCapabilities(ctx, r)
		if e != nil {
			return e
		}
		out = make([]ActiveCapability, 0, 3)
		for _, s := range all {
			if s.Grant.RevokedAt != nil {
				continue
			}
			if s.Plan.ControlNamespace != c.namespace || s.Plan.ControlNamespaceUID != c.namespaceUID || len(out) >= 3 {
				return ErrUncertain
			}
			out = append(out, ActiveCapability{Actor: s.Plan.Actor, Digest: s.Grant.Digest, Mode: s.Plan.Mode, HolderID: s.Plan.HolderID, Fence: s.Plan.Fence, Generation: s.Plan.Generation})
		}
		return guard(ctx)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Binding is the fixed, non-secret installation identity of this trusted
// capability authority. Private listener assembly checks it against its
// own installation pin before accepting any controller connection.
func (c *CapabilityController) Binding() string {
	if c == nil {
		return ""
	}
	return c.binding
}
