package kubernetes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"strconv"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// PodAPI deliberately requires no exec, attach, port forwarding or arbitrary
// update operation. The typed Kubernetes PodInterface satisfies this subset.
type PodAPI interface {
	Create(context.Context, *core.Pod, meta.CreateOptions) (*core.Pod, error)
	Get(context.Context, string, meta.GetOptions) (*core.Pod, error)
	Patch(context.Context, string, types.PatchType, []byte, meta.PatchOptions, ...string) (*core.Pod, error)
	Delete(context.Context, string, meta.DeleteOptions) error
}

type Handle struct {
	Name string
	UID  types.UID
}

var (
	ErrUncertain     = errors.New("sandbox identity or cleanup is uncertain")
	ErrNotTerminated = errors.New("sandbox has not provided termination evidence")
)

type Controller struct {
	pods    PodAPI
	policy  Policy
	runtime *nodev1.RuntimeClass
}

// NewController only authorizes synthetics. It is not connected to the shared
// worker and a successful API object check is not an isolation attestation.
func NewController(pods PodAPI, p Policy, rc *nodev1.RuntimeClass) (*Controller, error) {
	if pods == nil {
		return nil, fmt.Errorf("pod API required")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if err := p.ValidateRuntimeClass(rc); err != nil {
		return nil, err
	}
	p.Routes = append([]Route(nil), p.Routes...)
	return &Controller{pods: pods, policy: p, runtime: rc.DeepCopy()}, nil
}

// Prepare creates a single gated Pod; retries with the same identity can only
// adopt a matching, still-gated admitted pod. Conflicting/ambiguous results
// must be held for reconciliation, not treated as "no workload".
func (c *Controller) Prepare(ctx context.Context, a Attempt, probe Probe) (Handle, error) {
	expected, err := BuildProbePod(c.policy, a, probe)
	if err != nil {
		return Handle{}, err
	}
	return c.prepareExpected(ctx, expected)
}

func (c *Controller) prepareExpected(ctx context.Context, expected *core.Pod) (Handle, error) {
	h := Handle{Name: expected.Name}
	actual, err := c.pods.Create(ctx, expected.DeepCopy(), meta.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		actual, err = c.pods.Get(ctx, expected.Name, meta.GetOptions{})
	}
	if err != nil || actual == nil {
		return h, fmt.Errorf("%w: create result not confirmed: %v", ErrUncertain, err)
	}
	h.UID = actual.UID
	if err := ValidateAdmission(expected, actual, c.runtime); err != nil {
		return h, fmt.Errorf("%w: %v", ErrUncertain, err)
	}
	return h, nil
}

func (c *Controller) get(ctx context.Context, h Handle) (*core.Pod, error) {
	if h.Name == "" || h.UID == "" {
		return nil, ErrUncertain
	}
	actual, err := c.pods.Get(ctx, h.Name, meta.GetOptions{})
	if err != nil || actual == nil || actual.Name != h.Name || actual.UID != h.UID || actual.Namespace != c.policy.Namespace {
		return nil, ErrUncertain
	}
	id, parseErr := uuid.Parse(actual.Labels[ExecutionLabel])
	fence, fenceErr := strconv.ParseInt(actual.Labels[FenceLabel], 10, 64)
	if parseErr != nil || id == uuid.Nil || fenceErr != nil || fence < 1 ||
		actual.Labels[WorkloadLabel] != "sandbox" || h.Name != "dg-"+strings.ReplaceAll(id.String(), "-", "")+"-"+strconv.FormatInt(fence, 10) {
		return nil, ErrUncertain
	}
	return actual, nil
}

// Observe does not interpret API unavailability or a missing object as proof
// of termination. In particular, a force-deleted Pod may still be running.
func (c *Controller) Observe(ctx context.Context, h Handle) (*core.Pod, error) {
	return c.get(ctx, h)
}

type patchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

func guardedPatch(p *core.Pod, ops ...patchOperation) []byte {
	operations := []patchOperation{
		{Op: "test", Path: "/metadata/uid", Value: p.UID},
		{Op: "test", Path: "/metadata/resourceVersion", Value: p.ResourceVersion},
	}
	operations = append(operations, ops...)
	raw, _ := json.Marshal(operations)
	return raw
}

// Activate rechecks the full admitted object and atomically removes the
// scheduling gate, with UID and resourceVersion tests. An indeterminate
// patch result must be reconciled, never followed by a fresh execution.
func (c *Controller) Activate(ctx context.Context, h Handle, a Attempt, probe Probe) error {
	expected, err := BuildProbePod(c.policy, a, probe)
	if err != nil {
		return err
	}
	return c.activateExpected(ctx, h, expected)
}

func (c *Controller) activateExpected(ctx context.Context, h Handle, expected *core.Pod) error {
	p, err := c.get(ctx, h)
	if err != nil {
		return err
	}
	if err = ValidateAdmission(expected, p, c.runtime); err != nil {
		return fmt.Errorf("%w: %v", ErrUncertain, err)
	}
	raw := guardedPatch(p, patchOperation{Op: "test", Path: "/spec/schedulingGates/0/name", Value: ScheduleGate}, patchOperation{Op: "remove", Path: "/spec/schedulingGates/0"})
	out, err := c.pods.Patch(ctx, h.Name, types.JSONPatchType, raw, meta.PatchOptions{})
	if err != nil || out == nil || out.UID != h.UID || out.Namespace != c.policy.Namespace || len(out.Spec.SchedulingGates) != 0 {
		return fmt.Errorf("%w: scheduling activation not confirmed", ErrUncertain)
	}
	expected.Spec.SchedulingGates = nil
	if err = ValidateAdmission(expected, out, c.runtime); err != nil {
		return fmt.Errorf("%w: activated pod changed: %v", ErrUncertain, err)
	}
	return nil
}

// Cancel requests normal graceful deletion of the exact Pod UID. The finalizer
// is deliberately not removed here: the controller must observe kubelet
// termination first. A not-found response cannot be treated as cleanup proof.
func (c *Controller) Cancel(ctx context.Context, h Handle) error {
	p, err := c.get(ctx, h)
	if err != nil {
		return err
	}
	hasFinalizer := false
	for _, f := range p.Finalizers {
		if f == Finalizer {
			hasFinalizer = true
			break
		}
	}
	if !hasFinalizer {
		return ErrUncertain
	}
	if p.DeletionTimestamp != nil {
		return nil
	}
	err = c.pods.Delete(ctx, h.Name, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &h.UID}, GracePeriodSeconds: ptr(int64(10))})
	if err != nil {
		return fmt.Errorf("%w: graceful deletion not confirmed", ErrUncertain)
	}
	return nil
}

// Terminated requires the observed terminal pod phase plus terminal state of
// the only authorized container. Pending, scheduling failures, unknown node
// state and disconnected/deleted Pods are deliberately not sufficient proof.
// An operator must fence a lost node before reconciling such cases.
func Terminated(p *core.Pod) bool {
	if p == nil || (p.Status.Phase != core.PodSucceeded && p.Status.Phase != core.PodFailed) ||
		len(p.Spec.Containers) != 1 || p.Spec.Containers[0].Name != "probe" ||
		len(p.Spec.InitContainers) != 0 || len(p.Spec.EphemeralContainers) != 0 ||
		len(p.Status.ContainerStatuses) != 1 || len(p.Status.InitContainerStatuses) != 0 || len(p.Status.EphemeralContainerStatuses) != 0 {
		return false
	}
	if p.Status.Reason == "NodeLost" {
		return false
	}
	state := p.Status.ContainerStatuses[0]
	return state.Name == "probe" && state.State.Terminated != nil &&
		state.State.Running == nil && state.State.Waiting == nil &&
		state.RestartCount == 0 && state.State.Terminated.ContainerID != "" &&
		state.ContainerID == state.State.Terminated.ContainerID &&
		state.State.Terminated.Reason != "ContainerStatusUnknown" && state.State.Terminated.Reason != "Unknown" &&
		!state.State.Terminated.StartedAt.IsZero() && !state.State.Terminated.FinishedAt.IsZero() &&
		!state.State.Terminated.FinishedAt.Before(&state.State.Terminated.StartedAt)
}

// ReleaseTerminated first confirms positive termination evidence for the
// exact UID. It requests graceful deletion and removes ONLY the named
// finalizer using optimistic preconditions. Until API absence is confirmed,
// the reservation remains held by the caller. No deletion of a replacement
// object is attempted. This relies on trusted kubelet/node status; it is not
// a substitute for node fencing when kubelet status cannot be trusted.
func (c *Controller) ReleaseTerminated(ctx context.Context, h Handle) (bool, error) {
	return c.releaseTerminated(ctx, h, Terminated, nil)
}

func (c *Controller) releaseTerminated(ctx context.Context, h Handle, terminated func(*core.Pod) bool, beforeRelease func(context.Context, *core.Pod) error) (bool, error) {
	p, err := c.get(ctx, h)
	if err != nil {
		return false, err
	}
	if !terminated(p) {
		return false, ErrNotTerminated
	}
	if p.DeletionTimestamp == nil {
		if err = c.Cancel(ctx, h); err != nil {
			return false, err
		}
		p, err = c.get(ctx, h)
		if err != nil {
			return false, err
		}
		if p.DeletionTimestamp == nil || !terminated(p) {
			return false, ErrNotTerminated
		}
	}
	if beforeRelease != nil {
		if err = beforeRelease(ctx, p); err != nil {
			return false, err
		}
	}
	index := -1
	for i, v := range p.Finalizers {
		if v == Finalizer {
			index = i
			break
		}
	}
	if index < 0 {
		return false, ErrUncertain
	}
	path := fmt.Sprintf("/metadata/finalizers/%d", index)
	raw := guardedPatch(p, patchOperation{Op: "test", Path: path, Value: Finalizer}, patchOperation{Op: "remove", Path: path})
	// Once terminal evidence is observed, a NotFound here can safely mean the
	// terminated object disappeared. Any replacement must not be deleted.
	_, err = c.pods.Patch(ctx, h.Name, types.JSONPatchType, raw, meta.PatchOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return false, ErrUncertain
	}
	// Deletion can finish asynchronously after our finalizer is removed.
	// Retain the positive observation while waiting a bounded period.
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		remaining, err := c.pods.Get(wait, h.Name, meta.GetOptions{})
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		if err != nil || remaining == nil || remaining.UID != h.UID {
			return false, ErrUncertain
		}
		select {
		case <-wait.Done():
			return false, ErrUncertain
		case <-ticker.C:
		}
	}
}

// Namespace returns the configured exclusive namespace. The durable worker
// separately checks its immutable API UID before each provider operation.
func (c *Controller) Namespace() string { return c.policy.Namespace }

// PlanIdentity hashes the canonical non-secret desired Pod, cluster runtime
// class identity/scheduling, and exact gateway policy. Recovery must reproduce
// this digest before adopting a possibly-created, still-gated Pod.
func (c *Controller) PlanIdentity(a Attempt, probe Probe) (string, string, error) {
	expected, err := BuildProbePod(c.policy, a, probe)
	if err != nil {
		return "", "", err
	}
	raw, err := json.Marshal(struct {
		Pod        *core.Pod
		RuntimeUID types.UID
		Handler    string
		Scheduling *nodev1.Scheduling
		Overhead   *nodev1.Overhead
		Policy     Policy
	}{expected, c.runtime.UID, c.runtime.Handler, c.runtime.Scheduling, c.runtime.Overhead, c.policy})
	if err != nil {
		return "", "", err
	}
	digest := sha256.Sum256(raw)
	return expected.Name, hex.EncodeToString(digest[:]), nil
}

// AdoptPrepared is the recovery-only read operation. It intentionally never
// issues a create request; NotFound cannot prove that a previous create
// request did not succeed or will not still arrive.
func (c *Controller) AdoptPrepared(ctx context.Context, a Attempt, probe Probe) (Handle, error) {
	expected, err := BuildProbePod(c.policy, a, probe)
	if err != nil {
		return Handle{}, err
	}
	h := Handle{Name: expected.Name}
	p, err := c.pods.Get(ctx, h.Name, meta.GetOptions{})
	if err != nil || p == nil {
		return h, ErrUncertain
	}
	h.UID = p.UID
	if err = ValidateAdmission(expected, p, c.runtime); err != nil {
		return h, fmt.Errorf("%w: %v", ErrUncertain, err)
	}
	return h, nil
}

// Absent reports an API observation only, NOT cleanup proof. The durable
// worker may consume it only after committing exact terminal evidence and
// revalidating the namespace incarnation. A replacement UID is uncertain.
func (c *Controller) Absent(ctx context.Context, h Handle) (bool, error) {
	if h.Name == "" || h.UID == "" {
		return false, ErrUncertain
	}
	p, err := c.pods.Get(ctx, h.Name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	if err != nil || p == nil || p.Name != h.Name || p.UID != h.UID || p.Namespace != c.policy.Namespace {
		return false, ErrUncertain
	}
	return false, nil
}
