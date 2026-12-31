package kubernetes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"k8s.io/apimachinery/pkg/types"

	core "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SecretAPI is restricted to the separate synthetic coordinator identity in
// its exclusive namespace. Workload service accounts have no API access.
type SecretAPI interface {
	Create(context.Context, *core.Secret, meta.CreateOptions) (*core.Secret, error)
	Get(context.Context, string, meta.GetOptions) (*core.Secret, error)
	Update(context.Context, *core.Secret, meta.UpdateOptions) (*core.Secret, error)
	Delete(context.Context, string, meta.DeleteOptions) error
}

// OpenCodeFixtureController intentionally cannot launch genuine user work. It
// reuses the established Pod controller's UID/RV-preconditioned operations,
// but has its own immutable fixture plan and per-attempt secret lifecycle.
type OpenCodeFixtureController struct {
	base    *Controller
	secrets SecretAPI
	policy  OpenCodeFixturePolicy
	binding string
}

func NewOpenCodeFixtureController(pods PodAPI, secrets SecretAPI, p OpenCodeFixturePolicy, rc *nodev1.RuntimeClass, namespaceUID string, ca []byte) (*OpenCodeFixtureController, error) {
	if secrets == nil {
		return nil, fmt.Errorf("fixture secrets API required")
	}
	binding, e := p.Binding(namespaceUID, ca)
	if e != nil {
		return nil, e
	}
	base, e := NewController(pods, p.Sandbox, rc)
	if e != nil {
		return nil, e
	}
	p.Sandbox = base.policy
	p.DeniedCanaries = append([]string(nil), p.DeniedCanaries...)
	return &OpenCodeFixtureController{base: base, secrets: secrets, policy: p, binding: binding}, nil
}
func (c *OpenCodeFixtureController) Binding() string { return c.binding }
func (c *OpenCodeFixtureController) PlanIdentity(a Attempt) (string, string, error) {
	pod, e := BuildOpenCodeFixturePod(c.policy, a)
	if e != nil {
		return "", "", e
	}
	raw, e := json.Marshal(struct {
		Pod        *core.Pod
		RuntimeUID types.UID
		Handler    string
		Scheduling *nodev1.Scheduling
		Overhead   *nodev1.Overhead
		Binding    string
	}{pod, c.base.runtime.UID, c.base.runtime.Handler, c.base.runtime.Scheduling, c.base.runtime.Overhead, c.binding})
	if e != nil {
		return "", "", e
	}
	sum := sha256.Sum256(raw)
	return pod.Name, hex.EncodeToString(sum[:]), nil
}
func (c *OpenCodeFixtureController) Prepare(ctx context.Context, a Attempt) (Handle, error) {
	pod, e := BuildOpenCodeFixturePod(c.policy, a)
	if e != nil {
		return Handle{}, e
	}
	if e = c.requireAbsent(ctx, pod.Name); e != nil {
		return Handle{}, e
	}
	return c.base.prepareExpected(ctx, pod)
}
func (c *OpenCodeFixtureController) requireAbsent(ctx context.Context, name string) error {
	for _, n := range []string{bridgeSecretName(name), localSecretName(name)} {
		_, e := c.secrets.Get(ctx, n, meta.GetOptions{})
		if !apierrors.IsNotFound(e) {
			return ErrUncertain
		}
	}
	return nil
}
func (c *OpenCodeFixtureController) Activate(ctx context.Context, h Handle, a Attempt) error {
	pod, e := BuildOpenCodeFixturePod(c.policy, a)
	if e != nil {
		return e
	}
	if pod.Name != h.Name {
		return ErrUncertain
	}
	if e = c.requireAbsent(ctx, h.Name); e != nil {
		return e
	}
	return c.base.activateExpected(ctx, h, pod)
}
func (c *OpenCodeFixtureController) validateActivated(ctx context.Context, h Handle, a Attempt) (*core.Pod, error) {
	expected, e := BuildOpenCodeFixturePod(c.policy, a)
	if e != nil {
		return nil, e
	}
	actual, e := c.base.get(ctx, h)
	if e != nil {
		return nil, e
	}
	if actual.DeletionTimestamp != nil || actual.Status.Phase == core.PodSucceeded || actual.Status.Phase == core.PodFailed || actual.Status.Phase == core.PodUnknown {
		return nil, ErrUncertain
	}
	expected.Spec.SchedulingGates = nil
	// Scheduler assignment and the exact profiled Calico informational
	// annotations can arrive between activation and credential rotation.
	// Use precisely the same assigned-Pod normalization as the workspace
	// controller. Unknown annotations, IP mismatch and spec/identity drift
	// still fail closed before any credential write.
	checked := actual.DeepCopy()
	if e = normalizeWorkspaceCNI(checked); e != nil {
		return nil, fmt.Errorf("%w: fixture assigned CNI metadata", ErrUncertain)
	}
	// A Pod created without annotations can return an empty map after
	// removing the exact CNI entries. Empty and absent are identical here.
	if expected.Annotations == nil && len(checked.Annotations) == 0 {
		checked.Annotations = nil
	}
	checked.Spec.NodeName = ""
	if e = ValidateAdmission(expected, checked, c.base.runtime); e != nil {
		return nil, fmt.Errorf("%w: fixture active admission: %s", ErrUncertain, e.Error())
	}
	return actual, nil
}
func (c *OpenCodeFixtureController) Observe(ctx context.Context, h Handle) (*core.Pod, error) {
	return c.base.Observe(ctx, h)
}
func (c *OpenCodeFixtureController) Cancel(ctx context.Context, h Handle) error {
	return c.base.Cancel(ctx, h)
}
func (c *OpenCodeFixtureController) ReleaseTerminated(ctx context.Context, h Handle) (bool, error) {
	return c.base.releaseTerminated(ctx, h, OpenCodeFixtureTerminated, c.cleanupCredentials)
}
