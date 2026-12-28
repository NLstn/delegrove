package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"

	core "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// The CSI external provisioner finalizer guarantees the provisioner confirms
// backend volume deletion before the PV object is removed. This is not a
// claim about physical erasure, malicious operators or a broken driver.
const workspaceProviderFinalizer = "external-provisioner.volume.kubernetes.io/finalizer"

// ReclaimProof is frozen from an exact, previously bound volume while the
// CSI deletion finalizer is present. Persist it before the first delete.
type ReclaimProof struct {
	Bound  BoundWorkspace
	Digest string
}

// ReclaimDigest binds the durable witness to the exact original plan and PV.
// Only Prepare may attest actual provider state; this helper lets the journal
// validate/reconstruct a previously recorded witness.
func ReclaimDigest(p WorkspacePlan, b BoundWorkspace) (string, error) {
	if !p.matchesBound(b) {
		return "", ErrUncertain
	}
	return workspaceHash(struct {
		Version   string
		Plan      WorkspacePlan
		Bound     BoundWorkspace
		Finalizer string
	}{"workspace-reclaim-v1", p, b, workspaceProviderFinalizer})
}
func (r ReclaimProof) Matches(p WorkspacePlan, b BoundWorkspace) bool {
	d, e := ReclaimDigest(p, b)
	return e == nil && r.Bound == b && r.Digest == d
}

// WorkspaceReclaimAPI is opt-in. The actual identity must be distinct from
// provisioning and agent identities and may mutate only the exact PVC. It
// never removes a Kubernetes PVC/PV protection or CSI provider finalizer.
type WorkspaceReclaimAPI struct {
	Reader WorkspaceAPI
	Claims interface {
		Get(context.Context, string, meta.GetOptions) (*core.PersistentVolumeClaim, error)
		Delete(context.Context, string, meta.DeleteOptions) error
		Patch(context.Context, string, types.PatchType, []byte, meta.PatchOptions, ...string) (*core.PersistentVolumeClaim, error)
	}
	Pods interface {
		List(context.Context, meta.ListOptions) (*core.PodList, error)
	}
}

// noConsumers is a fail-closed supplementary API check. The trusted journal
// must independently prove all possible writers have stopped and disappeared;
// an empty pod list alone is not proof of termination.
func (a WorkspaceReclaimAPI) noConsumers(ctx context.Context, p WorkspacePlan) error {
	if a.Pods == nil {
		return ErrUncertain
	}
	cursor := ""
	for page := 0; page < 16; page++ {
		list, e := a.Pods.List(ctx, meta.ListOptions{Limit: 500, Continue: cursor})
		if e != nil || list == nil {
			return ErrUncertain
		}
		for _, pod := range list.Items {
			if pod.Namespace != p.Namespace || pod.UID == "" {
				return ErrUncertain
			}
			for _, volume := range pod.Spec.Volumes {
				if volume.PersistentVolumeClaim != nil && volume.PersistentVolumeClaim.ClaimName == p.ClaimName() {
					return ErrUncertain
				}
			}
		}
		if list.Continue == "" {
			return nil
		}
		if list.Continue == cursor {
			return ErrUncertain
		}
		cursor = list.Continue
	}
	return ErrUncertain
}

func (a WorkspaceReclaimAPI) live(ctx context.Context, p WorkspacePlan, authorize func(context.Context) error) error {
	if a.Claims == nil || authorize == nil {
		return ErrUncertain
	}
	if e := authorize(ctx); e != nil {
		return e
	}
	if e := a.Reader.check(ctx, p); e != nil {
		return e
	}
	if e := a.noConsumers(ctx, p); e != nil {
		return e
	}
	return authorize(ctx)
}

// Prepare is read-only. The caller must pass a current-lease/guard verifier
// and persist the returned proof in the stopped-workspace journal before
// using Reconcile. Without a verified CSI finalizer we retain capacity.
func (a WorkspaceReclaimAPI) Prepare(ctx context.Context, p WorkspacePlan, b BoundWorkspace, authorize func(context.Context) error) (ReclaimProof, error) {
	if !p.matchesBound(b) {
		return ReclaimProof{}, ErrUncertain
	}
	if e := a.live(ctx, p, authorize); e != nil {
		return ReclaimProof{}, e
	}
	c, e := a.Claims.Get(ctx, b.Claim.Name, meta.GetOptions{})
	if e != nil {
		return ReclaimProof{}, ErrUncertain
	}
	v, e := a.Reader.Volumes.Get(ctx, b.PVName, meta.GetOptions{})
	if e != nil {
		return ReclaimProof{}, ErrUncertain
	}
	current, e := validateBoundWorkspace(p, b.Claim, c, v)
	if e != nil || current != b || !containsFinalizer(v.Finalizers, workspaceProviderFinalizer) {
		return ReclaimProof{}, ErrUncertain
	}
	if e = a.live(ctx, p, authorize); e != nil {
		return ReclaimProof{}, e
	}
	d, e := ReclaimDigest(p, b)
	if e != nil {
		return ReclaimProof{}, e
	}
	return ReclaimProof{b, d}, nil
}

// Recheck a still-present volume even after Kubernetes begins deleting it.
// Status/finalizers evolve, but the exact observed immutable spec and CSI
// identity must never change. ClaimRef and Delete reclaim are in the digest.
func reclaimVolume(p WorkspacePlan, b BoundWorkspace, v *core.PersistentVolume) error {
	if v == nil || v.Name != b.PVName || v.UID != b.PVUID || v.ResourceVersion == "" || len(v.OwnerReferences) != 0 ||
		v.Spec.PersistentVolumeReclaimPolicy != core.PersistentVolumeReclaimDelete ||
		v.Annotations["pv.kubernetes.io/provisioned-by"] != p.Storage.DriverName {
		return ErrUncertain
	}
	d, e := workspaceHash(v.Spec)
	if e != nil || d != b.VolumeDigest {
		return ErrUncertain
	}
	return nil
}

// Validate terminating PVC spec by normalizing only the controller-owned
// deletion timestamp/finalizers, after verifying the exact bounded list.
func reclaimClaim(p WorkspacePlan, b BoundWorkspace, c *core.PersistentVolumeClaim) (int, error) {
	if c == nil || c.UID != b.Claim.UID || c.Spec.VolumeName != b.PVName {
		return -1, ErrUncertain
	}
	index := -1
	protection := false
	for i, f := range c.Finalizers {
		switch f {
		case WorkspaceFinalizer:
			if index != -1 {
				return -1, ErrUncertain
			}
			index = i
		case "kubernetes.io/pvc-protection":
			if protection {
				return -1, ErrUncertain
			}
			protection = true
		default:
			return -1, ErrUncertain
		}
	}
	if c.DeletionTimestamp == nil && (index < 0 || !protection) {
		return -1, ErrUncertain
	}
	normalized := c.DeepCopy()
	normalized.DeletionTimestamp = nil
	normalized.Finalizers = []string{WorkspaceFinalizer, "kubernetes.io/pvc-protection"}
	actual, e := validateWorkspaceClaim(p, normalized)
	if e != nil || actual != b.Claim || c.Status.Phase != core.ClaimBound ||
		c.Status.Capacity.Storage().Cmp(p.quantity()) != 0 ||
		!apiequality.Semantic.DeepEqual(c.Status.AccessModes, []core.PersistentVolumeAccessMode{core.ReadWriteOncePod}) ||
		len(c.Status.Conditions) != 0 || len(c.Status.AllocatedResources) > 1 ||
		(len(c.Status.AllocatedResources) == 1 && c.Status.AllocatedResources.Storage().Cmp(p.quantity()) != 0) ||
		len(c.Status.AllocatedResourceStatuses) != 0 || c.Status.CurrentVolumeAttributesClassName != nil || c.Status.ModifyVolumeStatus != nil {
		return -1, ErrUncertain
	}
	return index, nil
}

// Reconcile performs at most one mutation per call and returns true only after
// independent exact PVC and PV absence, relying on the recorded external
// provisioner finalizer witness. The authorize callback MUST check the current
// advisory guard, durable reclaim intent and stopped-phase receipts on every
// call. A lost delete/patch reply simply retains capacity; recovery re-reads
// exact identities. No new resource, forced deletion or PV mutation occurs.
func (a WorkspaceReclaimAPI) Reconcile(ctx context.Context, p WorkspacePlan, proof ReclaimProof, authorize func(context.Context) error) (bool, error) {
	b := proof.Bound
	if !proof.Matches(p, b) {
		return false, ErrUncertain
	}
	if e := a.live(ctx, p, authorize); e != nil {
		return false, e
	}
	c, ce := a.Claims.Get(ctx, b.Claim.Name, meta.GetOptions{})
	if ce != nil && !apierrors.IsNotFound(ce) {
		return false, ErrUncertain
	}
	v, ve := a.Reader.Volumes.Get(ctx, b.PVName, meta.GetOptions{})
	if ve != nil && !apierrors.IsNotFound(ve) {
		return false, ErrUncertain
	}
	if ve == nil && reclaimVolume(p, b, v) != nil {
		return false, ErrUncertain
	}
	if apierrors.IsNotFound(ce) {
		if ve == nil {
			return false, nil
		}
		// Both absence reads must agree, with current namespace/pin and
		// durable authorization checked again around the observation.
		if e := a.live(ctx, p, authorize); e != nil {
			return false, e
		}
		if _, e := a.Reader.Volumes.Get(ctx, b.PVName, meta.GetOptions{}); !apierrors.IsNotFound(e) {
			return false, ErrUncertain
		}
		if _, e := a.Claims.Get(ctx, b.Claim.Name, meta.GetOptions{}); !apierrors.IsNotFound(e) {
			return false, ErrUncertain
		}
		if e := a.live(ctx, p, authorize); e != nil {
			return false, e
		}
		return true, nil
	}
	index, e := reclaimClaim(p, b, c)
	if e != nil {
		return false, e
	}
	// While our PVC finalizer is present, the provisioner must not have
	// removed its backend-deletion witness or the volume.
	if index >= 0 && (ve != nil || !containsFinalizer(v.Finalizers, workspaceProviderFinalizer)) {
		return false, ErrUncertain
	}
	if c.DeletionTimestamp == nil {
		current, e := validateBoundWorkspace(p, b.Claim, c, v)
		if e != nil || current != b {
			return false, ErrUncertain
		}
		if e = a.live(ctx, p, authorize); e != nil {
			return false, e
		}
		if e = a.recheckProvider(ctx, p, b); e != nil {
			return false, e
		}
		if e = authorize(ctx); e != nil {
			return false, e
		}
		e = a.Claims.Delete(ctx, c.Name, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &c.UID, ResourceVersion: &c.ResourceVersion}})
		if e != nil {
			return false, ErrUncertain
		}
		return false, authorize(ctx)
	}
	if index < 0 {
		return false, nil
	}
	if e = a.live(ctx, p, authorize); e != nil {
		return false, e
	}
	path := fmt.Sprintf("/metadata/finalizers/%d", index)
	ops := []patchOperation{{Op: "test", Path: "/metadata/uid", Value: string(c.UID)}, {Op: "test", Path: "/metadata/resourceVersion", Value: c.ResourceVersion}, {Op: "test", Path: path, Value: WorkspaceFinalizer}, {Op: "remove", Path: path}}
	raw, e := json.Marshal(ops)
	if e != nil {
		return false, ErrUncertain
	}
	if e = a.recheckProvider(ctx, p, b); e != nil {
		return false, e
	}
	if e = authorize(ctx); e != nil {
		return false, e
	}
	got, e := a.Claims.Patch(ctx, c.Name, types.JSONPatchType, raw, meta.PatchOptions{})
	if e != nil || got == nil || got.UID != c.UID || got.Name != c.Name || containsFinalizer(got.Finalizers, WorkspaceFinalizer) {
		return false, ErrUncertain
	}
	return false, authorize(ctx)
}

func (a WorkspaceReclaimAPI) recheckProvider(ctx context.Context, p WorkspacePlan, b BoundWorkspace) error {
	v, e := a.Reader.Volumes.Get(ctx, b.PVName, meta.GetOptions{})
	if e != nil || reclaimVolume(p, b, v) != nil || !containsFinalizer(v.Finalizers, workspaceProviderFinalizer) {
		return ErrUncertain
	}
	return nil
}
