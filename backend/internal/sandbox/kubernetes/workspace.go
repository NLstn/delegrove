package kubernetes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	core "k8s.io/api/core/v1"
	storage "k8s.io/api/storage/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/resource"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	WorkspaceFinalizer = "delegrove.io/workspace-release-observed"
	WorkspaceLabel     = "delegrove.io/workspace"
	workspaceVolume    = "execution-workspace"
	workspaceMount     = "/workspace"
)

var ErrWorkspacePending = errors.New("workspace volume not yet bound")

// WorkspaceStorage is an operator-reviewed pin of a CSI StorageClass and
// CSIDriver incarnation and configuration. It is not a storage security
// attestation: the operator must separately verify encryption, capacity,
// RWOP enforcement, isolation, deletion and topology in its actual driver.
// It must not be constructed from a user's session or prompt.
type WorkspaceStorage struct {
	ClassName    string
	ClassUID     types.UID
	ClassDigest  string
	DriverName   string
	DriverUID    types.UID
	DriverDigest string
	Filesystem   string
	MaxMiB       int64
}

func workspaceHash(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", ErrUncertain
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
func exactSHA256(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func (s WorkspaceStorage) valid() bool {
	return len(validation.IsDNS1123Subdomain(s.ClassName)) == 0 &&
		len(validation.IsDNS1123Subdomain(s.DriverName)) == 0 &&
		s.ClassUID != "" && s.DriverUID != "" &&
		exactSHA256(s.ClassDigest) && exactSHA256(s.DriverDigest) &&
		(s.Filesystem == "ext4" || s.Filesystem == "xfs") &&
		s.MaxMiB >= 1 && s.MaxMiB <= 262144
}

// InspectWorkspaceStorage produces a candidate configuration for operator
// review. It rejects deferred binding: this initial primitive must attest
// the bound PV before any source or agent Pod can be scheduled. A dedicated
// Immediate class limited to the approved pool topology is required.
// Do not use this function to silently trust changed infrastructure.
func InspectWorkspaceStorage(sc *storage.StorageClass, driver *storage.CSIDriver, filesystem string, maximumMiB int64) (WorkspaceStorage, error) {
	var out WorkspaceStorage
	if sc == nil || driver == nil || sc.DeletionTimestamp != nil || driver.DeletionTimestamp != nil ||
		sc.UID == "" || driver.UID == "" || sc.Provisioner != driver.Name ||
		len(driver.Spec.TokenRequests) != 0 || (driver.Spec.RequiresRepublish != nil && *driver.Spec.RequiresRepublish) ||
		sc.ReclaimPolicy == nil || *sc.ReclaimPolicy != core.PersistentVolumeReclaimDelete ||
		sc.VolumeBindingMode == nil || *sc.VolumeBindingMode != storage.VolumeBindingImmediate ||
		(sc.AllowVolumeExpansion != nil && *sc.AllowVolumeExpansion) ||
		len(sc.MountOptions) != 0 || sc.Parameters["csi.storage.k8s.io/fstype"] != filesystem {
		return out, ErrUncertain
	}
	// The driver may offer other modes for other workloads; persistent
	// lifecycle support must be explicit in the API-observed driver object.
	persistent := false
	for _, mode := range driver.Spec.VolumeLifecycleModes {
		if mode == storage.VolumeLifecyclePersistent {
			persistent = true
		}
	}
	if !persistent {
		return out, ErrUncertain
	}
	cd, err := workspaceHash(struct {
		Provisioner  string
		Parameters   map[string]string
		Reclaim      *core.PersistentVolumeReclaimPolicy
		Binding      *storage.VolumeBindingMode
		Expand       *bool
		MountOptions []string
		Topologies   []core.TopologySelectorTerm
	}{sc.Provisioner, sc.Parameters, sc.ReclaimPolicy, sc.VolumeBindingMode, sc.AllowVolumeExpansion, sc.MountOptions, sc.AllowedTopologies})
	if err != nil {
		return out, err
	}
	dd, err := workspaceHash(driver.Spec)
	if err != nil {
		return out, err
	}
	out = WorkspaceStorage{ClassName: sc.Name, ClassUID: sc.UID, ClassDigest: cd, DriverName: driver.Name, DriverUID: driver.UID, DriverDigest: dd, Filesystem: filesystem, MaxMiB: maximumMiB}
	if !out.valid() {
		return WorkspaceStorage{}, ErrUncertain
	}
	return out, nil
}

// WorkspacePlan is frozen by a trusted coordinator before the first create
// intent. One deterministic claim name per execution prevents provisioning a
// second volume on lease takeover. The original launch fence is retained
// throughout staging, execution, collection and cleanup, not replaced with
// a later holder's fence. Callers must also reserve its storage quota.
type WorkspacePlan struct {
	Namespace    string
	NamespaceUID types.UID
	ExecutionID  uuid.UUID
	LaunchFence  int64
	SizeMiB      int64
	Storage      WorkspaceStorage
}

func (p WorkspacePlan) valid() bool {
	return nameOK(p.Namespace) && strings.HasPrefix(p.Namespace, "delegrove-sandbox-") && p.NamespaceUID != "" &&
		p.ExecutionID != uuid.Nil && p.LaunchFence > 0 && p.Storage.valid() && p.SizeMiB > 0 && p.SizeMiB <= p.Storage.MaxMiB
}
func (p WorkspacePlan) ClaimName() string {
	return "dg-workspace-" + strings.ReplaceAll(p.ExecutionID.String(), "-", "")
}
func (p WorkspacePlan) digest() (string, error) {
	if !p.valid() {
		return "", ErrUncertain
	}
	return workspaceHash(p)
}
func (p WorkspacePlan) quantity() resource.Quantity {
	return *resource.NewQuantity(p.SizeMiB*1024*1024, resource.BinarySI)
}
func (p WorkspacePlan) BuildClaim() (*core.PersistentVolumeClaim, error) {
	d, err := p.digest()
	if err != nil {
		return nil, err
	}
	return &core.PersistentVolumeClaim{
		TypeMeta: meta.TypeMeta{APIVersion: "v1", Kind: "PersistentVolumeClaim"},
		ObjectMeta: meta.ObjectMeta{
			Name: p.ClaimName(), Namespace: p.Namespace,
			Labels:      map[string]string{WorkspaceLabel: "isolated", ExecutionLabel: p.ExecutionID.String(), FenceLabel: fmt.Sprint(p.LaunchFence)},
			Annotations: map[string]string{"delegrove.io/workspace-plan": d},
			Finalizers:  []string{WorkspaceFinalizer},
		},
		Spec: core.PersistentVolumeClaimSpec{
			AccessModes:      []core.PersistentVolumeAccessMode{core.ReadWriteOncePod},
			StorageClassName: ptr(p.Storage.ClassName), VolumeMode: ptr(core.PersistentVolumeFilesystem),
			Resources: core.VolumeResourceRequirements{Requests: core.ResourceList{core.ResourceStorage: p.quantity()}},
		},
	}, nil
}

// ClaimReceipt identifies the exact admitted claim, not merely its name.
// BoundWorkspace identifies the exact provisioned volume without retaining
// the raw CSI volume handle or any storage provider credentials.
type ClaimReceipt struct {
	Name       string
	UID        types.UID
	PlanDigest string
}
type BoundWorkspace struct {
	Claim        ClaimReceipt
	PVName       string
	PVUID        types.UID
	VolumeDigest string
}

func (p WorkspacePlan) matchesClaim(r ClaimReceipt) bool {
	d, e := p.digest()
	return e == nil && r.Name == p.ClaimName() && r.UID != "" && r.PlanDigest == d
}
func (p WorkspacePlan) matchesBound(r BoundWorkspace) bool {
	return p.matchesClaim(r.Claim) && len(validation.IsDNS1123Subdomain(r.PVName)) == 0 && r.PVUID != "" && exactSHA256(r.VolumeDigest)
}

func finalizersMatch(got []string, required string, optional string) bool {
	seen := map[string]bool{}
	for _, x := range got {
		if seen[x] || (x != required && x != optional) {
			return false
		}
		seen[x] = true
	}
	return seen[required] && seen[optional]
}
func validateWorkspaceClaim(p WorkspacePlan, claim *core.PersistentVolumeClaim) (ClaimReceipt, error) {
	var zero ClaimReceipt
	want, e := p.BuildClaim()
	if e != nil {
		return zero, e
	}
	if claim == nil || claim.Name != want.Name || claim.Namespace != want.Namespace ||
		claim.UID == "" || claim.ResourceVersion == "" || claim.DeletionTimestamp != nil ||
		len(claim.OwnerReferences) != 0 || !apiequality.Semantic.DeepEqual(claim.Labels, want.Labels) ||
		!finalizersMatch(claim.Finalizers, WorkspaceFinalizer, "kubernetes.io/pvc-protection") {
		return zero, ErrUncertain
	}
	// Only the vetted provisioning annotations may appear after admission.
	// Unknown annotations could alter storage controller behavior.
	if claim.Annotations["delegrove.io/workspace-plan"] != want.Annotations["delegrove.io/workspace-plan"] {
		return zero, ErrUncertain
	}
	for k, v := range claim.Annotations {
		switch k {
		case "delegrove.io/workspace-plan":
		case "pv.kubernetes.io/bind-completed", "pv.kubernetes.io/bound-by-controller":
			if v != "yes" {
				return zero, ErrUncertain
			}
		case "volume.kubernetes.io/storage-provisioner", "volume.beta.kubernetes.io/storage-provisioner":
			if v != p.Storage.DriverName {
				return zero, ErrUncertain
			}
		default:
			return zero, ErrUncertain
		}
	}
	got := claim.DeepCopy().Spec
	// Binding is allowed to fill volumeName; its exact UID and source are
	// checked independently below before a Pod can use the claim.
	got.VolumeName = ""
	if !apiequality.Semantic.DeepEqual(got, want.Spec) {
		return zero, ErrUncertain
	}
	return ClaimReceipt{want.Name, claim.UID, want.Annotations["delegrove.io/workspace-plan"]}, nil
}

func containsFinalizer(values []string, name string) bool {
	for _, v := range values {
		if v == name {
			return true
		}
	}
	return false
}

func validateBoundWorkspace(p WorkspacePlan, r ClaimReceipt, claim *core.PersistentVolumeClaim, pv *core.PersistentVolume) (BoundWorkspace, error) {
	var zero BoundWorkspace
	actual, e := validateWorkspaceClaim(p, claim)
	if e != nil || actual != r || !p.matchesClaim(r) {
		return zero, ErrUncertain
	}
	if claim.Status.Phase == core.ClaimPending {
		return zero, ErrWorkspacePending
	}
	q := p.quantity()
	if claim.Status.Phase != core.ClaimBound || claim.Spec.VolumeName == "" ||
		!apiequality.Semantic.DeepEqual(claim.Status.AccessModes, []core.PersistentVolumeAccessMode{core.ReadWriteOncePod}) ||
		claim.Status.Capacity.Storage().Cmp(q) != 0 || len(claim.Status.Conditions) != 0 ||
		len(claim.Status.AllocatedResources) > 1 || (len(claim.Status.AllocatedResources) == 1 && claim.Status.AllocatedResources.Storage().Cmp(q) != 0) || len(claim.Status.AllocatedResourceStatuses) != 0 ||
		claim.Status.CurrentVolumeAttributesClassName != nil || claim.Status.ModifyVolumeStatus != nil {
		return zero, ErrUncertain
	}
	if pv == nil || pv.Name != claim.Spec.VolumeName || pv.UID == "" || pv.ResourceVersion == "" || pv.DeletionTimestamp != nil ||
		len(pv.OwnerReferences) != 0 || pv.Status.Phase != core.VolumeBound ||
		pv.Annotations["pv.kubernetes.io/provisioned-by"] != p.Storage.DriverName ||
		pv.Spec.StorageClassName != p.Storage.ClassName ||
		pv.Spec.PersistentVolumeReclaimPolicy != core.PersistentVolumeReclaimDelete ||
		!apiequality.Semantic.DeepEqual(pv.Spec.AccessModes, []core.PersistentVolumeAccessMode{core.ReadWriteOncePod}) ||
		pv.Spec.VolumeMode == nil || *pv.Spec.VolumeMode != core.PersistentVolumeFilesystem ||
		len(pv.Spec.MountOptions) != 0 || pv.Spec.VolumeAttributesClassName != nil ||
		pv.Spec.Capacity.Storage().Cmp(q) != 0 || !containsFinalizer(pv.Finalizers, "kubernetes.io/pv-protection") {
		return zero, ErrUncertain
	}
	ref := pv.Spec.ClaimRef
	if ref == nil || ref.Name != r.Name || ref.Namespace != p.Namespace || ref.UID != r.UID ||
		(ref.Kind != "" && ref.Kind != "PersistentVolumeClaim") || (ref.APIVersion != "" && ref.APIVersion != "v1") {
		return zero, ErrUncertain
	}
	csi := pv.Spec.CSI
	if csi == nil || csi.Driver != p.Storage.DriverName || csi.VolumeHandle == "" ||
		len(csi.VolumeHandle) > 4096 || csi.ReadOnly || csi.FSType != p.Storage.Filesystem ||
		!apiequality.Semantic.DeepEqual(pv.Spec.PersistentVolumeSource, core.PersistentVolumeSource{CSI: csi}) {
		return zero, ErrUncertain
	}
	// Bind the entire observed PV spec, including node affinity and raw CSI
	// handle, into a one-way digest. Never return the raw provider identity.
	d, e := workspaceHash(pv.Spec)
	if e != nil {
		return zero, e
	}
	return BoundWorkspace{r, pv.Name, pv.UID, d}, nil
}

// WorkspaceAPI is intentionally narrower than a Kubernetes clientset.
// This provisioning/attestation primitive cannot create Pods, exec, read
// secrets, delete storage or mutate cluster resources. Lifecycle deletion
// requires a separate durable coordinator observing no remaining writers.
type WorkspaceAPI struct {
	Namespaces interface {
		Get(context.Context, string, meta.GetOptions) (*core.Namespace, error)
	}
	Claims interface {
		Create(context.Context, *core.PersistentVolumeClaim, meta.CreateOptions) (*core.PersistentVolumeClaim, error)
		Get(context.Context, string, meta.GetOptions) (*core.PersistentVolumeClaim, error)
	}
	Volumes interface {
		Get(context.Context, string, meta.GetOptions) (*core.PersistentVolume, error)
	}
	Classes interface {
		Get(context.Context, string, meta.GetOptions) (*storage.StorageClass, error)
	}
	Drivers interface {
		Get(context.Context, string, meta.GetOptions) (*storage.CSIDriver, error)
	}
}

// CheckWorkspaceInstallation attests only the configured allocation
// template's namespace, storage class and driver; it never creates or
// adopts a PVC. Startup still requires the separate live sandbox
// verification and each allocation independently rechecks its exact pin.
func (a WorkspaceAPI) CheckWorkspaceInstallation(ctx context.Context, template WorkspacePlan) error {
	if template.ExecutionID != uuid.Nil || template.LaunchFence != 0 || template.SizeMiB != 0 {
		return ErrUncertain
	}
	p := template
	p.ExecutionID, p.LaunchFence, p.SizeMiB = uuid.New(), 1, 1
	return a.check(ctx, p)
}

func (a WorkspaceAPI) check(ctx context.Context, p WorkspacePlan) error {
	if !p.valid() || a.Namespaces == nil || a.Claims == nil || a.Volumes == nil || a.Classes == nil || a.Drivers == nil {
		return ErrUncertain
	}
	ns, e := a.Namespaces.Get(ctx, p.Namespace, meta.GetOptions{})
	if e != nil || ns == nil || ns.Name != p.Namespace || ns.UID != p.NamespaceUID || ns.DeletionTimestamp != nil || ns.Status.Phase != core.NamespaceActive {
		return ErrUncertain
	}
	for k, v := range (Policy{Namespace: p.Namespace}).NamespaceObject().Labels {
		if ns.Labels[k] != v {
			return ErrUncertain
		}
	}
	sc, e := a.Classes.Get(ctx, p.Storage.ClassName, meta.GetOptions{})
	if e != nil {
		return ErrUncertain
	}
	driver, e := a.Drivers.Get(ctx, p.Storage.DriverName, meta.GetOptions{})
	if e != nil {
		return ErrUncertain
	}
	pin, e := InspectWorkspaceStorage(sc, driver, p.Storage.Filesystem, p.Storage.MaxMiB)
	if e != nil || pin != p.Storage {
		return ErrUncertain
	}
	return nil
}

// CreateClaim requires an already-durable creation intent and valid quota.
// It does not retry or adopt AlreadyExists: an indeterminate call is held
// for durable recovery. Never retry by changing the deterministic name.
func (a WorkspaceAPI) CreateClaim(ctx context.Context, p WorkspacePlan) (ClaimReceipt, error) {
	return a.createClaim(ctx, p, func(context.Context) error { return nil })
}

// CreateClaimGuarded is used by the durable coordinator. Check current
// fenced authority immediately before the actual Kubernetes create.
func (a WorkspaceAPI) CreateClaimGuarded(ctx context.Context, p WorkspacePlan, g PhaseGuard) (ClaimReceipt, error) {
	if g == nil {
		return ClaimReceipt{}, ErrUncertain
	}
	return a.createClaim(ctx, p, g)
}
func (a WorkspaceAPI) createClaim(ctx context.Context, p WorkspacePlan, g PhaseGuard) (ClaimReceipt, error) {
	if e := g(ctx); e != nil {
		return ClaimReceipt{}, e
	}
	if e := a.check(ctx, p); e != nil {
		return ClaimReceipt{}, e
	}
	want, e := p.BuildClaim()
	if e != nil {
		return ClaimReceipt{}, e
	}
	if e = g(ctx); e != nil {
		return ClaimReceipt{}, e
	}
	got, e := a.Claims.Create(ctx, want, meta.CreateOptions{})
	if e != nil {
		return ClaimReceipt{}, ErrUncertain
	}
	r, e := validateWorkspaceClaim(p, got)
	if e != nil {
		return ClaimReceipt{}, e
	}
	if e = a.check(ctx, p); e != nil {
		return ClaimReceipt{}, e
	}
	if e = g(ctx); e != nil {
		return ClaimReceipt{}, e
	}
	return r, nil
}

// RecoverClaim is read-only and requires the original durable intent; a
// missing claim is not proof that the create request did not succeed.
func (a WorkspaceAPI) RecoverClaim(ctx context.Context, p WorkspacePlan) (ClaimReceipt, error) {
	if e := a.check(ctx, p); e != nil {
		return ClaimReceipt{}, e
	}
	got, e := a.Claims.Get(ctx, p.ClaimName(), meta.GetOptions{})
	if e != nil {
		return ClaimReceipt{}, ErrUncertain
	}
	r, e := validateWorkspaceClaim(p, got)
	if e != nil {
		return ClaimReceipt{}, e
	}
	if e = a.check(ctx, p); e != nil {
		return ClaimReceipt{}, e
	}
	return r, nil
}

// ObserveBound verifies current claim/PV/installation identity. Record the
// returned receipt durably before any mount; recheck it immediately before
// scheduling. API state is not evidence that CSI physically enforces RWOP.
func (a WorkspaceAPI) ObserveBound(ctx context.Context, p WorkspacePlan, r ClaimReceipt) (BoundWorkspace, error) {
	if !p.matchesClaim(r) {
		return BoundWorkspace{}, ErrUncertain
	}
	if e := a.check(ctx, p); e != nil {
		return BoundWorkspace{}, e
	}
	claim, e := a.Claims.Get(ctx, r.Name, meta.GetOptions{})
	if e != nil {
		return BoundWorkspace{}, ErrUncertain
	}
	current, e := validateWorkspaceClaim(p, claim)
	if e != nil || current != r {
		return BoundWorkspace{}, ErrUncertain
	}
	if claim.Status.Phase == core.ClaimPending {
		return BoundWorkspace{}, ErrWorkspacePending
	}
	if claim.Spec.VolumeName == "" {
		return BoundWorkspace{}, ErrUncertain
	}
	pv, e := a.Volumes.Get(ctx, claim.Spec.VolumeName, meta.GetOptions{})
	if e != nil {
		return BoundWorkspace{}, ErrUncertain
	}
	proof, e := validateBoundWorkspace(p, r, claim, pv)
	if e != nil {
		return BoundWorkspace{}, e
	}
	// Reject a different claim incarnation or spec change during observation.
	after, e := a.Claims.Get(ctx, r.Name, meta.GetOptions{})
	if e != nil {
		return BoundWorkspace{}, ErrUncertain
	}
	again, e := validateBoundWorkspace(p, r, after, pv)
	if e != nil || again != proof || claim.ResourceVersion != after.ResourceVersion {
		return BoundWorkspace{}, ErrUncertain
	}
	if e = a.check(ctx, p); e != nil {
		return BoundWorkspace{}, e
	}
	return proof, nil
}
func (a WorkspaceAPI) RecheckBound(ctx context.Context, p WorkspacePlan, proof BoundWorkspace) error {
	if !p.matchesBound(proof) {
		return ErrUncertain
	}
	got, e := a.ObserveBound(ctx, p, proof.Claim)
	if e != nil || got != proof {
		return ErrUncertain
	}
	return nil
}

// WorkspaceMount returns one exact PVC and full-root mount for a separately
// verified Pod. The caller must enforce positive terminal/absence evidence
// for every earlier writer, serialize lease-fenced transitions, and validate
// the complete admitted Pod before activation. A mount by name alone does
// not establish the recorded claim UID. Collector is read-only at BOTH
// layers; the stage and agent can write. No generic ephemeral volume, host
// path, data source, subpath or writable collector is supported.
func WorkspaceMount(p WorkspacePlan, proof BoundWorkspace, phase string) (core.Volume, core.VolumeMount, error) {
	if !p.matchesBound(proof) {
		return core.Volume{}, core.VolumeMount{}, ErrUncertain
	}
	var readOnly bool
	switch phase {
	case "stage", "agent":
	case "collector":
		readOnly = true
	default:
		return core.Volume{}, core.VolumeMount{}, ErrUncertain
	}
	return core.Volume{Name: workspaceVolume, VolumeSource: core.VolumeSource{PersistentVolumeClaim: &core.PersistentVolumeClaimVolumeSource{ClaimName: proof.Claim.Name, ReadOnly: readOnly}}},
		core.VolumeMount{Name: workspaceVolume, MountPath: workspaceMount, ReadOnly: readOnly}, nil
}

// Digest verifies and hashes the frozen operator-approved allocation plan.
func (p WorkspacePlan) Digest() (string, error) { return p.digest() }

// MatchesClaim and MatchesBound verify receipt structure against the plan.
// They do not replace the live API recheck or trusted coordinator authority.
func (p WorkspacePlan) MatchesClaim(r ClaimReceipt) bool   { return p.matchesClaim(r) }
func (p WorkspacePlan) MatchesBound(r BoundWorkspace) bool { return p.matchesBound(r) }
