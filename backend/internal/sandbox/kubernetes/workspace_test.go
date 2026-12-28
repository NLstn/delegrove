package kubernetes

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	core "k8s.io/api/core/v1"
	storage "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func workspaceFixture(t *testing.T) (WorkspacePlan, *core.Namespace, *storage.StorageClass, *storage.CSIDriver, *core.PersistentVolumeClaim, *core.PersistentVolume) {
	t.Helper()
	ns := &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: "delegrove-sandbox-storage", UID: "namespace-fixture", Labels: (Policy{Namespace: "delegrove-sandbox-storage"}).NamespaceObject().Labels}, Status: core.NamespaceStatus{Phase: core.NamespaceActive}}
	sc := &storage.StorageClass{ObjectMeta: meta.ObjectMeta{Name: "workspace-csi", UID: "class-fixture"}, Provisioner: "test.csi.example",
		ReclaimPolicy: ptr(core.PersistentVolumeReclaimDelete), VolumeBindingMode: ptr(storage.VolumeBindingImmediate),
		Parameters: map[string]string{"csi.storage.k8s.io/fstype": "ext4", "encrypted": "true"}, AllowVolumeExpansion: ptr(false)}
	driver := &storage.CSIDriver{ObjectMeta: meta.ObjectMeta{Name: sc.Provisioner, UID: "driver-fixture"}, Spec: storage.CSIDriverSpec{VolumeLifecycleModes: []storage.VolumeLifecycleMode{storage.VolumeLifecyclePersistent}, AttachRequired: ptr(true)}}
	pin, e := InspectWorkspaceStorage(sc, driver, "ext4", 4096)
	if e != nil {
		t.Fatal(e)
	}
	p := WorkspacePlan{Namespace: ns.Name, NamespaceUID: ns.UID, ExecutionID: uuid.New(), LaunchFence: 7, SizeMiB: 1024, Storage: pin}
	claim, e := p.BuildClaim()
	if e != nil {
		t.Fatal(e)
	}
	claim.UID = "claim-fixture"
	claim.ResourceVersion = "1"
	claim.Finalizers = append(claim.Finalizers, "kubernetes.io/pvc-protection")
	claim.Annotations["pv.kubernetes.io/bind-completed"] = "yes"
	claim.Annotations["pv.kubernetes.io/bound-by-controller"] = "yes"
	claim.Annotations["volume.kubernetes.io/storage-provisioner"] = sc.Provisioner
	claim.Spec.VolumeName = "pvc-fixture"
	claim.Status = core.PersistentVolumeClaimStatus{Phase: core.ClaimBound, AccessModes: []core.PersistentVolumeAccessMode{core.ReadWriteOncePod}, Capacity: core.ResourceList{core.ResourceStorage: p.quantity()}}
	pv := &core.PersistentVolume{ObjectMeta: meta.ObjectMeta{Name: claim.Spec.VolumeName, UID: "pv-fixture", ResourceVersion: "2", Finalizers: []string{"kubernetes.io/pv-protection"}, Annotations: map[string]string{"pv.kubernetes.io/provisioned-by": sc.Provisioner}},
		Spec: core.PersistentVolumeSpec{Capacity: core.ResourceList{core.ResourceStorage: p.quantity()}, AccessModes: []core.PersistentVolumeAccessMode{core.ReadWriteOncePod}, VolumeMode: ptr(core.PersistentVolumeFilesystem),
			PersistentVolumeReclaimPolicy: core.PersistentVolumeReclaimDelete, StorageClassName: sc.Name, ClaimRef: &core.ObjectReference{Name: claim.Name, Namespace: claim.Namespace, UID: claim.UID, Kind: "PersistentVolumeClaim", APIVersion: "v1"},
			PersistentVolumeSource: core.PersistentVolumeSource{CSI: &core.CSIPersistentVolumeSource{Driver: sc.Provisioner, VolumeHandle: "private-provider-volume-123", FSType: "ext4"}}},
		Status: core.PersistentVolumeStatus{Phase: core.VolumeBound}}
	return p, ns, sc, driver, claim, pv
}

func TestWorkspaceStoragePin(t *testing.T) {
	p, _, sc, driver, _, _ := workspaceFixture(t)
	for _, mutate := range []func(*storage.StorageClass, *storage.CSIDriver){
		func(s *storage.StorageClass, _ *storage.CSIDriver) {
			s.ReclaimPolicy = ptr(core.PersistentVolumeReclaimRetain)
		},
		func(s *storage.StorageClass, _ *storage.CSIDriver) {
			s.VolumeBindingMode = ptr(storage.VolumeBindingWaitForFirstConsumer)
		},
		func(s *storage.StorageClass, _ *storage.CSIDriver) { s.AllowVolumeExpansion = ptr(true) },
		func(s *storage.StorageClass, _ *storage.CSIDriver) { s.MountOptions = []string{"suid"} },
		func(s *storage.StorageClass, _ *storage.CSIDriver) {
			s.Parameters["csi.storage.k8s.io/fstype"] = "btrfs"
		},
		func(s *storage.StorageClass, _ *storage.CSIDriver) { s.Provisioner = "someone.else" },
		func(_ *storage.StorageClass, d *storage.CSIDriver) {
			d.Spec.VolumeLifecycleModes = []storage.VolumeLifecycleMode{storage.VolumeLifecycleEphemeral}
		},
		func(_ *storage.StorageClass, d *storage.CSIDriver) {
			d.Spec.TokenRequests = []storage.TokenRequest{{Audience: "external"}}
		},
		func(_ *storage.StorageClass, d *storage.CSIDriver) { d.Spec.RequiresRepublish = ptr(true) },
	} {
		a, b := sc.DeepCopy(), driver.DeepCopy()
		mutate(a, b)
		if _, e := InspectWorkspaceStorage(a, b, "ext4", 4096); e == nil {
			t.Fatal("unsafe storage config accepted")
		}
	}
	newClass := sc.DeepCopy()
	newClass.Parameters["encrypted"] = "false"
	changed, e := InspectWorkspaceStorage(newClass, driver, "ext4", 4096)
	if e != nil || changed == p.Storage {
		t.Fatal("configuration change not pinned", e)
	}
	// Storage settings don't establish cryptographic encryption: an
	// independently reviewed class pin and provider checks are still needed.
	newDriver := driver.DeepCopy()
	newDriver.Spec.AttachRequired = ptr(false)
	changed, e = InspectWorkspaceStorage(sc, newDriver, "ext4", 4096)
	if e != nil || changed == p.Storage {
		t.Fatal("driver change not pinned", e)
	}
}

func TestWorkspaceExactBoundVolume(t *testing.T) {
	p, _, _, _, claim, pv := workspaceFixture(t)
	r, e := validateWorkspaceClaim(p, claim)
	if e != nil {
		t.Fatal(e)
	}
	b, e := validateBoundWorkspace(p, r, claim, pv)
	if e != nil || !p.matchesBound(b) {
		t.Fatal(e)
	}
	for _, phase := range []string{"stage", "agent", "collector"} {
		v, m, e := WorkspaceMount(p, b, phase)
		ro := phase == "collector"
		if e != nil || v.PersistentVolumeClaim == nil || v.PersistentVolumeClaim.ClaimName != r.Name ||
			v.PersistentVolumeClaim.ReadOnly != ro || m.ReadOnly != ro || m.MountPath != "/workspace" ||
			m.SubPath != "" || m.SubPathExpr != "" || m.MountPropagation != nil {
			t.Fatal("incorrect phase mount", phase, e)
		}
	}
	if _, _, e = WorkspaceMount(p, b, "unknown"); e == nil {
		t.Fatal("unknown phase")
	}
	other := p
	other.LaunchFence++
	if other.ClaimName() != p.ClaimName() {
		t.Fatal("takeover allocated second name")
	}
	if _, _, e = WorkspaceMount(other, b, "stage"); e == nil {
		t.Fatal("stale lease plan")
	}
	other = p
	other.NamespaceUID = "new-namespace"
	if _, _, e = WorkspaceMount(other, b, "agent"); e == nil {
		t.Fatal("cross installation mount")
	}
	other = p
	other.SizeMiB = p.Storage.MaxMiB + 1
	if _, e = other.BuildClaim(); e == nil {
		t.Fatal("quota exceeded")
	}
	for _, mutate := range []func(*core.PersistentVolumeClaim, *core.PersistentVolume){
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) {
			c.Spec.AccessModes = []core.PersistentVolumeAccessMode{core.ReadWriteOnce}
		},
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) {
			c.Spec.AccessModes = append(c.Spec.AccessModes, core.ReadWriteMany)
		},
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) {
			c.Spec.DataSource = &core.TypedLocalObjectReference{Kind: "PersistentVolumeClaim", Name: "foreign"}
		},
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) {
			c.Spec.Selector = &meta.LabelSelector{MatchLabels: map[string]string{"other": "volume"}}
		},
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) {
			c.Spec.Resources.Requests[core.ResourceStorage] = resource.MustParse("2Gi")
		},
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) {
			c.Spec.VolumeMode = ptr(core.PersistentVolumeBlock)
		},
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) {
			c.Spec.StorageClassName = ptr("default")
		},
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) {
			c.Annotations["volume.kubernetes.io/selected-node"] = "wrong-node"
		},
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) { c.Labels["other"] = "unexpected" },
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) { c.Finalizers = nil },
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) {
			c.OwnerReferences = []meta.OwnerReference{{Name: "disposable-pod", Kind: "Pod"}}
		},
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) { c.UID = "replaced" },
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) {
			c.Status.AccessModes = []core.PersistentVolumeAccessMode{core.ReadWriteOnce}
		},
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) {
			c.Status.Capacity[core.ResourceStorage] = resource.MustParse("2Gi")
		},
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) {
			c.Status.Conditions = []core.PersistentVolumeClaimCondition{{Type: core.PersistentVolumeClaimResizing}}
		},
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) {
			c.Status.CurrentVolumeAttributesClassName = ptr("foreign")
		},
		func(c *core.PersistentVolumeClaim, _ *core.PersistentVolume) {
			c.Status.ModifyVolumeStatus = &core.ModifyVolumeStatus{TargetVolumeAttributesClassName: "foreign"}
		},
		func(_ *core.PersistentVolumeClaim, v *core.PersistentVolume) { v.Spec.ClaimRef.UID = "foreign" },
		func(_ *core.PersistentVolumeClaim, v *core.PersistentVolume) {
			v.Spec.PersistentVolumeReclaimPolicy = core.PersistentVolumeReclaimRetain
		},
		func(_ *core.PersistentVolumeClaim, v *core.PersistentVolume) { v.Spec.CSI.Driver = "foreign" },
		func(_ *core.PersistentVolumeClaim, v *core.PersistentVolume) { v.Spec.CSI.ReadOnly = true },
		func(_ *core.PersistentVolumeClaim, v *core.PersistentVolume) { v.Spec.CSI.FSType = "btrfs" },
		func(_ *core.PersistentVolumeClaim, v *core.PersistentVolume) { v.Spec.CSI.VolumeHandle = "" },
		func(_ *core.PersistentVolumeClaim, v *core.PersistentVolume) {
			v.Spec.HostPath = &core.HostPathVolumeSource{Path: "/unsafe"}
		},
		func(_ *core.PersistentVolumeClaim, v *core.PersistentVolume) {
			v.Spec.CSI = nil
			v.Spec.HostPath = &core.HostPathVolumeSource{Path: "/unsafe"}
		},
		func(_ *core.PersistentVolumeClaim, v *core.PersistentVolume) {
			v.Annotations["pv.kubernetes.io/provisioned-by"] = "foreign"
		},
		func(_ *core.PersistentVolumeClaim, v *core.PersistentVolume) {
			v.Spec.Capacity[core.ResourceStorage] = resource.MustParse("2Gi")
		},
		func(_ *core.PersistentVolumeClaim, v *core.PersistentVolume) {
			v.Spec.VolumeAttributesClassName = ptr("foreign")
		},
	} {
		a, v := claim.DeepCopy(), pv.DeepCopy()
		mutate(a, v)
		if _, e = validateBoundWorkspace(p, r, a, v); e == nil {
			t.Fatal("invalid volume admitted")
		}
	}
	// The receipt includes a one-way digest; distinct provider volumes
	// under the same API object name cannot satisfy a previously frozen proof.
	v := pv.DeepCopy()
	v.Spec.CSI.VolumeHandle += "changed"
	got, e := validateBoundWorkspace(p, r, claim, v)
	if e != nil || got == b || strings.Contains(got.VolumeDigest, v.Spec.CSI.VolumeHandle) {
		t.Fatal("provider volume identity not pinned", e)
	}
}

type workspaceGetter[T any] func(context.Context, string, meta.GetOptions) (*T, error)

func (f workspaceGetter[T]) Get(ctx context.Context, n string, o meta.GetOptions) (*T, error) {
	return f(ctx, n, o)
}

type workspaceClaims struct {
	get    func() (*core.PersistentVolumeClaim, error)
	create func(*core.PersistentVolumeClaim) (*core.PersistentVolumeClaim, error)
}

func (c workspaceClaims) Get(context.Context, string, meta.GetOptions) (*core.PersistentVolumeClaim, error) {
	return c.get()
}
func (c workspaceClaims) Create(_ context.Context, v *core.PersistentVolumeClaim, _ meta.CreateOptions) (*core.PersistentVolumeClaim, error) {
	return c.create(v)
}

func TestWorkspaceAPIRecoveryAndReplacement(t *testing.T) {
	p, ns, sc, driver, claim, pv := workspaceFixture(t)
	current := claim.DeepCopy()
	current.Status = core.PersistentVolumeClaimStatus{Phase: core.ClaimPending}
	current.Spec.VolumeName = ""
	ctx := context.Background()
	creates, gets := 0, 0
	var changeOnSecondRead bool
	api := WorkspaceAPI{
		Namespaces: workspaceGetter[core.Namespace](func(context.Context, string, meta.GetOptions) (*core.Namespace, error) { return ns.DeepCopy(), nil }),
		Classes: workspaceGetter[storage.StorageClass](func(context.Context, string, meta.GetOptions) (*storage.StorageClass, error) {
			return sc.DeepCopy(), nil
		}),
		Drivers: workspaceGetter[storage.CSIDriver](func(context.Context, string, meta.GetOptions) (*storage.CSIDriver, error) {
			return driver.DeepCopy(), nil
		}),
		Volumes: workspaceGetter[core.PersistentVolume](func(context.Context, string, meta.GetOptions) (*core.PersistentVolume, error) {
			return pv.DeepCopy(), nil
		}),
		Claims: workspaceClaims{
			create: func(request *core.PersistentVolumeClaim) (*core.PersistentVolumeClaim, error) {
				creates++
				if request.Name != p.ClaimName() || request.Spec.VolumeName != "" || request.Spec.AccessModes[0] != core.ReadWriteOncePod {
					t.Fatal("bad create request")
				}
				return nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "persistentvolumeclaims"}, request.Name)
			},
			get: func() (*core.PersistentVolumeClaim, error) {
				gets++
				out := current.DeepCopy()
				if changeOnSecondRead && gets%2 == 0 {
					out.UID = "replaced"
				}
				return out, nil
			},
		},
	}
	if _, e := api.CreateClaim(ctx, p); !errors.Is(e, ErrUncertain) || gets != 0 || creates != 1 {
		t.Fatal("ambiguous create adopted or retried", e)
	}
	r, e := api.RecoverClaim(ctx, p)
	if e != nil || !p.matchesClaim(r) || creates != 1 {
		t.Fatal("recovery failed", e)
	}
	if _, e = api.ObserveBound(ctx, p, r); !errors.Is(e, ErrWorkspacePending) {
		t.Fatal("pending not recognized", e)
	}
	current = claim.DeepCopy()
	b, e := api.ObserveBound(ctx, p, r)
	if e != nil || api.RecheckBound(ctx, p, b) != nil {
		t.Fatal("expected current bound volume", e)
	}
	oldPV := pv.DeepCopy()
	pv.UID = "new-pv"
	if e = api.RecheckBound(ctx, p, b); e == nil {
		t.Fatal("replacement PV accepted")
	}
	pv = oldPV
	oldNS := ns.DeepCopy()
	ns.UID = "new-namespace"
	if e = api.RecheckBound(ctx, p, b); e == nil {
		t.Fatal("replacement namespace accepted")
	}
	ns = oldNS
	oldClass := sc.DeepCopy()
	sc.Parameters["encrypted"] = "false"
	if e = api.RecheckBound(ctx, p, b); e == nil {
		t.Fatal("changed storage class accepted")
	}
	sc = oldClass
	oldDriver := driver.DeepCopy()
	driver.UID = "new-driver"
	if e = api.RecheckBound(ctx, p, b); e == nil {
		t.Fatal("replacement driver accepted")
	}
	driver = oldDriver
	gets = 0
	changeOnSecondRead = true
	if e = api.RecheckBound(ctx, p, b); e == nil {
		t.Fatal("claim swapped during observation")
	}
}

func TestWorkspaceGatedNeverScheduledEvidence(t *testing.T) {
	p, a := testPolicy(), testAttempt()
	rc := testClass(p)
	expected, actual := admitted(t, p, a, rc)
	d, e := GatedNeverScheduled(expected, actual, rc)
	if e != nil || !exactSHA256(d) {
		t.Fatal("valid gated unscheduled proof rejected", e)
	}
	for _, change := range []func(*core.Pod){
		func(p *core.Pod) { p.Spec.SchedulingGates = nil },
		func(p *core.Pod) { p.Spec.NodeName = "assigned" },
		func(p *core.Pod) { p.Status.PodIP = "10.0.0.1" },
		func(p *core.Pod) {
			p.Status.Conditions = []core.PodCondition{{Type: core.PodScheduled, Status: core.ConditionTrue}}
		},
		func(p *core.Pod) { p.Status.ContainerStatuses = []core.ContainerStatus{{Name: "probe"}} },
		func(p *core.Pod) { n := meta.Now(); p.Status.StartTime = &n },
		func(p *core.Pod) { p.Status.Phase = core.PodSucceeded },
		func(p *core.Pod) { n := meta.Now(); p.DeletionTimestamp = &n },
	} {
		x := actual.DeepCopy()
		change(x)
		if _, e = GatedNeverScheduled(expected, x, rc); e == nil {
			t.Fatal("nonpositive no-launch evidence accepted")
		}
	}
}

func TestWorkspaceInstallationTemplateReadOnlyStartupCheck(t *testing.T) {
	p, ns, sc, driver, _, _ := workspaceFixture(t)
	template := p
	template.ExecutionID = uuid.Nil
	template.LaunchFence = 0
	template.SizeMiB = 0
	calls := 0
	api := WorkspaceAPI{
		Namespaces: workspaceGetter[core.Namespace](func(context.Context, string, meta.GetOptions) (*core.Namespace, error) { return ns.DeepCopy(), nil }),
		Classes: workspaceGetter[storage.StorageClass](func(context.Context, string, meta.GetOptions) (*storage.StorageClass, error) {
			return sc.DeepCopy(), nil
		}),
		Drivers: workspaceGetter[storage.CSIDriver](func(context.Context, string, meta.GetOptions) (*storage.CSIDriver, error) {
			return driver.DeepCopy(), nil
		}),
		Volumes: workspaceGetter[core.PersistentVolume](func(context.Context, string, meta.GetOptions) (*core.PersistentVolume, error) {
			calls++
			return nil, ErrUncertain
		}),
		Claims: workspaceClaims{get: func() (*core.PersistentVolumeClaim, error) { calls++; return nil, ErrUncertain }, create: func(*core.PersistentVolumeClaim) (*core.PersistentVolumeClaim, error) {
			calls++
			return nil, ErrUncertain
		}},
	}
	if e := api.CheckWorkspaceInstallation(t.Context(), template); e != nil || calls != 0 {
		t.Fatal("startup check accessed provider allocation", e)
	}
	if e := api.CheckWorkspaceInstallation(t.Context(), p); e == nil {
		t.Fatal("session allocation passed as operator template")
	}
	sc.UID = "replaced"
	if e := api.CheckWorkspaceInstallation(t.Context(), template); e == nil || calls != 0 {
		t.Fatal("replaced storage class accepted")
	}
}
