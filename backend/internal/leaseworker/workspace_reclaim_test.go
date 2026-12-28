package leaseworker

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	core "k8s.io/api/core/v1"
	storage "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

type reclaimGet[T any] func(string) (*T, error)

func (f reclaimGet[T]) Get(_ context.Context, n string, _ meta.GetOptions) (*T, error) { return f(n) }

type reclaimFixtureClaims struct {
	obj              *core.PersistentVolumeClaim
	deletes, patches int
}

func (f *reclaimFixtureClaims) Get(_ context.Context, n string, _ meta.GetOptions) (*core.PersistentVolumeClaim, error) {
	if f.obj == nil {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "persistentvolumeclaims"}, n)
	}
	return f.obj.DeepCopy(), nil
}
func (f *reclaimFixtureClaims) Create(_ context.Context, _ *core.PersistentVolumeClaim, _ meta.CreateOptions) (*core.PersistentVolumeClaim, error) {
	return nil, errors.New("no creates")
}
func (f *reclaimFixtureClaims) Delete(_ context.Context, n string, o meta.DeleteOptions) error {
	if f.obj == nil || o.Preconditions == nil || o.Preconditions.UID == nil || *o.Preconditions.UID != f.obj.UID || o.Preconditions.ResourceVersion == nil || *o.Preconditions.ResourceVersion != f.obj.ResourceVersion || n != f.obj.Name {
		return errors.New("bad identity")
	}
	f.deletes++
	d := meta.NewTime(time.Now())
	f.obj.DeletionTimestamp = &d
	f.obj.ResourceVersion = "3"
	return errors.New("synthetic lost delete reply")
}
func (f *reclaimFixtureClaims) Patch(_ context.Context, n string, pt types.PatchType, raw []byte, _ meta.PatchOptions, _ ...string) (*core.PersistentVolumeClaim, error) {
	if f.obj == nil || n != f.obj.Name || pt != types.JSONPatchType || !strings.Contains(string(raw), kube.WorkspaceFinalizer) || f.obj.DeletionTimestamp == nil {
		return nil, errors.New("unsafe patch")
	}
	f.patches++
	f.obj.Finalizers = []string{"kubernetes.io/pvc-protection"}
	f.obj.ResourceVersion = "4"
	return f.obj.DeepCopy(), nil
}

type reclaimNoPods struct{}

func (reclaimNoPods) List(context.Context, meta.ListOptions) (*core.PodList, error) {
	return &core.PodList{}, nil
}

func TestWorkspaceSchedulerProviderReclaimRecovery(t *testing.T) {
	db, _ := pgDB(t)
	f, template := workspaceFixture(t, db)
	binding := "sha256:" + strings.Repeat("a", 64)
	a, b := wsStore(t, db, binding, template), wsStore(t, db, binding, template)
	sn, x := queueWorkspace(t, f, binding)
	c, g, e := a.claimWorkspace(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	j := workspace.New(db)
	r := workspaceRef(c)
	w, _, e := j.Inspect(t.Context(), r)
	if e != nil {
		t.Fatal(e)
	}
	var p kube.WorkspacePlan
	if e = json.Unmarshal([]byte(w.PlanJSON), &p); e != nil {
		t.Fatal(e)
	}
	ns := &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: p.Namespace, UID: p.NamespaceUID, Labels: (kube.Policy{Namespace: p.Namespace}).NamespaceObject().Labels}, Status: core.NamespaceStatus{Phase: core.NamespaceActive}}
	sc := &storage.StorageClass{ObjectMeta: meta.ObjectMeta{Name: p.Storage.ClassName, UID: p.Storage.ClassUID}, Provisioner: p.Storage.DriverName, ReclaimPolicy: wsPtr(core.PersistentVolumeReclaimDelete), VolumeBindingMode: wsPtr(storage.VolumeBindingImmediate), Parameters: map[string]string{"csi.storage.k8s.io/fstype": "ext4"}}
	driver := &storage.CSIDriver{ObjectMeta: meta.ObjectMeta{Name: p.Storage.DriverName, UID: p.Storage.DriverUID}, Spec: storage.CSIDriverSpec{VolumeLifecycleModes: []storage.VolumeLifecycleMode{storage.VolumeLifecyclePersistent}}}
	claim, e := p.BuildClaim()
	if e != nil {
		t.Fatal(e)
	}
	claim.UID = types.UID(uuid.NewString())
	claim.ResourceVersion = "1"
	claim.Finalizers = append(claim.Finalizers, "kubernetes.io/pvc-protection")
	claim.Spec.VolumeName = "pv-" + uuid.NewString()
	claim.Annotations["pv.kubernetes.io/bind-completed"] = "yes"
	q := *resource.NewQuantity(p.SizeMiB*1024*1024, resource.BinarySI)
	claim.Status = core.PersistentVolumeClaimStatus{Phase: core.ClaimBound, AccessModes: []core.PersistentVolumeAccessMode{core.ReadWriteOncePod}, Capacity: core.ResourceList{core.ResourceStorage: q}}
	pv := &core.PersistentVolume{ObjectMeta: meta.ObjectMeta{Name: claim.Spec.VolumeName, UID: types.UID(uuid.NewString()), ResourceVersion: "2", Finalizers: []string{"kubernetes.io/pv-protection", "external-provisioner.volume.kubernetes.io/finalizer"}, Annotations: map[string]string{"pv.kubernetes.io/provisioned-by": p.Storage.DriverName}}, Spec: core.PersistentVolumeSpec{Capacity: core.ResourceList{core.ResourceStorage: q}, AccessModes: []core.PersistentVolumeAccessMode{core.ReadWriteOncePod}, VolumeMode: wsPtr(core.PersistentVolumeFilesystem), PersistentVolumeReclaimPolicy: core.PersistentVolumeReclaimDelete, StorageClassName: p.Storage.ClassName, ClaimRef: &core.ObjectReference{Name: claim.Name, Namespace: p.Namespace, UID: claim.UID}, PersistentVolumeSource: core.PersistentVolumeSource{CSI: &core.CSIPersistentVolumeSource{Driver: p.Storage.DriverName, VolumeHandle: "synthetic-volume", FSType: "ext4"}}}, Status: core.PersistentVolumeStatus{Phase: core.VolumeBound}}
	fc := &reclaimFixtureClaims{obj: claim}
	api := kube.WorkspaceAPI{Namespaces: reclaimGet[core.Namespace](func(string) (*core.Namespace, error) { return ns.DeepCopy(), nil }), Claims: fc, Volumes: reclaimGet[core.PersistentVolume](func(n string) (*core.PersistentVolume, error) {
		if pv == nil {
			return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "persistentvolumes"}, n)
		}
		return pv.DeepCopy(), nil
	}), Classes: reclaimGet[storage.StorageClass](func(string) (*storage.StorageClass, error) { return sc.DeepCopy(), nil }), Drivers: reclaimGet[storage.CSIDriver](func(string) (*storage.CSIDriver, error) { return driver.DeepCopy(), nil })}
	provider := kube.WorkspaceReclaimAPI{Reader: api, Claims: fc, Pods: reclaimNoPods{}}
	if e = j.RequestClaimCreate(t.Context(), r); e != nil {
		t.Fatal(e)
	}
	receipt, e := api.RecoverClaim(t.Context(), p)
	if e != nil {
		t.Fatal(e)
	}
	if e = j.ObserveClaim(t.Context(), r, receipt); e != nil {
		t.Fatal(e)
	}
	bound, e := api.ObserveBound(t.Context(), p, receipt)
	if e != nil {
		t.Fatal(e)
	}
	if e = j.ObserveBound(t.Context(), r, bound); e != nil {
		t.Fatal(e)
	}
	if done, e := a.reclaimWorkspace(t.Context(), c, g, provider); done || e == nil || fc.deletes != 0 {
		t.Fatal("running attempt reclaimed")
	}
	f.request(t, "POST", "/odata/Sessions("+sn.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	if clean, e := a.heartbeatWorkspace(t.Context(), c, g); !clean || e != nil {
		t.Fatal(e)
	}
	if done, e := a.reclaimWorkspace(t.Context(), c, g, provider); done || e == nil || fc.deletes != 1 {
		t.Fatal("lost reply not recorded", e)
	}
	if e = j.Finish(t.Context(), r); e == nil {
		t.Fatal("premature release")
	}
	expireExternal(t, db, c)
	g.Close()
	recovered, rg, e := b.recoverWorkspace(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer rg.Close()
	if done, e := a.reclaimWorkspace(t.Context(), c, g, provider); done || e == nil {
		t.Fatal("old holder authorized")
	}
	if done, e := b.reclaimWorkspace(t.Context(), recovered, rg, provider); done || e != nil || fc.deletes != 1 || fc.patches != 1 {
		t.Fatal("failed recovery", e)
	}
	fc.obj = nil
	if done, e := b.reclaimWorkspace(t.Context(), recovered, rg, provider); done || e != nil {
		t.Fatal("released while PV exists", e)
	}
	pv = nil
	if done, e := b.reclaimWorkspace(t.Context(), recovered, rg, provider); !done || e != nil {
		t.Fatal("reclaim not confirmed", e)
	}
	if e = j.Finish(t.Context(), workspaceRef(recovered)); e != nil {
		t.Fatal(e)
	}
	assertStatus(t, db, sn.ID, x.ID, model.Cancelled)
}
