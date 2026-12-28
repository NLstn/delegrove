package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	storage "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

type reclaimClaimsFixture struct {
	c                     *core.PersistentVolumeClaim
	deleted, patched      int
	failDelete, failPatch bool
}

func (f *reclaimClaimsFixture) Get(_ context.Context, n string, _ meta.GetOptions) (*core.PersistentVolumeClaim, error) {
	if f.c == nil {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "persistentvolumeclaims"}, n)
	}
	return f.c.DeepCopy(), nil
}
func (f *reclaimClaimsFixture) Create(_ context.Context, _ *core.PersistentVolumeClaim, _ meta.CreateOptions) (*core.PersistentVolumeClaim, error) {
	return nil, ErrUncertain
}
func (f *reclaimClaimsFixture) Delete(_ context.Context, n string, o meta.DeleteOptions) error {
	if f.c == nil || n != f.c.Name || o.Preconditions == nil || o.Preconditions.UID == nil || *o.Preconditions.UID != f.c.UID ||
		o.Preconditions.ResourceVersion == nil || *o.Preconditions.ResourceVersion != f.c.ResourceVersion || o.GracePeriodSeconds != nil {
		return fmt.Errorf("unsafe delete")
	}
	f.deleted++
	now := meta.NewTime(time.Now())
	f.c.DeletionTimestamp = &now
	f.c.ResourceVersion = "3"
	if f.failDelete {
		return errors.New("lost delete response")
	}
	return nil
}
func (f *reclaimClaimsFixture) Patch(_ context.Context, n string, pt types.PatchType, raw []byte, _ meta.PatchOptions, _ ...string) (*core.PersistentVolumeClaim, error) {
	var ops []patchOperation
	if f.c == nil || n != f.c.Name || pt != types.JSONPatchType || json.Unmarshal(raw, &ops) != nil || len(ops) != 4 || f.c.DeletionTimestamp == nil ||
		ops[0].Op != "test" || ops[0].Path != "/metadata/uid" || ops[0].Value != string(f.c.UID) ||
		ops[1].Op != "test" || ops[1].Path != "/metadata/resourceVersion" || ops[1].Value != f.c.ResourceVersion ||
		ops[2].Op != "test" || ops[2].Value != WorkspaceFinalizer || ops[3].Op != "remove" || ops[2].Path != ops[3].Path {
		return nil, errors.New("unsafe patch")
	}
	found := false
	for i, v := range f.c.Finalizers {
		if v == WorkspaceFinalizer && ops[2].Path == fmt.Sprintf("/metadata/finalizers/%d", i) {
			f.c.Finalizers = append(f.c.Finalizers[:i], f.c.Finalizers[i+1:]...)
			found = true
			break
		}
	}
	if !found {
		return nil, errors.New("wrong finalizer")
	}
	f.patched++
	f.c.ResourceVersion = "4"
	if f.failPatch {
		return nil, errors.New("lost patch response")
	}
	return f.c.DeepCopy(), nil
}

type reclaimPodsFixture struct{ items []core.Pod }

func (p *reclaimPodsFixture) List(_ context.Context, _ meta.ListOptions) (*core.PodList, error) {
	return &core.PodList{Items: p.items}, nil
}

func reclaimFixture(t *testing.T) (WorkspacePlan, BoundWorkspace, *reclaimClaimsFixture, **core.PersistentVolume, *reclaimPodsFixture, WorkspaceReclaimAPI) {
	p, ns, sc, d, c, v := workspaceFixture(t)
	v.Finalizers = append(v.Finalizers, workspaceProviderFinalizer)
	r, e := validateWorkspaceClaim(p, c)
	if e != nil {
		t.Fatal(e)
	}
	b, e := validateBoundWorkspace(p, r, c, v)
	if e != nil {
		t.Fatal(e)
	}
	f := &reclaimClaimsFixture{c: c}
	pods := &reclaimPodsFixture{}
	a := WorkspaceReclaimAPI{Reader: WorkspaceAPI{
		Namespaces: workspaceGetter[core.Namespace](func(context.Context, string, meta.GetOptions) (*core.Namespace, error) { return ns.DeepCopy(), nil }),
		Claims:     f, Volumes: workspaceGetter[core.PersistentVolume](func(_ context.Context, n string, _ meta.GetOptions) (*core.PersistentVolume, error) {
			if v == nil {
				return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "persistentvolumes"}, n)
			}
			return v.DeepCopy(), nil
		}),
		Classes: workspaceGetter[storage.StorageClass](func(context.Context, string, meta.GetOptions) (*storage.StorageClass, error) {
			return sc.DeepCopy(), nil
		}),
		Drivers: workspaceGetter[storage.CSIDriver](func(context.Context, string, meta.GetOptions) (*storage.CSIDriver, error) { return d.DeepCopy(), nil }),
	}, Claims: f, Pods: pods}
	return p, b, f, &v, pods, a
}

func TestWorkspaceReclaimExactAndLostReplies(t *testing.T) {
	p, b, c, v, _, a := reclaimFixture(t)
	ctx := t.Context()
	auth := func(context.Context) error { return nil }
	proof, e := a.Prepare(ctx, p, b, auth)
	if e != nil {
		t.Fatal(e)
	}
	c.failDelete = true
	if done, e := a.Reconcile(ctx, p, proof, auth); done || e == nil || c.deleted != 1 {
		t.Fatal("lost delete not held", e)
	}
	c.failPatch = true
	if done, e := a.Reconcile(ctx, p, proof, auth); done || e == nil || c.patched != 1 || c.deleted != 1 {
		t.Fatal("lost patch not held", e)
	}
	if len(c.c.Finalizers) != 1 || c.c.Finalizers[0] != "kubernetes.io/pvc-protection" {
		t.Fatal("removed protection")
	}
	if done, e := a.Reconcile(ctx, p, proof, auth); done || e != nil || c.patched != 1 {
		t.Fatal("replayed mutation", e)
	}
	c.c = nil
	if done, e := a.Reconcile(ctx, p, proof, auth); done || e != nil {
		t.Fatal("PV still exists", e)
	}
	*v = nil
	if done, e := a.Reconcile(ctx, p, proof, auth); !done || e != nil {
		t.Fatal("exact reclaim not confirmed", e)
	}
}

func TestWorkspaceReclaimFailsClosed(t *testing.T) {
	for _, scenario := range []string{"foreign-claim", "changed-pv", "missing-provider-finalizer", "consumer", "unauthorized", "mid-operation-revocation", "wrong-proof", "unknown-finalizer", "pv-absent-before-delete", "replacement-pv"} {
		t.Run(scenario, func(t *testing.T) {
			p, b, c, v, pods, a := reclaimFixture(t)
			ctx := t.Context()
			auth := func(context.Context) error { return nil }
			proof, e := a.Prepare(ctx, p, b, auth)
			if e != nil {
				t.Fatal(e)
			}
			switch scenario {
			case "foreign-claim":
				c.c.UID = "other"
			case "changed-pv":
				(*v).Spec.CSI.VolumeHandle = "other"
			case "missing-provider-finalizer":
				(*v).Finalizers = []string{"kubernetes.io/pv-protection"}
				if _, e = a.Prepare(ctx, p, b, auth); e == nil {
					t.Fatal("missing witness accepted")
				}
			case "consumer":
				pods.items = []core.Pod{{ObjectMeta: meta.ObjectMeta{Namespace: p.Namespace, UID: "other-pod"}, Spec: core.PodSpec{Volumes: []core.Volume{{VolumeSource: core.VolumeSource{PersistentVolumeClaim: &core.PersistentVolumeClaimVolumeSource{ClaimName: b.Claim.Name}}}}}}}
			case "unauthorized":
				auth = func(context.Context) error { return ErrUncertain }
			case "mid-operation-revocation":
				calls := 0
				auth = func(context.Context) error {
					calls++
					if calls >= 5 {
						return ErrUncertain
					}
					return nil
				}
			case "wrong-proof":
				proof.Digest = "wrong"
			case "unknown-finalizer":
				c.c.Finalizers = append(c.c.Finalizers, "foreign")
			case "pv-absent-before-delete":
				*v = nil
			case "replacement-pv":
				c.c = nil
				(*v).UID = "replacement"
			}
			if done, e := a.Reconcile(ctx, p, proof, auth); done || e == nil || c.deleted != 0 || c.patched != 0 {
				t.Fatal("unsafe reclaim", e)
			}
		})
	}
}
