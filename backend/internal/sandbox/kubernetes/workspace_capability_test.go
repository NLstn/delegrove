package kubernetes

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

func capabilityFixture(t *testing.T) WorkspaceCapabilityPlan {
	t.Helper()
	p, _, _, _, claim, pv := workspaceFixture(t)
	r, e := validateWorkspaceClaim(p, claim)
	if e != nil {
		t.Fatal(e)
	}
	b, e := validateBoundWorkspace(p, r, claim, pv)
	if e != nil {
		t.Fatal(e)
	}
	return WorkspaceCapabilityPlan{Workspace: p, Bound: b, ControlNamespace: "delegrove-workspace-control-synthetic", ControlNamespaceUID: types.UID(uuid.NewString()), HolderID: uuid.New(), Fence: p.LaunchFence, Generation: 1, Actor: WorkspaceTransferActor, Mode: WorkspaceLaunchCapability}
}
func admittedCapability(t *testing.T, p WorkspaceCapabilityPlan) []runtime.Object {
	t.Helper()
	objs, e := p.Objects()
	if e != nil {
		t.Fatal(e)
	}
	for _, o := range objs {
		m, ok := o.(meta.Object)
		if !ok {
			t.Fatal("missing metadata")
		}
		m.SetUID(types.UID(uuid.NewString()))
		m.SetResourceVersion("1")
	}
	return objs
}
func TestWorkspaceCapabilityPlansAndExactReceipts(t *testing.T) {
	p := capabilityFixture(t)
	ns := &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: p.ControlNamespace, UID: p.ControlNamespaceUID, Labels: map[string]string{workspaceControlLabel: "true"}}, Status: core.NamespaceStatus{Phase: core.NamespaceActive}}
	if e := p.ValidateControlNamespace(ns); e != nil {
		t.Fatal(e)
	}
	ns.UID = "replaced"
	if e := p.ValidateControlNamespace(ns); e == nil {
		t.Fatal("replacement controller namespace accepted")
	}
	names := map[string]bool{}
	for _, actor := range []string{WorkspaceTransferActor, WorkspaceAgentActor, WorkspaceReclaimActor} {
		for _, mode := range []string{WorkspaceLaunchCapability, WorkspaceCleanupCapability} {
			t.Run(actor+"/"+mode, func(t *testing.T) {
				q := p
				q.Actor, q.Mode = actor, mode
				if actor == WorkspaceReclaimActor && mode == WorkspaceLaunchCapability {
					if _, e := q.Objects(); e == nil {
						t.Fatal("launch reclaimer accepted")
					}
					return
				}
				name, e := q.Name()
				if e != nil || len(name) > 63 || names[name] {
					t.Fatal("invalid or duplicate capability name", name, e)
				}
				names[name] = true
				objs := admittedCapability(t, q)
				r, e := q.ObserveCapability(objs)
				if e != nil || len(r.Objects) != len(objs) {
					t.Fatal("receipt missing", e)
				}
				if e = q.MatchesCapability(r, objs); e != nil {
					t.Fatal(e)
				}
				for i, obj := range objs {
					id, e := q.ObserveCapabilityObject(i, obj)
					if e != nil || id != r.Objects[i] {
						t.Fatal("individual receipt mismatch", e)
					}
				}
				if _, e = q.ObserveCapabilityObject(-1, objs[0]); e == nil {
					t.Fatal("invalid index accepted")
				}
				generation := q
				generation.Generation++
				if n, e := generation.Name(); e != nil || n == name {
					t.Fatal("rotated generation reused name", e)
				}
				var sawBinding bool
				for _, o := range objs {
					switch g := o.(type) {
					case *core.ServiceAccount:
						if g.Namespace != q.ControlNamespace || g.AutomountServiceAccountToken == nil || *g.AutomountServiceAccountToken {
							t.Fatal("unsafe account")
						}
					case *rbac.Role:
						if sawBinding || g.Namespace != q.Workspace.Namespace {
							t.Fatal("role after binding or foreign namespace")
						}
						for _, rule := range g.Rules {
							for _, verb := range rule.Verbs {
								if mode == WorkspaceCleanupCapability && verb == "create" {
									t.Fatal("cleanup can create")
								}
								if verb == "get" && len(rule.ResourceNames) == 0 {
									t.Fatal("unnamed get")
								}
							}
							for _, res := range rule.Resources {
								if strings.Contains(res, "/") || res == "serviceaccounts" || res == "roles" {
									t.Fatal("unexpected role resource", res)
								}
							}
						}
					case *rbac.ClusterRole:
						if sawBinding || actor != WorkspaceReclaimActor {
							t.Fatal("unexpected cluster role")
						}
						for _, rule := range g.Rules {
							if len(rule.ResourceNames) != 1 || len(rule.Verbs) != 1 || rule.Verbs[0] != "get" {
								t.Fatal("unscoped cluster role")
							}
						}
					case *rbac.RoleBinding:
						sawBinding = true
						if len(g.Subjects) != 1 || g.Subjects[0].Name != name || g.Subjects[0].Namespace != q.ControlNamespace || g.RoleRef.Name != name {
							t.Fatal("binding escaped account")
						}
					case *rbac.ClusterRoleBinding:
						sawBinding = true
						if actor != WorkspaceReclaimActor || len(g.Subjects) != 1 || g.Subjects[0].Name != name || g.RoleRef.Name != name+"-reader" {
							t.Fatal("wrong cluster binding")
						}
					default:
						t.Fatal("unexpected object", o)
					}
				}
				// UID replacement is not matching a previously observed receipt.
				account := objs[0].(*core.ServiceAccount)
				account.ResourceVersion = "2"
				if e = q.MatchesCapability(r, objs); e != nil {
					t.Fatal("RV change rejected", e)
				}
				account.UID = types.UID(uuid.NewString())
				if e = q.MatchesCapability(r, objs); e == nil {
					t.Fatal("replacement UID accepted")
				}
			})
		}
	}
	stale := p
	stale.Fence++
	stale.HolderID = uuid.New()
	if _, e := stale.Objects(); e == nil {
		t.Fatal("successor launch capability accepted")
	}
	stale.Mode = WorkspaceCleanupCapability
	if n, e := stale.Name(); e != nil || names[n] {
		t.Fatal("successor cleanup identity collided", n, e)
	}
	foreign := p
	foreign.Bound.Claim.Name = "foreign"
	if _, e := foreign.Objects(); e == nil {
		t.Fatal("foreign claim name accepted")
	}
	// A UID is an observed provider fact, not derivable from a desired
	// plan; changing it must alter the capability identity and cannot
	// match the durable receipt.
	replacement := p
	replacement.Bound.Claim.UID = "replaced-uid"
	originalDigest, e := p.Digest()
	if e != nil {
		t.Fatal(e)
	}
	if replacementDigest, e := replacement.Digest(); e != nil || replacementDigest == originalDigest {
		t.Fatal("bound UID not pinned", e)
	}
	objects := admittedCapability(t, p)
	receipt, e := p.ObserveCapability(objects)
	if e != nil {
		t.Fatal(e)
	}
	if e = replacement.MatchesCapability(receipt, objects); e == nil {
		t.Fatal("replaced claim UID accepted by receipt")
	}

}
func TestWorkspaceCapabilityRejectsAdmissionMutation(t *testing.T) {
	p := capabilityFixture(t)
	for _, mutate := range []func([]runtime.Object){
		func(a []runtime.Object) {
			a[0].(*core.ServiceAccount).Secrets = []core.ObjectReference{{Name: "legacy-token"}}
		},
		func(a []runtime.Object) {
			a[0].(*core.ServiceAccount).ImagePullSecrets = []core.LocalObjectReference{{Name: "pull-secret"}}
		},
		func(a []runtime.Object) { a[0].(*core.ServiceAccount).AutomountServiceAccountToken = ptr(true) },
		func(a []runtime.Object) { a[0].(*core.ServiceAccount).Labels["extra"] = "unknown" },
		func(a []runtime.Object) { a[0].(*core.ServiceAccount).Annotations[workspaceCapabilityDigest] = "wrong" },
		func(a []runtime.Object) { a[0].(*core.ServiceAccount).Finalizers = []string{"foreign"} },
		func(a []runtime.Object) {
			a[1].(*rbac.Role).Rules = append(a[1].(*rbac.Role).Rules, rbac.PolicyRule{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}})
		},
		func(a []runtime.Object) {
			a[2].(*rbac.RoleBinding).Subjects = append(a[2].(*rbac.RoleBinding).Subjects, rbac.Subject{Kind: "Group", Name: "system:authenticated"})
		},
		func(a []runtime.Object) { a[2].(*rbac.RoleBinding).RoleRef.Name = "foreign" },
		func(a []runtime.Object) { a[2].(*rbac.RoleBinding).UID = a[1].(*rbac.Role).UID },
		func(a []runtime.Object) { a[1] = (*rbac.Role)(nil) },
	} {
		objs := admittedCapability(t, p)
		mutate(objs)
		if _, e := p.ObserveCapability(objs); e == nil {
			t.Fatal("malformed admission accepted")
		}
	}
}
