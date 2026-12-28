package kubernetes

import (
	"slices"
	"testing"

	"github.com/google/uuid"
	rbac "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

type scopedRule struct {
	namespace string
	rule      rbac.PolicyRule
}

func objectRules(objects []runtime.Object) []scopedRule {
	var out []scopedRule
	for _, object := range objects {
		switch x := object.(type) {
		case *rbac.Role:
			for _, r := range x.Rules {
				out = append(out, scopedRule{x.Namespace, r})
			}
		case *rbac.ClusterRole:
			for _, r := range x.Rules {
				out = append(out, scopedRule{"", r})
			}
		}
	}
	return out
}
func covered(grants []scopedRule, ns, group, resource, verb, name string) bool {
	for _, g := range grants {
		r := g.rule
		if (g.namespace == ns || g.namespace == "") && slices.Contains(r.APIGroups, group) && slices.Contains(r.Resources, resource) && slices.Contains(r.Verbs, verb) && (len(r.ResourceNames) == 0 || slices.Contains(r.ResourceNames, name)) {
			return true
		}
	}
	return false
}
func requireCoverage(t *testing.T, grants []scopedRule, dynamic []runtime.Object) {
	t.Helper()
	for _, g := range objectRules(dynamic) {
		r := g.rule
		names := r.ResourceNames
		if len(names) == 0 {
			names = []string{""}
		}
		for _, group := range r.APIGroups {
			for _, resource := range r.Resources {
				for _, verb := range r.Verbs {
					for _, name := range names {
						if !covered(grants, g.namespace, group, resource, verb, name) {
							t.Fatalf("missing manager prerequisite: %s %s %s %s", g.namespace, resource, verb, name)
						}
					}
				}
			}
		}
	}
}
func TestWorkspaceManagementStaticRolesContainOnlyDelegationPrerequisites(t *testing.T) {
	p := capabilityFixture(t)
	template := p.Workspace
	template.ExecutionID, template.LaunchFence, template.SizeMiB = uuid.Nil, 0, 0
	objects, e := WorkspaceManagementAccessObjects(template, p.ControlNamespace, p.ControlNamespaceUID, "trusted-control", "manager")
	if e != nil || len(objects) != 6 {
		t.Fatal(e)
	}
	for _, o := range objects {
		switch x := o.(type) {
		case *rbac.RoleBinding:
			if len(x.Subjects) != 1 || x.Subjects[0].Namespace != "trusted-control" || x.Subjects[0].Name != "manager" {
				t.Fatal("wrong manager binding")
			}
		case *rbac.ClusterRoleBinding:
			if len(x.Subjects) != 1 || x.Subjects[0].Namespace != "trusted-control" || x.Subjects[0].Name != "manager" {
				t.Fatal("wrong manager cluster binding")
			}
		}
	}
	grants := objectRules(objects)
	for _, g := range grants {
		r := g.rule
		if slices.Contains(r.Verbs, "*") || slices.Contains(r.Resources, "*") || slices.Contains(r.APIGroups, "*") || slices.Contains(r.Verbs, "escalate") || slices.Contains(r.Verbs, "bind") || slices.Contains(r.Verbs, "impersonate") {
			t.Fatal("management elevation bypass")
		}
		if g.namespace == "" && (slices.Contains(r.Resources, "pods") || slices.Contains(r.Resources, "secrets") || slices.Contains(r.Resources, "serviceaccounts/token")) {
			t.Fatal("global workload token/secret rights")
		}
	}
	// Kubernetes forbids a lower-privileged user creating/binding a role
	// unless it already holds all the requested rules. Prove the static role
	// covers every dynamic variant without explicit escalate/bind.
	for _, actor := range []string{WorkspaceTransferActor, WorkspaceAgentActor, WorkspaceReclaimActor} {
		for _, mode := range []string{WorkspaceLaunchCapability, WorkspaceCleanupCapability} {
			if actor == WorkspaceReclaimActor && mode == WorkspaceLaunchCapability {
				continue
			}
			p.Actor, p.Mode = actor, mode
			dynamic, e := p.Objects()
			if e != nil {
				t.Fatal(e)
			}
			requireCoverage(t, grants, dynamic)
		}
	}
	if _, e = WorkspaceManagementAccessObjects(template, p.ControlNamespace, p.ControlNamespaceUID, p.ControlNamespace, "manager"); e == nil {
		t.Fatal("manager token in capability namespace accepted")
	}
	objects, e = WorkspaceInspectionAccessObjects(template, "trusted-control", "inspector")
	if e != nil || len(objects) != 2 {
		t.Fatal(e)
	}
	for _, r := range objects[0].(*rbac.ClusterRole).Rules {
		if len(r.Verbs) != 1 || r.Verbs[0] != "get" || len(r.ResourceNames) != 1 {
			t.Fatal("inspector not exact read-only")
		}
	}
}
