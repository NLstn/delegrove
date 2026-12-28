package kubernetes

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	admission "k8s.io/api/admissionregistration/v1"
	rbac "k8s.io/api/rbac/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
)

func TestWorkspaceManagementAdmissionPinsAndDrift(t *testing.T) {
	p := capabilityFixture(t)
	p.Workspace.NamespaceUID = types.UID(uuid.NewString())
	template := p.Workspace
	template.ExecutionID, template.LaunchFence, template.SizeMiB = uuid.Nil, 0, 0
	expected, e := WorkspaceManagementAdmissionObjects(template, p.ControlNamespace, p.ControlNamespaceUID, "trusted-control", "manager")
	if e != nil || len(expected) != 4 {
		t.Fatal(e)
	}
	var current []runtime.Object
	for _, o := range expected {
		switch v := o.DeepCopyObject().(type) {
		case *admission.ValidatingAdmissionPolicy:
			if v.Spec.FailurePolicy == nil || *v.Spec.FailurePolicy != admission.Fail || len(v.Spec.MatchConditions) != 1 || !strings.Contains(v.Spec.MatchConditions[0].Expression, "system:serviceaccount:trusted-control:manager") {
				t.Fatal("not fail closed or actor-bound")
			}
			if len(v.Spec.MatchConstraints.ResourceRules) != 1 || len(v.Spec.MatchConstraints.ResourceRules[0].Resources) != 1 || len(v.Spec.Validations) != 3 {
				t.Fatal("unexpected admission shape")
			}
			v.UID = types.UID(uuid.NewString())
			v.Generation = 1
			v.Status.ObservedGeneration = 1
			v.Status.TypeChecking = &admission.TypeChecking{}
			current = append(current, v)
		case *admission.ValidatingAdmissionPolicyBinding:
			if v.Spec.PolicyName != v.Name || len(v.Spec.ValidationActions) != 1 || v.Spec.ValidationActions[0] != admission.Deny {
				t.Fatal("not a denying binding")
			}
			v.UID = types.UID(uuid.NewString())
			current = append(current, v)
		default:
			t.Fatal("unexpected admission object")
		}
	}
	client := fake.NewSimpleClientset(current...)
	reader := WorkspaceAdmissionReader{Policies: client.AdmissionregistrationV1().ValidatingAdmissionPolicies(), Bindings: client.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings()}
	ctx := t.Context()
	if e = reader.Check(ctx, expected); e != nil {
		t.Fatal(e)
	}
	policy := current[0].(*admission.ValidatingAdmissionPolicy)
	binding := current[1].(*admission.ValidatingAdmissionPolicyBinding)
	for _, mutate := range []func(*admission.ValidatingAdmissionPolicy){
		func(x *admission.ValidatingAdmissionPolicy) { x.Spec.FailurePolicy = ptr(admission.Ignore) },
		func(x *admission.ValidatingAdmissionPolicy) { x.Spec.MatchConditions = nil },
		func(x *admission.ValidatingAdmissionPolicy) { x.Spec.Validations = x.Spec.Validations[:1] },
		func(x *admission.ValidatingAdmissionPolicy) { x.Status.TypeChecking = nil },
		func(x *admission.ValidatingAdmissionPolicy) { x.Status.ObservedGeneration = 0 },
		func(x *admission.ValidatingAdmissionPolicy) {
			x.Status.TypeChecking.ExpressionWarnings = []admission.ExpressionWarning{{FieldRef: "spec.validations[0]", Warning: "fixture warning"}}
		},
	} {
		bad := policy.DeepCopy()
		mutate(bad)
		if _, e = client.AdmissionregistrationV1().ValidatingAdmissionPolicies().Update(ctx, bad, meta.UpdateOptions{}); e != nil {
			t.Fatal(e)
		}
		if reader.Check(ctx, expected) == nil {
			t.Fatal("stale or weakened admission policy accepted")
		}
		if _, e = client.AdmissionregistrationV1().ValidatingAdmissionPolicies().Update(ctx, policy.DeepCopy(), meta.UpdateOptions{}); e != nil {
			t.Fatal(e)
		}
	}
	badBinding := binding.DeepCopy()
	badBinding.Spec.ValidationActions = []admission.ValidationAction{admission.Warn}
	if _, e = client.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Update(ctx, badBinding, meta.UpdateOptions{}); e != nil {
		t.Fatal(e)
	}
	if reader.Check(ctx, expected) == nil {
		t.Fatal("non-denying binding accepted")
	}
	if _, e = client.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Update(ctx, binding.DeepCopy(), meta.UpdateOptions{}); e != nil {
		t.Fatal(e)
	}
	if e = client.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(ctx, binding.Name, meta.DeleteOptions{}); e != nil {
		t.Fatal(e)
	}
	if reader.Check(ctx, expected) == nil {
		t.Fatal("missing admission accepted")
	}

	// All durable capability objects carry installation ownership labels,
	// including the reclaim reader that the admission policy enforces.
	q := capabilityFixture(t)
	q.Actor, q.Mode = WorkspaceReclaimActor, WorkspaceCleanupCapability
	objects, e := q.Objects()
	if e != nil {
		t.Fatal(e)
	}
	roles := 0
	for _, o := range objects {
		m := o.(meta.Object)
		if m.GetLabels()[capabilityControlUIDLabel] != string(q.ControlNamespaceUID) || m.GetLabels()[capabilitySandboxUIDLabel] != string(q.Workspace.NamespaceUID) {
			t.Fatal("missing installation labels")
		}
		switch o.(type) {
		case *rbac.ClusterRole, *rbac.ClusterRoleBinding:
			roles++
		}
	}
	if roles != 2 {
		t.Fatal("missing reclaim objects")
	}
}
