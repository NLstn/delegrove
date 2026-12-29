package kubernetes

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
	admission "k8s.io/api/admissionregistration/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

const capabilityControlUIDLabel = "delegrove.io/capability-control-uid"
const capabilitySandboxUIDLabel = "delegrove.io/capability-sandbox-uid"

// A manager must be able to create and delete the dynamically named
// reclaim readers, which RBAC alone cannot name-constrain on create.
// A fail-closed ValidatingAdmissionPolicy limits those cluster-wide writes
// to reclaim-reader objects for this installation, and limits the exact
// rule/reference shape. It does not grant authorization; RBAC and the
// current fenced journal remain mandatory. Namespaced launch admission
// and trust in the operator who installs the policy are separate concerns.
func WorkspaceManagementAdmissionObjects(template WorkspacePlan, controlNamespace string, controlUID types.UID, managerNamespace, managerAccount string) ([]runtime.Object, error) {
	if _, e := WorkspaceManagementAccessObjects(template, controlNamespace, controlUID, managerNamespace, managerAccount); e != nil {
		return nil, e
	}
	id, e := uuid.Parse(string(template.NamespaceUID))
	if e != nil || id == uuid.Nil || id.String() != string(template.NamespaceUID) {
		return nil, ErrUncertain
	}
	// The separate role/binding policies allow schema-aware CEL type
	// checking for each RBAC kind rather than using untyped union fields.
	roleName, bindingName := workspaceManagementAdmissionNames(template.Namespace)
	if len(roleName) > 63 || len(bindingName) > 63 {
		return nil, ErrUncertain
	}
	label := func(k, v string) string {
		return fmt.Sprintf("'%s' in variables.target.metadata.labels && variables.target.metadata.labels['%s'] == '%s'", k, k, v)
	}
	ownership := strings.Join([]string{
		"variables.target != null",
		"variables.target.metadata.name.matches('^dg-cap-reclaim-[a-f0-9]{40}-reader$')",
		"has(variables.target.metadata.labels)",
		label(capabilityControlUIDLabel, string(controlUID)), label(capabilitySandboxUIDLabel, string(template.NamespaceUID)),
		label("delegrove.io/capability-actor", WorkspaceReclaimActor), label("delegrove.io/capability-mode", WorkspaceCleanupCapability),
		"has(variables.target.metadata.annotations)",
		fmt.Sprintf("'%s' in variables.target.metadata.annotations", workspaceCapabilityDigest),
		fmt.Sprintf("variables.target.metadata.annotations['%s'].matches('^[a-f0-9]{64}$')", workspaceCapabilityDigest),
		fmt.Sprintf("variables.target.metadata.name == 'dg-cap-reclaim-' + variables.target.metadata.annotations['%s'].substring(0,40) + '-reader'", workspaceCapabilityDigest),
	}, " && ")
	canonicalRules := []string{
		"!has(variables.target.aggregationRule)",
		"size(variables.target.rules) == 4",
		"variables.target.rules.all(r, r.verbs == ['get'] && size(r.apiGroups) == 1 && size(r.resources) == 1 && has(r.resourceNames) && size(r.resourceNames) == 1 && (!has(r.nonResourceURLs) || size(r.nonResourceURLs) == 0))",
		fmt.Sprintf("variables.target.rules.exists(r, r.apiGroups == [''] && r.resources == ['namespaces'] && r.resourceNames == ['%s'])", template.Namespace),
		"variables.target.rules.exists(r, r.apiGroups == [''] && r.resources == ['persistentvolumes'] && r.resourceNames[0].matches('^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$'))",
		fmt.Sprintf("variables.target.rules.exists(r, r.apiGroups == ['storage.k8s.io'] && r.resources == ['storageclasses'] && r.resourceNames == ['%s'])", template.Storage.ClassName),
		fmt.Sprintf("variables.target.rules.exists(r, r.apiGroups == ['storage.k8s.io'] && r.resources == ['csidrivers'] && r.resourceNames == ['%s'])", template.Storage.DriverName),
	}
	canonicalBinding := []string{
		"variables.target.roleRef.apiGroup == 'rbac.authorization.k8s.io'",
		"variables.target.roleRef.kind == 'ClusterRole'",
		"variables.target.roleRef.name == variables.target.metadata.name",
		"has(variables.target.subjects) && size(variables.target.subjects) == 1",
		fmt.Sprintf("variables.target.subjects[0].kind == 'ServiceAccount' && variables.target.subjects[0].namespace == '%s'", controlNamespace),
		"(!has(variables.target.subjects[0].apiGroup) || variables.target.subjects[0].apiGroup == '')",
		"variables.target.subjects[0].name == variables.target.metadata.name.substring(0,size(variables.target.metadata.name)-7)",
	}
	makePolicy := func(name, resource, shape string) (*admission.ValidatingAdmissionPolicy, *admission.ValidatingAdmissionPolicyBinding) {
		policy := &admission.ValidatingAdmissionPolicy{
			TypeMeta:   meta.TypeMeta{APIVersion: "admissionregistration.k8s.io/v1", Kind: "ValidatingAdmissionPolicy"},
			ObjectMeta: meta.ObjectMeta{Name: name},
			Spec: admission.ValidatingAdmissionPolicySpec{
				FailurePolicy:    ptr(admission.Fail),
				MatchConstraints: &admission.MatchResources{MatchPolicy: ptr(admission.Exact), NamespaceSelector: &meta.LabelSelector{}, ObjectSelector: &meta.LabelSelector{}, ResourceRules: []admission.NamedRuleWithOperations{{RuleWithOperations: admission.RuleWithOperations{Operations: []admission.OperationType{admission.Create, admission.Update, admission.Delete}, Rule: admission.Rule{APIGroups: []string{"rbac.authorization.k8s.io"}, APIVersions: []string{"v1"}, Resources: []string{resource}, Scope: ptr(admission.ClusterScope)}}}}},
				MatchConditions:  []admission.MatchCondition{{Name: "private-workspace-manager", Expression: fmt.Sprintf("request.userInfo.username == 'system:serviceaccount:%s:%s'", managerNamespace, managerAccount)}},
				Variables:        []admission.Variable{{Name: "target", Expression: "request.operation == 'DELETE' ? oldObject : object"}},
				Validations: []admission.Validation{
					{Expression: "request.operation in ['CREATE','DELETE']", Message: "workspace manager cannot update cluster roles"},
					{Expression: ownership, Message: "workspace manager may only mutate the installation's reclaim reader"},
					{Expression: "request.operation == 'DELETE' || (" + shape + ")", Message: "workspace reclaim reader must use the exact read-only capability shape"},
				},
			},
		}
		binding := &admission.ValidatingAdmissionPolicyBinding{TypeMeta: meta.TypeMeta{APIVersion: "admissionregistration.k8s.io/v1", Kind: "ValidatingAdmissionPolicyBinding"}, ObjectMeta: meta.ObjectMeta{Name: name}, Spec: admission.ValidatingAdmissionPolicyBindingSpec{PolicyName: name, ValidationActions: []admission.ValidationAction{admission.Deny}}}
		return policy, binding
	}
	role, roleBinding := makePolicy(roleName, "clusterroles", strings.Join(canonicalRules, " && "))
	binding, bindingBinding := makePolicy(bindingName, "clusterrolebindings", strings.Join(canonicalBinding, " && "))
	return []runtime.Object{role, roleBinding, binding, bindingBinding}, nil
}

func workspaceManagementAdmissionNames(namespace string) (string, string) {
	return namespace + "-cap-reader", namespace + "-cap-binding"
}

// Exact policy and binding content, rather than a name-only existence check.
// The read-only inspection credential has no admission mutation authority.
type WorkspaceAdmissionReader struct {
	Policies interface {
		Get(context.Context, string, meta.GetOptions) (*admission.ValidatingAdmissionPolicy, error)
	}
	Bindings interface {
		Get(context.Context, string, meta.GetOptions) (*admission.ValidatingAdmissionPolicyBinding, error)
	}
}

func (r WorkspaceAdmissionReader) Check(ctx context.Context, expected []runtime.Object) error {
	if r.Policies == nil || r.Bindings == nil || len(expected) < 2 || len(expected)%2 != 0 {
		return ErrUncertain
	}
	// Require one distinct denying binding for each expected policy, not
	// merely an even number of objects.
	policies, bindings := map[string]bool{}, map[string]bool{}
	for _, o := range expected {
		switch v := o.(type) {
		case *admission.ValidatingAdmissionPolicy:
			if v == nil || v.Name == "" || policies[v.Name] {
				return ErrUncertain
			}
			policies[v.Name] = true
		case *admission.ValidatingAdmissionPolicyBinding:
			if v == nil || v.Name == "" || v.Spec.PolicyName != v.Name || bindings[v.Name] || len(v.Spec.ValidationActions) != 1 || v.Spec.ValidationActions[0] != admission.Deny {
				return ErrUncertain
			}
			bindings[v.Name] = true
		default:
			return ErrUncertain
		}
	}
	if len(policies) != len(bindings) {
		return ErrUncertain
	}
	for name := range policies {
		if !bindings[name] {
			return ErrUncertain
		}
	}
	for _, o := range expected {
		switch v := o.(type) {
		case *admission.ValidatingAdmissionPolicy:
			actual, e := r.Policies.Get(ctx, v.Name, meta.GetOptions{})
			if e != nil || actual == nil || actual.Name != v.Name || actual.DeletionTimestamp != nil || actual.UID == "" || !apiequality.Semantic.DeepEqual(actual.Spec, v.Spec) || actual.Status.ObservedGeneration != actual.Generation || actual.Status.TypeChecking == nil || len(actual.Status.TypeChecking.ExpressionWarnings) > 0 {
				return ErrUncertain
			}
		case *admission.ValidatingAdmissionPolicyBinding:
			actual, e := r.Bindings.Get(ctx, v.Name, meta.GetOptions{})
			if e != nil || actual == nil || actual.Name != v.Name || actual.DeletionTimestamp != nil || actual.UID == "" || !apiequality.Semantic.DeepEqual(actual.Spec, v.Spec) {
				return ErrUncertain
			}
		default:
			return ErrUncertain
		}
	}
	return nil
}
