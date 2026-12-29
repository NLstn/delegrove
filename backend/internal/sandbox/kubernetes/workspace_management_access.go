package kubernetes

import (
	"fmt"
	"strings"

	"github.com/google/uuid"
	rbac "k8s.io/api/rbac/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

// WorkspaceManagementAccessObjects renders the trusted disposable capability
// manager's static rights, not the queue worker's or an agent's rights. It
// possesses the underlying runner-namespace permissions so it can create
// and bind narrower phase/reclaim roles without RBAC escalate or bind grants.
// Dynamic-name cluster-role creation/removal cannot be name constrained by
// RBAC; independently install and verify the corresponding admission guard.
// Use only a dedicated disposable runner cluster, never a shared one.
func WorkspaceManagementAccessObjects(template WorkspacePlan, controlNamespace string, controlUID types.UID, managerNamespace, managerAccount string) ([]runtime.Object, error) {
	if template.ExecutionID != uuid.Nil || template.LaunchFence != 0 || template.SizeMiB != 0 {
		return nil, ErrUncertain
	}
	p := template
	p.ExecutionID, p.LaunchFence, p.SizeMiB = uuid.New(), 1, 1
	id, e := uuid.Parse(string(controlUID))
	if e != nil || id == uuid.Nil || id.String() != string(controlUID) {
		return nil, ErrUncertain
	}
	if !p.valid() || !nameOK(controlNamespace) || !strings.HasPrefix(controlNamespace, "delegrove-workspace-control-") || controlUID == "" || controlUID == p.NamespaceUID || !nameOK(managerNamespace) || !nameOK(managerAccount) || managerNamespace == p.Namespace || managerNamespace == controlNamespace || controlNamespace == p.Namespace {
		return nil, ErrUncertain
	}
	name := p.Namespace + "-capability-manager"
	if len(name) > 63 {
		return nil, ErrUncertain
	}
	subjects := []rbac.Subject{{Kind: "ServiceAccount", Namespace: managerNamespace, Name: managerAccount}}
	roleBinding := func(role *rbac.Role) *rbac.RoleBinding {
		return &rbac.RoleBinding{TypeMeta: meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding"}, ObjectMeta: meta.ObjectMeta{Name: role.Name, Namespace: role.Namespace}, RoleRef: rbac.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: role.Name}, Subjects: subjects}
	}
	sandbox := &rbac.Role{TypeMeta: meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"}, ObjectMeta: meta.ObjectMeta{Name: name, Namespace: p.Namespace}, Rules: []rbac.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create", "get", "list", "patch", "delete"}},
		{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"create", "get", "delete"}},
		{APIGroups: []string{""}, Resources: []string{"persistentvolumeclaims"}, Verbs: []string{"get", "delete", "patch"}},
		{APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"roles", "rolebindings"}, Verbs: []string{"create", "get", "delete"}},
	}}
	accounts := &rbac.Role{TypeMeta: meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"}, ObjectMeta: meta.ObjectMeta{Name: name, Namespace: controlNamespace}, Rules: []rbac.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"serviceaccounts"}, Verbs: []string{"create", "get", "delete"}},
		{APIGroups: []string{""}, Resources: []string{"serviceaccounts/token"}, Verbs: []string{"create"}},
	}}
	cluster := &rbac.ClusterRole{TypeMeta: meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole"}, ObjectMeta: meta.ObjectMeta{Name: name}, Rules: []rbac.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{p.Namespace, controlNamespace}, Verbs: []string{"get"}},
		{APIGroups: []string{""}, Resources: []string{"persistentvolumes"}, Verbs: []string{"get"}},
		{APIGroups: []string{"storage.k8s.io"}, Resources: []string{"storageclasses"}, ResourceNames: []string{p.Storage.ClassName}, Verbs: []string{"get"}},
		{APIGroups: []string{"storage.k8s.io"}, Resources: []string{"csidrivers"}, ResourceNames: []string{p.Storage.DriverName}, Verbs: []string{"get"}},
		{APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"clusterroles", "clusterrolebindings"}, Verbs: []string{"create", "get", "delete"}},
		{APIGroups: []string{"authorization.k8s.io"}, Resources: []string{"subjectaccessreviews"}, Verbs: []string{"create"}},
	}}
	binding := &rbac.ClusterRoleBinding{TypeMeta: meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRoleBinding"}, ObjectMeta: meta.ObjectMeta{Name: name}, RoleRef: rbac.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: name}, Subjects: subjects}
	return []runtime.Object{sandbox, roleBinding(sandbox), accounts, roleBinding(accounts), cluster, binding}, nil
}

// WorkspaceInspectionAccessObjects is only the immutable namespace/storage
// pin reader. Never grant this identity any provisioning or workload rights.
func WorkspaceInspectionAccessObjects(template WorkspacePlan, trustedNamespace, account string) ([]runtime.Object, error) {
	if template.ExecutionID != uuid.Nil || template.LaunchFence != 0 || template.SizeMiB != 0 {
		return nil, ErrUncertain
	}
	p := template
	p.ExecutionID, p.LaunchFence, p.SizeMiB = uuid.New(), 1, 1
	if !p.valid() || !nameOK(trustedNamespace) || !nameOK(account) || trustedNamespace == p.Namespace {
		return nil, fmt.Errorf("separate pinned workspace inspection identity required")
	}
	name := p.Namespace + "-storage-inspector"
	if len(name) > 63 {
		return nil, ErrUncertain
	}
	role := &rbac.ClusterRole{TypeMeta: meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole"}, ObjectMeta: meta.ObjectMeta{Name: name}, Rules: []rbac.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{p.Namespace}, Verbs: []string{"get"}},
		{APIGroups: []string{"storage.k8s.io"}, Resources: []string{"storageclasses"}, ResourceNames: []string{p.Storage.ClassName}, Verbs: []string{"get"}},
		{APIGroups: []string{"storage.k8s.io"}, Resources: []string{"csidrivers"}, ResourceNames: []string{p.Storage.DriverName}, Verbs: []string{"get"}},
		{APIGroups: []string{"admissionregistration.k8s.io"}, Resources: []string{"validatingadmissionpolicies", "validatingadmissionpolicybindings"}, ResourceNames: []string{p.Namespace + "-cap-reader"}, Verbs: []string{"get"}},
		{APIGroups: []string{"admissionregistration.k8s.io"}, Resources: []string{"validatingadmissionpolicies", "validatingadmissionpolicybindings"}, ResourceNames: []string{p.Namespace + "-cap-binding"}, Verbs: []string{"get"}},
	}}
	podCreate, podUpdate, secretCreate := workspaceRuntimeAdmissionNames(p.Namespace)
	for _, name := range []string{podCreate, podUpdate, secretCreate} {
		if len(name) > 63 {
			return nil, ErrUncertain
		}
		role.Rules = append(role.Rules, rbac.PolicyRule{APIGroups: []string{"admissionregistration.k8s.io"}, Resources: []string{"validatingadmissionpolicies", "validatingadmissionpolicybindings"}, ResourceNames: []string{name}, Verbs: []string{"get"}})
	}
	binding := &rbac.ClusterRoleBinding{TypeMeta: meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRoleBinding"}, ObjectMeta: meta.ObjectMeta{Name: name}, RoleRef: rbac.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: name}, Subjects: []rbac.Subject{{Kind: "ServiceAccount", Namespace: trustedNamespace, Name: account}}}
	return []runtime.Object{role, binding}, nil
}
