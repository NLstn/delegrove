package kubernetes

import (
	"fmt"

	rbac "k8s.io/api/rbac/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// WorkspaceAccessObjects is opt-in and separate from the existing sandbox
// controller role. It grants only provisioning and attestation to a distinct
// trusted control-plane identity. PV names are assigned by the provisioner,
// so a cluster-scoped GET permission is unavoidable on this adapter; no PV
// list/watch/write, secret access, Pod create/exec, or cluster mutation.
// Use a dedicated runner cluster or separately review this read permission.
func WorkspaceAccessObjects(p WorkspacePlan, controllerNamespace, controllerAccount string) ([]runtime.Object, error) {
	if !p.valid() || !nameOK(controllerNamespace) || !nameOK(controllerAccount) || controllerNamespace == p.Namespace {
		return nil, fmt.Errorf("valid pinned workspace plan and separate trusted controller identity required")
	}
	subjects := []rbac.Subject{{Kind: "ServiceAccount", Namespace: controllerNamespace, Name: controllerAccount}}
	const roleName = "delegrove-workspace-provisioner"
	readerName := p.Namespace + "-workspace-reader"
	role := &rbac.Role{TypeMeta: meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"},
		ObjectMeta: meta.ObjectMeta{Namespace: p.Namespace, Name: roleName},
		Rules:      []rbac.PolicyRule{{APIGroups: []string{""}, Resources: []string{"persistentvolumeclaims"}, Verbs: []string{"create", "get"}}}}
	binding := &rbac.RoleBinding{TypeMeta: meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding"},
		ObjectMeta: meta.ObjectMeta{Namespace: p.Namespace, Name: roleName},
		RoleRef:    rbac.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: roleName}, Subjects: subjects}
	reader := &rbac.ClusterRole{TypeMeta: meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole"},
		ObjectMeta: meta.ObjectMeta{Name: readerName},
		Rules: []rbac.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{p.Namespace}, Verbs: []string{"get"}},
			{APIGroups: []string{""}, Resources: []string{"persistentvolumes"}, Verbs: []string{"get"}},
			{APIGroups: []string{"storage.k8s.io"}, Resources: []string{"storageclasses"}, ResourceNames: []string{p.Storage.ClassName}, Verbs: []string{"get"}},
			{APIGroups: []string{"storage.k8s.io"}, Resources: []string{"csidrivers"}, ResourceNames: []string{p.Storage.DriverName}, Verbs: []string{"get"}},
		}}
	readerBinding := &rbac.ClusterRoleBinding{TypeMeta: meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRoleBinding"},
		ObjectMeta: meta.ObjectMeta{Name: readerName},
		RoleRef:    rbac.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: readerName}, Subjects: subjects}
	return []runtime.Object{role, binding, reader, readerBinding}, nil
}

// WorkspaceReclaimAccessObjects gives a distinct trusted identity only the
// exact claim mutation and volume observation needed after durable stop proof.
// Pod listing is namespace-scoped, supplementary to the journal. Provisioning,
// Pod exec/mutation, secret access and cluster mutation remain denied.
func WorkspaceReclaimAccessObjects(p WorkspacePlan, b BoundWorkspace, controllerNamespace, controllerAccount string) ([]runtime.Object, error) {
	if !p.matchesBound(b) || !nameOK(controllerNamespace) || !nameOK(controllerAccount) || controllerNamespace == p.Namespace {
		return nil, fmt.Errorf("valid exact workspace and separate reclaim identity required")
	}
	name := "delegrove-reclaim-" + p.ClaimName()
	subjects := []rbac.Subject{{Kind: "ServiceAccount", Namespace: controllerNamespace, Name: controllerAccount}}
	role := &rbac.Role{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: p.Namespace}, Rules: []rbac.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"persistentvolumeclaims"}, ResourceNames: []string{b.Claim.Name}, Verbs: []string{"get", "delete", "patch"}},
		{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"list"}},
	}}
	binding := &rbac.RoleBinding{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: p.Namespace}, RoleRef: rbac.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: name}, Subjects: subjects}
	readerName := p.Namespace + "-" + name
	reader := &rbac.ClusterRole{ObjectMeta: meta.ObjectMeta{Name: readerName}, Rules: []rbac.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{p.Namespace}, Verbs: []string{"get"}},
		{APIGroups: []string{""}, Resources: []string{"persistentvolumes"}, ResourceNames: []string{b.PVName}, Verbs: []string{"get"}},
		{APIGroups: []string{"storage.k8s.io"}, Resources: []string{"storageclasses"}, ResourceNames: []string{p.Storage.ClassName}, Verbs: []string{"get"}},
		{APIGroups: []string{"storage.k8s.io"}, Resources: []string{"csidrivers"}, ResourceNames: []string{p.Storage.DriverName}, Verbs: []string{"get"}},
	}}
	readerBinding := &rbac.ClusterRoleBinding{ObjectMeta: meta.ObjectMeta{Name: readerName}, RoleRef: rbac.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: readerName}, Subjects: subjects}
	return []runtime.Object{role, binding, reader, readerBinding}, nil
}
