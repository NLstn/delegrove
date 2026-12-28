package kubernetes

import (
	"fmt"
	"strconv"
	"strings"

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

// WorkspacePhaseAccessObjects gives a separate trusted controller only Pod
// and immutable phase Secret operations within the dedicated namespace. The
// named get/patch/delete permissions are restricted to the exact two phase
// names. Kubernetes RBAC cannot restrict top-level create by resourceNames;
// use a dedicated installation/namespace and admission policy as well.
// No list/watch, exec, attach, logs, Secret update or workload service-account
// API privileges are granted.
func WorkspacePhaseAccessObjects(p WorkspacePlan, controllerNamespace, controllerAccount string) ([]runtime.Object, error) {
	if !p.valid() || !nameOK(controllerNamespace) || !nameOK(controllerAccount) || controllerNamespace == p.Namespace {
		return nil, fmt.Errorf("valid pinned workspace and separate phase identity required")
	}
	base := "dg-" + strings.ReplaceAll(p.ExecutionID.String(), "-", "") + "-" + strconv.FormatInt(p.LaunchFence, 10)
	names := []string{base + "-s", base + "-c"}
	secretNames := []string{names[0] + "-transfer", names[1] + "-transfer"}
	name := "delegrove-phase-" + p.ClaimName()
	subject := rbac.Subject{Kind: "ServiceAccount", Namespace: controllerNamespace, Name: controllerAccount}
	role := &rbac.Role{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: p.Namespace}, Rules: []rbac.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"}},
		{APIGroups: []string{""}, Resources: []string{"pods"}, ResourceNames: names, Verbs: []string{"get", "patch", "delete"}},
		{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"create"}},
		{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: secretNames, Verbs: []string{"get", "delete"}},
	}}
	binding := &rbac.RoleBinding{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: p.Namespace}, RoleRef: rbac.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: name}, Subjects: []rbac.Subject{subject}}
	return []runtime.Object{role, binding}, nil
}

// WorkspaceAgentAccessObjects restricts a separate trusted agent controller
// to one exact agent Pod and its immutable projected Secret. As with the
// transfer actor, top-level create cannot be name-restricted by RBAC.
func WorkspaceAgentAccessObjects(p WorkspacePlan, controllerNamespace, controllerAccount string) ([]runtime.Object, error) {
	if !p.valid() || !nameOK(controllerNamespace) || !nameOK(controllerAccount) || controllerNamespace == p.Namespace {
		return nil, fmt.Errorf("valid pinned workspace and separate agent identity required")
	}
	pod := "dg-" + strings.ReplaceAll(p.ExecutionID.String(), "-", "") + "-" + strconv.FormatInt(p.LaunchFence, 10)
	name := "delegrove-agent-" + p.ClaimName()
	subject := rbac.Subject{Kind: "ServiceAccount", Namespace: controllerNamespace, Name: controllerAccount}
	role := &rbac.Role{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: p.Namespace}, Rules: []rbac.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"}},
		{APIGroups: []string{""}, Resources: []string{"pods"}, ResourceNames: []string{pod}, Verbs: []string{"get", "patch", "delete"}},
		{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"create"}},
		{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{workspaceAgentSecretName(pod)}, Verbs: []string{"get", "delete"}},
	}}
	binding := &rbac.RoleBinding{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: p.Namespace}, RoleRef: rbac.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: name}, Subjects: []rbac.Subject{subject}}
	return []runtime.Object{role, binding}, nil
}
