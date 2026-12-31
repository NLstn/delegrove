package kubernetes

import (
	"context"
	"fmt"
	"sync"

	core "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	nodev1 "k8s.io/api/node/v1"
	rbac "k8s.io/api/rbac/v1"
	scheduling "k8s.io/api/scheduling/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// Objects renders a reviewable installation baseline. It does not configure
// the CRI runtime, CNI/host firewall, kubelet PID limits or the gateway pods.
// Do not apply it to a shared namespace or grant this Role to a workload.
func (p Policy) Objects(controllerNamespace, controllerAccount string) ([]runtime.Object, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if !nameOK(controllerNamespace) || !nameOK(controllerAccount) || controllerNamespace == p.Namespace {
		return nil, fmt.Errorf("a distinct trusted controller service account is required")
	}
	role := &rbac.Role{
		TypeMeta:   meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"},
		ObjectMeta: meta.ObjectMeta{Namespace: p.Namespace, Name: "delegrove-sandbox-controller"},
		Rules: []rbac.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create", "get", "list", "patch", "delete"}},
			{APIGroups: []string{""}, Resources: []string{"pods/log"}, Verbs: []string{"get"}},
			{APIGroups: []string{""}, Resources: []string{"serviceaccounts"}, ResourceNames: []string{ServiceAccount}, Verbs: []string{"get"}},
			{APIGroups: []string{"networking.k8s.io"}, Resources: []string{"networkpolicies"}, Verbs: []string{"get", "list"}},
		},
	}
	binding := &rbac.RoleBinding{
		TypeMeta:   meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding"},
		ObjectMeta: meta.ObjectMeta{Namespace: p.Namespace, Name: role.Name},
		RoleRef:    rbac.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: role.Name},
		Subjects:   []rbac.Subject{{Kind: "ServiceAccount", Namespace: controllerNamespace, Name: controllerAccount}},
	}
	// The verifier needs read access to precisely these cluster resources.
	// No node access, cluster mutation, Secrets, exec or port forwarding.
	reader := &rbac.ClusterRole{
		TypeMeta:   meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole"},
		ObjectMeta: meta.ObjectMeta{Name: p.Namespace + "-verifier"},
		Rules: []rbac.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{p.Namespace}, Verbs: []string{"get"}},
			{APIGroups: []string{"node.k8s.io"}, Resources: []string{"runtimeclasses"}, ResourceNames: []string{p.RuntimeClass}, Verbs: []string{"get"}},
			{APIGroups: []string{"scheduling.k8s.io"}, Resources: []string{"priorityclasses"}, ResourceNames: []string{p.PriorityClass().Name}, Verbs: []string{"get"}},
		},
	}
	readerBinding := &rbac.ClusterRoleBinding{
		TypeMeta:   meta.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRoleBinding"},
		ObjectMeta: meta.ObjectMeta{Name: reader.Name},
		RoleRef:    rbac.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: reader.Name},
		Subjects:   binding.Subjects,
	}
	policies := p.NetworkPolicies()
	return []runtime.Object{p.NamespaceObject(), p.WorkloadAccount(), p.PriorityClass(), policies[0], policies[1], role, binding, reader, readerBinding}, nil
}

// CheckStatic verifies expected API state. NetworkPolicy allows are additive;
// refuse extra policies even if an administrator believes they are harmless.
// Successful static verification is NOT permission to run untrusted sessions.
func (p Policy) CheckStatic(ns *core.Namespace, sa *core.ServiceAccount, policies []netv1.NetworkPolicy, rc *nodev1.RuntimeClass, pc *scheduling.PriorityClass) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if ns == nil || ns.Name != p.Namespace || ns.DeletionTimestamp != nil || ns.Status.Phase != core.NamespaceActive {
		return fmt.Errorf("sandbox namespace unavailable")
	}
	for k, v := range p.NamespaceObject().Labels {
		if ns.Labels[k] != v {
			return fmt.Errorf("sandbox namespace lacks pinned restricted Pod Security Admission: %s", k)
		}
	}
	if sa == nil || sa.Namespace != p.Namespace || sa.Name != ServiceAccount || sa.DeletionTimestamp != nil ||
		sa.AutomountServiceAccountToken == nil || *sa.AutomountServiceAccountToken ||
		len(sa.Secrets) != 0 || len(sa.ImagePullSecrets) != 0 {
		return fmt.Errorf("sandbox service account may carry credentials")
	}
	if err := p.ValidateRuntimeClass(rc); err != nil {
		return err
	}
	if err := p.ValidatePriorityClass(pc); err != nil {
		return err
	}
	expected := p.NetworkPolicies()
	if len(policies) != len(expected) {
		return fmt.Errorf("unexpected network policy count in dedicated namespace")
	}
	for _, want := range expected {
		found := false
		for _, got := range policies {
			if got.Name == want.Name && got.Namespace == want.Namespace && got.DeletionTimestamp == nil &&
				apiequality.Semantic.DeepEqual(got.Spec, want.Spec) {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("network policy %s does not match the restricted baseline", want.Name)
		}
	}
	return nil
}

// InstallationReader contains only the read permissions required to verify
// live Kubernetes installation objects. It never writes cluster policy.
type InstallationReader struct {
	Namespaces interface {
		Get(context.Context, string, meta.GetOptions) (*core.Namespace, error)
	}
	ServiceAccounts interface {
		Get(context.Context, string, meta.GetOptions) (*core.ServiceAccount, error)
	}
	NetworkPolicies interface {
		List(context.Context, meta.ListOptions) (*netv1.NetworkPolicyList, error)
	}
	RuntimeClasses interface {
		Get(context.Context, string, meta.GetOptions) (*nodev1.RuntimeClass, error)
	}
	PriorityClasses interface {
		Get(context.Context, string, meta.GetOptions) (*scheduling.PriorityClass, error)
	}
}

// RecheckInstallation verifies current admission and network-policy objects
// before a new external create or activation. It does NOT prove actual
// runtime/CNI/host enforcement; the separate installation probe is required.
// Cleanup of previously bound workloads must not depend on these policies
// still matching, only on the persisted namespace/Pod identity.
func (c *Controller) RecheckInstallation(ctx context.Context, r InstallationReader) (string, error) {
	if r.Namespaces == nil || r.ServiceAccounts == nil || r.NetworkPolicies == nil || r.RuntimeClasses == nil || r.PriorityClasses == nil {
		return "", ErrUncertain
	}
	p := c.policy
	ns, err := r.Namespaces.Get(ctx, p.Namespace, meta.GetOptions{})
	if err != nil {
		return "", err
	}
	// Preserve the namespace-first read. These four independent, read-only
	// API requests do not depend on one another. Overlap their network waits,
	// but require every fresh response before the exact same static checks.
	// No observation is cached, skipped, or reused between launch guards.
	readCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var sa *core.ServiceAccount
	var ps *netv1.NetworkPolicyList
	var rc *nodev1.RuntimeClass
	var pc *scheduling.PriorityClass
	var group sync.WaitGroup
	var first sync.Once
	var readErr error
	read := func(fn func() error) {
		group.Add(1)
		go func() {
			defer group.Done()
			if e := fn(); e != nil {
				first.Do(func() { readErr = e; cancel() })
			}
		}()
	}
	read(func() error {
		var e error
		sa, e = r.ServiceAccounts.Get(readCtx, ServiceAccount, meta.GetOptions{})
		return e
	})
	read(func() error { var e error; ps, e = r.NetworkPolicies.List(readCtx, meta.ListOptions{}); return e })
	read(func() error {
		var e error
		rc, e = r.RuntimeClasses.Get(readCtx, p.RuntimeClass, meta.GetOptions{})
		return e
	})
	read(func() error {
		var e error
		pc, e = r.PriorityClasses.Get(readCtx, p.PriorityClass().Name, meta.GetOptions{})
		return e
	})
	group.Wait()
	if readErr != nil {
		return "", readErr
	}
	if err = ctx.Err(); err != nil {
		return "", err
	}
	if ps == nil {
		return "", ErrUncertain
	}
	if err = p.CheckStatic(ns, sa, ps.Items, rc, pc); err != nil {
		return "", err
	}
	if ns.UID == "" || rc.UID != c.runtime.UID || rc.DeletionTimestamp != nil ||
		!apiequality.Semantic.DeepEqual(rc.Scheduling, c.runtime.Scheduling) || !apiequality.Semantic.DeepEqual(rc.Overhead, c.runtime.Overhead) {
		return "", ErrUncertain
	}
	return string(ns.UID), nil
}
