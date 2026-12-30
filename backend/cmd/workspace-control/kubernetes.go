package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	authentication "k8s.io/api/authentication/v1"
	authorization "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

var errKubernetes = errors.New("disposable Kubernetes identities, access or installation preflight failed")

func directClient(cfg *rest.Config) (*kubernetes.Clientset, error) {
	// Only the explicit prevalidated bearer and API CA/origin, never ambient
	// credentials, kubeconfig dynamic auth, HTTP proxies or redirects.
	if cfg == nil || cfg.Insecure || cfg.BearerToken == "" || kube.ValidateWorkspaceCapabilityEndpoint(cfg.Host, cfg.CAData) != nil {
		return nil, errKubernetes
	}
	copy := rest.CopyConfig(cfg)
	copy.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	h, e := rest.HTTPClientFor(copy)
	if e != nil {
		return nil, errKubernetes
	}
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c, e := kubernetes.NewForConfigAndClient(copy, h)
	if e != nil {
		return nil, errKubernetes
	}
	return c, nil
}
func requireAccount(ctx context.Context, c *kubernetes.Clientset, a account) error {
	r, e := c.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authentication.SelfSubjectReview{}, meta.CreateOptions{})
	if e != nil || r == nil || r.Status.UserInfo.Username != a.username() {
		return errKubernetes
	}
	for _, g := range r.Status.UserInfo.Groups {
		if g == "system:masters" {
			return errKubernetes
		}
	}
	return nil
}

type accessCheck struct {
	allow                                       bool
	group, resource, sub, verb, namespace, name string
}

func requireAccess(ctx context.Context, c *kubernetes.Clientset, checks []accessCheck) error {
	for _, x := range checks {
		r, e := c.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authorization.SelfSubjectAccessReview{Spec: authorization.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorization.ResourceAttributes{Group: x.group, Resource: x.resource, Subresource: x.sub, Verb: x.verb, Namespace: x.namespace, Name: x.name}}}, meta.CreateOptions{})
		if e != nil || r == nil || r.Status.EvaluationError != "" || r.Status.Allowed != x.allow {
			return errKubernetes
		}
	}
	return nil
}

// Check the exact static permissions we rendered, including a subresource
// for TokenRequest, instead of treating a broad wildcard as a requirement.
func accessForObjects(objects []runtime.Object) []accessCheck {
	var checks []accessCheck
	for _, object := range objects {
		var rules []rbac.PolicyRule
		var ns string
		switch v := object.(type) {
		case *rbac.Role:
			rules, ns = v.Rules, v.Namespace
		case *rbac.ClusterRole:
			rules = v.Rules
		default:
			continue
		}
		for _, rule := range rules {
			names := rule.ResourceNames
			if len(names) == 0 {
				names = []string{""}
			}
			for _, g := range rule.APIGroups {
				for _, resource := range rule.Resources {
					r, sub, _ := strings.Cut(resource, "/")
					for _, v := range rule.Verbs {
						for _, n := range names {
							checks = append(checks, accessCheck{true, g, r, sub, v, ns, n})
						}
					}
				}
			}
		}
	}
	return checks
}
func baseDenials(sandbox, identityNS, trustNS string) []accessCheck {
	return []accessCheck{
		{false, "", "nodes", "", "list", "", ""}, {false, "", "nodes", "", "patch", "", "dg-guard"}, {false, "", "namespaces", "", "create", "", ""}, {false, "", "namespaces", "", "delete", "", sandbox},
		{false, "", "pods", "exec", "create", sandbox, "dg-guard"}, {false, "", "pods", "attach", "create", sandbox, "dg-guard"}, {false, "", "pods", "portforward", "create", sandbox, "dg-guard"},
		{false, "", "pods", "", "create", identityNS, ""}, {false, "", "pods", "", "create", trustNS, ""}, {false, "", "pods", "", "create", "default", ""},
		{false, "", "secrets", "", "get", identityNS, "dg-guard"}, {false, "", "secrets", "", "list", identityNS, ""}, {false, "", "secrets", "", "get", trustNS, "dg-guard"}, {false, "", "secrets", "", "list", trustNS, ""},
		{false, "", "serviceaccounts", "token", "create", trustNS, "dg-guard"}, {false, "", "serviceaccounts", "token", "create", "default", "dg-guard"},
		{false, "rbac.authorization.k8s.io", "clusterroles", "", "escalate", "", ""}, {false, "rbac.authorization.k8s.io", "clusterroles", "", "bind", "", "cluster-admin"}, {false, "rbac.authorization.k8s.io", "roles", "", "escalate", sandbox, ""}, {false, "rbac.authorization.k8s.io", "rolebindings", "", "create", trustNS, ""}, {false, "rbac.authorization.k8s.io", "rolebindings", "", "create", "default", ""},
		{false, "", "users", "", "impersonate", "", ""}, {false, "", "groups", "", "impersonate", "", "system:masters"}, {false, "", "serviceaccounts", "", "impersonate", identityNS, "dg-guard"},
		{false, "admissionregistration.k8s.io", "validatingadmissionpolicies", "", "create", "", ""},
		{false, "admissionregistration.k8s.io", "validatingadmissionpolicies", "", "patch", "", "dg-guard"},
		{false, "admissionregistration.k8s.io", "validatingadmissionpolicies", "", "delete", "", "dg-guard"},
		{false, "admissionregistration.k8s.io", "validatingadmissionpolicybindings", "", "create", "", ""},
		{false, "admissionregistration.k8s.io", "validatingadmissionpolicybindings", "", "patch", "", "dg-guard"},
		{false, "admissionregistration.k8s.io", "validatingadmissionpolicybindings", "", "delete", "", "dg-guard"},
		{false, "networking.k8s.io", "networkpolicies", "", "create", sandbox, ""}, {false, "networking.k8s.io", "networkpolicies", "", "patch", sandbox, "dg-guard"}, {false, "node.k8s.io", "runtimeclasses", "", "patch", "", "dg-guard"}, {false, "storage.k8s.io", "storageclasses", "", "create", "", ""}, {false, "", "persistentvolumes", "", "list", "", ""}, {false, "", "persistentvolumes", "", "patch", "", "dg-guard"}, {false, "", "persistentvolumes", "", "delete", "", "dg-guard"},
	}
}
func roleChecks(c config) (management, inspection, probe []accessCheck, err error) {
	objects, e := kube.WorkspaceManagementAccessObjects(c.StorageTemplate, c.ControlNamespace, c.ControlNamespaceUID, c.ManagementAccount.Namespace, c.ManagementAccount.Name)
	if e != nil {
		return nil, nil, nil, errKubernetes
	}
	management = accessForObjects(objects)
	management = append(management, baseDenials(c.Sandbox.Namespace, c.ControlNamespace, c.ManagementAccount.Namespace)...)
	management = append(management, accessCheck{false, "", "secrets", "", "list", c.Sandbox.Namespace, ""}, accessCheck{false, "", "secrets", "", "update", c.Sandbox.Namespace, "dg-guard"}, accessCheck{false, "", "persistentvolumeclaims", "", "create", c.Sandbox.Namespace, ""})
	objects, e = kube.WorkspaceInspectionAccessObjects(c.StorageTemplate, c.InspectionAccount.Namespace, c.InspectionAccount.Name)
	if e != nil {
		return nil, nil, nil, errKubernetes
	}
	inspection = accessForObjects(objects)
	inspection = append(inspection, baseDenials(c.Sandbox.Namespace, c.ControlNamespace, c.InspectionAccount.Namespace)...)
	inspection = append(inspection, accessCheck{false, "", "pods", "", "create", c.Sandbox.Namespace, ""}, accessCheck{false, "", "secrets", "", "get", c.Sandbox.Namespace, "dg-guard"}, accessCheck{false, "", "persistentvolumeclaims", "", "create", c.Sandbox.Namespace, ""}, accessCheck{false, "", "persistentvolumeclaims", "", "delete", c.Sandbox.Namespace, "dg-guard"}, accessCheck{false, "", "persistentvolumes", "", "get", "", "dg-guard"}, accessCheck{false, "rbac.authorization.k8s.io", "roles", "", "create", c.Sandbox.Namespace, ""}, accessCheck{false, "rbac.authorization.k8s.io", "clusterroles", "", "create", "", ""})
	objects, e = c.Sandbox.Objects(c.ProbeAccount.Namespace, c.ProbeAccount.Name)
	if e != nil {
		return nil, nil, nil, errKubernetes
	}
	probe = accessForObjects(objects)
	probe = append(probe, baseDenials(c.Sandbox.Namespace, c.ControlNamespace, c.ProbeAccount.Namespace)...)
	probe = append(probe, accessCheck{false, "", "secrets", "", "get", c.Sandbox.Namespace, "dg-guard"}, accessCheck{false, "", "secrets", "", "create", c.Sandbox.Namespace, ""}, accessCheck{false, "", "persistentvolumeclaims", "", "create", c.Sandbox.Namespace, ""}, accessCheck{false, "rbac.authorization.k8s.io", "roles", "", "create", c.Sandbox.Namespace, ""}, accessCheck{false, "rbac.authorization.k8s.io", "clusterroles", "", "create", "", ""})
	return
}
func checkControlNamespace(ctx context.Context, manager *kubernetes.Clientset, c config) error {
	ns, e := manager.CoreV1().Namespaces().Get(ctx, c.ControlNamespace, meta.GetOptions{})
	if e != nil || ns == nil || ns.UID != c.ControlNamespaceUID || ns.Name != c.ControlNamespace || ns.DeletionTimestamp != nil || ns.Status.Phase != core.NamespaceActive || ns.Labels["delegrove.io/workspace-control"] != "true" {
		return errKubernetes
	}
	return nil
}
func inspectionAPI(client *kubernetes.Clientset, c config) kube.WorkspaceAPI {
	return kube.WorkspaceAPI{Namespaces: client.CoreV1().Namespaces(), Claims: client.CoreV1().PersistentVolumeClaims(c.Sandbox.Namespace), Volumes: client.CoreV1().PersistentVolumes(), Classes: client.StorageV1().StorageClasses(), Drivers: client.StorageV1().CSIDrivers()}
}
func preflightClients(ctx context.Context, c config, s startup) (*kubernetes.Clientset, kube.WorkspaceAPI, func(context.Context) error, error) {
	var zero kube.WorkspaceAPI
	management, inspection, probe, e := roleChecks(c)
	if e != nil {
		return nil, zero, nil, e
	}
	mgr, e := directClient(s.management)
	if e != nil {
		return nil, zero, nil, e
	}
	reader, e := directClient(s.inspection)
	if e != nil {
		return nil, zero, nil, e
	}
	verifier, e := directClient(s.probe)
	if e != nil {
		return nil, zero, nil, e
	}
	for _, x := range []struct {
		client  *kubernetes.Clientset
		account account
		checks  []accessCheck
	}{{mgr, c.ManagementAccount, management}, {reader, c.InspectionAccount, inspection}, {verifier, c.ProbeAccount, probe}} {
		if requireAccount(ctx, x.client, x.account) != nil || requireAccess(ctx, x.client, x.checks) != nil {
			return nil, zero, nil, errKubernetes
		}
	}
	if checkControlNamespace(ctx, mgr, c) != nil {
		return nil, zero, nil, errKubernetes
	}
	storage := inspectionAPI(reader, c)
	if storage.CheckWorkspaceInstallation(ctx, c.StorageTemplate) != nil {
		return nil, zero, nil, errKubernetes
	}
	expected, e := kube.WorkspaceManagementAdmissionObjects(c.StorageTemplate, c.ControlNamespace, c.ControlNamespaceUID, c.ManagementAccount.Namespace, c.ManagementAccount.Name)
	if e != nil {
		return nil, zero, nil, errKubernetes
	}
	runtimeExpected, e := c.runtimeAdmissionObjects()
	if e != nil {
		return nil, zero, nil, errKubernetes
	}
	admission := kube.WorkspaceAdmissionReader{Policies: reader.AdmissionregistrationV1().ValidatingAdmissionPolicies(), Bindings: reader.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings()}
	checkAdmission := func(ctx context.Context) error {
		namespace, e := reader.CoreV1().Namespaces().Get(ctx, c.Sandbox.Namespace, meta.GetOptions{})
		if e != nil || namespace == nil || namespace.UID != c.StorageTemplate.NamespaceUID || namespace.Labels[kube.WorkspaceRuntimeUIDLabel] != string(namespace.UID) {
			return errKubernetes
		}
		if e := admission.Check(ctx, expected); e != nil {
			return e
		}
		return admission.Check(ctx, runtimeExpected)
	}
	if checkAdmission(ctx) != nil {
		return nil, zero, nil, errKubernetes
	}
	return mgr, storage, checkAdmission, nil
}

// Render and live preflight use exactly the same explicit installation shape.
// A restored-capable control refuses ordinary policies (and vice versa).
func (c config) runtimeAdmissionObjects() ([]runtime.Object, error) {
	if c.RestoredInteractive {
		if c.OwnerManagement == nil {
			return nil, invalid
		}
		return kube.WorkspaceRestoredRuntimeAdmissionObjects(c.Sandbox, c.RuntimeImages, c.StorageTemplate, c.ControlNamespace, c.ControlNamespaceUID, c.ProbeAccount.Namespace, c.ProbeAccount.Name)
	}
	return kube.WorkspaceRuntimeAdmissionObjects(c.Sandbox, c.RuntimeImages, c.StorageTemplate, c.ControlNamespace, c.ControlNamespaceUID, c.ProbeAccount.Namespace, c.ProbeAccount.Name)
}
