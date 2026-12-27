package kubernetes

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	authorization "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	authclient "k8s.io/client-go/kubernetes/typed/authorization/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	netclient "k8s.io/client-go/kubernetes/typed/networking/v1"
	nodeclient "k8s.io/client-go/kubernetes/typed/node/v1"
	rbacclient "k8s.io/client-go/kubernetes/typed/rbac/v1"
	schedulingclient "k8s.io/client-go/kubernetes/typed/scheduling/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// This optional test is for an ephemeral, loopback-only Kubernetes API server
// with no scheduler or kubelets (such as envtest). It tests real admission,
// not runtime/network isolation. Never point it at an existing cluster.
func TestDisposableAPIServer(t *testing.T) {
	path := os.Getenv("DELEGROVE_TEST_KUBECONFIG")
	if path == "" {
		t.Skip("no disposable envtest API server")
	}
	const contextName = "delegrove-local-envtest"
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(&clientcmd.ClientConfigLoadingRules{ExplicitPath: path}, &clientcmd.ConfigOverrides{CurrentContext: contextName}).ClientConfig()
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(cfg.Host)
	if err != nil || u.Scheme != "https" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() || cfg.TLSClientConfig.Insecure {
		t.Fatal("only the disposable TLS loopback API server is allowed")
	}
	cfg.Timeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	c, err := coreclient.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	n, err := netclient.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r, err := nodeclient.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	priority, err := schedulingclient.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := c.Nodes().List(ctx, meta.ListOptions{})
	if err != nil || len(nodes.Items) != 0 {
		t.Fatal("disposable API server must have no nodes", err)
	}
	p := testPolicy()
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	p.Namespace = "delegrove-sandbox-" + suffix
	p.RuntimeClass = "delegrove-gvisor-" + suffix
	ns, err := c.Namespaces().Create(ctx, p.NamespaceObject(), meta.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sa, err := c.ServiceAccounts(p.Namespace).Create(ctx, p.WorkloadAccount(), meta.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, np := range p.NetworkPolicies() {
		if _, err = n.NetworkPolicies(p.Namespace).Create(ctx, np, meta.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	rc, err := r.RuntimeClasses().Create(ctx, testClass(p), meta.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pc, err := priority.PriorityClasses().Create(ctx, p.PriorityClass(), meta.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Confirm objects as actually stored by the API rather than a local schema.
	policies, err := n.NetworkPolicies(p.Namespace).List(ctx, meta.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = p.CheckStatic(ns, sa, policies.Items, rc, pc); err != nil {
		t.Fatal(err)
	}
	// Verify the actual rendered RBAC boundary with a separate synthetic
	// controller identity and impersonation on the disposable API server.
	controllerNS := "delegrove-control-" + suffix
	if _, err = c.Namespaces().Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: controllerNS}}, meta.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err = c.ServiceAccounts(controllerNS).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: "verifier"}}, meta.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	rbacAPI, err := rbacclient.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	objects, err := p.Objects(controllerNS, "verifier")
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range objects {
		switch obj := o.(type) {
		case *rbac.Role:
			_, err = rbacAPI.Roles(p.Namespace).Create(ctx, obj, meta.CreateOptions{})
		case *rbac.RoleBinding:
			_, err = rbacAPI.RoleBindings(p.Namespace).Create(ctx, obj, meta.CreateOptions{})
		case *rbac.ClusterRole:
			_, err = rbacAPI.ClusterRoles().Create(ctx, obj, meta.CreateOptions{})
		case *rbac.ClusterRoleBinding:
			_, err = rbacAPI.ClusterRoleBindings().Create(ctx, obj, meta.CreateOptions{})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	as := func(ns, name string) *rest.Config {
		x := rest.CopyConfig(cfg)
		x.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:" + ns + ":" + name, Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"}}
		return x
	}
	controlCfg := as(controllerNS, "verifier")
	controlAPI, err := coreclient.NewForConfig(controlCfg)
	if err != nil {
		t.Fatal(err)
	}
	controlAuth, err := authclient.NewForConfig(controlCfg)
	if err != nil {
		t.Fatal(err)
	}
	workloadAuth, err := authclient.NewForConfig(as(p.Namespace, ServiceAccount))
	if err != nil {
		t.Fatal(err)
	}
	allowed := func(client authclient.AuthorizationV1Interface, attr authorization.ResourceAttributes) bool {
		t.Helper()
		result, err := client.SelfSubjectAccessReviews().Create(ctx, &authorization.SelfSubjectAccessReview{Spec: authorization.SelfSubjectAccessReviewSpec{ResourceAttributes: &attr}}, meta.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return result.Status.Allowed
	}
	for i := 0; i < 30; i++ {
		if allowed(controlAuth, authorization.ResourceAttributes{Namespace: p.Namespace, Verb: "create", Resource: "pods"}) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, attr := range []authorization.ResourceAttributes{
		{Namespace: p.Namespace, Verb: "list", Resource: "secrets"},
		{Namespace: p.Namespace, Verb: "create", Resource: "pods", Subresource: "exec"},
		{Namespace: p.Namespace, Verb: "update", Resource: "pods", Subresource: "ephemeralcontainers"},
		{Namespace: controllerNS, Verb: "create", Resource: "pods"},
		{Group: "node.k8s.io", Verb: "patch", Resource: "runtimeclasses", Name: p.RuntimeClass},
		{Namespace: p.Namespace, Verb: "create", Resource: "serviceaccounts", Subresource: "token"},
	} {
		if allowed(controlAuth, attr) {
			t.Fatalf("controller unexpectedly authorized: %+v", attr)
		}
		if allowed(workloadAuth, attr) {
			t.Fatalf("workload unexpectedly authorized: %+v", attr)
		}
	}
	if allowed(workloadAuth, authorization.ResourceAttributes{Namespace: p.Namespace, Verb: "get", Resource: "pods"}) {
		t.Fatal("workload can inspect Pods")
	}
	if _, err = controlAPI.Secrets(p.Namespace).List(ctx, meta.ListOptions{}); !apierrors.IsForbidden(err) {
		t.Fatal("real Secrets API not denied", err)
	}
	if _, err = controlAPI.Namespaces().Get(ctx, p.Namespace, meta.GetOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err = controlAPI.ServiceAccounts(p.Namespace).Get(ctx, ServiceAccount, meta.GetOptions{}); err != nil {
		t.Fatal(err)
	}
	api := controlAPI.Pods(p.Namespace)
	controller, err := NewController(api, p, rc)
	if err != nil {
		t.Fatal(err)
	}
	a := testAttempt()
	h, err := controller.Prepare(ctx, a, holdProbe())
	if err != nil {
		if h.Name != "" {
			if got, e := api.Get(ctx, h.Name, meta.GetOptions{}); e == nil {
				t.Logf("API defaulted spec: %+v", got.Spec)
			}
		}
		t.Fatal(err)
	}
	same, err := controller.Prepare(ctx, a, holdProbe())
	if err != nil || same != h {
		t.Fatal("same gated attempt adoption failed", err)
	}
	if err = controller.Activate(ctx, h, a, holdProbe()); err != nil {
		t.Fatal(err)
	}
	got, err := controller.Observe(ctx, h)
	if err != nil || len(got.Spec.SchedulingGates) != 0 || got.Spec.NodeName != "" {
		t.Fatal("unexpected gate/node", err)
	}
	if err = controller.Cancel(ctx, h); err != nil {
		t.Fatal(err)
	}
	if ok, err := controller.ReleaseTerminated(ctx, h); ok || err != ErrNotTerminated {
		t.Fatalf("unscheduled pod unexpectedly released: %v", err)
	}
	// Inject explicit synthetic terminal status as the admin fixture only,
	// then exercise the actual finalizer patch and disappearance path under
	// the restricted controller. This is API behavior, not a kubelet test.
	got, err = c.Pods(p.Namespace).Get(ctx, h.Name, meta.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	terminal(got)
	if _, err = c.Pods(p.Namespace).UpdateStatus(ctx, got, meta.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if ok, err := controller.ReleaseTerminated(ctx, h); !ok || err != nil {
		t.Fatalf("API finalizer cleanup failed: %v", err)
	}
	// No scheduler, kubelet or workload exists. Verify actual PodSecurity
	// Admission rejects a privileged test Pod (no reliance on local lint).
	bad, err := BuildProbePod(p, testAttempt(), holdProbe())
	if err != nil {
		t.Fatal(err)
	}
	bad.Spec.Containers[0].SecurityContext.Privileged = ptr(true)
	bad.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = ptr(true)
	bad.Spec.HostNetwork = true
	if _, err = api.Create(ctx, bad, meta.CreateOptions{}); !apierrors.IsForbidden(err) {
		t.Fatal("restricted Pod Security Admission did not reject privileged pod", err)
	}
	// Deliberately add an additive policy and ensure the real API state fails
	// installation verification. The server is disposed by the test harness.
	if _, err = n.NetworkPolicies(p.Namespace).Create(ctx, &netv1.NetworkPolicy{ObjectMeta: meta.ObjectMeta{Name: "unexpected", Namespace: p.Namespace}, Spec: netv1.NetworkPolicySpec{PodSelector: meta.LabelSelector{}, PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeEgress}, Egress: []netv1.NetworkPolicyEgressRule{{}}}}, meta.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	policies, err = n.NetworkPolicies(p.Namespace).List(ctx, meta.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if p.CheckStatic(ns, sa, policies.Items, rc, pc) == nil {
		t.Fatal("additive allow accepted")
	}
	fmt.Fprintln(os.Stdout, "real Kubernetes API admission, restricted RBAC, gated activation, and synthetic terminal cleanup passed; no actual node or workload")
}
