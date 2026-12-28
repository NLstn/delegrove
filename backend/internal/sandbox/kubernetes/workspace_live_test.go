package kubernetes

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	authentication "k8s.io/api/authentication/v1"
	authorization "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	storage "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	authclient "k8s.io/client-go/kubernetes/typed/authorization/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	nodeclient "k8s.io/client-go/kubernetes/typed/node/v1"
	rbacclient "k8s.io/client-go/kubernetes/typed/rbac/v1"
	schedulingclient "k8s.io/client-go/kubernetes/typed/scheduling/v1"
	storageclient "k8s.io/client-go/kubernetes/typed/storage/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const workspaceFixtureImage = "registry.k8s.io/e2e-test-images/busybox:1.36.1-1@sha256:a9155b13325b2abef48e71de77bb8ac015412a566829f621d06bfae5c699b1b9"

// The non-production upstream hostpath CSI driver runs only inside this
// disposable one-node kind cluster. This is a real API/CSI/scheduler/mount
// mounted inside an actual gVisor Pod; not a production storage or
// encryption attestation or CNI isolation test.
// Never point it at a personal/default/production cluster.
func TestWorkspaceLiveCSI(t *testing.T) {
	path := os.Getenv("DELEGROVE_WORKSPACE_FIXTURE_KUBECONFIG")
	if path == "" {
		t.Skip("no disposable CSI fixture cluster")
	}
	run := os.Getenv("GITHUB_RUN_ID") + "-" + os.Getenv("GITHUB_RUN_ATTEMPT")
	expectedContext := "kind-delegrove-workspace-ci-" + run
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		os.Getenv("GITHUB_RUN_ID") == "" || os.Getenv("GITHUB_RUN_ATTEMPT") == "" {
		t.Fatal("only disposable GitHub-hosted CI is permitted")
	}
	cfg, e := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(&clientcmd.ClientConfigLoadingRules{ExplicitPath: path}, &clientcmd.ConfigOverrides{CurrentContext: expectedContext}).ClientConfig()
	if e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse(cfg.Host)
	if e != nil || u.Scheme != "https" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() || cfg.TLSClientConfig.Insecure {
		t.Fatal("only pinned disposable TLS loopback API is permitted")
	}
	cfg.Timeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	admin, e := coreclient.NewForConfig(cfg)
	if e != nil {
		t.Fatal(e)
	}
	drivers, e := storageclient.NewForConfig(cfg)
	if e != nil {
		t.Fatal(e)
	}
	rb, e := rbacclient.NewForConfig(cfg)
	if e != nil {
		t.Fatal(e)
	}
	nodes, e := admin.Nodes().List(ctx, meta.ListOptions{})
	if e != nil || len(nodes.Items) != 1 || nodes.Items[0].Name != "delegrove-workspace-ci-"+run+"-control-plane" ||
		nodes.Items[0].Labels["delegrove.io/workspace-ci"] != "true" {
		t.Fatal("unexpected disposable node identity", e)
	}
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	policy := Policy{Namespace: "delegrove-sandbox-workspace-" + suffix}
	ns, e := admin.Namespaces().Create(ctx, policy.NamespaceObject(), meta.CreateOptions{})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = admin.ServiceAccounts(ns.Name).Create(ctx, policy.WorkloadAccount(), meta.CreateOptions{}); e != nil {
		t.Fatal(e)
	}
	controllerNS := "delegrove-workspace-control-" + suffix
	controlNamespace, e := admin.Namespaces().Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: controllerNS, Labels: map[string]string{workspaceControlLabel: "true"}}}, meta.CreateOptions{})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = admin.ServiceAccounts(controllerNS).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: "provisioner"}}, meta.CreateOptions{}); e != nil {
		t.Fatal(e)
	}
	sc, e := drivers.StorageClasses().Create(ctx, &storage.StorageClass{ObjectMeta: meta.ObjectMeta{Name: "delegrove-workspace-" + suffix}, Provisioner: "hostpath.csi.k8s.io",
		Parameters: map[string]string{"csi.storage.k8s.io/fstype": "ext4"}, ReclaimPolicy: ptr(core.PersistentVolumeReclaimDelete), VolumeBindingMode: ptr(storage.VolumeBindingImmediate), AllowVolumeExpansion: ptr(false)}, meta.CreateOptions{})
	if e != nil {
		t.Fatal(e)
	}
	driver, e := drivers.CSIDrivers().Get(ctx, sc.Provisioner, meta.GetOptions{})
	if e != nil {
		t.Fatal(e)
	}
	pin, e := InspectWorkspaceStorage(sc, driver, "ext4", 1024)
	if e != nil {
		t.Fatal("CSI configuration cannot be pinned", e)
	}
	plan := WorkspacePlan{Namespace: ns.Name, NamespaceUID: ns.UID, ExecutionID: uuid.New(), LaunchFence: 3, SizeMiB: 64, Storage: pin}
	objects, e := WorkspaceAccessObjects(plan, controllerNS, "provisioner")
	if e != nil {
		t.Fatal(e)
	}
	for _, o := range objects {
		switch v := o.(type) {
		case *rbac.Role:
			_, e = rb.Roles(ns.Name).Create(ctx, v, meta.CreateOptions{})
		case *rbac.RoleBinding:
			_, e = rb.RoleBindings(ns.Name).Create(ctx, v, meta.CreateOptions{})
		case *rbac.ClusterRole:
			_, e = rb.ClusterRoles().Create(ctx, v, meta.CreateOptions{})
		case *rbac.ClusterRoleBinding:
			_, e = rb.ClusterRoleBindings().Create(ctx, v, meta.CreateOptions{})
		default:
			t.Fatal("unreviewed role object")
		}
		if e != nil {
			t.Fatal(e)
		}
	}
	as := func(n, a string) *rest.Config {
		x := rest.CopyConfig(cfg)
		x.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:" + n + ":" + a, Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + n, "system:authenticated"}}
		return x
	}
	controlCfg := as(controllerNS, "provisioner")
	controller, e := coreclient.NewForConfig(controlCfg)
	if e != nil {
		t.Fatal(e)
	}
	csi, e := storageclient.NewForConfig(controlCfg)
	if e != nil {
		t.Fatal(e)
	}
	checkAuth := func(c *rest.Config, verb, group, resource, namespace, name string, want bool) {
		t.Helper()
		a, e := authclient.NewForConfig(c)
		if e != nil {
			t.Fatal(e)
		}
		resourceName, subresource, _ := strings.Cut(resource, "/")
		got, e := a.SelfSubjectAccessReviews().Create(ctx, &authorization.SelfSubjectAccessReview{Spec: authorization.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorization.ResourceAttributes{Verb: verb, Group: group, Resource: resourceName, Subresource: subresource, Namespace: namespace, Name: name}}}, meta.CreateOptions{})
		if e != nil || got.Status.Allowed != want {
			t.Fatal("unexpected RBAC for", verb, resource, namespace, name, e)
		}
	}
	checkAuth(controlCfg, "create", "", "persistentvolumeclaims", ns.Name, "", true)
	checkAuth(controlCfg, "get", "", "persistentvolumes", "", "synthetic-name", true)
	checkAuth(controlCfg, "delete", "", "persistentvolumeclaims", ns.Name, "synthetic-name", false)
	checkAuth(controlCfg, "get", "", "secrets", ns.Name, "", false)
	checkAuth(controlCfg, "list", "", "persistentvolumes", "", "", false)
	checkAuth(controlCfg, "patch", "", "persistentvolumes", "", "synthetic-name", false)
	checkAuth(controlCfg, "create", "", "pods", ns.Name, "", false)
	checkAuth(controlCfg, "get", "", "persistentvolumeclaims", controllerNS, "synthetic-name", false)
	checkAuth(controlCfg, "get", "storage.k8s.io", "storageclasses", "", "unapproved", false)
	agentCfg := as(ns.Name, ServiceAccount)
	checkAuth(agentCfg, "create", "", "persistentvolumeclaims", ns.Name, "", false)
	checkAuth(agentCfg, "get", "", "persistentvolumes", "", "synthetic-name", false)
	checkAuth(agentCfg, "get", "", "persistentvolumeclaims", ns.Name, "synthetic-name", false)
	checkAuth(agentCfg, "get", "", "secrets", ns.Name, "", false)
	api := WorkspaceAPI{Namespaces: controller.Namespaces(), Claims: controller.PersistentVolumeClaims(ns.Name), Volumes: controller.PersistentVolumes(), Classes: csi.StorageClasses(), Drivers: csi.CSIDrivers()}
	waitFor := func(timeout time.Duration, condition func() (bool, error)) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for {
			ok, e := condition()
			if e != nil {
				t.Fatal(e)
			}
			if ok {
				return
			}
			if time.Now().After(deadline) || ctx.Err() != nil {
				t.Fatal("timed out waiting for fixture state")
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	create := func(p WorkspacePlan) BoundWorkspace {
		t.Helper()
		r, e := api.CreateClaim(ctx, p)
		if e != nil {
			t.Fatal("claim create/identity", e)
		}
		if again, e := api.RecoverClaim(ctx, p); e != nil || again != r {
			t.Fatal("read-only recovery mismatched", e)
		}
		var b BoundWorkspace
		// Controllers may publish Bound on the claim and PV in separate API
		// writes. Wait for both before demanding the exact attestation.
		waitFor(90*time.Second, func() (bool, error) {
			c, e := admin.PersistentVolumeClaims(ns.Name).Get(ctx, r.Name, meta.GetOptions{})
			if e != nil {
				return false, e
			}
			if c.UID != r.UID {
				return false, ErrUncertain
			}
			if c.Status.Phase != core.ClaimBound || c.Spec.VolumeName == "" {
				return false, nil
			}
			v, e := admin.PersistentVolumes().Get(ctx, c.Spec.VolumeName, meta.GetOptions{})
			if apierrors.IsNotFound(e) {
				return false, nil
			}
			if e != nil {
				return false, e
			}
			return v.Status.Phase == core.VolumeBound, nil
		})
		waitFor(20*time.Second, func() (bool, error) {
			out, e := api.ObserveBound(ctx, p, r)
			if errors.Is(e, ErrWorkspacePending) {
				return false, nil
			}
			if e != nil {
				return false, fmt.Errorf("bound workspace attestation: %w", e)
			}
			b = out
			return true, nil
		})
		if e = api.RecheckBound(ctx, p, b); e != nil {
			t.Fatal(e)
		}
		return b
	}
	bound := create(plan)
	second := plan
	second.ExecutionID = uuid.New()
	fresh := create(second)
	if fresh.Claim.UID == bound.Claim.UID || fresh.PVUID == bound.PVUID || fresh.VolumeDigest == bound.VolumeDigest {
		t.Fatal("separate executions share storage")
	}
	// Actual short-lived API tokens, not impersonation, exercise the
	// per-holder grant manifest. This is a disposable operator fixture;
	// production issuance still needs durable create/revoke intent.
	proveCapability := func(cap WorkspaceCapabilityPlan) {
		t.Helper()
		current, e := admin.Namespaces().Get(ctx, controllerNS, meta.GetOptions{})
		if e != nil || cap.ValidateControlNamespace(current) != nil {
			t.Fatal("control namespace changed")
		}
		objects, e := cap.Objects()
		if e != nil {
			t.Fatal(e)
		}
		var observed []runtime.Object
		for _, obj := range objects {
			var got runtime.Object
			switch v := obj.(type) {
			case *core.ServiceAccount:
				got, e = admin.ServiceAccounts(controllerNS).Create(ctx, v, meta.CreateOptions{})
			case *rbac.Role:
				got, e = rb.Roles(ns.Name).Create(ctx, v, meta.CreateOptions{})
			case *rbac.RoleBinding:
				got, e = rb.RoleBindings(ns.Name).Create(ctx, v, meta.CreateOptions{})
			case *rbac.ClusterRole:
				got, e = rb.ClusterRoles().Create(ctx, v, meta.CreateOptions{})
			case *rbac.ClusterRoleBinding:
				got, e = rb.ClusterRoleBindings().Create(ctx, v, meta.CreateOptions{})
			default:
				t.Fatal("unexpected capability object")
			}
			if e != nil {
				t.Fatal("create capability object", e)
			}
			observed = append(observed, got)
		}
		receipt, e := cap.ObserveCapability(observed)
		if e != nil {
			t.Fatal("actual capability admission", e)
		}
		name, e := cap.Name()
		if e != nil {
			t.Fatal(e)
		}
		token, e := admin.ServiceAccounts(controllerNS).CreateToken(ctx, name, &authentication.TokenRequest{Spec: authentication.TokenRequestSpec{ExpirationSeconds: ptr(int64(600))}}, meta.CreateOptions{})
		if e != nil || token == nil || token.Status.Token == "" || !token.Status.ExpirationTimestamp.After(time.Now()) || token.Status.ExpirationTimestamp.After(time.Now().Add(11*time.Minute)) {
			t.Fatal("short-lived fixture API token unavailable", e)
		}
		// AnonymousClientConfig retains only transport/TLS information;
		// the fixture token is the sole authentication credential.
		tokenCfg := rest.AnonymousClientConfig(cfg)
		tokenCfg.BearerToken = token.Status.Token
		base := "dg-" + strings.ReplaceAll(cap.Workspace.ExecutionID.String(), "-", "") + "-" + fmt.Sprint(cap.Workspace.LaunchFence)
		switch cap.Actor {
		case WorkspaceTransferActor:
			checkAuth(tokenCfg, "create", "", "pods", ns.Name, "", cap.Mode == WorkspaceLaunchCapability)
			checkAuth(tokenCfg, "create", "", "secrets", ns.Name, "", cap.Mode == WorkspaceLaunchCapability)
			checkAuth(tokenCfg, "get", "", "secrets", ns.Name, base+"-s-transfer", true)
			checkAuth(tokenCfg, "get", "", "secrets", ns.Name, base+"-agent", false)
			checkAuth(tokenCfg, "patch", "", "pods", ns.Name, base+"-c", true)
		case WorkspaceAgentActor:
			checkAuth(tokenCfg, "create", "", "pods", ns.Name, "", cap.Mode == WorkspaceLaunchCapability)
			checkAuth(tokenCfg, "get", "", "secrets", ns.Name, base+"-agent", true)
			checkAuth(tokenCfg, "get", "", "secrets", ns.Name, base+"-s-transfer", false)
		case WorkspaceReclaimActor:
			checkAuth(tokenCfg, "delete", "", "persistentvolumeclaims", ns.Name, cap.Bound.Claim.Name, true)
			checkAuth(tokenCfg, "get", "", "persistentvolumes", "", cap.Bound.PVName, true)
			checkAuth(tokenCfg, "get", "", "persistentvolumes", "", fresh.PVName, false)
			checkAuth(tokenCfg, "create", "", "pods", ns.Name, "", false)
			checkAuth(tokenCfg, "get", "", "secrets", ns.Name, base+"-agent", false)
		}
		checkAuth(tokenCfg, "get", "", "secrets", controllerNS, "foreign", false)
		checkAuth(tokenCfg, "list", "", "secrets", ns.Name, "", false)
		checkAuth(tokenCfg, "list", "", "pods", ns.Name, "", cap.Actor == WorkspaceReclaimActor)
		checkAuth(tokenCfg, "create", "", "pods/exec", ns.Name, base, false)
		checkAuth(tokenCfg, "create", "", "serviceaccounts/token", controllerNS, name, false)
		checkAuth(tokenCfg, "create", "rbac.authorization.k8s.io", "rolebindings", ns.Name, "", false)
		// Re-read exact objects using administrator fixture before guarded
		// deletion. Tear down bindings first, then roles and account.
		var reread []runtime.Object
		for _, obj := range observed {
			m := obj.(meta.Object)
			var got runtime.Object
			switch obj.(type) {
			case *core.ServiceAccount:
				got, e = admin.ServiceAccounts(controllerNS).Get(ctx, m.GetName(), meta.GetOptions{})
			case *rbac.Role:
				got, e = rb.Roles(ns.Name).Get(ctx, m.GetName(), meta.GetOptions{})
			case *rbac.RoleBinding:
				got, e = rb.RoleBindings(ns.Name).Get(ctx, m.GetName(), meta.GetOptions{})
			case *rbac.ClusterRole:
				got, e = rb.ClusterRoles().Get(ctx, m.GetName(), meta.GetOptions{})
			case *rbac.ClusterRoleBinding:
				got, e = rb.ClusterRoleBindings().Get(ctx, m.GetName(), meta.GetOptions{})
			default:
				t.Fatal("unexpected capability object")
			}
			if e != nil {
				t.Fatal("capability reread", e)
			}
			reread = append(reread, got)
		}
		if e = cap.MatchesCapability(receipt, reread); e != nil {
			t.Fatal("capability identity changed", e)
		}
		for i := len(reread) - 1; i >= 0; i-- {
			obj := reread[i]
			m := obj.(meta.Object)
			uid, rv := m.GetUID(), m.GetResourceVersion()
			opts := meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &uid, ResourceVersion: &rv}}
			switch obj.(type) {
			case *rbac.RoleBinding:
				e = rb.RoleBindings(ns.Name).Delete(ctx, m.GetName(), opts)
			case *rbac.ClusterRoleBinding:
				e = rb.ClusterRoleBindings().Delete(ctx, m.GetName(), opts)
			case *rbac.Role:
				e = rb.Roles(ns.Name).Delete(ctx, m.GetName(), opts)
			case *rbac.ClusterRole:
				e = rb.ClusterRoles().Delete(ctx, m.GetName(), opts)
			case *core.ServiceAccount:
				// Bindings are gone, and the token may remain valid for
				// authentication while RBAC informer caches converge.
				auth, authErr := authclient.NewForConfig(tokenCfg)
				if authErr != nil {
					t.Fatal(authErr)
				}
				waitFor(20*time.Second, func() (bool, error) {
					resource, name := "secrets", base+"-s-transfer"
					if cap.Actor == WorkspaceAgentActor {
						name = base + "-agent"
					}
					if cap.Actor == WorkspaceReclaimActor {
						resource, name = "persistentvolumeclaims", cap.Bound.Claim.Name
					}
					check, e := auth.SelfSubjectAccessReviews().Create(ctx, &authorization.SelfSubjectAccessReview{Spec: authorization.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorization.ResourceAttributes{Verb: "get", Resource: resource, Namespace: ns.Name, Name: name}}}, meta.CreateOptions{})
					if e != nil {
						return false, e
					}
					if check.Status.Allowed {
						return false, nil
					}
					// Revocation must also remove the top-level create
					// privilege of any original launch controller.
					check, e = auth.SelfSubjectAccessReviews().Create(ctx, &authorization.SelfSubjectAccessReview{Spec: authorization.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorization.ResourceAttributes{Verb: "create", Resource: "pods", Namespace: ns.Name}}}, meta.CreateOptions{})
					if e != nil {
						return false, e
					}
					return !check.Status.Allowed, nil
				})
				e = admin.ServiceAccounts(controllerNS).Delete(ctx, m.GetName(), opts)
			}
			if e != nil {
				t.Fatal("exact capability revoke", e)
			}
		}
		// All exact objects must be absent; no claim or Pod was mutated
		// through these test credentials.
		if _, e = admin.ServiceAccounts(controllerNS).Get(ctx, name, meta.GetOptions{}); !apierrors.IsNotFound(e) {
			t.Fatal("capability account remains", e)
		}
		if _, e = rb.RoleBindings(ns.Name).Get(ctx, name, meta.GetOptions{}); !apierrors.IsNotFound(e) {
			t.Fatal("capability binding remains", e)
		}
		if _, e = rb.Roles(ns.Name).Get(ctx, name, meta.GetOptions{}); !apierrors.IsNotFound(e) {
			t.Fatal("capability role remains", e)
		}
		if cap.Actor == WorkspaceReclaimActor {
			if _, e = rb.ClusterRoleBindings().Get(ctx, name+"-reader", meta.GetOptions{}); !apierrors.IsNotFound(e) {
				t.Fatal("capability reader binding remains", e)
			}
			if _, e = rb.ClusterRoles().Get(ctx, name+"-reader", meta.GetOptions{}); !apierrors.IsNotFound(e) {
				t.Fatal("capability reader role remains", e)
			}
		}
	}
	cap := WorkspaceCapabilityPlan{Workspace: plan, Bound: bound, ControlNamespace: controllerNS, ControlNamespaceUID: controlNamespace.UID, HolderID: uuid.New(), Fence: plan.LaunchFence, Generation: 1, Actor: WorkspaceTransferActor, Mode: WorkspaceLaunchCapability}
	proveCapability(cap)
	cap.HolderID = uuid.New()
	cap.Fence++
	cap.Mode = WorkspaceCleanupCapability
	proveCapability(cap)
	cap.Actor = WorkspaceAgentActor
	proveCapability(cap)
	cap.Actor = WorkspaceReclaimActor
	proveCapability(cap)
	t.Log("Actual short-lived per-holder controller tokens enforced named phase/Secret/PV access and revoked bindings; successor cleanup-only cannot create")
	// Exercise the exact management provider now used by the durable
	// capability manager. This fixture-only guard stands in for the
	// journal, whose crash/recovery tests run against PostgreSQL.
	managementAuth, e := authclient.NewForConfig(cfg)
	if e != nil {
		t.Fatal(e)
	}
	capProvider := WorkspaceCapabilityProvider{Core: admin, RBAC: rb, Authorization: managementAuth}
	cap.Actor = WorkspaceAgentActor
	cap.Generation = 2
	capGuard := func(context.Context) error { return nil }
	want, e := cap.ExpectedCapabilityObjects()
	if e != nil {
		t.Fatal(e)
	}
	d, e := cap.Digest()
	if e != nil {
		t.Fatal(e)
	}
	grant := WorkspaceCapabilityReceipt{PlanDigest: d}
	for i := range want {
		id, e := capProvider.CreateCapabilityObject(ctx, cap, i, capGuard)
		if e != nil {
			t.Fatal("guarded capability create", e)
		}
		recovered, e := capProvider.RecoverCapabilityObject(ctx, cap, i, capGuard)
		if e != nil || recovered != id {
			t.Fatal("guarded capability recovery", e)
		}
		grant.Objects = append(grant.Objects, id)
	}
	// The disposable kind API uses the kubeadm default service-account
	// issuer as its default audience. Inspect the actual trusted fixture
	// configuration and refuse an unexpected value.
	apiPod, e := admin.Pods("kube-system").Get(ctx, "kube-apiserver-"+nodes.Items[0].Name, meta.GetOptions{})
	if e != nil {
		t.Fatal(e)
	}
	const expectedAudience = "https://kubernetes.default.svc.cluster.local"
	audienceOK := false
	for _, c := range apiPod.Spec.Containers {
		for _, arg := range append(append([]string{}, c.Command...), c.Args...) {
			if arg == "--service-account-issuer="+expectedAudience {
				audienceOK = true
			}
		}
	}
	if !audienceOK {
		t.Fatal("unexpected disposable API token audience")
	}
	token, e := capProvider.IssueCapabilityToken(ctx, cap, grant, expectedAudience, capGuard)
	if e != nil {
		t.Fatal("guarded explicit-audience token issuance", e)
	}
	tokenCfg := rest.AnonymousClientConfig(cfg)
	tokenCfg.BearerToken = token.BearerToken()
	tokenAgentName := "dg-" + strings.ReplaceAll(plan.ExecutionID.String(), "-", "") + "-" + fmt.Sprint(plan.LaunchFence)
	checkAuth(tokenCfg, "get", "", "secrets", ns.Name, tokenAgentName+"-agent", true)
	checkAuth(tokenCfg, "get", "", "secrets", ns.Name, tokenAgentName+"-s-transfer", false)
	checkAuth(tokenCfg, "create", "", "pods", ns.Name, "", false)
	// Exercise the actual production-shaped client transport using only the
	// independently pinned API CA and this issued plan-bound capability.
	// No admin kubeconfig credentials or impersonation can be inherited.
	apiCA := cfg.CAData
	if len(apiCA) == 0 && cfg.CAFile != "" {
		apiCA, e = os.ReadFile(cfg.CAFile)
		if e != nil {
			t.Fatal("read disposable API CA", e)
		}
	}
	scoped, e := NewWorkspaceCapabilityClient(cfg.Host, apiCA, cap, token)
	if e != nil {
		t.Fatal("construct scoped capability client", e)
	}
	defer scoped.Close()
	scopedPods, scopedSecrets, e := scoped.Phase(cap)
	if e != nil {
		t.Fatal("derive exact agent phase clients", e)
	}
	if _, e = scopedSecrets.Get(ctx, tokenAgentName+"-agent", meta.GetOptions{}); !apierrors.IsNotFound(e) {
		t.Fatal("scoped exact secret read should be authorized but absent", e)
	}
	if _, e = scopedSecrets.Get(ctx, tokenAgentName+"-s-transfer", meta.GetOptions{}); !apierrors.IsForbidden(e) {
		t.Fatal("foreign transfer secret was not forbidden", e)
	}
	if _, e = scopedPods.Get(ctx, tokenAgentName, meta.GetOptions{}); !apierrors.IsNotFound(e) {
		t.Fatal("scoped exact pod read should be authorized but absent", e)
	}
	for i := len(grant.Objects) - 1; i >= 0; i-- {
		waitFor(15*time.Second, func() (bool, error) {
			return capProvider.ReconcileCapabilityRemoval(ctx, cap, i, grant.Objects[i], capGuard)
		})
	}
	waitFor(20*time.Second, func() (bool, error) {
		proof, e := capProvider.VerifyCapabilityRevocation(ctx, cap, grant.Objects, capGuard)
		if errors.Is(e, ErrUncertain) {
			return false, nil
		}
		if e != nil {
			return false, e
		}
		expected, e := CapabilityRevocationDigest(cap, grant.Objects)
		if e != nil || proof != expected {
			return false, ErrUncertain
		}
		return true, nil
	})
	waitFor(20*time.Second, func() (bool, error) {
		_, e := scopedSecrets.Get(ctx, tokenAgentName+"-agent", meta.GetOptions{})
		if apierrors.IsForbidden(e) || apierrors.IsUnauthorized(e) {
			return true, nil
		}
		if apierrors.IsNotFound(e) { // RBAC/SA cache has not converged.
			return false, nil
		}
		return false, ErrUncertain
	})
	scoped.Close()
	t.Log("Scoped API client used exact explicit-audience token, denied foreign access and lost privilege after actual revocation")
	pods := admin.Pods(ns.Name)
	start := func(p WorkspacePlan, b BoundWorkspace, phase, name, script string, ready bool) *core.Pod {
		t.Helper()
		if e := api.RecheckBound(ctx, p, b); e != nil {
			t.Fatal(e)
		}
		volume, mount, e := WorkspaceMount(p, b, phase)
		if e != nil {
			t.Fatal(e)
		}
		res := core.ResourceList{core.ResourceCPU: resource.MustParse("50m"), core.ResourceMemory: resource.MustParse("32Mi")}
		c := core.Container{Name: "probe", Image: workspaceFixtureImage, ImagePullPolicy: core.PullAlways,
			Command: []string{"/bin/sh", "-ec"}, Args: []string{script}, VolumeMounts: []core.VolumeMount{mount}, WorkingDir: "/workspace",
			Resources:       core.ResourceRequirements{Requests: res, Limits: res},
			SecurityContext: &core.SecurityContext{AllowPrivilegeEscalation: ptr(false), ReadOnlyRootFilesystem: ptr(true), Capabilities: &core.Capabilities{Drop: []core.Capability{"ALL"}}}}
		if ready {
			c.ReadinessProbe = &core.Probe{ProbeHandler: core.ProbeHandler{Exec: &core.ExecAction{Command: []string{"/bin/sh", "-c", "test -f /workspace/staged"}}}, PeriodSeconds: 1}
		}
		pod, e := pods.Create(ctx, &core.Pod{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: ns.Name}, Spec: core.PodSpec{
			ServiceAccountName: ServiceAccount, AutomountServiceAccountToken: ptr(false), EnableServiceLinks: ptr(false), RestartPolicy: core.RestartPolicyNever, RuntimeClassName: ptr("delegrove-workspace-gvisor"),
			ActiveDeadlineSeconds: ptr(int64(120)), TerminationGracePeriodSeconds: ptr(int64(5)),
			SecurityContext: &core.PodSecurityContext{RunAsNonRoot: ptr(true), RunAsUser: ptr(int64(10001)), RunAsGroup: ptr(int64(10001)), FSGroup: ptr(int64(10001)), SeccompProfile: &core.SeccompProfile{Type: core.SeccompProfileTypeRuntimeDefault}},
			Containers:      []core.Container{c}, Volumes: []core.Volume{volume},
		}}, meta.CreateOptions{})
		if e != nil {
			t.Fatal(e)
		}
		if pod.UID == "" || pod.Spec.RuntimeClassName == nil || *pod.Spec.RuntimeClassName != "delegrove-workspace-gvisor" || len(pod.Spec.Volumes) != 1 || pod.Spec.Volumes[0].PersistentVolumeClaim == nil ||
			pod.Spec.Volumes[0].PersistentVolumeClaim.ClaimName != b.Claim.Name || pod.Spec.Volumes[0].PersistentVolumeClaim.ReadOnly != volume.PersistentVolumeClaim.ReadOnly ||
			len(pod.Spec.Containers) != 1 || len(pod.Spec.Containers[0].VolumeMounts) != 1 || pod.Spec.Containers[0].VolumeMounts[0].ReadOnly != mount.ReadOnly {
			t.Fatal("fixture Pod mount mutated")
		}
		return pod
	}
	observe := func(p *core.Pod) (*core.Pod, error) {
		o, e := pods.Get(ctx, p.Name, meta.GetOptions{})
		if e != nil {
			return nil, e
		}
		if o.UID != p.UID {
			return nil, ErrUncertain
		}
		return o, nil
	}
	remove := func(p *core.Pod) {
		t.Helper()
		if e := pods.Delete(ctx, p.Name, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &p.UID}}); e != nil {
			t.Fatal(e)
		}
		waitFor(30*time.Second, func() (bool, error) {
			o, e := pods.Get(ctx, p.Name, meta.GetOptions{})
			if apierrors.IsNotFound(e) {
				return true, nil
			}
			if e != nil {
				return false, e
			}
			if o.UID != p.UID {
				return false, ErrUncertain
			}
			return false, nil
		})
	}
	terminal := func(p *core.Pod) {
		t.Helper()
		waitFor(130*time.Second, func() (bool, error) {
			o, e := observe(p)
			if e != nil {
				return false, e
			}
			if o.Status.Phase == core.PodFailed {
				raw, _ := pods.GetLogs(p.Name, &core.PodLogOptions{}).DoRaw(ctx)
				return false, fmt.Errorf("synthetic phase %s failed: %s %s", p.Name, o.Status.Reason, string(raw))
			}
			if o.Status.Phase != core.PodSucceeded {
				return false, nil
			}
			if !Terminated(o) || o.Status.ContainerStatuses[0].State.Terminated.ExitCode != 0 {
				return false, ErrUncertain
			}
			return true, nil
		})
		remove(p)
	}
	// Positively observe and reclaim a gated, never-activated synthetic Pod.
	// Its expected spec is fully validated against actual API admission.
	// The production journal also requires NO activation intent before such
	// evidence can permit cleanup; never remove this Pod's scheduling gate.
	gatedPolicy := Policy{Namespace: ns.Name, RuntimeClass: "delegrove-workspace-gvisor", Handler: "runsc", Pool: "workspace-ci",
		ProbeImage: "registry.k8s.io/e2e-test-images/busybox@sha256:a9155b13325b2abef48e71de77bb8ac015412a566829f621d06bfae5c699b1b9", PIDLimit: 64, Routes: []Route{{Name: "artifact", Namespace: controllerNS, Port: 9443}}}
	priority, e := schedulingclient.NewForConfig(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = priority.PriorityClasses().Create(ctx, gatedPolicy.PriorityClass(), meta.CreateOptions{}); e != nil {
		t.Fatal(e)
	}
	nc, e := nodeclient.NewForConfig(cfg)
	if e != nil {
		t.Fatal(e)
	}
	rc, e := nc.RuntimeClasses().Get(ctx, gatedPolicy.RuntimeClass, meta.GetOptions{})
	if e != nil {
		t.Fatal(e)
	}
	// The phase image and broker never exist in this no-activation fixture.
	// Actual admission must nevertheless preserve the exact digest-pinned
	// helper, private credential mount, split quota and bound workspace.
	transferPolicy := WorkspaceTransferPolicy{Sandbox: gatedPolicy,
		HelperImage:  "registry.example.invalid/workspace-transfer@sha256:" + strings.Repeat("b", 64),
		BrokerOrigin: "https://10.42.0.4:9443"}
	// Use a separately provisioned restricted phase controller, not the
	// fixture administrator, for all Pod and Secret operations.
	if _, e = admin.ServiceAccounts(controllerNS).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: "phase-controller"}}, meta.CreateOptions{}); e != nil {
		t.Fatal(e)
	}
	roles, e := WorkspacePhaseAccessObjects(plan, controllerNS, "phase-controller")
	if e != nil {
		t.Fatal(e)
	}
	for _, obj := range roles {
		switch v := obj.(type) {
		case *rbac.Role:
			_, e = rb.Roles(ns.Name).Create(ctx, v, meta.CreateOptions{})
		case *rbac.RoleBinding:
			_, e = rb.RoleBindings(ns.Name).Create(ctx, v, meta.CreateOptions{})
		default:
			t.Fatal("unexpected phase role")
		}
		if e != nil {
			t.Fatal(e)
		}
	}
	phaseCfg := as(controllerNS, "phase-controller")
	phaseClient, e := coreclient.NewForConfig(phaseCfg)
	if e != nil {
		t.Fatal(e)
	}
	provider, e := NewWorkspacePhaseProvider(phaseClient.Pods(ns.Name), phaseClient.Secrets(ns.Name), api, transferPolicy, Attempt{ExecutionID: plan.ExecutionID, Fence: plan.LaunchFence, CPUMilli: 100, MemoryMiB: 128, ScratchMiB: 128, Processes: 64, Seconds: 60}, plan, bound, "stage", rc)
	if e != nil {
		t.Fatal(e)
	}
	phaseName, _ := provider.PlanIdentity()
	checkAuth(phaseCfg, "create", "", "pods", ns.Name, "", true)
	checkAuth(phaseCfg, "patch", "", "pods", ns.Name, phaseName, true)
	checkAuth(phaseCfg, "patch", "", "pods", ns.Name, "foreign", false)
	checkAuth(phaseCfg, "create", "", "secrets", ns.Name, "", true)
	checkAuth(phaseCfg, "get", "", "secrets", ns.Name, phaseName+"-transfer", true)
	checkAuth(phaseCfg, "get", "", "secrets", ns.Name, "foreign", false)
	checkAuth(phaseCfg, "list", "", "secrets", ns.Name, "", false)
	checkAuth(phaseCfg, "update", "", "secrets", ns.Name, phaseName+"-transfer", false)
	checkAuth(phaseCfg, "create", "", "pods/exec", ns.Name, phaseName, false)
	checkAuth(agentCfg, "get", "", "secrets", ns.Name, phaseName+"-transfer", false)
	// Fixture-only guarded callbacks. The actual coordinator must commit
	// phase create, certificate intent, never-activation and cleanup receipts
	// durably; the provider never activates this nonexistent fixture image.
	guard := func(context.Context) error { return nil }
	gated, e := provider.Prepare(ctx, guard)
	if e != nil {
		t.Fatal("actual gated Pod admission", e)
	}
	if recovered, e := provider.RecoverPrepared(ctx, guard); e != nil || recovered != gated {
		t.Fatal("gated recovery", e)
	}
	creds, fingerprint := syntheticPhaseCredential(t)
	if _, e = provider.InstallCredential(ctx, gated, creds, fingerprint, guard); e == nil {
		t.Fatal("installed cert before durable activation")
	}
	stop, e := provider.ObserveStop(ctx, gated, WorkspacePhaseNeverActivated, guard)
	if e != nil || !exactSHA256(stop.Digest) {
		t.Fatal("actual gated no-launch evidence invalid", e)
	}
	waitFor(30*time.Second, func() (bool, error) {
		done, e := provider.ReleasePod(ctx, stop, guard)
		if e != nil {
			if actual, x := pods.Get(ctx, gated.Name, meta.GetOptions{}); x == nil {
				t.Logf("gated cleanup failure: rv=%s deleting=%t finalizers=%v phase=%s nodeAssigned=%t conditions=%v", actual.ResourceVersion, actual.DeletionTimestamp != nil, actual.Finalizers, actual.Status.Phase, actual.Spec.NodeName != "", actual.Status.Conditions)
			}
		}
		return done, e
	})
	if _, e = pods.Get(ctx, gated.Name, meta.GetOptions{}); !apierrors.IsNotFound(e) {
		t.Fatal("actual Pod absence not confirmed", e)
	}
	if _, e = admin.Secrets(ns.Name).Get(ctx, phaseName+"-transfer", meta.GetOptions{}); !apierrors.IsNotFound(e) {
		t.Fatal("actual Secret absence not confirmed", e)
	}
	t.Log("Actual gated unassigned Pod verified, Secret creation denied before activation, released by restricted controller")
	// Verify actual admission of the agent's native restartable bridge,
	// split PVC/scratch and per-container Secret key projections. This
	// fixture never activates the nonexistent agent/bridge image.
	if _, e = admin.ServiceAccounts(controllerNS).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: "agent-controller"}}, meta.CreateOptions{}); e != nil {
		t.Fatal(e)
	}
	aroles, e := WorkspaceAgentAccessObjects(plan, controllerNS, "agent-controller")
	if e != nil {
		t.Fatal(e)
	}
	for _, obj := range aroles {
		switch v := obj.(type) {
		case *rbac.Role:
			_, e = rb.Roles(ns.Name).Create(ctx, v, meta.CreateOptions{})
		case *rbac.RoleBinding:
			_, e = rb.RoleBindings(ns.Name).Create(ctx, v, meta.CreateOptions{})
		default:
			t.Fatal("unexpected agent role")
		}
		if e != nil {
			t.Fatal(e)
		}
	}
	agentControl := as(controllerNS, "agent-controller")
	agentClient, e := coreclient.NewForConfig(agentControl)
	if e != nil {
		t.Fatal(e)
	}
	agentPolicy := gatedPolicy
	agentPolicy.Routes = append(append([]Route(nil), gatedPolicy.Routes...), Route{Name: "broker", Namespace: controllerNS, Port: 8443})
	agentProvider, e := NewWorkspaceAgentProvider(agentClient.Pods(ns.Name), agentClient.Secrets(ns.Name), api, WorkspaceAgentPolicy{Sandbox: agentPolicy, AgentImage: "registry.example.invalid/workspace-agent@sha256:" + strings.Repeat("c", 64), BridgeImage: "registry.example.invalid/workspace-bridge@sha256:" + strings.Repeat("d", 64), BrokerOrigin: "https://10.42.0.4:8443", ModelAlias: "fixture", ManifestDigest: "sha256:" + strings.Repeat("e", 64), InputDigest: strings.Repeat("f", 64)}, Attempt{ExecutionID: plan.ExecutionID, Fence: plan.LaunchFence, CPUMilli: 250, MemoryMiB: 256, ScratchMiB: 128, Processes: 64, Seconds: 60}, plan, bound, rc)
	if e != nil {
		t.Fatal(e)
	}
	agentName, _ := agentProvider.PlanIdentity()
	checkAuth(agentControl, "patch", "", "pods", ns.Name, agentName, true)
	checkAuth(agentControl, "patch", "", "pods", ns.Name, phaseName, false)
	checkAuth(agentControl, "get", "", "secrets", ns.Name, agentName+"-agent", true)
	checkAuth(agentControl, "get", "", "secrets", ns.Name, phaseName+"-transfer", false)
	checkAuth(agentControl, "update", "", "secrets", ns.Name, agentName+"-agent", false)
	checkAuth(agentControl, "create", "", "pods/exec", ns.Name, agentName, false)
	agentGated, e := agentProvider.Prepare(ctx, guard)
	if e != nil {
		t.Fatal("actual gated agent admission", e)
	}
	agentStop, e := agentProvider.ObserveStop(ctx, agentGated, WorkspacePhaseNeverActivated, guard)
	if e != nil {
		t.Fatal(e)
	}
	waitFor(30*time.Second, func() (bool, error) { return agentProvider.ReleasePod(ctx, agentStop, guard) })
	t.Log("Actual gated agent Pod and native sidecar admitted and released by exact restricted actor")
	stage := start(plan, bound, "stage", "stage", "printf '%s' fixture-base > /workspace/staged; sleep 40", true)
	waitFor(90*time.Second, func() (bool, error) {
		o, e := observe(stage)
		if e != nil {
			return false, e
		}
		if o.Status.Phase == core.PodFailed {
			return false, fmt.Errorf("stage failed")
		}
		for _, c := range o.Status.Conditions {
			if c.Type == core.PodReady && c.Status == core.ConditionTrue {
				return true, nil
			}
		}
		return false, nil
	})
	// A second Pod on this very same node must not mount a RWOP claim
	// while the earlier writer is alive, not merely fail a scheduling quota.
	contender := start(plan, bound, "agent", "contender", "echo unexpected-concurrent-writer; exit 99", false)
	waitFor(20*time.Second, func() (bool, error) {
		o, e := observe(contender)
		if e != nil {
			return false, e
		}
		if o.Spec.NodeName != "" || len(o.Status.ContainerStatuses) != 0 {
			return false, fmt.Errorf("concurrent RWOP consumer was scheduled")
		}
		for _, c := range o.Status.Conditions {
			if c.Type == core.PodScheduled && c.Status == core.ConditionFalse && c.Reason == "Unschedulable" && strings.Contains(c.Message, "ReadWriteOncePod") {
				return true, nil
			}
		}
		return false, nil
	})
	remove(contender)
	terminal(stage)
	terminal(start(plan, bound, "agent", "agent", "test \"$(cat /workspace/staged)\" = fixture-base; printf '%s' fixture-result > /workspace/result", false))
	terminal(start(plan, bound, "collector", "collector", "test \"$(cat /workspace/result)\" = fixture-result; if printf x > /workspace/unwanted; then exit 90; fi; if printf x > /workspace/result; then exit 91; fi; test \"$(cat /workspace/result)\" = fixture-result", false))
	terminal(start(second, fresh, "collector", "fresh", "test ! -e /workspace/staged; test ! -e /workspace/result", false))
	// Actual scoped reclaimer, not the fixture administrator. The fixture
	// has already observed all scheduled Pods terminal and all Pods absent;
	// a production caller additionally checks the durable journal/guard.
	for i, allocation := range []struct {
		p WorkspacePlan
		b BoundWorkspace
	}{{plan, bound}, {second, fresh}} {
		p, v := allocation.p, allocation.b
		account := fmt.Sprintf("reclaimer-%d", i)
		if _, e = admin.ServiceAccounts(controllerNS).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: account}}, meta.CreateOptions{}); e != nil {
			t.Fatal(e)
		}
		objects, e := WorkspaceReclaimAccessObjects(p, v, controllerNS, account)
		if e != nil {
			t.Fatal(e)
		}
		for _, o := range objects {
			switch x := o.(type) {
			case *rbac.Role:
				_, e = rb.Roles(ns.Name).Create(ctx, x, meta.CreateOptions{})
			case *rbac.RoleBinding:
				_, e = rb.RoleBindings(ns.Name).Create(ctx, x, meta.CreateOptions{})
			case *rbac.ClusterRole:
				_, e = rb.ClusterRoles().Create(ctx, x, meta.CreateOptions{})
			case *rbac.ClusterRoleBinding:
				_, e = rb.ClusterRoleBindings().Create(ctx, x, meta.CreateOptions{})
			default:
				t.Fatal("unexpected reclaim role")
			}
			if e != nil {
				t.Fatal(e)
			}
		}
		cfg := as(controllerNS, account)
		checkAuth(cfg, "delete", "", "persistentvolumeclaims", ns.Name, v.Claim.Name, true)
		checkAuth(cfg, "patch", "", "persistentvolumeclaims", ns.Name, v.Claim.Name, true)
		checkAuth(cfg, "create", "", "persistentvolumeclaims", ns.Name, "", false)
		checkAuth(cfg, "delete", "", "persistentvolumeclaims", ns.Name, "unrelated", false)
		checkAuth(cfg, "patch", "", "persistentvolumes", "", v.PVName, false)
		checkAuth(cfg, "get", "", "persistentvolumes", "", "unrelated", false)
		checkAuth(cfg, "get", "", "secrets", ns.Name, "", false)
		checkAuth(cfg, "delete", "", "pods", ns.Name, "", false)
		cc, e := coreclient.NewForConfig(cfg)
		if e != nil {
			t.Fatal(e)
		}
		cs, e := storageclient.NewForConfig(cfg)
		if e != nil {
			t.Fatal(e)
		}
		rec := WorkspaceReclaimAPI{Reader: WorkspaceAPI{Namespaces: cc.Namespaces(), Claims: cc.PersistentVolumeClaims(ns.Name), Volumes: cc.PersistentVolumes(), Classes: cs.StorageClasses(), Drivers: cs.CSIDrivers()}, Claims: cc.PersistentVolumeClaims(ns.Name), Pods: cc.Pods(ns.Name)}
		stopped := func(ctx context.Context) error {
			l, e := pods.List(ctx, meta.ListOptions{})
			if e != nil || len(l.Items) != 0 {
				return ErrUncertain
			}
			return nil
		}
		proof, e := rec.Prepare(ctx, p, v, stopped)
		if e != nil {
			t.Fatal("provider finalizer witness", e)
		}
		waitFor(90*time.Second, func() (bool, error) { return rec.Reconcile(ctx, p, proof, stopped) })
		t.Log("Scoped reclaimer confirmed exact PVC and CSI PV absence")
	}

	t.Log("Actual CSI RWOP rejection of simultaneous mount, sequential writer/reader, read-only collection, separate fresh volume and PV reclamation verified in disposable single-node gVisor fixture")
}
