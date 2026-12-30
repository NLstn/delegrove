package kubernetes

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	admission "k8s.io/api/admissionregistration/v1"
	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

func testRuntimeImages() WorkspaceRuntimeImages {
	return WorkspaceRuntimeImages{Transfer: "registry.example.test/delegrove/transfer@sha256:" + strings.Repeat("f", 64), Agent: "registry.example.test/delegrove/agent@sha256:" + strings.Repeat("b", 64), Bridge: "registry.example.test/delegrove/bridge@sha256:" + strings.Repeat("c", 64)}
}

func TestWorkspaceRuntimeAdmissionPinned(t *testing.T) {
	p := capabilityFixture(t)
	p.Workspace.NamespaceUID = types.UID(uuid.NewString())
	template := p.Workspace
	template.ExecutionID, template.LaunchFence, template.SizeMiB = uuid.Nil, 0, 0
	policy := testPolicy()
	policy.Namespace = template.Namespace
	expected, e := WorkspaceRuntimeAdmissionObjects(policy, testRuntimeImages(), template, p.ControlNamespace, p.ControlNamespaceUID, "trusted-control", "probe")
	if e != nil || len(expected) != 6 {
		t.Fatal(e)
	}
	var current []runtime.Object
	for _, o := range expected {
		switch v := o.DeepCopyObject().(type) {
		case *admission.ValidatingAdmissionPolicy:
			if v.Spec.FailurePolicy == nil || *v.Spec.FailurePolicy != admission.Fail || len(v.Spec.MatchConditions) != 1 || !strings.Contains(v.Spec.MatchConditions[0].Expression, policy.Namespace) {
				t.Fatal("not fail closed/exact namespace")
			}
			v.UID = types.UID(uuid.NewString())
			v.Generation = 1
			v.Status.ObservedGeneration = 1
			v.Status.TypeChecking = &admission.TypeChecking{}
			current = append(current, v)
		case *admission.ValidatingAdmissionPolicyBinding:
			if v.Spec.PolicyName != v.Name || len(v.Spec.ValidationActions) != 1 || v.Spec.ValidationActions[0] != admission.Deny {
				t.Fatal("not denying binding")
			}
			v.UID = types.UID(uuid.NewString())
			current = append(current, v)
		default:
			t.Fatal("unexpected object")
		}
	}
	client := fake.NewSimpleClientset(current...)
	reader := WorkspaceAdmissionReader{Policies: client.AdmissionregistrationV1().ValidatingAdmissionPolicies(), Bindings: client.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings()}
	if e = reader.Check(t.Context(), expected); e != nil {
		t.Fatal(e)
	}
	incomplete := append([]runtime.Object(nil), expected...)
	incomplete[1] = incomplete[0]
	if reader.Check(t.Context(), incomplete) == nil {
		t.Fatal("duplicate policy in place of its binding accepted")
	}
	// Check cannot accept a partially weakened runtime policy.
	pod := current[0].(*admission.ValidatingAdmissionPolicy).DeepCopy()
	pod.Spec.Validations = pod.Spec.Validations[:1]
	if _, e = client.AdmissionregistrationV1().ValidatingAdmissionPolicies().Update(t.Context(), pod, meta.UpdateOptions{}); e != nil {
		t.Fatal(e)
	}
	if reader.Check(t.Context(), expected) == nil {
		t.Fatal("weakened policy accepted")
	}
}

// Verify only against the explicitly disposable loopback no-node API or the
// exact disposable GitHub-hosted kind fixture. All Pods in this test remain
// gated, or use dry run, and all identities/credentials are synthetic.
func TestWorkspaceRuntimeAdmissionAPIServer(t *testing.T) {
	t.Run("one-shot", func(t *testing.T) { testWorkspaceRuntimeAdmissionAPIServer(t, false, false) })
	t.Run("interactive", func(t *testing.T) { testWorkspaceRuntimeAdmissionAPIServer(t, true, false) })
	t.Run("restored", func(t *testing.T) { testWorkspaceRuntimeAdmissionAPIServer(t, true, true) })
}
func testWorkspaceRuntimeAdmissionAPIServer(t *testing.T, private, restoredAllowed bool) {
	path := os.Getenv("DELEGROVE_TEST_KUBECONFIG")
	expectedContext := "delegrove-local-envtest"
	hosted := false
	if path == "" {
		path = os.Getenv("DELEGROVE_WORKSPACE_FIXTURE_KUBECONFIG")
		if path == "" {
			t.Skip("requires disposable API server")
		}
		hosted = true
		run := os.Getenv("GITHUB_RUN_ID") + "-" + os.Getenv("GITHUB_RUN_ATTEMPT")
		if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("GITHUB_RUN_ID") == "" || os.Getenv("GITHUB_RUN_ATTEMPT") == "" {
			t.Fatal("only disposable hosted fixture")
		}
		expectedContext = "kind-delegrove-workspace-ci-" + run
	}
	raw, e := clientcmd.LoadFromFile(path)
	if e != nil || raw.CurrentContext != expectedContext || len(raw.Contexts) != 1 {
		t.Fatal("unexpected kubeconfig context")
	}
	cfg, e := clientcmd.NewNonInteractiveClientConfig(*raw, expectedContext, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
	if e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse(cfg.Host)
	if e != nil || u.Scheme != "https" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() || cfg.Insecure || len(cfg.CAData) == 0 && cfg.CAFile == "" {
		t.Fatal("only pinned disposable TLS loopback API")
	}
	cfg.Timeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	admin, e := kubernetes.NewForConfig(cfg)
	if e != nil {
		t.Fatal(e)
	}
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	nodes, e := admin.CoreV1().Nodes().List(ctx, meta.ListOptions{})
	must(e)
	if hosted {
		want := strings.TrimPrefix(expectedContext, "kind-") + "-control-plane"
		if len(nodes.Items) != 1 || nodes.Items[0].Name != want || nodes.Items[0].Labels["delegrove.io/workspace-ci"] != "true" {
			t.Fatal("unexpected disposable node")
		}
	} else if len(nodes.Items) != 0 {
		t.Fatal("local disposable API server has nodes")
	}
	policy := testPolicy()
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	policy.Namespace = "delegrove-sandbox-" + suffix
	policy.RuntimeClass = "delegrove-gvisor-" + suffix
	controlNS := "delegrove-workspace-control-" + suffix
	trustedNS := "delegrove-trusted-" + suffix
	ns, e := admin.CoreV1().Namespaces().Create(ctx, policy.NamespaceObject(), meta.CreateOptions{})
	must(e)
	ns.Labels[WorkspaceRuntimeUIDLabel] = string(ns.UID)
	ns, e = admin.CoreV1().Namespaces().Update(ctx, ns, meta.UpdateOptions{})
	must(e)
	control, e := admin.CoreV1().Namespaces().Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: controlNS, Labels: map[string]string{workspaceControlLabel: "true"}}}, meta.CreateOptions{})
	must(e)
	_, e = admin.CoreV1().Namespaces().Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: trustedNS}}, meta.CreateOptions{})
	must(e)
	_, e = admin.CoreV1().ServiceAccounts(ns.Name).Create(ctx, policy.WorkloadAccount(), meta.CreateOptions{})
	must(e)
	_, e = admin.SchedulingV1().PriorityClasses().Create(ctx, policy.PriorityClass(), meta.CreateOptions{})
	must(e)
	_, e = admin.NodeV1().RuntimeClasses().Create(ctx, testClass(policy), meta.CreateOptions{})
	must(e)
	// Derive a synthetic pinned BoundWorkspace for schema admission ONLY.
	// No PVC/PV or CSI provisioning is performed by this test.
	plan, _, _, _, claim, pv := workspaceFixture(t)
	plan.Namespace, plan.NamespaceUID = ns.Name, ns.UID
	claim.Namespace = ns.Name
	d, e := plan.Digest()
	must(e)
	claim.Annotations["delegrove.io/workspace-plan"] = d
	pv.Spec.ClaimRef.Namespace = ns.Name
	receipt, e := validateWorkspaceClaim(plan, claim)
	must(e)
	bound, e := validateBoundWorkspace(plan, receipt, claim, pv)
	must(e)
	template := plan
	template.ExecutionID, template.LaunchFence, template.SizeMiB = uuid.Nil, 0, 0
	images := testRuntimeImages()
	if private {
		images.RunMode = env.WorkspaceInteractiveV1
		images.InteractiveInstallation = "sha256:" + strings.Repeat("a", 64)
		images.InteractiveIssuerDigest = strings.Repeat("d", 64)
	}
	expected, e := WorkspaceRuntimeAdmissionObjects(policy, images, template, control.Name, control.UID, trustedNS, "probe")
	must(e)
	if restoredAllowed {
		expected, e = WorkspaceRestoredRuntimeAdmissionObjects(policy, images, template, control.Name, control.UID, trustedNS, "probe")
		must(e)
	}
	for _, o := range expected {
		switch v := o.(type) {
		case *admission.ValidatingAdmissionPolicy:
			_, e = admin.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, v, meta.CreateOptions{})
		case *admission.ValidatingAdmissionPolicyBinding:
			_, e = admin.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, v, meta.CreateOptions{})
		default:
			t.Fatal("unexpected admission object")
		}
		must(e)
	}
	reader := WorkspaceAdmissionReader{Policies: admin.AdmissionregistrationV1().ValidatingAdmissionPolicies(), Bindings: admin.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings()}
	wait := func(check func() bool) {
		t.Helper()
		until := time.Now().Add(60 * time.Second)
		for !check() {
			if time.Now().After(until) || ctx.Err() != nil {
				for _, o := range expected {
					if p, ok := o.(*admission.ValidatingAdmissionPolicy); ok {
						v, _ := admin.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, p.Name, meta.GetOptions{})
						if v != nil {
							t.Logf("%s type checking: %+v", p.Name, v.Status.TypeChecking)
						}
					}
				}
				t.Fatal("admission guard did not become ready")
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	wait(func() bool {
		for _, o := range expected {
			if p, ok := o.(*admission.ValidatingAdmissionPolicy); ok {
				v, e := admin.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, p.Name, meta.GetOptions{})
				if e == nil && v != nil && v.Status.TypeChecking != nil && len(v.Status.TypeChecking.ExpressionWarnings) > 0 {
					t.Fatalf("%s actual admission type checking warnings: %+v", p.Name, v.Status.TypeChecking.ExpressionWarnings)
				}
			}
		}
		return reader.Check(ctx, expected) == nil
	})
	// Create actual distinct service accounts and exact named grants.
	makeSubject := func(actor string) (*kubernetes.Clientset, string) {
		t.Helper()
		p := WorkspaceCapabilityPlan{Workspace: plan, Bound: bound, ControlNamespace: controlNS, ControlNamespaceUID: control.UID, HolderID: uuid.New(), Fence: plan.LaunchFence, Generation: 1, Actor: actor, Mode: WorkspaceLaunchCapability}
		objs, e := p.Objects()
		must(e)
		name, e := p.Name()
		must(e)
		for _, o := range objs {
			switch v := o.(type) {
			case *core.ServiceAccount:
				_, e = admin.CoreV1().ServiceAccounts(v.Namespace).Create(ctx, v, meta.CreateOptions{})
			case *rbac.Role:
				_, e = admin.RbacV1().Roles(v.Namespace).Create(ctx, v, meta.CreateOptions{})
			case *rbac.RoleBinding:
				_, e = admin.RbacV1().RoleBindings(v.Namespace).Create(ctx, v, meta.CreateOptions{})
			default:
				t.Fatal("unexpected phase access object")
			}
			must(e)
		}
		return testRuntimeSubject(t, ctx, admin, cfg, controlNS, name, hosted), name
	}
	agent, _ := makeSubject(WorkspaceAgentActor)
	transfer, _ := makeSubject(WorkspaceTransferActor)
	_, e = admin.CoreV1().ServiceAccounts(trustedNS).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: "probe"}}, meta.CreateOptions{})
	must(e)
	probeRole := &rbac.Role{ObjectMeta: meta.ObjectMeta{Name: "fixture-probe", Namespace: ns.Name}, Rules: []rbac.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create", "get", "patch", "delete"}}}}
	_, e = admin.RbacV1().Roles(ns.Name).Create(ctx, probeRole, meta.CreateOptions{})
	must(e)
	_, e = admin.RbacV1().RoleBindings(ns.Name).Create(ctx, &rbac.RoleBinding{ObjectMeta: meta.ObjectMeta{Name: probeRole.Name}, RoleRef: rbac.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: probeRole.Name}, Subjects: []rbac.Subject{{Kind: "ServiceAccount", Namespace: trustedNS, Name: "probe"}}}, meta.CreateOptions{})
	must(e)
	probe := testRuntimeSubject(t, ctx, admin, cfg, trustedNS, "probe", hosted)
	a := testAttempt()
	a.ExecutionID = plan.ExecutionID
	a.Fence = plan.LaunchFence
	a.ScratchMiB = 2048
	a.MemoryMiB = 512
	agentPolicy := WorkspaceAgentPolicy{Sandbox: policy, AgentImage: "registry.example.test/delegrove/agent@sha256:" + strings.Repeat("b", 64), BridgeImage: "registry.example.test/delegrove/bridge@sha256:" + strings.Repeat("c", 64), BrokerOrigin: "https://10.42.0.4:8443", ModelAlias: "small", ManifestDigest: "sha256:" + strings.Repeat("d", 64), InputDigest: strings.Repeat("e", 64)}
	pod, e := BuildWorkspaceAgentPod(agentPolicy, a, plan, bound)
	must(e)
	legacyPod := pod.DeepCopy()
	if private {
		a.CPUMilli = 500
		agentPolicy.RunMode = env.WorkspaceInteractiveV1
		pod, e = BuildWorkspaceInteractivePod(WorkspaceInteractivePolicy{WorkspaceAgentPolicy: agentPolicy, Installation: images.InteractiveInstallation, InteractiveIssuerDigest: images.InteractiveIssuerDigest}, a, plan, bound)
		must(e)
	}
	transferPolicy := WorkspaceTransferPolicy{Sandbox: policy, HelperImage: "registry.example.test/delegrove/transfer@sha256:" + strings.Repeat("f", 64), BrokerOrigin: "https://10.42.0.4:9443"}
	stage, e := BuildWorkspaceTransferPod(transferPolicy, a, plan, bound, "stage")
	must(e)
	collector, e := BuildWorkspaceTransferPod(transferPolicy, a, plan, bound, "collector")
	must(e)
	probePod, e := BuildProbePod(policy, testAttempt(), holdProbe())
	must(e)
	dry := meta.CreateOptions{DryRun: []string{meta.DryRunAll}}
	// Dry-run proves the actual admission binding is in the request path,
	// not merely that the objects exist in the cluster.
	wait(func() bool {
		_, e = admin.CoreV1().Pods(ns.Name).Create(ctx, pod.DeepCopy(), dry)
		return e != nil && strings.Contains(e.Error(), "only reviewed probe or workspace capability identities")
	})
	for _, x := range []struct {
		client *kubernetes.Clientset
		want   *core.Pod
	}{{agent, pod}, {transfer, stage}, {transfer, collector}, {probe, probePod}} {
		if _, e = x.client.CoreV1().Pods(ns.Name).Create(ctx, x.want.DeepCopy(), dry); e != nil {
			t.Fatalf("reviewed %s denied: %v", x.want.Name, e)
		}
	}
	deny := func(client *kubernetes.Clientset, want *core.Pod, reason string) {
		t.Helper()
		_, err := client.CoreV1().Pods(ns.Name).Create(ctx, want, dry)
		if err == nil || !strings.Contains(err.Error(), reason) {
			t.Fatalf("expected actual admission denial %q: %v", reason, err)
		}
	}
	if private {
		// The same exact agent principal and storage must not let an
		// ordinary installation select a restored command or mount.
		// The reserved restored installation permits both exact shapes,
		// but not a mixed executable pair, input kind or extra mount.
		modelAlias := agentPolicy.ModelAlias
		resolution, e := env.Resolve(env.PlatformPolicy{ID: "platform", Version: 1, Image: agentPolicy.AgentImage, CLI: env.OpenCodeVersion, AllowedModels: []string{modelAlias}, Defaults: env.Preferences{Model: &modelAlias}}, env.TeamPolicy{ID: "team", Version: 1, AllowedModels: []string{modelAlias}}, nil, nil)
		must(e)
		input, digest, e := env.EncodeWorkspaceResumeInput(env.WorkspaceResumeInput{Kind: env.WorkspaceResumeInputKind, Resolution: resolution, Binding: env.WorkspaceResumeBinding{SessionID: uuid.New(), ExecutionID: a.ExecutionID, Fence: a.Fence, PredecessorExecutionID: uuid.New(), PredecessorFence: 1, CheckpointID: uuid.New(), IntentTag: strings.Repeat("a", 64), StageID: uuid.New(), StageDigest: strings.Repeat("b", 64), BaseCommit: strings.Repeat("c", 40), BaseTree: strings.Repeat("d", 40), RestoredTree: strings.Repeat("e", 40), RestoredWireSHA256: strings.Repeat("f", 64)}})
		must(e)
		p := agentPolicy
		p.ManifestDigest = resolution.ManifestDigest
		p.InputDigest = digest
		restoredPolicy, e := NewWorkspaceRestoredInteractivePolicy(WorkspaceInteractivePolicy{WorkspaceAgentPolicy: p, Installation: images.InteractiveInstallation, InteractiveIssuerDigest: images.InteractiveIssuerDigest}, input)
		must(e)
		restoredPod, e := BuildWorkspaceRestoredInteractivePod(restoredPolicy, a, plan, bound)
		must(e)
		if restoredAllowed {
			if _, e = agent.CoreV1().Pods(ns.Name).Create(ctx, restoredPod.DeepCopy(), dry); e != nil {
				t.Fatalf("exact restored Pod denied: %v", e)
			}
		} else {
			deny(agent, restoredPod.DeepCopy(), "storage, credential projection or phase shape")
		}
		mixed := restoredPod.DeepCopy()
		mixed.Spec.Containers[0].Command = pod.Spec.Containers[0].Command
		deny(agent, mixed, "storage, credential projection or phase shape")
		mixed = restoredPod.DeepCopy()
		mixed.Spec.InitContainers[0].Command = pod.Spec.InitContainers[0].Command
		deny(agent, mixed, "storage, credential projection or phase shape")
		mixed = restoredPod.DeepCopy()
		delete(mixed.Annotations, "delegrove.io/agent-input-kind")
		deny(agent, mixed, "storage, credential projection or phase shape")
		mixed = restoredPod.DeepCopy()
		mixed.Annotations["delegrove.io/agent-input-kind"] = "unknown"
		deny(agent, mixed, "storage, credential projection or phase shape")
		mixed = restoredPod.DeepCopy()
		mixed.Spec.InitContainers[0].VolumeMounts[2] = core.VolumeMount{Name: workspaceVolume, MountPath: "/workspace", ReadOnly: true}
		deny(agent, mixed, "storage, credential projection or phase shape")
		mixed = restoredPod.DeepCopy()
		mixed.Spec.InitContainers[0].VolumeMounts[2].ReadOnly = false
		deny(agent, mixed, "storage, credential projection or phase shape")
		mixed = restoredPod.DeepCopy()
		mixed.Spec.InitContainers[0].VolumeMounts = mixed.Spec.InitContainers[0].VolumeMounts[:2]
		deny(agent, mixed, "storage, credential projection or phase shape")
		mixed = pod.DeepCopy()
		mixed.Spec.InitContainers[0].VolumeMounts = append(mixed.Spec.InitContainers[0].VolumeMounts, restoredPod.Spec.InitContainers[0].VolumeMounts[2])
		deny(agent, mixed, "storage, credential projection or phase shape")
		deny(agent, legacyPod, "container requests violate isolation constraints")
		wrongIssuer := pod.DeepCopy()
		wrongIssuer.Annotations["delegrove.io/interactive-issuer-digest"] = strings.Repeat("0", 64)
		deny(agent, wrongIssuer, "storage, credential projection or phase shape")
		wrongMode := pod.DeepCopy()
		delete(wrongMode.Annotations, "delegrove.io/agent-run-mode")
		deny(agent, wrongMode, "storage, credential projection or phase shape")
	}
	bad := pod.DeepCopy()
	// Coherent name/label replacement, including all references, defeats
	// name syntax checks but must fail actual RBAC-named admission.
	otherID := uuid.New()
	oldName := bad.Name
	bad.Name = "dg-" + strings.ReplaceAll(otherID.String(), "-", "") + fmt.Sprint("-", plan.LaunchFence)
	bad.Labels[ExecutionLabel] = otherID.String()
	for i := range bad.Spec.Volumes {
		v := &bad.Spec.Volumes[i]
		if v.PersistentVolumeClaim != nil {
			v.PersistentVolumeClaim.ClaimName = "dg-workspace-" + strings.ReplaceAll(otherID.String(), "-", "")
		}
		if v.Secret != nil {
			v.Secret.SecretName = strings.ReplaceAll(v.Secret.SecretName, oldName, bad.Name)
		}
	}
	for i := range bad.Spec.Containers[0].Env {
		e := &bad.Spec.Containers[0].Env[i]
		if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
			e.ValueFrom.SecretKeyRef.Name = bad.Name + "-agent"
		}
	}
	deny(agent, bad, "exact named authorization")
	bad = pod.DeepCopy()
	bad.Spec.RuntimeClassName = ptr("other-runtime")
	// The API rejects a nonexistent RuntimeClass earlier, so use a real
	// separately named fixture class with the same handler for guard proof.
	otherClass := testClass(policy)
	otherClass.Name = "other-" + suffix
	otherClass.UID = ""
	_, e = admin.NodeV1().RuntimeClasses().Create(ctx, otherClass, meta.CreateOptions{})
	must(e)
	bad.Spec.RuntimeClassName = ptr(otherClass.Name)
	deny(agent, bad, "pinned isolated runtime")
	_, e = admin.CoreV1().ServiceAccounts(ns.Name).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: "unrelated-fixture-account"}}, meta.CreateOptions{})
	must(e)
	bad = pod.DeepCopy()
	bad.Spec.ServiceAccountName = "unrelated-fixture-account"
	bad.Spec.AutomountServiceAccountToken = ptr(true)
	deny(agent, bad, "pinned isolated runtime")
	bad = pod.DeepCopy()
	bad.Spec.Containers[0].Image = "registry.example.test/delegrove/another@sha256:" + strings.Repeat("a", 64)
	deny(agent, bad, "storage, credential projection or phase shape")
	bad = pod.DeepCopy()
	bad.Spec.InitContainers[0].Image = testRuntimeImages().Transfer
	deny(agent, bad, "storage, credential projection or phase shape")
	bad = pod.DeepCopy()
	bad.Spec.SchedulingGates = nil
	deny(agent, bad, "pinned isolated runtime")
	// The namespace marker is a CEL-visible incarnation pin; control-plane
	// preflight separately checks the actual namespace UID.
	ns.Labels[WorkspaceRuntimeUIDLabel] = "replaced-fixture-uid"
	ns, e = admin.CoreV1().Namespaces().Update(ctx, ns, meta.UpdateOptions{})
	must(e)
	wait(func() bool {
		_, e := agent.CoreV1().Pods(ns.Name).Create(ctx, pod.DeepCopy(), dry)
		return e != nil && strings.Contains(e.Error(), "namespace incarnation differs")
	})
	ns.Labels[WorkspaceRuntimeUIDLabel] = string(ns.UID)
	ns, e = admin.CoreV1().Namespaces().Update(ctx, ns, meta.UpdateOptions{})
	must(e)
	wait(func() bool { _, e := agent.CoreV1().Pods(ns.Name).Create(ctx, pod.DeepCopy(), dry); return e == nil })
	bad = pod.DeepCopy()
	for i := range bad.Spec.Volumes {
		if v := bad.Spec.Volumes[i].PersistentVolumeClaim; v != nil {
			v.ClaimName = "foreign-pvc"
		}
	}
	deny(agent, bad, "storage, credential projection or phase shape")
	bad = pod.DeepCopy()
	bad.Spec.Containers[0].VolumeMounts[3].Name = "bridge-credentials"
	deny(agent, bad, "storage, credential projection or phase shape")
	bad = pod.DeepCopy()
	if private {
		bad.Spec.Containers[0].Env = append(bad.Spec.Containers[0].Env, core.EnvVar{Name: "UNAPPROVED", ValueFrom: &core.EnvVarSource{SecretKeyRef: &core.SecretKeySelector{LocalObjectReference: core.LocalObjectReference{Name: bad.Name + "-agent"}, Key: "native-password"}}})
	} else {
		bad.Spec.Containers[0].Env[3].ValueFrom.SecretKeyRef.Name = "foreign-secret"
	}
	deny(agent, bad, "container requests violate isolation constraints")
	deny(transfer, pod.DeepCopy(), "exact named authorization")
	deny(probe, pod.DeepCopy(), "exact named authorization")
	// Actual gated Pod is required to exercise update and owner UID. The
	// scheduler cannot assign it and this test never opens its gate.
	created, e := agent.CoreV1().Pods(ns.Name).Create(ctx, pod.DeepCopy(), meta.CreateOptions{})
	must(e)
	if created.UID == "" || len(created.Spec.SchedulingGates) != 1 || created.Spec.NodeName != "" {
		t.Fatal("fixture Pod was not positively gated")
	}
	// A normal activation patch passes admission, but dry-run ensures the
	// synthetic Pod can never actually become eligible for scheduling.
	activated, e := agent.CoreV1().Pods(ns.Name).Patch(ctx, created.Name, types.MergePatchType, []byte(`{"spec":{"schedulingGates":[]}}`), meta.PatchOptions{DryRun: []string{meta.DryRunAll}})
	must(e)
	if len(activated.Spec.SchedulingGates) != 0 {
		t.Fatal("normal dry-run gate removal was not accepted")
	}
	stillGated, e := agent.CoreV1().Pods(ns.Name).Get(ctx, created.Name, meta.GetOptions{})
	must(e)
	if len(stillGated.Spec.SchedulingGates) != 1 || stillGated.Spec.NodeName != "" {
		t.Fatal("dry run unexpectedly opened real gate")
	}
	imagePatch := []byte(fmt.Sprintf(`{"spec":{"containers":[{"name":"opencode","image":"registry.example.test/delegrove/another@sha256:%s"}]}}`, strings.Repeat("a", 64)))
	if _, e = agent.CoreV1().Pods(ns.Name).Patch(ctx, created.Name, types.StrategicMergePatchType, imagePatch, meta.PatchOptions{DryRun: []string{meta.DryRunAll}}); e == nil || !strings.Contains(e.Error(), "may only remove scheduling gates") {
		t.Fatalf("image replacement not denied: %v", e)
	}
	secret := fixtureSecret(created, created.Name+"-agent", true, map[string][]byte{"broker-ca.pem": []byte("fixture"), "workload-cert.pem": []byte("fixture"), "workload-key.pem": []byte("fixture"), "broker-ticket": []byte("fixture"), "local-capability": []byte("fixture"), "input.json": []byte("fixture")})
	if private {
		if _, e = agent.CoreV1().Secrets(ns.Name).Create(ctx, secret, dry); e == nil || !strings.Contains(e.Error(), "immutable phase data") {
			t.Fatal("one-shot secret accepted", e)
		}
		delete(secret.Data, "broker-ticket")
		secret.Data["interactive-bearer"] = []byte("fixture")
		secret.Data["native-password"] = []byte("fixture")
	}
	_, e = agent.CoreV1().Secrets(ns.Name).Create(ctx, secret, dry)
	must(e)
	foreign := secret.DeepCopy()
	foreign.Name = "foreign-secret"
	if _, e = agent.CoreV1().Secrets(ns.Name).Create(ctx, foreign, dry); e == nil || !strings.Contains(e.Error(), "exact named authorization") {
		t.Fatalf("foreign Secret create not denied: %v", e)
	}
	unowned := secret.DeepCopy()
	unowned.OwnerReferences = nil
	if _, e = agent.CoreV1().Secrets(ns.Name).Create(ctx, unowned, dry); e == nil || !strings.Contains(e.Error(), "immutable phase data") {
		t.Fatalf("unowned Secret not denied: %v", e)
	}
	tokenSecret := secret.DeepCopy()
	tokenSecret.Type = core.SecretTypeServiceAccountToken
	tokenSecret.Annotations = map[string]string{"kubernetes.io/service-account.name": ServiceAccount}
	if _, e = agent.CoreV1().Secrets(ns.Name).Create(ctx, tokenSecret, dry); e == nil || !strings.Contains(e.Error(), "immutable phase data") {
		t.Fatalf("service account Secret not denied: %v", e)
	}
	// Probe may not create phase Secrets even with a guessed name. RBAC
	// denies this identity before admission; actual phase token denied above.
	if _, e = probe.CoreV1().Secrets(ns.Name).Create(ctx, secret, dry); e == nil {
		t.Fatal("probe created Secret")
	}
	_, e = agent.CoreV1().Pods(ns.Name).Patch(ctx, created.Name, types.MergePatchType, []byte(`{"metadata":{"finalizers":[]}}`), meta.PatchOptions{})
	must(e)
	// exact synthetic gated Pod only; no real user pod.
	must(agent.CoreV1().Pods(ns.Name).Delete(ctx, created.Name, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &created.UID}, GracePeriodSeconds: ptr(int64(0))}))
	t.Log("Actual admission denied unrelated names, foreign storage/secret mounts, non-sandbox runtime, changed namespace marker, service account, early ungated create, image mutation and token Secret; accepted exact gated stage/agent/collector/probe and authorized phase Secret")
}

func testRuntimeSubject(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, cfg *rest.Config, namespace, name string, hosted bool) *kubernetes.Clientset {
	t.Helper()
	// Hosted test uses a real bound short-lived account token. The local
	// node-free fixture may use the same token when its issuer is configured.
	audience := "delegrove-envtest"
	if hosted {
		audience = "https://kubernetes.default.svc.cluster.local"
	}
	if audience == "" {
		t.Fatal("missing disposable token audience")
	}
	token, e := admin.CoreV1().ServiceAccounts(namespace).CreateToken(ctx, name, &auth.TokenRequest{Spec: auth.TokenRequestSpec{Audiences: []string{audience}, ExpirationSeconds: ptr(int64(600))}}, meta.CreateOptions{})
	if e != nil || token.Status.Token == "" {
		t.Fatal("disposable workload token unavailable", e)
	}
	cc := &rest.Config{Host: cfg.Host, TLSClientConfig: rest.TLSClientConfig{CAData: cfg.CAData, CAFile: cfg.CAFile}, BearerToken: token.Status.Token, Timeout: 10 * time.Second}
	client, e := kubernetes.NewForConfig(cc)
	if e != nil {
		t.Fatal(e)
	}
	return client
}

func TestWorkspaceInteractiveRuntimeAdmissionPinned(t *testing.T) {
	p := capabilityFixture(t)
	p.Workspace.NamespaceUID = types.UID(uuid.NewString())
	template := p.Workspace
	template.ExecutionID, template.LaunchFence, template.SizeMiB = uuid.Nil, 0, 0
	policy := testPolicy()
	policy.Namespace = template.Namespace
	images := testRuntimeImages()
	legacy, e := WorkspaceRuntimeAdmissionObjects(policy, images, template, p.ControlNamespace, p.ControlNamespaceUID, "trusted-control", "probe")
	if e != nil {
		t.Fatal(e)
	}
	images.RunMode = env.WorkspaceInteractiveV1
	if _, e = WorkspaceRuntimeAdmissionObjects(policy, images, template, p.ControlNamespace, p.ControlNamespaceUID, "trusted-control", "probe"); e == nil {
		t.Fatal("unbound interactive guard")
	}
	images.InteractiveInstallation = "sha256:" + strings.Repeat("2", 64)
	images.InteractiveIssuerDigest = strings.Repeat("1", 64)
	dedicated, e := WorkspaceRuntimeAdmissionObjects(policy, images, template, p.ControlNamespace, p.ControlNamespaceUID, "trusted-control", "probe")
	if e != nil {
		t.Fatal(e)
	}
	expressions := func(objects []runtime.Object) string {
		var out string
		for _, o := range objects {
			if x, ok := o.(*admission.ValidatingAdmissionPolicy); ok {
				for _, v := range x.Spec.Validations {
					out += v.Expression + "\n"
				}
			}
		}
		return out
	}
	old, now := expressions(legacy), expressions(dedicated)
	for _, value := range []string{"/interactive-agent", "/interactive-bridge", "interactive-bearer", "native-password", images.InteractiveIssuerDigest, images.InteractiveInstallation} {
		if strings.Contains(old, value) || !strings.Contains(now, value) {
			t.Fatal("wrong isolated guard projection", value)
		}
	}
	for _, value := range []string{"/workspace-agent", "/inference-bridge", "broker-ticket", "DELEGROVE_INFERENCE_TOKEN"} {
		if !strings.Contains(old, value) || strings.Contains(now, value) {
			t.Fatal("one-shot authority in reserved guard", value)
		}
	}
	images.RunMode = ""
	if images.Validate(policy.ProbeImage) == nil {
		t.Fatal("legacy allowed interactive pin")
	}
}

func TestWorkspaceRestoredRuntimeAdmissionIsSeparate(t *testing.T) {
	p := capabilityFixture(t)
	p.Workspace.NamespaceUID = types.UID(uuid.NewString())
	template := p.Workspace
	template.ExecutionID, template.LaunchFence, template.SizeMiB = uuid.Nil, 0, 0
	policy := testPolicy()
	policy.Namespace = template.Namespace
	images := testRuntimeImages()
	if _, e := WorkspaceRestoredRuntimeAdmissionObjects(policy, images, template, p.ControlNamespace, p.ControlNamespaceUID, "trusted-control", "probe"); e == nil {
		t.Fatal("one-shot installation admitted restored plan")
	}
	images.RunMode = env.WorkspaceInteractiveV1
	images.InteractiveInstallation = "sha256:" + strings.Repeat("a", 64)
	images.InteractiveIssuerDigest = strings.Repeat("d", 64)
	ordinary, e := WorkspaceRuntimeAdmissionObjects(policy, images, template, p.ControlNamespace, p.ControlNamespaceUID, "trusted-control", "probe")
	if e != nil {
		t.Fatal(e)
	}
	restored, e := WorkspaceRestoredRuntimeAdmissionObjects(policy, images, template, p.ControlNamespace, p.ControlNamespaceUID, "trusted-control", "probe")
	if e != nil {
		t.Fatal(e)
	}
	if len(ordinary) != 6 || len(restored) != 6 || !reflect.DeepEqual(ordinary[1:], restored[1:]) {
		t.Fatal("restored policy changed update or Secret boundaries")
	}
	a := ordinary[0].(*admission.ValidatingAdmissionPolicy)
	b := restored[0].(*admission.ValidatingAdmissionPolicy)
	if a.Name != b.Name || len(a.Spec.Validations) != len(b.Spec.Validations) || !reflect.DeepEqual(a.Spec.Validations[:len(a.Spec.Validations)-1], b.Spec.Validations[:len(b.Spec.Validations)-1]) {
		t.Fatal("restored policy changed non-shape validations")
	}
	normalShape := a.Spec.Validations[len(a.Spec.Validations)-1].Expression
	restoredShape := b.Spec.Validations[len(b.Spec.Validations)-1].Expression
	for _, piece := range []string{"restored-interactive-agent", "restored-interactive-bridge", "workspace-resume-v1", "size(object.spec.initContainers[0].volumeMounts) == 3"} {
		if strings.Contains(normalShape, piece) || !strings.Contains(restoredShape, piece) {
			t.Fatalf("restored shape not separate: %s", piece)
		}
	}
}
