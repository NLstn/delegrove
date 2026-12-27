package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	core "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	node "k8s.io/api/node/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

func testPolicy() Policy {
	return Policy{Namespace: "delegrove-sandbox-test", RuntimeClass: "delegrove-gvisor", Handler: "runsc", Pool: "test-pool", ProbeImage: "registry.example.test/delegrove/probe@sha256:" + strings.Repeat("a", 64), PIDLimit: 64,
		Routes: []Route{{Name: "broker", Namespace: "delegrove-fixtures", Port: 8443}, {Name: "artifact", Namespace: "delegrove-fixtures", Port: 9443}}}
}

func testClass(p Policy) *node.RuntimeClass {
	return &node.RuntimeClass{ObjectMeta: meta.ObjectMeta{Name: p.RuntimeClass}, Handler: p.Handler,
		Scheduling: &node.Scheduling{NodeSelector: map[string]string{PoolLabel: p.Pool}}}
}
func testAttempt() Attempt {
	return Attempt{ExecutionID: uuid.New(), Fence: 1, CPUMilli: 500, MemoryMiB: 128, ScratchMiB: 64, Processes: 128, Seconds: 60}
}
func holdProbe() Probe { return Probe{Mode: "hold"} }

func TestSandboxPolicyAndPod(t *testing.T) {
	p, a := testPolicy(), testAttempt()
	pod, err := BuildProbePod(p, a, holdProbe())
	if err != nil {
		t.Fatal(err)
	}
	s := pod.Spec
	c := s.Containers[0]
	if s.RuntimeClassName == nil || *s.RuntimeClassName != p.RuntimeClass || s.NodeSelector[PoolLabel] != p.Pool || s.RestartPolicy != core.RestartPolicyNever || s.HostNetwork || s.HostPID || s.HostIPC || s.AutomountServiceAccountToken == nil || *s.AutomountServiceAccountToken || s.EnableServiceLinks == nil || *s.EnableServiceLinks || len(s.SchedulingGates) != 1 || len(pod.Finalizers) != 1 {
		t.Fatalf("unsafe pod spec: %+v", s)
	}
	if c.Image != p.ProbeImage || len(c.Command) != 1 || c.Command[0] != "/sandbox-probe" || !*c.SecurityContext.RunAsNonRoot || !*c.SecurityContext.ReadOnlyRootFilesystem || *c.SecurityContext.Privileged || *c.SecurityContext.AllowPrivilegeEscalation || c.SecurityContext.SeccompProfile.Type != core.SeccompProfileTypeRuntimeDefault || len(c.SecurityContext.Capabilities.Drop) != 1 || c.SecurityContext.Capabilities.Drop[0] != "ALL" {
		t.Fatal("unsafe container")
	}
	cpu, ram, disk := c.Resources.Limits.Cpu(), c.Resources.Limits.Memory(), c.Resources.Limits.StorageEphemeral()
	if cpu.MilliValue() != a.CPUMilli || ram.Value() != a.MemoryMiB*1024*1024 || disk.Value() != a.ScratchMiB*1024*1024 || len(s.Volumes) != 1 || s.Volumes[0].EmptyDir == nil || s.Volumes[0].EmptyDir.SizeLimit.Cmp(*disk) != 0 || s.ActiveDeadlineSeconds == nil || *s.ActiveDeadlineSeconds != a.Seconds {
		t.Fatal("limits not snapshotted")
	}
	if s.Resources == nil || s.Resources.Requests.Cpu().MilliValue() != a.CPUMilli ||
		s.Resources.Limits.Cpu().MilliValue() != a.CPUMilli || s.Resources.Requests.Memory().Value() != a.MemoryMiB*1024*1024 ||
		s.Resources.Limits.Memory().Value() != a.MemoryMiB*1024*1024 || len(s.Resources.Limits) != 2 {
		t.Fatal("Pod-level CPU/memory hard ceiling not enforced")
	}
	if len(s.ImagePullSecrets)+len(s.InitContainers)+len(s.EphemeralContainers)+len(c.EnvFrom)+len(c.Ports) != 0 || s.DNSPolicy != core.DNSNone {
		t.Fatal("ambient resource access")
	}
	next, err := BuildProbePod(p, a, holdProbe())
	if err != nil || next.Name != pod.Name {
		t.Fatal("attempt name not deterministic")
	}
	a.Fence++
	next, err = BuildProbePod(p, a, holdProbe())
	if err != nil || next.Name == pod.Name || len(next.Name) > 63 {
		t.Fatal("fence identity not encoded")
	}
	for name, mutate := range map[string]func(*Policy){
		"tag":               func(p *Policy) { p.ProbeImage = "registry.example.test/probe:latest" },
		"implicit registry": func(p *Policy) { p.ProbeImage = "example/probe@sha256:" + strings.Repeat("a", 64) },
		"runc":              func(p *Policy) { p.Handler = "runc" },
		"namespace":         func(p *Policy) { p.Namespace = "default" },
		"unbounded pids":    func(p *Policy) { p.PIDLimit = 0 },
		"local route":       func(p *Policy) { p.Routes[0].Namespace = p.Namespace },
		"wildcard route":    func(p *Policy) { p.Routes[0].Name = "*" },
		"port zero":         func(p *Policy) { p.Routes[0].Port = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			q := testPolicy()
			mutate(&q)
			if _, err := BuildProbePod(q, testAttempt(), holdProbe()); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	a = testAttempt()
	a.Processes = p.PIDLimit - 1
	if _, err = BuildProbePod(p, a, holdProbe()); err == nil {
		t.Fatal("node PID limit wider than admitted size")
	}
	a = testAttempt()
	a.Seconds = 0
	if _, err = BuildProbePod(p, a, holdProbe()); err == nil {
		t.Fatal("expired runtime accepted")
	}
	if _, err = BuildProbePod(p, testAttempt(), Probe{Mode: "shell"}); err == nil {
		t.Fatal("arbitrary execution accepted")
	}
	if _, err = BuildProbePod(p, testAttempt(), Probe{Mode: "basics", Allow: []string{"127.0.0.1:8080"}, Deny: []string{"10.1.2.3:8080"}}); err == nil {
		t.Fatal("invalid canary accepted")
	}
}

func TestNetworkAndInstallation(t *testing.T) {
	p := testPolicy()
	ps := p.NetworkPolicies()
	if len(ps) != 2 || len(ps[0].Spec.PodSelector.MatchLabels) != 0 || len(ps[0].Spec.Ingress)+len(ps[0].Spec.Egress) != 0 || len(ps[0].Spec.PolicyTypes) != 2 {
		t.Fatal("default deny not namespace-wide")
	}
	for i, r := range ps[1].Spec.Egress {
		if len(r.To) != 1 || r.To[0].IPBlock != nil || r.To[0].NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != p.Routes[i].Namespace ||
			r.To[0].PodSelector.MatchLabels[RouteLabel] != p.Routes[i].Name || len(r.Ports) != 1 || r.Ports[0].Port.IntVal != p.Routes[i].Port || r.Ports[0].EndPort != nil || *r.Ports[0].Protocol != core.ProtocolTCP {
			t.Fatal("network allow is too broad")
		}
	}
	ns, sa, rc := p.NamespaceObject(), p.WorkloadAccount(), testClass(p)
	ns.Status.Phase = core.NamespaceActive
	items := []netv1.NetworkPolicy{*ps[0], *ps[1]}
	if err := p.CheckStatic(ns, sa, items, rc, p.PriorityClass()); err != nil {
		t.Fatal(err)
	}
	objects, err := p.Objects("delegrove-control", "worker")
	if err != nil || len(objects) != 9 {
		t.Fatal(err)
	}
	for _, o := range objects {
		switch x := o.(type) {
		case *rbac.Role:
			for _, r := range x.Rules {
				for _, resource := range r.Resources {
					if resource == "secrets" || resource == "pods/exec" || resource == "pods/attach" || resource == "pods/portforward" || resource == "*" {
						t.Fatal("excessive controller permissions")
					}
				}
			}
		case *rbac.RoleBinding:
			if x.Subjects[0].Namespace == p.Namespace || x.Subjects[0].Name == ServiceAccount {
				t.Fatal("workload granted controller permissions")
			}
		}
	}
	extra := append(append([]netv1.NetworkPolicy{}, items...), netv1.NetworkPolicy{})
	if p.CheckStatic(ns, sa, extra, rc, p.PriorityClass()) == nil {
		t.Fatal("unexpected additive network policy accepted")
	}
	items[1].Spec.Egress[0].To[0].PodSelector = nil
	if p.CheckStatic(ns, sa, items, rc, p.PriorityClass()) == nil {
		t.Fatal("broadened gateway selector accepted")
	}
	rc.Handler = "runc"
	if p.ValidateRuntimeClass(rc) == nil {
		t.Fatal("insecure runtime accepted")
	}
}

func admitted(t *testing.T, p Policy, a Attempt, rc *node.RuntimeClass) (*core.Pod, *core.Pod) {
	t.Helper()
	want, err := BuildProbePod(p, a, holdProbe())
	if err != nil {
		t.Fatal(err)
	}
	got := want.DeepCopy()
	got.UID = types.UID(uuid.NewString())
	got.ResourceVersion = "1"
	got.Spec.DeprecatedServiceAccount = ServiceAccount
	got.Spec.Priority = ptr(sandboxPriority)
	got.Spec.PreemptionPolicy = ptr(core.PreemptNever)
	got.Spec.Tolerations = []core.Toleration{{Key: "node.kubernetes.io/not-ready", Operator: core.TolerationOpExists, Effect: core.TaintEffectNoExecute, TolerationSeconds: ptr(int64(300))}}
	if rc.Scheduling != nil {
		for k, v := range rc.Scheduling.NodeSelector {
			got.Spec.NodeSelector[k] = v
		}
		got.Spec.Tolerations = append(got.Spec.Tolerations, rc.Scheduling.Tolerations...)
	}
	if rc.Overhead != nil {
		got.Spec.Overhead = rc.Overhead.PodFixed.DeepCopy()
	}
	return want, got
}

func TestAdmissionRejectsMutations(t *testing.T) {
	p, a := testPolicy(), testAttempt()
	rc := testClass(p)
	rc.Overhead = &node.Overhead{PodFixed: core.ResourceList{core.ResourceMemory: resource.MustParse("32Mi")}}
	rc.Scheduling.NodeSelector["sandbox"] = "yes"
	want, got := admitted(t, p, a, rc)
	if err := ValidateAdmission(want, got, rc); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*core.Pod){
		"gate":        func(p *core.Pod) { p.Spec.SchedulingGates = nil },
		"node":        func(p *core.Pod) { p.Spec.NodeName = "host" },
		"runtime":     func(p *core.Pod) { p.Spec.RuntimeClassName = ptr("runc") },
		"hostNetwork": func(p *core.Pod) { p.Spec.HostNetwork = true },
		"privilege":   func(p *core.Pod) { p.Spec.Containers[0].SecurityContext.Privileged = ptr(true) },
		"sidecar":     func(p *core.Pod) { p.Spec.Containers = append(p.Spec.Containers, core.Container{Name: "unexpected"}) },
		"init": func(p *core.Pod) {
			p.Spec.InitContainers = append(p.Spec.InitContainers, core.Container{Name: "unexpected"})
		},
		"ephemeral": func(p *core.Pod) {
			p.Spec.EphemeralContainers = []core.EphemeralContainer{{EphemeralContainerCommon: core.EphemeralContainerCommon{Name: "unexpected"}}}
		},
		"mount": func(p *core.Pod) {
			p.Spec.Volumes = append(p.Spec.Volumes, core.Volume{Name: "host", VolumeSource: core.VolumeSource{HostPath: &core.HostPathVolumeSource{Path: "/"}}})
		},
		"projected credentials": func(p *core.Pod) {
			p.Spec.Volumes = append(p.Spec.Volumes, core.Volume{Name: "token", VolumeSource: core.VolumeSource{Projected: &core.ProjectedVolumeSource{}}})
		},
		"env": func(p *core.Pod) {
			p.Spec.Containers[0].Env = append(p.Spec.Containers[0].Env, core.EnvVar{Name: "UNEXPECTED", Value: "x"})
		},
		"token":      func(p *core.Pod) { p.Spec.AutomountServiceAccountToken = ptr(true) },
		"image":      func(p *core.Pod) { p.Spec.Containers[0].Image = "unexpected" },
		"pod memory": func(p *core.Pod) { p.Spec.Resources.Limits[core.ResourceMemory] = resource.MustParse("8Gi") },
		"cpu":        func(p *core.Pod) { p.Spec.Containers[0].Resources.Limits[core.ResourceCPU] = resource.MustParse("8") },
		"owner":      func(p *core.Pod) { p.OwnerReferences = []meta.OwnerReference{{Name: "job"}} },
		"finalizer":  func(p *core.Pod) { p.Finalizers = nil },
	} {
		t.Run(name, func(t *testing.T) {
			bad := got.DeepCopy()
			mutate(bad)
			if ValidateAdmission(want, bad, rc) == nil {
				t.Fatal("unsafe admission mutation accepted")
			}
		})
	}
}

// A small fake API exercises UID/resourceVersion JSON patch preconditions and
// deletion behavior. It never simulates kubelet or network enforcement.
type fakePods struct {
	p                              *core.Pod
	rc                             *node.RuntimeClass
	failCreate, failPatch, failGet bool
	deletes, patches, creates      int
}

func notFound(name string) error {
	return apierrors.NewNotFound(schema.GroupResource{Resource: "pods"}, name)
}
func (f *fakePods) Create(_ context.Context, p *core.Pod, _ meta.CreateOptions) (*core.Pod, error) {
	f.creates++
	if f.failCreate {
		return nil, errors.New("connection lost")
	}
	if f.p != nil {
		return nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "pods"}, p.Name)
	}
	f.p = p.DeepCopy()
	f.p.UID = types.UID(uuid.NewString())
	f.p.ResourceVersion = "1"
	f.p.Spec.Priority = ptr(sandboxPriority)
	f.p.Spec.PreemptionPolicy = ptr(core.PreemptNever)
	return f.p.DeepCopy(), nil
}
func (f *fakePods) Get(_ context.Context, name string, _ meta.GetOptions) (*core.Pod, error) {
	if f.failGet {
		return nil, errors.New("connection lost")
	}
	if f.p == nil || f.p.Name != name {
		return nil, notFound(name)
	}
	return f.p.DeepCopy(), nil
}
func (f *fakePods) Delete(_ context.Context, name string, opts meta.DeleteOptions) error {
	if f.p == nil || f.p.Name != name {
		return notFound(name)
	}
	if opts.Preconditions == nil || opts.Preconditions.UID == nil || *opts.Preconditions.UID != f.p.UID || opts.GracePeriodSeconds == nil || *opts.GracePeriodSeconds <= 0 {
		return errors.New("unsafe delete")
	}
	f.deletes++
	d := meta.Now()
	f.p.DeletionTimestamp = &d
	f.p.ResourceVersion += "d"
	return nil
}
func (f *fakePods) Patch(_ context.Context, name string, typ types.PatchType, raw []byte, _ meta.PatchOptions, _ ...string) (*core.Pod, error) {
	f.patches++
	if f.failPatch {
		return nil, errors.New("connection lost")
	}
	if f.p == nil || f.p.Name != name {
		return nil, notFound(name)
	}
	if typ != types.JSONPatchType {
		return nil, errors.New("unexpected patch type")
	}
	patch, e := jsonpatch.DecodePatch(raw)
	if e != nil {
		return nil, e
	}
	data, _ := json.Marshal(f.p)
	data, e = patch.Apply(data)
	if e != nil {
		return nil, e
	}
	// Unmarshal into a fresh object so removed JSON fields don't linger.
	var fresh core.Pod
	if e = json.Unmarshal(data, &fresh); e != nil {
		return nil, e
	}
	f.p = &fresh
	f.p.ResourceVersion += "p"
	out := f.p.DeepCopy()
	if f.p.DeletionTimestamp != nil && len(f.p.Finalizers) == 0 {
		f.p = nil
	}
	return out, nil
}

func terminal(p *core.Pod) {
	p.Status.Phase = core.PodFailed
	p.Status.ContainerStatuses = []core.ContainerStatus{{Name: "probe", ContainerID: "synthetic://fixture", State: core.ContainerState{Terminated: &core.ContainerStateTerminated{ContainerID: "synthetic://fixture", StartedAt: meta.NewTime(time.Now().Add(-time.Second)), FinishedAt: meta.Now(), ExitCode: 137, Reason: "Error"}}}}
}

func TestLifecycleRequiresExactTermination(t *testing.T) {
	ctx := context.Background()
	p := testPolicy()
	a := testAttempt()
	f := &fakePods{rc: testClass(p)}
	c, err := NewController(f, p, f.rc)
	if err != nil {
		t.Fatal(err)
	}
	f.failCreate = true
	if _, err = c.Prepare(ctx, a, holdProbe()); !errors.Is(err, ErrUncertain) {
		t.Fatal("create ambiguity not held")
	}
	f.failCreate = false
	h, err := c.Prepare(ctx, a, holdProbe())
	if err != nil {
		t.Fatal(err)
	}
	name, digest, err := c.PlanIdentity(a, holdProbe())
	if err != nil || name != h.Name || len(digest) != 64 {
		t.Fatal("invalid plan identity", err)
	}
	adopted, err := c.AdoptPrepared(ctx, a, holdProbe())
	if err != nil || adopted != h || f.creates != 2 {
		t.Fatal("read-only recovery performed a create", err)
	}
	again, err := c.Prepare(ctx, a, holdProbe())
	if err != nil || again != h {
		t.Fatal("idempotent gated adoption failed")
	}
	if err = c.Activate(ctx, h, a, holdProbe()); err != nil {
		t.Fatal(err)
	}
	if len(f.p.Spec.SchedulingGates) != 0 {
		t.Fatal("gate not removed")
	}
	if err = c.Activate(ctx, h, a, holdProbe()); !errors.Is(err, ErrUncertain) {
		t.Fatal("activated twice")
	}
	replacement := f.p.DeepCopy()
	replacement.UID = types.UID(uuid.NewString())
	original := f.p
	f.p = replacement
	if err = c.Cancel(ctx, h); !errors.Is(err, ErrUncertain) || f.deletes != 0 {
		t.Fatal("replacement deletion attempted")
	}
	f.p = original
	if err = c.Cancel(ctx, h); err != nil {
		t.Fatal(err)
	}
	if err = c.Cancel(ctx, h); err != nil || f.deletes != 1 {
		t.Fatal("cancel not idempotent")
	}
	f.p.Status.Phase = core.PodFailed // Lost node, no actual terminated container.
	if ok, err := c.ReleaseTerminated(ctx, h); ok || !errors.Is(err, ErrNotTerminated) || len(f.p.Finalizers) != 1 {
		t.Fatal("released missing termination evidence")
	}
	terminal(f.p)
	f.failGet = true
	if ok, err := c.ReleaseTerminated(ctx, h); ok || !errors.Is(err, ErrUncertain) {
		t.Fatal("API failure interpreted as terminal")
	}
	f.failGet = false
	f.failPatch = true
	if ok, err := c.ReleaseTerminated(ctx, h); ok || !errors.Is(err, ErrUncertain) || len(f.p.Finalizers) != 1 {
		t.Fatal("cleanup patch failure released reservation")
	}
	f.failPatch = false
	if ok, err := c.ReleaseTerminated(ctx, h); !ok || err != nil || f.p != nil {
		t.Fatalf("confirmed cleanup failed: %v", err)
	}
	if ok, err := c.ReleaseTerminated(ctx, h); ok || !errors.Is(err, ErrUncertain) {
		t.Fatal("missing pod alone is proof")
	}
}

func TestTerminalEvidence(t *testing.T) {
	p, err := BuildProbePod(testPolicy(), testAttempt(), holdProbe())
	if err != nil {
		t.Fatal(err)
	}
	terminal(p)
	if !Terminated(p) {
		t.Fatal("expected positive evidence")
	}
	p.Status.ContainerStatuses[0].State.Terminated.FinishedAt = meta.NewTime(time.Time{})
	if Terminated(p) {
		t.Fatal("missing termination time accepted")
	}
	terminal(p)
	p.Status.ContainerStatuses[0].State.Terminated.Reason = "ContainerStatusUnknown"
	if Terminated(p) {
		t.Fatal("unknown container status accepted")
	}
	terminal(p)
	p.Status.ContainerStatuses[0].RestartCount = 1
	if Terminated(p) {
		t.Fatal("restarted container accepted")
	}
}
