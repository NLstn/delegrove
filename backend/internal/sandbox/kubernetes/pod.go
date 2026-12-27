package kubernetes

import (
	"fmt"
	"net"
	"reflect"
	"strconv"
	"strings"

	"github.com/google/uuid"
	core "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/resource"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type Attempt struct {
	ExecutionID uuid.UUID
	Fence       int64
	CPUMilli    int64
	MemoryMiB   int64
	ScratchMiB  int64
	Processes   int64
	// Remaining budget in whole seconds, calculated by the trusted caller
	// from its authoritative deadline. Also enforce that deadline externally:
	// the pod's activeDeadlineSeconds starts after scheduling.
	Seconds int64
}

// Probe is a fixed synthetic operation. It is not a user-provided executable,
// repository, prompt, environment, argument vector or credential.
type Probe struct {
	Mode  string
	Allow []string
	Deny  []string
}

func (p Probe) args(a Attempt, policy Policy) ([]string, error) {
	switch p.Mode {
	case "basics":
		if len(p.Allow) == 0 || len(p.Deny) == 0 || len(p.Allow)+len(p.Deny) > 16 {
			return nil, fmt.Errorf("positive and negative synthetic network canaries are required")
		}
		result := []string{"basics"}
		seen := map[string]bool{}
		for _, group := range []struct {
			flag   string
			values []string
		}{{"--allow", p.Allow}, {"--deny", p.Deny}} {
			for _, ep := range group.values {
				host, port, err := net.SplitHostPort(ep)
				n, e := strconv.Atoi(port)
				if err != nil || e != nil || n < 1 || n > 65535 || net.ParseIP(host) == nil || net.ParseIP(host).IsLoopback() || net.ParseIP(host).IsUnspecified() ||
					net.ParseIP(host).IsMulticast() || net.ParseIP(host).IsLinkLocalUnicast() || net.ParseIP(host).IsLinkLocalMulticast() {
					return nil, fmt.Errorf("canaries must use explicit non-local synthetic IP endpoints")
				}
				if seen[ep] {
					return nil, fmt.Errorf("duplicate canary endpoint")
				}
				seen[ep] = true
				result = append(result, group.flag, ep)
			}
		}
		return result, nil
	case "processes":
		if len(p.Allow)+len(p.Deny) != 0 {
			return nil, fmt.Errorf("unexpected canaries")
		}
		return []string{"processes", strconv.FormatInt(policy.PIDLimit, 10)}, nil
	case "memory":
		// The bounded fixture deliberately exceeds a small memory limit.
		if len(p.Allow)+len(p.Deny) != 0 || a.MemoryMiB < 32 || a.MemoryMiB > 128 {
			return nil, fmt.Errorf("memory probe requires a small 32–128 MiB disposable allocation")
		}
		return []string{"memory", strconv.FormatInt(a.MemoryMiB+32, 10)}, nil
	case "hold", "demo":
		if len(p.Allow)+len(p.Deny) != 0 {
			return nil, fmt.Errorf("unexpected canaries")
		}
		return []string{p.Mode}, nil
	default:
		return nil, fmt.Errorf("unknown synthetic probe")
	}
}

// BuildProbePod prepares an immutable, digest-pinned, single-attempt pod. We
// choose a standalone Pod rather than a Job so a Job controller cannot launch
// another attempt after node loss. It is initially scheduling-gated; the
// trusted controller must inspect the admitted object before removing the gate.
func BuildProbePod(p Policy, a Attempt, probe Probe) (*core.Pod, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if a.ExecutionID == uuid.Nil || a.Fence < 1 || a.CPUMilli < 1 || a.CPUMilli > 64000 ||
		a.MemoryMiB < 32 || a.MemoryMiB > 131072 || a.ScratchMiB < 1 || a.ScratchMiB > 262144 ||
		a.Processes < p.PIDLimit || a.Processes > 8192 || a.Seconds < 1 || a.Seconds > 3600 {
		return nil, fmt.Errorf("invalid attempt, quota or verified node-pool process ceiling")
	}
	args, err := probe.args(a, p)
	if err != nil {
		return nil, err
	}
	name := "dg-" + strings.ReplaceAll(a.ExecutionID.String(), "-", "") + "-" + strconv.FormatInt(a.Fence, 10)
	cpu := *resource.NewMilliQuantity(a.CPUMilli, resource.DecimalSI)
	mem := *resource.NewQuantity(a.MemoryMiB*1024*1024, resource.BinarySI)
	scratch := *resource.NewQuantity(a.ScratchMiB*1024*1024, resource.BinarySI)
	res := core.ResourceList{core.ResourceCPU: cpu, core.ResourceMemory: mem, core.ResourceEphemeralStorage: scratch}
	podRes := core.ResourceList{core.ResourceCPU: cpu, core.ResourceMemory: mem}
	return &core.Pod{
		TypeMeta: meta.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: meta.ObjectMeta{Namespace: p.Namespace, Name: name,
			Labels:     map[string]string{WorkloadLabel: "sandbox", ExecutionLabel: a.ExecutionID.String(), FenceLabel: strconv.FormatInt(a.Fence, 10)},
			Finalizers: []string{Finalizer}},
		Spec: core.PodSpec{
			// Bound the entire sandbox cgroup as well as the sole container.
			Resources:          &core.ResourceRequirements{Requests: podRes.DeepCopy(), Limits: podRes.DeepCopy()},
			OS:                 &core.PodOS{Name: core.Linux},
			RuntimeClassName:   ptr(p.RuntimeClass),
			NodeSelector:       map[string]string{PoolLabel: p.Pool, "kubernetes.io/os": "linux"},
			SchedulingGates:    []core.PodSchedulingGate{{Name: ScheduleGate}},
			ServiceAccountName: ServiceAccount, AutomountServiceAccountToken: ptr(false),
			EnableServiceLinks: ptr(false), RestartPolicy: core.RestartPolicyNever,
			ActiveDeadlineSeconds: ptr(a.Seconds), TerminationGracePeriodSeconds: ptr(int64(10)),
			PriorityClassName: p.PriorityClass().Name,
			SchedulerName:     "default-scheduler",
			DNSPolicy:         core.DNSNone, DNSConfig: &core.PodDNSConfig{Nameservers: []string{"127.0.0.1"}},
			SecurityContext: &core.PodSecurityContext{
				RunAsNonRoot: ptr(true), RunAsUser: ptr(int64(10001)), RunAsGroup: ptr(int64(10001)), FSGroup: ptr(int64(10001)),
				FSGroupChangePolicy:      ptr(core.FSGroupChangeOnRootMismatch),
				SeccompProfile:           &core.SeccompProfile{Type: core.SeccompProfileTypeRuntimeDefault},
				SupplementalGroupsPolicy: ptr(core.SupplementalGroupsPolicyStrict),
			},
			Containers: []core.Container{{
				Name: "probe", Image: p.ProbeImage, ImagePullPolicy: core.PullAlways,
				Command: []string{"/sandbox-probe"}, Args: args, WorkingDir: "/workspace",
				Env:       []core.EnvVar{{Name: "HOME", Value: "/workspace"}, {Name: "TMPDIR", Value: "/tmp"}},
				Resources: core.ResourceRequirements{Requests: res.DeepCopy(), Limits: res.DeepCopy()},
				SecurityContext: &core.SecurityContext{
					RunAsNonRoot: ptr(true), RunAsUser: ptr(int64(10001)), RunAsGroup: ptr(int64(10001)),
					Privileged: ptr(false), AllowPrivilegeEscalation: ptr(false), ReadOnlyRootFilesystem: ptr(true),
					Capabilities:   &core.Capabilities{Drop: []core.Capability{"ALL"}},
					SeccompProfile: &core.SeccompProfile{Type: core.SeccompProfileTypeRuntimeDefault},
					ProcMount:      ptr(core.DefaultProcMount),
				},
				VolumeMounts:           []core.VolumeMount{{Name: "scratch", MountPath: "/workspace"}, {Name: "scratch", MountPath: "/tmp"}},
				TerminationMessagePath: "/dev/termination-log", TerminationMessagePolicy: core.TerminationMessageReadFile,
			}},
			Volumes: []core.Volume{{Name: "scratch", VolumeSource: core.VolumeSource{EmptyDir: &core.EmptyDirVolumeSource{SizeLimit: &scratch}}}},
		},
	}, nil
}

// ValidateAdmission compares the entire pod spec with the trusted request,
// allowing only explicit Kubernetes defaults and the already verified
// RuntimeClass scheduling additions/overhead. We do not allow arbitrary
// webhooks to inject sidecars, stores, tokens, env, host mounts or extra gates.
// This check runs BEFORE removal of the scheduler gate, not after launch.
func ValidateAdmission(expected, actual *core.Pod, rc *nodev1.RuntimeClass) error {
	if expected == nil || actual == nil || rc == nil || actual.UID == "" || actual.ResourceVersion == "" ||
		actual.Namespace != expected.Namespace || actual.Name != expected.Name || !reflect.DeepEqual(actual.Labels, expected.Labels) ||
		len(actual.OwnerReferences) != 0 || actual.DeletionTimestamp != nil || !reflect.DeepEqual(actual.Finalizers, expected.Finalizers) ||
		!reflect.DeepEqual(actual.Annotations, expected.Annotations) ||
		actual.Spec.NodeName != "" || !apiequality.Semantic.DeepEqual(actual.Spec.SchedulingGates, expected.Spec.SchedulingGates) {
		return fmt.Errorf("admitted pod identity or scheduling gate does not match trusted request")
	}
	want := expected.DeepCopy().Spec
	got := actual.DeepCopy().Spec
	// Kubernetes defaults these fields; the service account alias is
	// deprecated, but may be returned by the API server.
	if got.DeprecatedServiceAccount == want.ServiceAccountName {
		got.DeprecatedServiceAccount = ""
	}
	if got.DNSConfig != nil && len(got.DNSConfig.Searches) == 0 {
		got.DNSConfig.Searches = nil
	}
	if got.DNSConfig != nil && len(got.DNSConfig.Options) == 0 {
		got.DNSConfig.Options = nil
	}
	if got.SecurityContext != nil && got.SecurityContext.SELinuxChangePolicy != nil &&
		*got.SecurityContext.SELinuxChangePolicy == core.SELinuxChangePolicyMountOption {
		got.SecurityContext.SELinuxChangePolicy = nil
	}
	if rc.Scheduling != nil {
		for k, v := range rc.Scheduling.NodeSelector {
			if old, ok := want.NodeSelector[k]; ok && old != v {
				return fmt.Errorf("conflicting RuntimeClass node selector")
			}
			want.NodeSelector[k] = v
		}
		want.Tolerations = append(want.Tolerations, rc.Scheduling.Tolerations...)
	}
	if rc.Overhead != nil {
		want.Overhead = rc.Overhead.PodFixed.DeepCopy()
	}
	// The built-in DefaultTolerationSeconds admission adds these two bounded
	// NoExecute tolerations. Accept only the standard key/effect/operator.
	var tol []core.Toleration
	for _, t := range got.Tolerations {
		builtin := (t.Key == "node.kubernetes.io/not-ready" || t.Key == "node.kubernetes.io/unreachable") &&
			t.Operator == core.TolerationOpExists && t.Effect == core.TaintEffectNoExecute && t.Value == "" &&
			t.TolerationSeconds != nil && *t.TolerationSeconds >= 0 && *t.TolerationSeconds <= 300
		if !builtin {
			tol = append(tol, t)
		}
	}
	got.Tolerations = tol
	// Priority admission computes these from the dedicated class; require
	// the observed values, never set them in the creation request.
	want.Priority = ptr(sandboxPriority)
	want.PreemptionPolicy = ptr(core.PreemptNever)
	if !apiequality.Semantic.DeepEqual(got, want) {
		return fmt.Errorf("admitted pod spec differs from the trusted sandbox request")
	}
	return nil
}
