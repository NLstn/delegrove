// Package kubernetes defines the isolated workload contract. For now only
// synthetic installation probes may be launched: the shared scheduler stays
// demo-only until node/runtime/network enforcement and recovery are verified.
package kubernetes

import (
	"fmt"
	"regexp"
	"strings"

	core "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	nodev1 "k8s.io/api/node/v1"
	scheduling "k8s.io/api/scheduling/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	ServiceAccount        = "delegrove-workload"
	PoolLabel             = "delegrove.node-restriction.kubernetes.io/pool"
	RouteLabel            = "delegrove.io/sandbox-route"
	WorkloadLabel         = "delegrove.io/workload"
	ExecutionLabel        = "delegrove.io/execution"
	FenceLabel            = "delegrove.io/fence"
	Finalizer             = "delegrove.io/cleanup-observed"
	ScheduleGate          = "delegrove.io/verify-admission"
	policyVersion         = "v1.34"
	sandboxPriority int32 = -1000
)

var (
	digestImage = regexp.MustCompile(`^[a-z0-9][a-z0-9.:-]*(/[a-z0-9][a-z0-9._-]*)+@sha256:[0-9a-f]{64}$`)
	// The administrator must also verify the actual CRI runtime implementation.
	sandboxHandler = regexp.MustCompile(`^(runsc|gvisor|kata)(-[a-z0-9]+)*$`)
)

// Policy is operator configuration, never accepted from a session or prompt.
// Only an exclusive sandbox namespace and explicitly labeled gateway pods are
// supported by the initial adapter. No direct CIDR or DNS access is granted.
type Policy struct {
	Namespace    string `json:"namespace"`
	RuntimeClass string `json:"runtimeClass"`
	Handler      string `json:"handler"`
	Pool         string `json:"pool"`
	ProbeImage   string `json:"probeImage"`
	// A node-pool-wide kubelet podPidsLimit, not an asserted per-Pod limit.
	PIDLimit int64   `json:"pidLimit"`
	Routes   []Route `json:"routes"`
}

type Route struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Port      int32  `json:"port"`
}

func nameOK(s string) bool { return len(validation.IsDNS1123Label(s)) == 0 }

func (p Policy) Validate() error {
	if !nameOK(p.Namespace) || !strings.HasPrefix(p.Namespace, "delegrove-sandbox-") {
		return fmt.Errorf("a dedicated delegrove-sandbox-* namespace is required")
	}
	if !nameOK(p.RuntimeClass) || !sandboxHandler.MatchString(p.Handler) || !nameOK(p.Pool) {
		return fmt.Errorf("explicit sandbox RuntimeClass, sandbox handler and protected node pool are required")
	}
	if !digestImage.MatchString(p.ProbeImage) || len(p.ProbeImage) > 512 || !strings.ContainsAny(strings.Split(p.ProbeImage, "/")[0], ".:") {
		return fmt.Errorf("probe image must be a fully qualified repository pinned by sha256 digest")
	}
	if p.PIDLimit < 16 || p.PIDLimit > 512 {
		return fmt.Errorf("initial verified node-pool PID limit must be between 16 and 512")
	}
	if len(p.Routes) > 16 {
		return fmt.Errorf("too many gateway routes")
	}
	seen := map[string]bool{}
	for _, r := range p.Routes {
		if !nameOK(r.Name) || seen[r.Name] || !(r.Name == "broker" || r.Name == "artifact" || strings.HasPrefix(r.Name, "mirror-")) ||
			!nameOK(r.Namespace) || r.Namespace == p.Namespace || strings.HasPrefix(r.Namespace, "kube-") || r.Port < 1 || r.Port > 65535 {
			return fmt.Errorf("route must identify a unique broker, artifact or mirror gateway outside the sandbox namespace")
		}
		seen[r.Name] = true
	}
	// The real broker/artifact services are a later milestone; zero routes is
	// useful for offline testing. Verification requires a positive canary too.
	return nil
}

func (p Policy) NamespaceObject() *core.Namespace {
	return &core.Namespace{
		TypeMeta: meta.TypeMeta{APIVersion: "v1", Kind: "Namespace"},
		ObjectMeta: meta.ObjectMeta{Name: p.Namespace, Labels: map[string]string{
			"pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/enforce-version": policyVersion,
			"pod-security.kubernetes.io/audit": "restricted", "pod-security.kubernetes.io/audit-version": policyVersion,
			"pod-security.kubernetes.io/warn": "restricted", "pod-security.kubernetes.io/warn-version": policyVersion,
		}},
	}
}

// A dedicated non-preempting class prevents sandbox work from evicting
// other workloads. Kubernetes derives preemptionPolicy from this class.
func (p Policy) PriorityClass() *scheduling.PriorityClass {
	return &scheduling.PriorityClass{
		TypeMeta:   meta.TypeMeta{APIVersion: "scheduling.k8s.io/v1", Kind: "PriorityClass"},
		ObjectMeta: meta.ObjectMeta{Name: p.Namespace + "-priority"},
		Value:      sandboxPriority, GlobalDefault: false, PreemptionPolicy: ptr(core.PreemptNever),
		Description: "Delegrove sandbox workload; non-preempting.",
	}
}

func (p Policy) ValidatePriorityClass(pc *scheduling.PriorityClass) error {
	if pc == nil || pc.Name != p.PriorityClass().Name || pc.Value != sandboxPriority || pc.GlobalDefault ||
		pc.PreemptionPolicy == nil || *pc.PreemptionPolicy != core.PreemptNever || pc.DeletionTimestamp != nil {
		return fmt.Errorf("sandbox non-preempting PriorityClass does not match configuration")
	}
	return nil
}

func (p Policy) WorkloadAccount() *core.ServiceAccount {
	return &core.ServiceAccount{
		TypeMeta:                     meta.TypeMeta{APIVersion: "v1", Kind: "ServiceAccount"},
		ObjectMeta:                   meta.ObjectMeta{Namespace: p.Namespace, Name: ServiceAccount},
		AutomountServiceAccountToken: ptr(false),
	}
}

// NetworkPolicies uses deny-all for the entire dedicated namespace and
// additive, exact gateway selectors for the sandbox workload only. An
// administrator must ensure there are no other policies with wider allows.
// This is not sufficient for network isolation unless the CNI and host/node
// firewall actually enforce it (including node-local/metadata routes).
func (p Policy) NetworkPolicies() []*netv1.NetworkPolicy {
	deny := &netv1.NetworkPolicy{
		TypeMeta:   meta.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: meta.ObjectMeta{Namespace: p.Namespace, Name: "delegrove-deny-all"},
		Spec:       netv1.NetworkPolicySpec{PodSelector: meta.LabelSelector{}, PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeIngress, netv1.PolicyTypeEgress}},
	}
	allow := &netv1.NetworkPolicy{
		TypeMeta:   meta.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: meta.ObjectMeta{Namespace: p.Namespace, Name: "delegrove-gateway-egress"},
		Spec:       netv1.NetworkPolicySpec{PodSelector: meta.LabelSelector{MatchLabels: map[string]string{WorkloadLabel: "sandbox"}}, PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeEgress}},
	}
	for _, r := range p.Routes {
		allow.Spec.Egress = append(allow.Spec.Egress, netv1.NetworkPolicyEgressRule{
			To: []netv1.NetworkPolicyPeer{{
				NamespaceSelector: &meta.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": r.Namespace}},
				PodSelector:       &meta.LabelSelector{MatchLabels: map[string]string{RouteLabel: r.Name}},
			}},
			Ports: []netv1.NetworkPolicyPort{{Protocol: ptr(core.ProtocolTCP), Port: ptr(intstr.FromInt32(r.Port))}},
		})
	}
	return []*netv1.NetworkPolicy{deny, allow}
}

// ValidateRuntimeClass checks the API object, not the actual CRI runtime or
// node configuration. Use the same class and protected node pool for probes.
func (p Policy) ValidateRuntimeClass(rc *nodev1.RuntimeClass) error {
	if rc == nil || rc.Name != p.RuntimeClass || rc.Handler != p.Handler || rc.Scheduling == nil ||
		rc.Scheduling.NodeSelector[PoolLabel] != p.Pool {
		return fmt.Errorf("sandbox RuntimeClass handler or protected node pool does not match configuration")
	}
	return nil
}

func ptr[T any](v T) *T { return &v }
