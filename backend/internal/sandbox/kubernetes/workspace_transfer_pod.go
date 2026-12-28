package kubernetes

import (
	"fmt"
	"net"
	"net/url"
	"strconv"

	core "k8s.io/api/core/v1"
	node "k8s.io/api/node/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/types"
)

// WorkspaceTransferPolicy is trusted installation configuration. The helper
// image contains only the one-shot workspace transfer executable. It uses a
// separate mTLS Secret, issued only after a gated phase UID is recorded; no
// reusable provider credentials are included in this plan.
type WorkspaceTransferPolicy struct {
	Sandbox      Policy
	HelperImage  string
	BrokerOrigin string
}

func (p WorkspaceTransferPolicy) Validate() error {
	if e := p.Sandbox.Validate(); e != nil {
		return e
	}
	if !validFixtureImage(p.HelperImage) || p.HelperImage == p.Sandbox.ProbeImage {
		return fmt.Errorf("distinct digest-pinned workspace helper required")
	}
	u, e := url.Parse(p.BrokerOrigin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("explicit private TLS workspace broker required")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsPrivate() {
		return fmt.Errorf("explicit private TLS workspace broker required")
	}
	for _, route := range p.Sandbox.Routes {
		if route.Name == "artifact" && u.Port() == strconv.Itoa(int(route.Port)) {
			return nil
		}
	}
	return fmt.Errorf("workspace broker must match the installed artifact route")
}

// BuildWorkspaceTransferPod prepares the exact stage/collector Pod. Sequential
// phase admission, certificate issuance and storage/lease rechecks remain
// coordinator duties. The collector mount is read-only at both layers; neither
// phase can access a Git token or the agent's inference credentials.
func BuildWorkspaceTransferPod(p WorkspaceTransferPolicy, a Attempt, allocation WorkspacePlan, bound BoundWorkspace, phase string) (*core.Pod, error) {
	if e := p.Validate(); e != nil {
		return nil, e
	}
	if p.Sandbox.Namespace != allocation.Namespace || a.ExecutionID != allocation.ExecutionID || a.Fence != allocation.LaunchFence ||
		a.ScratchMiB > 262144 || allocation.SizeMiB > a.ScratchMiB/2 || a.MemoryMiB < 128 || a.CPUMilli < 100 || a.ScratchMiB-allocation.SizeMiB < 8 {
		return nil, ErrUncertain
	}
	volume, mount, e := WorkspaceMount(allocation, bound, phase)
	if e != nil || (phase != "stage" && phase != "collector") {
		return nil, ErrUncertain
	}
	// The PVC and scratch are charged to the same reservation, never each
	// independently given the entire scratch allowance.
	a.ScratchMiB -= allocation.SizeMiB
	pod, e := BuildProbePod(p.Sandbox, a, Probe{Mode: "hold"})
	if e != nil {
		return nil, e
	}
	if phase == "stage" {
		pod.Name += "-s"
	} else {
		pod.Name += "-c"
	}
	pod.Labels["delegrove.io/workspace-phase"] = phase
	pod.Annotations = map[string]string{"delegrove.io/workspace-claim-uid": string(bound.Claim.UID), "delegrove.io/workspace-volume-digest": bound.VolumeDigest}
	helper := &pod.Spec.Containers[0]
	helper.Name = "workspace-" + phase
	helper.Image = p.HelperImage
	helper.Command = []string{"/workspace-transfer"}
	helper.Args = []string{phase}
	helper.WorkingDir = "/"
	// Conservative bounded transfer budget for validation, capture and
	// duplicate proof checks, including path metadata and filesystem overhead.
	contentMiB := min(int64(64), a.MemoryMiB/8, allocation.SizeMiB/2)
	if contentMiB < 1 {
		return nil, ErrUncertain
	}
	helper.Env = []core.EnvVar{
		{Name: "DELEGROVE_WORKSPACE_BROKER", Value: p.BrokerOrigin},
		{Name: "DELEGROVE_WORKSPACE_BYTES", Value: strconv.FormatInt(contentMiB<<20, 10)},
		{Name: "HOME", Value: "/tmp"}, {Name: "TMPDIR", Value: "/tmp"},
	}
	helper.VolumeMounts = []core.VolumeMount{mount, {Name: "scratch", MountPath: "/tmp"}, {Name: "phase-credentials", MountPath: "/run/phase", ReadOnly: true}}
	// The scratch size is bounded by the remaining shared quota. No subPath,
	// projected service account, host path, untrusted environment or sidecar.
	size := *resource.NewQuantity(a.ScratchMiB<<20, resource.BinarySI)
	pod.Spec.Volumes[0].EmptyDir.SizeLimit = &size
	pod.Spec.Volumes = append(pod.Spec.Volumes, volume, core.Volume{Name: "phase-credentials", VolumeSource: core.VolumeSource{Secret: &core.SecretVolumeSource{
		SecretName: pod.Name + "-transfer", DefaultMode: ptr(int32(0440)),
		Items: []core.KeyToPath{{Key: "broker-ca.pem", Path: "broker-ca.pem"}, {Key: "workload-cert.pem", Path: "workload-cert.pem"}, {Key: "workload-key.pem", Path: "workload-key.pem"}},
	}}})
	return pod, nil
}

// WorkspaceTransferPlanIdentity pins the complete desired Pod, allocation
// and actual runtime-class incarnation. The durable journal must additionally
// record and enforce the exact admitted UID.
func WorkspaceTransferPlanIdentity(p WorkspaceTransferPolicy, a Attempt, allocation WorkspacePlan, bound BoundWorkspace, phase string, rc *node.RuntimeClass) (string, string, error) {
	pod, e := BuildWorkspaceTransferPod(p, a, allocation, bound, phase)
	if e != nil || p.Sandbox.ValidateRuntimeClass(rc) != nil || rc.UID == "" {
		return "", "", ErrUncertain
	}
	digest, e := workspaceHash(struct {
		Pod        *core.Pod
		Allocation WorkspacePlan
		Bound      BoundWorkspace
		RuntimeUID types.UID
		Handler    string
		Scheduling *node.Scheduling
		Overhead   *node.Overhead
		Policy     WorkspaceTransferPolicy
	}{pod, allocation, bound, rc.UID, rc.Handler, rc.Scheduling, rc.Overhead, p})
	return pod.Name, digest, e
}
