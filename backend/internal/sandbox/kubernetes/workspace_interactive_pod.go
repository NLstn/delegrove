package kubernetes

import (
	"fmt"
	"strings"

	env "github.com/nlstn/delegrove/backend/internal/environment"
	core "k8s.io/api/core/v1"
	node "k8s.io/api/node/v1"
	"k8s.io/apimachinery/pkg/types"
)

// WorkspaceInteractivePolicy is a separate private reserved-mode plan.
// Existing one-shot callers cannot select it by supplying a mode flag.
// Its endpoint and issuer are immutable operator-selected inputs, not
// task settings or prompt values. This template is not yet dispatchable.
type WorkspaceInteractivePolicy struct {
	WorkspaceAgentPolicy
	Installation            string
	InteractiveIssuerDigest string
}

func (p WorkspaceInteractivePolicy) Validate() error {
	if p.RunMode != env.WorkspaceInteractiveV1 || p.JiraEnabled ||
		!strings.HasPrefix(p.Installation, "sha256:") || !exactSHA256(strings.TrimPrefix(p.Installation, "sha256:")) ||
		!exactSHA256(p.InteractiveIssuerDigest) {
		return ErrUncertain
	}
	base := p.WorkspaceAgentPolicy
	base.RunMode = ""
	return base.Validate()
}

// BuildWorkspaceInteractivePod retains the established gVisor/Kata,
// gated admission, exact RWOP PVC, network, restricted Pod and budget
// contract. A single trusted sidecar owns the private workload credential;
// neither the native server nor arbitrary workspace processes mount it.
// Both containers can access only their execution's local capabilities.
func BuildWorkspaceInteractivePod(p WorkspaceInteractivePolicy, a Attempt, allocation WorkspacePlan, bound BoundWorkspace) (*core.Pod, error) {
	if e := p.Validate(); e != nil {
		return nil, e
	}
	if a.CPUMilli < 350 || a.MemoryMiB < 384 || a.Seconds > 600 {
		return nil, ErrUncertain
	}
	base := p.WorkspaceAgentPolicy
	base.RunMode = ""
	pod, e := BuildWorkspaceAgentPod(base, a, allocation, bound)
	if e != nil {
		return nil, e
	}
	if len(pod.Spec.Containers) != 1 || len(pod.Spec.InitContainers) != 1 || len(pod.Spec.Volumes) != 5 {
		return nil, ErrUncertain
	}
	pod.Annotations["delegrove.io/agent-run-mode"] = env.WorkspaceInteractiveV1
	pod.Annotations["delegrove.io/interactive-issuer-digest"] = p.InteractiveIssuerDigest
	pod.Annotations["delegrove.io/interactive-installation"] = p.Installation
	secret := workspaceAgentSecretName(pod.Name)
	agent := &pod.Spec.Containers[0]
	agent.Command = []string{"/interactive-agent"}
	// No early successful exit on native idle; future binary requires
	// trusted explicit finish. Its original workspace mount is unchanged.
	agent.Resources = fixtureResources(a.CPUMilli-150, a.MemoryMiB-96, a.ScratchMiB-allocation.SizeMiB-8)
	scratch := agent.Resources.Limits.StorageEphemeral().DeepCopy()
	pod.Spec.Volumes[0].EmptyDir.SizeLimit = &scratch
	agent.Env = []core.EnvVar{
		{Name: "HOME", Value: "/scratch/home"}, {Name: "TMPDIR", Value: "/scratch/tmp"},
		{Name: "DELEGROVE_AGENT_INPUT_DIGEST", Value: p.InputDigest},
		{Name: "DELEGROVE_NATIVE_ADDR", Value: "127.0.0.1:8082"},
		{Name: "DELEGROVE_READY_ADDR", Value: "127.0.0.1:8083"},
		{Name: "DELEGROVE_INFERENCE_ORIGIN", Value: "http://127.0.0.1:8081"},
		{Name: "DELEGROVE_LOCAL_TOKEN_FILE", Value: "/run/local/local-capability"},
		{Name: "DELEGROVE_NATIVE_PASSWORD_FILE", Value: "/run/local/native-password"},
	}
	agent.VolumeMounts = append(agent.VolumeMounts, core.VolumeMount{Name: "local-capability", MountPath: "/run/local", ReadOnly: true})
	bridge := &pod.Spec.InitContainers[0]
	// Keep established terminal receipt container names; the new
	// executable and exact Pod digest distinguish this reserved mode.
	bridge.Command = []string{"/interactive-bridge"}
	bridge.Resources = fixtureResources(150, 96, 8)
	bridge.Env = []core.EnvVar{
		{Name: "INTERACTIVE_CONTROL_ORIGIN", Value: p.BrokerOrigin},
		{Name: "INTERACTIVE_MODEL_ALIAS", Value: p.ModelAlias},
		{Name: "INTERACTIVE_NATIVE_ORIGIN", Value: "http://127.0.0.1:8082"},
		{Name: "INTERACTIVE_READY_ORIGIN", Value: "http://127.0.0.1:8083"},
		{Name: "INTERACTIVE_AGENT_INPUT_DIGEST", Value: p.InputDigest},
		{Name: "INTERACTIVE_INFERENCE_ADDR", Value: "127.0.0.1:8081"},
		{Name: "INTERACTIVE_CA_FILE", Value: "/run/bridge/broker-ca.pem"},
		{Name: "INTERACTIVE_CERT_FILE", Value: "/run/bridge/workload-cert.pem"},
		{Name: "INTERACTIVE_KEY_FILE", Value: "/run/bridge/workload-key.pem"},
		{Name: "INTERACTIVE_BEARER_FILE", Value: "/run/bridge/interactive-bearer"},
		{Name: "INTERACTIVE_LOCAL_TOKEN_FILE", Value: "/run/local/local-capability"},
		{Name: "INTERACTIVE_NATIVE_PASSWORD_FILE", Value: "/run/local/native-password"},
	}
	for i, v := range pod.Spec.Volumes {
		switch v.Name {
		case "bridge-credentials":
			pod.Spec.Volumes[i] = agentSecretVolume(v.Name, secret, "broker-ca.pem", "workload-cert.pem", "workload-key.pem", "interactive-bearer")
		case "local-capability":
			pod.Spec.Volumes[i] = agentSecretVolume(v.Name, secret, "local-capability", "native-password")
		}
	}
	return pod, nil
}

func WorkspaceInteractivePlanIdentity(p WorkspaceInteractivePolicy, a Attempt, allocation WorkspacePlan, bound BoundWorkspace, rc *node.RuntimeClass) (string, string, error) {
	pod, e := BuildWorkspaceInteractivePod(p, a, allocation, bound)
	if e != nil || p.Sandbox.ValidateRuntimeClass(rc) != nil || rc.UID == "" {
		return "", "", ErrUncertain
	}
	d, e := workspaceHash(struct {
		Pod        *core.Pod
		Allocation WorkspacePlan
		Bound      BoundWorkspace
		RuntimeUID types.UID
		Handler    string
		Scheduling *node.Scheduling
		Overhead   *node.Overhead
		Policy     WorkspaceInteractivePolicy
	}{pod, allocation, bound, rc.UID, rc.Handler, rc.Scheduling, rc.Overhead, p})
	if e != nil {
		return "", "", fmt.Errorf("private interactive plan: %w", ErrUncertain)
	}
	return pod.Name, d, nil
}
