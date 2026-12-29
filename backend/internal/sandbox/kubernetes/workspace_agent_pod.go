package kubernetes

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	core "k8s.io/api/core/v1"
	node "k8s.io/api/node/v1"
	"k8s.io/apimachinery/pkg/types"
)

// WorkspaceAgentPolicy pins the frozen runner image, exact private session
// input, and only the approved inference bridge. The trusted coordinator
// must derive these values from the authorized session resolution, not the
// agent prompt or a user-controlled image/URL. No production dispatch yet.
type WorkspaceAgentPolicy struct {
	Sandbox        Policy
	AgentImage     string
	BridgeImage    string
	BrokerOrigin   string
	ModelAlias     string
	ManifestDigest string
	InputDigest    string
	JiraEnabled    bool   `json:",omitempty"`
	RunMode        string `json:",omitempty"`
}

// ValidateWorkspaceAgentInstallation checks the static native bridge
// configuration without accepting an agent image or model from an
// operator-supplied task. Those remain independently frozen per session.
func ValidateWorkspaceAgentInstallation(sandbox Policy, bridgeImage, origin string) error {
	if e := sandbox.Validate(); e != nil {
		return e
	}
	if !validFixtureImage(bridgeImage) || bridgeImage == sandbox.ProbeImage {
		return ErrUncertain
	}
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return ErrUncertain
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsPrivate() {
		return ErrUncertain
	}
	for _, r := range sandbox.Routes {
		if r.Name == "broker" && u.Port() == strconv.Itoa(int(r.Port)) {
			return nil
		}
	}
	return ErrUncertain
}

func (p WorkspaceAgentPolicy) Validate() error {
	if p.RunMode != "" {
		return ErrUncertain
	}
	if e := ValidateWorkspaceAgentInstallation(p.Sandbox, p.BridgeImage, p.BrokerOrigin); e != nil {
		return e
	}
	if !validFixtureImage(p.AgentImage) || p.AgentImage == p.BridgeImage || p.AgentImage == p.Sandbox.ProbeImage || !fixtureAlias.MatchString(p.ModelAlias) ||
		!strings.HasPrefix(p.ManifestDigest, "sha256:") || !exactSHA256(strings.TrimPrefix(p.ManifestDigest, "sha256:")) || !exactSHA256(p.InputDigest) {
		return fmt.Errorf("exact approved workspace agent images, model and input required")
	}
	return nil
}

func workspaceAgentSecretName(name string) string { return name + "-agent" }
func agentSecretVolume(name, secret string, keys ...string) core.Volume {
	items := make([]core.KeyToPath, 0, len(keys))
	for _, k := range keys {
		items = append(items, core.KeyToPath{Key: k, Path: k})
	}
	return core.Volume{Name: name, VolumeSource: core.VolumeSource{Secret: &core.SecretVolumeSource{SecretName: secret, DefaultMode: ptr(int32(0440)), Items: items}}}
}

// BuildWorkspaceAgentPod uses the reserved stage/agent/collector PVC. The
// native inference bridge sees no source mount; the untrusted agent sees
// only its session input and local capability, never the broker ticket,
// certificate key, Git token, or control-plane identity. All Secret keys
// are selected explicitly in separate read-only projected volumes.
//
// Initial one-shot runner budget is capped at 10 minutes, matching the
// execution-scoped inference ticket lifetime; renewal is a separate step.
func BuildWorkspaceAgentPod(p WorkspaceAgentPolicy, a Attempt, allocation WorkspacePlan, bound BoundWorkspace) (*core.Pod, error) {
	if e := p.Validate(); e != nil {
		return nil, e
	}
	if p.Sandbox.Namespace != allocation.Namespace || a.ExecutionID != allocation.ExecutionID || a.Fence != allocation.LaunchFence || a.ScratchMiB > 262144 ||
		allocation.SizeMiB > a.ScratchMiB/2 || a.CPUMilli < 250 || a.MemoryMiB < 256 || a.ScratchMiB-allocation.SizeMiB < 32 || a.Seconds > 600 {
		return nil, ErrUncertain
	}
	volume, mount, e := WorkspaceMount(allocation, bound, "agent")
	if e != nil {
		return nil, e
	}
	a.ScratchMiB -= allocation.SizeMiB
	pod, e := BuildProbePod(p.Sandbox, a, Probe{Mode: "hold"})
	if e != nil {
		return nil, e
	}
	pod.Labels["delegrove.io/workspace-phase"] = "agent"
	pod.Annotations = map[string]string{"delegrove.io/workspace-claim-uid": string(bound.Claim.UID), "delegrove.io/workspace-volume-digest": bound.VolumeDigest, "delegrove.io/manifest-digest": p.ManifestDigest, "delegrove.io/agent-input-digest": p.InputDigest}
	secret := workspaceAgentSecretName(pod.Name)
	agent := &pod.Spec.Containers[0]
	agent.Name = "opencode"
	agent.Image = p.AgentImage
	agent.Command = []string{"/workspace-agent"}
	agent.Args = nil
	agent.WorkingDir = "/"
	agent.Resources = fixtureResources(a.CPUMilli-100, a.MemoryMiB-64, a.ScratchMiB-8)
	scratch := agent.Resources.Limits.StorageEphemeral().DeepCopy()
	pod.Spec.Volumes[0].EmptyDir.SizeLimit = &scratch
	agent.Env = []core.EnvVar{{Name: "HOME", Value: "/scratch/home"}, {Name: "TMPDIR", Value: "/scratch/tmp"}, {Name: "DELEGROVE_AGENT_INPUT_DIGEST", Value: p.InputDigest}, {Name: "DELEGROVE_INFERENCE_TOKEN", ValueFrom: &core.EnvVarSource{SecretKeyRef: &core.SecretKeySelector{LocalObjectReference: core.LocalObjectReference{Name: secret}, Key: "local-capability"}}}}
	agent.VolumeMounts = []core.VolumeMount{mount, {Name: "scratch", MountPath: "/scratch"}, {Name: "scratch", MountPath: "/tmp"}, {Name: "agent-input", MountPath: "/run/agent", ReadOnly: true}}
	bridge := agent.DeepCopy()
	bridge.Name = "inference-bridge"
	bridge.Image = p.BridgeImage
	bridge.Command = []string{"/inference-bridge"}
	bridge.RestartPolicy = ptr(core.ContainerRestartPolicyAlways)
	bridge.Resources = fixtureResources(100, 64, 8)
	bridge.SecurityContext.RunAsUser = ptr(int64(10002))
	bridge.SecurityContext.RunAsGroup = ptr(int64(10002))
	bridge.Env = []core.EnvVar{{Name: "INFERENCE_BRIDGE_ADDR", Value: "127.0.0.1:8081"}, {Name: "INFERENCE_BROKER_ORIGIN", Value: p.BrokerOrigin}, {Name: "INFERENCE_BROKER_CA_FILE", Value: "/run/bridge/broker-ca.pem"}, {Name: "INFERENCE_WORKLOAD_CERT_FILE", Value: "/run/bridge/workload-cert.pem"}, {Name: "INFERENCE_WORKLOAD_KEY_FILE", Value: "/run/bridge/workload-key.pem"}, {Name: "INFERENCE_LOCAL_TOKEN_FILE", Value: "/run/local/local-capability"}, {Name: "INFERENCE_TICKET_FILE", Value: "/run/bridge/broker-ticket"}}
	if p.JiraEnabled {
		bridge.Env = append(bridge.Env, core.EnvVar{Name: "INFERENCE_JIRA_FIXTURE", Value: "1"})
	}
	bridge.VolumeMounts = []core.VolumeMount{{Name: "bridge-credentials", MountPath: "/run/bridge", ReadOnly: true}, {Name: "local-capability", MountPath: "/run/local", ReadOnly: true}}
	pod.Spec.InitContainers = []core.Container{*bridge}
	pod.Spec.Volumes = append(pod.Spec.Volumes, volume,
		agentSecretVolume("bridge-credentials", secret, "broker-ca.pem", "workload-cert.pem", "workload-key.pem", "broker-ticket"),
		agentSecretVolume("local-capability", secret, "local-capability"),
		agentSecretVolume("agent-input", secret, "input.json"))
	return pod, nil
}
func WorkspaceAgentPlanIdentity(p WorkspaceAgentPolicy, a Attempt, allocation WorkspacePlan, bound BoundWorkspace, rc *node.RuntimeClass) (string, string, error) {
	pod, e := BuildWorkspaceAgentPod(p, a, allocation, bound)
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
		Policy     WorkspaceAgentPolicy
	}{pod, allocation, bound, rc.UID, rc.Handler, rc.Scheduling, rc.Overhead, p})
	return pod.Name, d, e
}
