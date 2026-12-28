package kubernetes

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

// OpenCodeFixturePolicy is a separate, fixed synthetic adapter. It does not
// admit a user prompt, repository, environment, command or arbitrary image.
// A real workload adapter will require separately reviewed materialization.
type OpenCodeFixturePolicy struct {
	Sandbox        Policy   `json:"sandbox"`
	RunnerImage    string   `json:"runnerImage"`
	BridgeImage    string   `json:"bridgeImage"`
	BrokerOrigin   string   `json:"brokerOrigin"`
	ModelAlias     string   `json:"modelAlias"`
	JiraFixture    bool     `json:"jiraFixture,omitempty"`
	DeniedCanaries []string `json:"deniedCanaries"`
}

var fixtureAlias = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

func validFixtureImage(s string) bool {
	return len(s) <= 512 && digestImage.MatchString(s) && strings.ContainsAny(strings.Split(s, "/")[0], ".:")
}
func (p OpenCodeFixturePolicy) Validate() error {
	if e := p.Sandbox.Validate(); e != nil {
		return e
	}
	if !validFixtureImage(p.RunnerImage) || !validFixtureImage(p.BridgeImage) || p.RunnerImage == p.BridgeImage || p.RunnerImage == p.Sandbox.ProbeImage || p.BridgeImage == p.Sandbox.ProbeImage {
		return fmt.Errorf("distinct digest-pinned fixture images required")
	}
	if len(p.Sandbox.Routes) != 1 || p.Sandbox.Routes[0].Name != "broker" || !fixtureAlias.MatchString(p.ModelAlias) {
		return fmt.Errorf("only one explicit broker route and one model alias allowed")
	}
	u, e := url.Parse(p.BrokerOrigin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsPrivate() || u.Port() != strconv.Itoa(int(p.Sandbox.Routes[0].Port)) {
		return fmt.Errorf("explicit private TLS broker endpoint required")
	}
	if len(p.DeniedCanaries) < 2 || len(p.DeniedCanaries) > 8 {
		return fmt.Errorf("bounded negative canaries required")
	}
	seen := map[string]bool{u.Host: true}
	for _, ep := range p.DeniedCanaries {
		host, port, e := net.SplitHostPort(ep)
		n, err := strconv.Atoi(port)
		if e != nil || err != nil || n < 1 || n > 65535 || net.ParseIP(host) == nil || !net.ParseIP(host).IsPrivate() || seen[ep] {
			return fmt.Errorf("distinct private synthetic canary required")
		}
		seen[ep] = true
	}
	return nil
}
func (p OpenCodeFixturePolicy) Binding(namespaceUID string, ca []byte) (string, error) {
	if e := p.Validate(); e != nil {
		return "", e
	}
	base, e := InstallationBinding(p.Sandbox, namespaceUID, ca)
	if e != nil {
		return "", e
	}
	data, e := json.Marshal(struct {
		Version string
		Base    string
		Policy  OpenCodeFixturePolicy
	}{"opencode-fixture-v1", base, p})
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
func bridgeSecretName(name string) string { return name + "-bridge" }
func localSecretName(name string) string  { return name + "-local" }
func fixtureResources(cpu, memory, scratch int64) core.ResourceRequirements {
	values := core.ResourceList{core.ResourceCPU: *resource.NewMilliQuantity(cpu, resource.DecimalSI), core.ResourceMemory: *resource.NewQuantity(memory*1024*1024, resource.BinarySI), core.ResourceEphemeralStorage: *resource.NewQuantity(scratch*1024*1024, resource.BinarySI)}
	return core.ResourceRequirements{Requests: values.DeepCopy(), Limits: values}
}

// BuildOpenCodeFixturePod uses the same restricted runtime and scheduler gate
// as the proven probe, with a bounded native restartable init sidecar. The
// Pod's total resource ceilings do not grow when the bridge is added. Only
// the sidecar sees its credential volume; the agent sees a local capability
// via SecretKeyRef. No raw values exist in the pod request or plan hash.
func BuildOpenCodeFixturePod(p OpenCodeFixturePolicy, a Attempt) (*core.Pod, error) {
	if e := p.Validate(); e != nil {
		return nil, e
	}
	if a.CPUMilli < 250 || a.MemoryMiB < 256 || a.ScratchMiB < 32 {
		return nil, fmt.Errorf("fixture needs CPU, memory and scratch for both containers")
	}
	pod, e := BuildProbePod(p.Sandbox, a, Probe{Mode: "hold"})
	if e != nil {
		return nil, e
	}
	agent := &pod.Spec.Containers[0]
	agent.Name = "opencode"
	agent.Image = p.RunnerImage
	agent.Command = []string{"/opencode-fixture"}
	agent.Args = []string{"--model", p.ModelAlias}
	if p.JiraFixture {
		agent.Args = append(agent.Args, "--jira-fixture")
	}
	for _, canary := range p.DeniedCanaries {
		agent.Args = append(agent.Args, "--deny", canary)
	}
	agent.Resources = fixtureResources(a.CPUMilli-100, a.MemoryMiB-64, a.ScratchMiB-8)
	scratch := agent.Resources.Limits.StorageEphemeral().DeepCopy()
	pod.Spec.Volumes[0].EmptyDir.SizeLimit = &scratch
	agent.Env = append(agent.Env, core.EnvVar{Name: "DELEGROVE_INFERENCE_TOKEN", ValueFrom: &core.EnvVarSource{SecretKeyRef: &core.SecretKeySelector{LocalObjectReference: core.LocalObjectReference{Name: localSecretName(pod.Name)}, Key: "local-capability"}}})
	bridge := agent.DeepCopy()
	bridge.Name = "inference-bridge"
	bridge.Image = p.BridgeImage
	bridge.Command = []string{"/inference-bridge"}
	bridge.Args = nil
	bridge.WorkingDir = "/"
	bridge.RestartPolicy = ptr(core.ContainerRestartPolicyAlways)
	bridge.Resources = fixtureResources(100, 64, 8)
	bridge.SecurityContext.RunAsUser = ptr(int64(10002))
	bridge.SecurityContext.RunAsGroup = ptr(int64(10002))
	bridge.Env = []core.EnvVar{{Name: "INFERENCE_BRIDGE_ADDR", Value: "127.0.0.1:8081"}, {Name: "INFERENCE_BROKER_ORIGIN", Value: p.BrokerOrigin}, {Name: "INFERENCE_BROKER_CA_FILE", Value: "/run/bridge/broker-ca.pem"}, {Name: "INFERENCE_WORKLOAD_CERT_FILE", Value: "/run/bridge/workload-cert.pem"}, {Name: "INFERENCE_WORKLOAD_KEY_FILE", Value: "/run/bridge/workload-key.pem"}, {Name: "INFERENCE_LOCAL_TOKEN_FILE", Value: "/run/local/local-capability"}, {Name: "INFERENCE_TICKET_FILE", Value: "/run/bridge/broker-ticket"}}
	if p.JiraFixture {
		bridge.Env = append(bridge.Env, core.EnvVar{Name: "INFERENCE_JIRA_FIXTURE", Value: "1"})
	}
	bridge.VolumeMounts = []core.VolumeMount{{Name: "bridge-credentials", MountPath: "/run/bridge", ReadOnly: true}, {Name: "local-capability", MountPath: "/run/local", ReadOnly: true}}
	pod.Spec.InitContainers = []core.Container{*bridge}
	pod.Spec.Volumes = append(pod.Spec.Volumes, core.Volume{Name: "bridge-credentials", VolumeSource: core.VolumeSource{Secret: &core.SecretVolumeSource{SecretName: bridgeSecretName(pod.Name), DefaultMode: ptr(int32(0440))}}}, core.Volume{Name: "local-capability", VolumeSource: core.VolumeSource{Secret: &core.SecretVolumeSource{SecretName: localSecretName(pod.Name), DefaultMode: ptr(int32(0440))}}})
	return pod, nil
}

func positivelyTerminated(state core.ContainerStatus, name string) bool {
	term := state.State.Terminated
	return state.Name == name && term != nil && state.State.Running == nil && state.State.Waiting == nil && state.RestartCount == 0 && term.ContainerID != "" && state.ContainerID == term.ContainerID && term.Reason != "ContainerStatusUnknown" && term.Reason != "Unknown" && !term.StartedAt.IsZero() && !term.FinishedAt.IsZero() && !term.FinishedAt.Before(&term.StartedAt)
}
func OpenCodeFixtureTerminated(p *core.Pod) bool {
	return p != nil && (p.Status.Phase == core.PodSucceeded || p.Status.Phase == core.PodFailed) && p.Status.Reason != "NodeLost" && len(p.Spec.Containers) == 1 && p.Spec.Containers[0].Name == "opencode" && len(p.Spec.InitContainers) == 1 && p.Spec.InitContainers[0].Name == "inference-bridge" && len(p.Spec.EphemeralContainers) == 0 && len(p.Status.ContainerStatuses) == 1 && len(p.Status.InitContainerStatuses) == 1 && len(p.Status.EphemeralContainerStatuses) == 0 && positivelyTerminated(p.Status.ContainerStatuses[0], "opencode") && positivelyTerminated(p.Status.InitContainerStatuses[0], "inference-bridge")
}
