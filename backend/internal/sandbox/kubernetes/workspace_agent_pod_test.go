package kubernetes

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestWorkspaceAgentProviderIsolation(t *testing.T) {
	allocation, b, _, _, _, storage := reclaimFixture(t)
	policy := testPolicy()
	policy.Namespace = allocation.Namespace
	input := []byte(`{"fixture":"synthetic prompt only"}`)
	d := sha256.Sum256(input)
	p := WorkspaceAgentPolicy{Sandbox: policy, AgentImage: "registry.example.test/delegrove/agent@sha256:" + strings.Repeat("b", 64), BridgeImage: "registry.example.test/delegrove/bridge@sha256:" + strings.Repeat("c", 64), BrokerOrigin: "https://10.42.0.4:8443", ModelAlias: "small", ManifestDigest: "sha256:" + strings.Repeat("d", 64), InputDigest: hex.EncodeToString(d[:])}
	a := testAttempt()
	a.ExecutionID = allocation.ExecutionID
	a.Fence = allocation.LaunchFence
	a.ScratchMiB = 2048
	a.MemoryMiB = 512
	rc := testClass(policy)
	rc.UID = "runtime-fixture"
	pod, e := BuildWorkspaceAgentPod(p, a, allocation, b)
	if e != nil {
		t.Fatal(e)
	}
	if len(pod.Spec.Containers) != 1 || len(pod.Spec.InitContainers) != 1 || len(pod.Spec.Volumes) != 5 {
		t.Fatal("unexpected agent shape")
	}
	agent, bridge := pod.Spec.Containers[0], pod.Spec.InitContainers[0]
	if agent.Command[0] != "/workspace-agent" || bridge.Command[0] != "/inference-bridge" || agent.VolumeMounts[0].ReadOnly ||
		agent.VolumeMounts[0].MountPath != "/workspace" || bridge.VolumeMounts[0].Name != "bridge-credentials" || bridge.VolumeMounts[1].Name != "local-capability" ||
		agent.Resources.Limits.StorageEphemeral().Value()+bridge.Resources.Limits.StorageEphemeral().Value() != 1024<<20 {
		t.Fatal("unsafe resources or mount")
	}
	for _, v := range pod.Spec.Volumes {
		if v.Secret == nil {
			continue
		}
		if v.Secret.SecretName != workspaceAgentSecretName(pod.Name) || len(v.Secret.Items) == 0 {
			t.Fatal("unconfined Secret projection")
		}
		if v.Name == "agent-input" && (len(v.Secret.Items) != 1 || v.Secret.Items[0].Key != "input.json") {
			t.Fatal("agent could see bridge credential")
		}
	}
	for _, env := range bridge.Env {
		if env.Name == "INFERENCE_JIRA_FIXTURE" {
			t.Fatal("unselected agent gained MCP bridge")
		}
	}
	jiraPolicy := p
	jiraPolicy.JiraEnabled = true
	jiraPod, e := BuildWorkspaceAgentPod(jiraPolicy, a, allocation, b)
	if e != nil {
		t.Fatal(e)
	}
	interactivePolicy := p
	interactivePolicy.RunMode = "interactive-v1"
	if _, e = BuildWorkspaceAgentPod(interactivePolicy, a, allocation, b); e == nil {
		t.Fatal("reserved mode passed one-shot template")
	}
	// New omitempty pin must not change existing one-shot policy bytes.
	legacyPolicy := struct {
		Sandbox                                                                        Policy
		AgentImage, BridgeImage, BrokerOrigin, ModelAlias, ManifestDigest, InputDigest string
		JiraEnabled                                                                    bool `json:",omitempty"`
	}{p.Sandbox, p.AgentImage, p.BridgeImage, p.BrokerOrigin, p.ModelAlias, p.ManifestDigest, p.InputDigest, p.JiraEnabled}
	oldBytes, e := json.Marshal(legacyPolicy)
	if e != nil {
		t.Fatal(e)
	}
	newBytes, e := json.Marshal(p)
	if e != nil || !bytes.Equal(oldBytes, newBytes) {
		t.Fatal("legacy policy encoding changed", e)
	}
	var bridgeEnabled bool
	for _, env := range jiraPod.Spec.InitContainers[0].Env {
		if env.Name == "INFERENCE_JIRA_FIXTURE" && env.Value == "1" {
			bridgeEnabled = true
		}
	}
	for _, env := range jiraPod.Spec.Containers[0].Env {
		if env.Name == "INFERENCE_JIRA_FIXTURE" {
			t.Fatal("agent gained sidecar switch")
		}
	}
	_, plainDigest, e := WorkspaceAgentPlanIdentity(p, a, allocation, b, rc)
	if e != nil {
		t.Fatal(e)
	}
	_, jiraDigest, e := WorkspaceAgentPlanIdentity(jiraPolicy, a, allocation, b, rc)
	if e != nil || !bridgeEnabled || plainDigest == jiraDigest {
		t.Fatal("MCP selection was not pinned in exact plan", e)
	}
	raw, _ := json.Marshal(pod)
	if bytes.Contains(raw, input) {
		t.Fatal("prompt in Pod metadata")
	}
	tooLong := a
	tooLong.Seconds = 601
	if _, e = BuildWorkspaceAgentPod(p, tooLong, allocation, b); e == nil {
		t.Fatal("unrenewed ticket lifetime exceeded")
	}
	pods := &strictPhasePods{fakePods: &fakePods{rc: rc}}
	secrets := &strictPhaseSecrets{fakeSecrets: &fakeSecrets{items: map[string]*core.Secret{}}}
	c, e := NewWorkspaceAgentProvider(pods, secrets, storage.Reader, p, a, allocation, b, rc)
	if e != nil {
		t.Fatal(e)
	}
	ctx := t.Context()
	guard := func(context.Context) error { return nil }
	h, e := c.Prepare(ctx, guard)
	if e != nil {
		t.Fatal(e)
	}
	creds, fp := syntheticPhaseCredential(t)
	agentCreds := WorkspaceAgentCredentials{BrokerCA: creds.BrokerCA, Certificate: creds.Certificate, PrivateKey: creds.PrivateKey, Ticket: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), LocalCapability: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)), Input: input}
	if _, e = c.InstallAgentCredential(ctx, h, agentCreds, fp, guard); e == nil {
		t.Fatal("credential before activation")
	}
	if e = c.Activate(ctx, h, guard); e != nil {
		t.Fatal(e)
	}
	bad := agentCreds
	bad.Input = []byte("changed")
	if _, e = c.InstallAgentCredential(ctx, h, bad, fp, guard); e == nil {
		t.Fatal("mismatched input accepted")
	}
	if _, e = c.InstallCredential(ctx, h, creds, fp, guard); e == nil {
		t.Fatal("transfer credential accepted on agent")
	}
	receipt, e := c.InstallAgentCredential(ctx, h, agentCreds, fp, guard)
	if e != nil {
		t.Fatal(e)
	}
	if receipt.Name != workspaceAgentSecretName(h.Name) {
		t.Fatal("wrong Secret identity")
	}
	pods.p.Spec.NodeName = "fixture-node"
	pods.p.Status.Phase = core.PodSucceeded
	state := func(name string) core.ContainerStatus {
		return core.ContainerStatus{Name: name, ContainerID: "synthetic/" + name, State: core.ContainerState{Terminated: &core.ContainerStateTerminated{ContainerID: "synthetic/" + name, StartedAt: meta.NewTime(time.Now().Add(-time.Second)), FinishedAt: meta.Now(), ExitCode: 0, Reason: "Completed"}}}
	}
	pods.p.Status.ContainerStatuses = []core.ContainerStatus{state("opencode")}
	if _, e = c.ObserveStop(ctx, h, WorkspacePhaseTerminated, guard); e == nil {
		t.Fatal("unobserved native sidecar accepted")
	}
	pods.p.Status.InitContainerStatuses = []core.ContainerStatus{state("inference-bridge")}
	stop, e := c.ObserveStop(ctx, h, WorkspacePhaseTerminated, guard)
	if e != nil || stop.SidecarDigest == "" {
		t.Fatal("both positive receipts required", e)
	}
	// Mutation of the sidecar's terminal state invalidates cleanup proof.
	original := pods.p.Status.InitContainerStatuses[0].DeepCopy()
	pods.p.Status.InitContainerStatuses[0].State.Terminated.FinishedAt = meta.NewTime(time.Now().Add(time.Second))
	if done, e := c.ReleaseCredential(ctx, stop, receipt, guard); done || e == nil {
		t.Fatal("changed sidecar receipt accepted")
	}
	pods.p.Status.InitContainerStatuses[0] = *original
	if done, e := c.ReleaseCredential(ctx, stop, receipt, guard); !done || e != nil {
		t.Fatal(e)
	}
	if done, e := c.ReleasePod(ctx, stop, guard); !done || e != nil {
		t.Fatal(e)
	}
}
