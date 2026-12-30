package kubernetes

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	core "k8s.io/api/core/v1"
	node "k8s.io/api/node/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestReservedRestoredInteractivePodProjection(t *testing.T) {
	allocation, bound, _, _, _, storage := reclaimFixture(t)
	sandbox := testPolicy()
	sandbox.Namespace = allocation.Namespace
	modelAlias := "small"
	agentImage := "registry.example.test/delegrove/agent@sha256:" + strings.Repeat("b", 64)
	res, e := env.Resolve(env.PlatformPolicy{ID: "platform", Version: 1, Image: agentImage, CLI: env.OpenCodeVersion, AllowedModels: []string{modelAlias}, Defaults: env.Preferences{Model: &modelAlias}},
		env.TeamPolicy{ID: "team", Version: 1, AllowedModels: []string{modelAlias}}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	binding := env.WorkspaceResumeBinding{SessionID: uuid.New(), ExecutionID: allocation.ExecutionID, Fence: allocation.LaunchFence, PredecessorExecutionID: uuid.New(), PredecessorFence: 1,
		CheckpointID: uuid.New(), IntentTag: strings.Repeat("a", 64), StageID: uuid.New(), StageDigest: strings.Repeat("b", 64), BaseCommit: strings.Repeat("c", 40), BaseTree: strings.Repeat("d", 40), RestoredTree: strings.Repeat("e", 40), RestoredWireSHA256: strings.Repeat("f", 64)}
	in := env.WorkspaceResumeInput{Kind: env.WorkspaceResumeInputKind, Resolution: res, Binding: binding}
	raw, digest, e := env.EncodeWorkspaceResumeInput(in)
	if e != nil {
		t.Fatal(e)
	}
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	issuerHash := sha256.Sum256(caDER)
	p := WorkspaceInteractivePolicy{
		WorkspaceAgentPolicy: WorkspaceAgentPolicy{Sandbox: sandbox, AgentImage: agentImage, BridgeImage: "registry.example.test/delegrove/bridge@sha256:" + strings.Repeat("c", 64), BrokerOrigin: "https://10.42.0.4:8443", ModelAlias: modelAlias, ManifestDigest: res.ManifestDigest, InputDigest: digest, RunMode: env.WorkspaceInteractiveV1},
		Installation:         "sha256:" + strings.Repeat("e", 64), InteractiveIssuerDigest: hex.EncodeToString(issuerHash[:]),
	}
	makePolicy := func(p WorkspaceInteractivePolicy, raw []byte) WorkspaceRestoredInteractivePolicy {
		t.Helper()
		x, e := NewWorkspaceRestoredInteractivePolicy(p, raw)
		if e != nil {
			t.Fatal(e)
		}
		return x
	}
	restored := makePolicy(p, raw)
	a := testAttempt()
	a.ExecutionID, a.Fence = allocation.ExecutionID, allocation.LaunchFence
	a.ScratchMiB, a.MemoryMiB, a.CPUMilli = 2048, 512, 500
	rc := testClass(sandbox)
	rc.UID = "runtime-fixture"
	pod, e := BuildWorkspaceRestoredInteractivePod(restored, a, allocation, bound)
	if e != nil {
		t.Fatal(e)
	}
	ordinary, e := BuildWorkspaceInteractivePod(p, a, allocation, bound)
	if e != nil {
		t.Fatal(e)
	}
	agent, bridge := pod.Spec.Containers[0], pod.Spec.InitContainers[0]
	if !reflect.DeepEqual(agent.Command, []string{"/restored-interactive-agent"}) || !reflect.DeepEqual(bridge.Command, []string{"/restored-interactive-bridge"}) ||
		pod.Annotations["delegrove.io/agent-input-kind"] != env.WorkspaceResumeInputKind || ordinary.Annotations["delegrove.io/agent-input-kind"] != "" || pod.Name != ordinary.Name ||
		!reflect.DeepEqual(pod.Spec.Volumes, ordinary.Spec.Volumes) || !reflect.DeepEqual(agent.VolumeMounts, ordinary.Spec.Containers[0].VolumeMounts) ||
		!reflect.DeepEqual(agent.Resources, ordinary.Spec.Containers[0].Resources) || !reflect.DeepEqual(bridge.Resources, ordinary.Spec.InitContainers[0].Resources) ||
		!reflect.DeepEqual(agent.SecurityContext, ordinary.Spec.Containers[0].SecurityContext) || !reflect.DeepEqual(bridge.SecurityContext, ordinary.Spec.InitContainers[0].SecurityContext) {
		t.Fatal("restored plan did not retain ordinary isolation or did not distinguish commands")
	}
	wantBridge := append([]core.VolumeMount{}, ordinary.Spec.InitContainers[0].VolumeMounts...)
	wantBridge = append(wantBridge, core.VolumeMount{Name: "agent-input", MountPath: "/run/agent", ReadOnly: true})
	if !reflect.DeepEqual(bridge.VolumeMounts, wantBridge) {
		t.Fatal("bridge received wrong restored projections")
	}
	for _, v := range bridge.Env {
		if v.Name == "INTERACTIVE_MODEL_ALIAS" {
			t.Fatal("restored bridge accepted a second model setting")
		}
	}
	for _, volume := range pod.Spec.Volumes {
		if volume.Name == "agent-input" && (volume.Secret == nil || len(volume.Secret.Items) != 1 || volume.Secret.Items[0].Key != "input.json") {
			t.Fatal("restored input projection included unrelated data")
		}
	}
	name, d, e := WorkspaceRestoredInteractivePlanIdentity(restored, a, allocation, bound, rc)
	if e != nil || name != pod.Name {
		t.Fatal("exact restored plan identity", e)
	}
	_, originalDigest, e := WorkspaceInteractivePlanIdentity(p, a, allocation, bound, rc)
	if e != nil || originalDigest == d {
		t.Fatal("restored plan aliases ordinary plan", e)
	}
	// Change only a distinct checkpoint identity and its matching exact
	// input digest; even with the same scope the new plan is different.
	changed := in
	changed.Binding.CheckpointID = uuid.New()
	changedRaw, changedDigest, e := env.EncodeWorkspaceResumeInput(changed)
	if e != nil {
		t.Fatal(e)
	}
	newP := p
	newP.InputDigest = changedDigest
	_, newD, e := WorkspaceRestoredInteractivePlanIdentity(makePolicy(newP, changedRaw), a, allocation, bound, rc)
	if e != nil || newD == d {
		t.Fatal("restored origin not pinned", e)
	}
	if _, e = NewWorkspaceRestoredInteractivePolicy(p, changedRaw); e == nil {
		t.Fatal("accepted different content under old digest")
	}
	for _, change := range []func(*WorkspaceInteractivePolicy){
		func(p *WorkspaceInteractivePolicy) { p.ModelAlias = "large" },
		func(p *WorkspaceInteractivePolicy) { p.ManifestDigest = "sha256:" + strings.Repeat("1", 64) },
		func(p *WorkspaceInteractivePolicy) {
			p.AgentImage = "registry.example.test/delegrove/agent@sha256:" + strings.Repeat("d", 64)
		},
		func(p *WorkspaceInteractivePolicy) { p.RunMode = "" },
		func(p *WorkspaceInteractivePolicy) { p.JiraEnabled = true },
	} {
		bad := p
		change(&bad)
		if _, e = NewWorkspaceRestoredInteractivePolicy(bad, raw); e == nil {
			t.Fatal("unqualified restored policy accepted")
		}
	}
	for _, mismatch := range []Attempt{func() Attempt { v := a; v.ExecutionID = uuid.New(); return v }(), func() Attempt { v := a; v.Fence++; return v }()} {
		if _, e := BuildWorkspaceRestoredInteractivePod(restored, mismatch, allocation, bound); e == nil {
			t.Fatal("cross-attempt restore accepted")
		}
	}
	if _, e := BuildWorkspaceRestoredInteractivePod(WorkspaceRestoredInteractivePolicy{}, a, allocation, bound); e == nil {
		t.Fatal("unset restore accepted")
	}
	if _, e := NewWorkspaceRestoredInteractivePolicy(p, bytes.TrimSuffix(raw, []byte("}"))); e == nil {
		t.Fatal("malformed restore input accepted")
	}
	testReservedRestoredProvider(t, restored, p, a, allocation, bound, rc, storage.Reader, ca, caKey, caDER, raw, changedRaw)
	// Changes to the caller's original route slice cannot mutate this plan.
	p.Sandbox.Routes[0].Port++
	_, afterMutation, e := WorkspaceRestoredInteractivePlanIdentity(restored, a, allocation, bound, rc)
	if e != nil || afterMutation != d {
		t.Fatal("trusted plan mutated through source policy")
	}
}

func testReservedRestoredProvider(t *testing.T, restored WorkspaceRestoredInteractivePolicy, ordinary WorkspaceInteractivePolicy, a Attempt, allocation WorkspacePlan, bound BoundWorkspace, rc *node.RuntimeClass, storage WorkspaceAPI, ca *x509.Certificate, caKey *ecdsa.PrivateKey, caDER, raw, changedRaw []byte) {
	t.Helper()
	pods := &strictPhasePods{fakePods: &fakePods{rc: rc}}
	secrets := &strictPhaseSecrets{fakeSecrets: &fakeSecrets{items: map[string]*core.Secret{}}}
	provider, e := NewWorkspaceRestoredInteractiveProvider(pods, secrets, storage, restored, a, allocation, bound, rc)
	if e != nil {
		t.Fatal(e)
	}
	ctx := t.Context()
	guard := func(context.Context) error { return nil }
	name, digest := provider.PlanIdentity()
	recovery, e := NewWorkspaceRestoredInteractiveRecoveryProvider(pods, secrets, storage, ordinary, restored.resume, a, allocation, bound, rc, name, digest)
	if e != nil {
		t.Fatal(e)
	}
	wrongBinding := restored.resume
	wrongBinding.RestoredTree = strings.Repeat("0", 40)
	if _, e = NewWorkspaceRestoredInteractiveRecoveryProvider(pods, secrets, storage, ordinary, wrongBinding, a, allocation, bound, rc, name, digest); e == nil {
		t.Fatal("different provenance recovered")
	}
	if _, e = NewWorkspaceRestoredInteractiveRecoveryProvider(pods, secrets, storage, ordinary, restored.resume, a, allocation, bound, rc, name, strings.Repeat("0", 64)); e == nil {
		t.Fatal("different digest recovered")
	}
	if _, e = recovery.Prepare(ctx, guard); e == nil || pods.p != nil {
		t.Fatal("cleanup-only provider created a pod")
	}
	h, e := provider.Prepare(ctx, guard)
	if e != nil {
		t.Fatal(e)
	}
	leafKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	key, e := x509.MarshalPKCS8PrivateKey(leafKey)
	if e != nil {
		t.Fatal(e)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	token := func(b byte) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	q, e := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(ordinary.Installation, "sha256:") + "/pod/" + string(h.UID) + "/execution/" + a.ExecutionID.String() + "/interactive/v1")
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute), URIs: []*url.URL{q}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, e := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(der)
	fp := hex.EncodeToString(sum[:])
	cred := WorkspaceInteractiveCredentials{BrokerCA: rootPEM, Certificate: append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), rootPEM...), PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), Bearer: token(1), LocalCapability: token(2), NativePassword: token(3), Input: raw}
	if _, e = provider.InstallRestoredInteractiveCredential(ctx, h, cred, fp, guard); e == nil {
		t.Fatal("restore credential before activation accepted")
	}
	if e = recovery.Activate(ctx, h, guard); e == nil {
		t.Fatal("cleanup-only provider activated gated pod")
	}
	if e = provider.Activate(ctx, h, guard); e != nil {
		t.Fatal(e)
	}
	if _, e = recovery.InstallRestoredInteractiveCredential(ctx, h, cred, fp, guard); e == nil || len(secrets.items) != 0 {
		t.Fatal("cleanup-only provider installed a secret")
	}
	if e = recovery.ObserveActivated(ctx, h, guard); e == nil {
		t.Fatal("cleanup-only activation observation accepted")
	}
	if _, e = provider.InstallInteractiveCredential(ctx, h, cred, fp, guard); e == nil {
		t.Fatal("ordinary credential entrypoint accepted restored plan")
	}
	if _, e = provider.InstallAgentCredential(ctx, h, WorkspaceAgentCredentials{}, fp, guard); e == nil {
		t.Fatal("one-shot credential accepted restored plan")
	}
	invalid := cred
	invalid.Input = changedRaw
	if _, e = provider.InstallRestoredInteractiveCredential(ctx, h, invalid, fp, guard); e == nil {
		t.Fatal("foreign restored binding installed")
	}
	invalid = cred
	invalid.Input = []byte(`{"runMode":"interactive-v1"}`)
	if _, e = provider.InstallRestoredInteractiveCredential(ctx, h, invalid, fp, guard); e == nil {
		t.Fatal("ordinary input installed")
	}
	secrets.loseCreate = true
	if _, e = provider.InstallRestoredInteractiveCredential(ctx, h, cred, fp, guard); e == nil {
		t.Fatal("lost create response assumed successful")
	}
	receipt, e := recovery.RecoverCredential(ctx, h, fp, guard)
	if e != nil {
		t.Fatal("exact restored credential recovery", e)
	}
	// Synthetic malicious Secret replacement must fail receipt recovery.
	secretName := provider.secretName()
	original := secrets.items[secretName].DeepCopy()
	tampered := original.DeepCopy()
	tampered.Data["input.json"] = changedRaw
	secrets.items[secretName] = tampered
	if _, e = recovery.RecoverCredential(ctx, h, fp, guard); e == nil {
		t.Fatal("changed restored credential recovered")
	}
	secrets.items[secretName] = original
	if _, e = provider.InstallRestoredInteractiveCredential(ctx, h, cred, fp, guard); e == nil {
		t.Fatal("duplicate restored credential create")
	}
	pods.p.Spec.NodeName = "fixture-node"
	pods.p.Status.Phase = core.PodFailed
	state := func(name string) core.ContainerStatus {
		return core.ContainerStatus{Name: name, ContainerID: "synthetic/" + name, State: core.ContainerState{Terminated: &core.ContainerStateTerminated{ContainerID: "synthetic/" + name, StartedAt: meta.NewTime(time.Now().Add(-time.Second)), FinishedAt: meta.Now(), ExitCode: 1, Reason: "Error"}}}
	}
	pods.p.Status.ContainerStatuses = []core.ContainerStatus{state("opencode")}
	pods.p.Status.InitContainerStatuses = []core.ContainerStatus{state("inference-bridge")}
	stop, e := recovery.ObserveStop(ctx, h, WorkspacePhaseTerminated, guard)
	if e != nil {
		t.Fatal(e)
	}
	if done, e := recovery.ReleaseCredential(ctx, stop, receipt, guard); e != nil || !done {
		t.Fatal("exact restored credential cleanup", e)
	}
	if done, e := recovery.ReleasePod(ctx, stop, guard); e != nil || !done {
		t.Fatal("exact restored Pod cleanup", e)
	}
}
