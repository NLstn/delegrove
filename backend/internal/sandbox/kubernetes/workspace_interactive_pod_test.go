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
	"strings"
	"testing"
	"time"

	env "github.com/nlstn/delegrove/backend/internal/environment"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestReservedInteractivePodProjection(t *testing.T) {
	allocation, b, _, _, _, storage := reclaimFixture(t)
	policy := testPolicy()
	policy.Namespace = allocation.Namespace
	input := []byte(`{"runMode":"interactive-v1","fixture":"synthetic"}`)
	inputHash := sha256.Sum256(input)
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
		WorkspaceAgentPolicy: WorkspaceAgentPolicy{Sandbox: policy, AgentImage: "registry.example.test/delegrove/agent@sha256:" + strings.Repeat("b", 64), BridgeImage: "registry.example.test/delegrove/bridge@sha256:" + strings.Repeat("c", 64), BrokerOrigin: "https://10.42.0.4:8443", ModelAlias: "small", ManifestDigest: "sha256:" + strings.Repeat("d", 64), InputDigest: hex.EncodeToString(inputHash[:]), RunMode: env.WorkspaceInteractiveV1},
		Installation:         "sha256:" + strings.Repeat("e", 64), InteractiveIssuerDigest: hex.EncodeToString(issuerHash[:]),
	}
	a := testAttempt()
	a.ExecutionID = allocation.ExecutionID
	a.Fence = allocation.LaunchFence
	a.ScratchMiB = 2048
	a.MemoryMiB = 512
	a.CPUMilli = 500
	rc := testClass(policy)
	rc.UID = "runtime-fixture"
	pod, e := BuildWorkspaceInteractivePod(p, a, allocation, b)
	if e != nil {
		t.Fatal(e)
	}
	agent, bridge := pod.Spec.Containers[0], pod.Spec.InitContainers[0]
	if agent.Command[0] != "/interactive-agent" || bridge.Command[0] != "/interactive-bridge" ||
		agent.Resources.Limits.Cpu().MilliValue()+bridge.Resources.Limits.Cpu().MilliValue() != a.CPUMilli ||
		agent.Resources.Limits.Memory().Value()+bridge.Resources.Limits.Memory().Value() != a.MemoryMiB<<20 ||
		agent.Resources.Limits.StorageEphemeral().Value()+bridge.Resources.Limits.StorageEphemeral().Value() != (a.ScratchMiB-allocation.SizeMiB)<<20 ||
		pod.Spec.ShareProcessNamespace != nil && *pod.Spec.ShareProcessNamespace ||
		pod.Spec.HostNetwork || pod.Spec.HostPID || pod.Spec.HostIPC || pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
		t.Fatal("reserved workload budget or isolation changed")
	}
	projected := func(c core.Container) map[string]bool {
		out := map[string]bool{}
		for _, m := range c.VolumeMounts {
			for _, v := range pod.Spec.Volumes {
				if v.Name != m.Name {
					continue
				}
				if v.Secret != nil {
					if !m.ReadOnly || v.Secret.SecretName != workspaceAgentSecretName(pod.Name) {
						t.Fatal("unsafe secret projection")
					}
					for _, k := range v.Secret.Items {
						out[k.Key] = true
					}
				}
				if c.Name == "inference-bridge" && (v.PersistentVolumeClaim != nil || v.EmptyDir != nil) {
					t.Fatal("trusted bridge mounted untrusted workspace")
				}
			}
		}
		return out
	}
	nativeKeys, bridgeKeys := projected(agent), projected(bridge)
	if len(nativeKeys) != 3 || !nativeKeys["input.json"] || !nativeKeys["local-capability"] || !nativeKeys["native-password"] ||
		len(bridgeKeys) != 6 || !bridgeKeys["interactive-bearer"] || !bridgeKeys["workload-key.pem"] || !bridgeKeys["workload-cert.pem"] || !bridgeKeys["broker-ca.pem"] || !bridgeKeys["local-capability"] || !bridgeKeys["native-password"] {
		t.Fatal("incorrect native/bridge credential boundary")
	}
	if *agent.SecurityContext.RunAsUser == *bridge.SecurityContext.RunAsUser || *agent.SecurityContext.RunAsGroup == *bridge.SecurityContext.RunAsGroup {
		t.Fatal("same container identity")
	}
	base := p.WorkspaceAgentPolicy
	if _, e = BuildWorkspaceAgentPod(base, a, allocation, b); e == nil {
		t.Fatal("one-shot accepted reserved mode")
	}
	base.RunMode = ""
	_, legacy, e := WorkspaceAgentPlanIdentity(base, a, allocation, b, rc)
	if e != nil {
		t.Fatal(e)
	}
	_, qualified, e := WorkspaceInteractivePlanIdentity(p, a, allocation, b, rc)
	if e != nil || qualified == legacy {
		t.Fatal("mode not pinned", e)
	}
	changed := p
	changed.InteractiveIssuerDigest = strings.Repeat("f", 64)
	_, different, e := WorkspaceInteractivePlanIdentity(changed, a, allocation, b, rc)
	if e != nil || different == qualified {
		t.Fatal("issuer not pinned", e)
	}
	changed = p
	changed.JiraEnabled = true
	if _, e = BuildWorkspaceInteractivePod(changed, a, allocation, b); e == nil {
		t.Fatal("unqualified MCP accepted")
	}
	changed = p
	changed.RunMode = ""
	if _, e = BuildWorkspaceInteractivePod(changed, a, allocation, b); e == nil {
		t.Fatal("one-shot mode accepted")
	}
	long := a
	long.Seconds = 601
	if _, e = BuildWorkspaceInteractivePod(p, long, allocation, b); e == nil {
		t.Fatal("deadline exceeded")
	}
	pods := &strictPhasePods{fakePods: &fakePods{rc: rc}}
	secrets := &strictPhaseSecrets{fakeSecrets: &fakeSecrets{items: map[string]*core.Secret{}}}
	provider, e := NewWorkspaceInteractiveProvider(pods, secrets, storage.Reader, p, a, allocation, b, rc)
	if e != nil {
		t.Fatal(e)
	}
	ctx := t.Context()
	guard := func(context.Context) error { return nil }
	h, e := provider.Prepare(ctx, guard)
	if e != nil {
		t.Fatal(e)
	}
	token := func(b byte) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	leafKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	key, e := x509.MarshalPKCS8PrivateKey(leafKey)
	if e != nil {
		t.Fatal(e)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	makePair := func(uri string) (WorkspaceInteractiveCredentials, string) {
		u, e := url.Parse(uri)
		if e != nil {
			t.Fatal(e)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute), URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, e := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
		if e != nil {
			t.Fatal(e)
		}
		fp := sha256.Sum256(der)
		return WorkspaceInteractiveCredentials{BrokerCA: rootPEM, Certificate: append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), rootPEM...), PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), Bearer: token(1), LocalCapability: token(2), NativePassword: token(3), Input: input}, hex.EncodeToString(fp[:])
	}
	uri := "spiffe://delegrove/installation/" + strings.TrimPrefix(p.Installation, "sha256:") + "/pod/" + string(h.UID) + "/execution/" + a.ExecutionID.String()
	cred, fp := makePair(uri + "/interactive/v1")
	if _, e = provider.InstallInteractiveCredential(ctx, h, cred, fp, guard); e == nil {
		t.Fatal("issued before activation")
	}
	if e = provider.Activate(ctx, h, guard); e != nil {
		t.Fatal(e)
	}
	legacyCred, legacyFP := makePair(uri)
	if _, e = provider.InstallInteractiveCredential(ctx, h, legacyCred, legacyFP, guard); e == nil {
		t.Fatal("ordinary leaf accepted")
	}
	foreignCred, foreignFP := makePair(strings.Replace(uri, string(h.UID), "00000000-0000-4000-8000-000000000001", 1) + "/interactive/v1")
	if _, e = provider.InstallInteractiveCredential(ctx, h, foreignCred, foreignFP, guard); e == nil {
		t.Fatal("foreign leaf accepted")
	}
	bad := cred
	bad.NativePassword = bad.Bearer
	if _, e = provider.InstallInteractiveCredential(ctx, h, bad, fp, guard); e == nil {
		t.Fatal("overlapping capabilities")
	}
	bad = cred
	bad.Input = []byte("changed")
	if _, e = provider.InstallInteractiveCredential(ctx, h, bad, fp, guard); e == nil {
		t.Fatal("arbitrary input accepted")
	}
	if _, e = provider.InstallAgentCredential(ctx, h, WorkspaceAgentCredentials{}, fp, guard); e == nil {
		t.Fatal("one-shot secret on interactive plan")
	}
	secrets.loseCreate = true
	if _, e = provider.InstallInteractiveCredential(ctx, h, cred, fp, guard); e == nil {
		t.Fatal("lost create response assumed success")
	}
	receipt, e := provider.RecoverCredential(ctx, h, fp, guard)
	if e != nil {
		t.Fatal("read-only recovery", e)
	}
	// The receipt binds every credential field, including the independent native password.
	data, e := interactiveCredentialData(cred, fp, p, a.ExecutionID, h)
	if e != nil {
		t.Fatal(e)
	}
	digest, e := interactiveCredentialDigest(data)
	if e != nil || digest != receipt.DataDigest {
		t.Fatal("incorrect receipt", e)
	}
	for _, key := range []string{"native-password", "local-capability", "interactive-bearer"} {
		old := data[key]
		data[key] = []byte(token(9))
		changed, e := interactiveCredentialDigest(data)
		if e != nil || digest == changed {
			t.Fatal("credential tampering not bound", e)
		}
		data[key] = old
	}
	if _, e = provider.InstallInteractiveCredential(ctx, h, cred, fp, guard); e == nil {
		t.Fatal("duplicate secret creation")
	}
	pods.p.Spec.NodeName = "fixture-node"
	pods.p.Status.Phase = core.PodFailed
	state := func(name string) core.ContainerStatus {
		return core.ContainerStatus{Name: name, ContainerID: "synthetic/" + name, State: core.ContainerState{Terminated: &core.ContainerStateTerminated{ContainerID: "synthetic/" + name, StartedAt: meta.NewTime(time.Now().Add(-time.Second)), FinishedAt: meta.Now(), ExitCode: 1, Reason: "Error"}}}
	}
	pods.p.Status.ContainerStatuses = []core.ContainerStatus{state("opencode")}
	if _, e = provider.ObserveStop(ctx, h, WorkspacePhaseTerminated, guard); e == nil {
		t.Fatal("missing sidecar stop")
	}
	pods.p.Status.InitContainerStatuses = []core.ContainerStatus{state("inference-bridge")}
	stop, e := provider.ObserveStop(ctx, h, WorkspacePhaseTerminated, guard)
	if e != nil {
		t.Fatal(e)
	}
	if done, e := provider.ReleaseCredential(ctx, stop, receipt, guard); e != nil || !done {
		t.Fatal("credential cleanup", e)
	}
	if done, e := provider.ReleasePod(ctx, stop, guard); e != nil || !done {
		t.Fatal("pod cleanup", e)
	}
}
