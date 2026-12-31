package kubernetes

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

func fixturePolicy() OpenCodeFixturePolicy {
	p := testPolicy()
	p.Routes = p.Routes[:1]
	return OpenCodeFixturePolicy{Sandbox: p, RunnerImage: "registry.example.test/delegrove/runner@sha256:" + strings.Repeat("b", 64), BridgeImage: "registry.example.test/delegrove/bridge@sha256:" + strings.Repeat("c", 64), BrokerOrigin: "https://10.2.3.4:8443", ModelAlias: "small", DeniedCanaries: []string{"10.2.3.5:8443", "10.2.3.6:5432"}}
}
func fixtureAttempt() Attempt { a := testAttempt(); a.MemoryMiB = 512; return a }
func TestOpenCodeFixturePodIsolation(t *testing.T) {
	p, a := fixturePolicy(), fixtureAttempt()
	want, e := BuildOpenCodeFixturePod(p, a)
	if e != nil {
		t.Fatal(e)
	}
	agent, bridge := want.Spec.Containers[0], want.Spec.InitContainers[0]
	if agent.Image != p.RunnerImage || bridge.Image != p.BridgeImage || len(agent.VolumeMounts) != 2 || len(bridge.VolumeMounts) != 2 || bridge.RestartPolicy == nil || *bridge.RestartPolicy != core.ContainerRestartPolicyAlways || *agent.SecurityContext.RunAsUser == *bridge.SecurityContext.RunAsUser || *want.Spec.AutomountServiceAccountToken {
		t.Fatal("wrong isolation contract")
	}
	for _, m := range agent.VolumeMounts {
		if m.Name == "bridge-credentials" || m.Name == "local-capability" {
			t.Fatal("agent receives secret volumes")
		}
	}
	if agent.Env[2].ValueFrom == nil || agent.Env[2].ValueFrom.SecretKeyRef.Name != localSecretName(want.Name) || agent.Env[2].Value != "" {
		t.Fatal("agent capability not scoped")
	}
	if agent.Resources.Limits.Cpu().MilliValue()+bridge.Resources.Limits.Cpu().MilliValue() != a.CPUMilli || agent.Resources.Limits.Memory().Value()+bridge.Resources.Limits.Memory().Value() != a.MemoryMiB*1024*1024 || agent.Resources.Limits.StorageEphemeral().Value()+bridge.Resources.Limits.StorageEphemeral().Value() != a.ScratchMiB*1024*1024 {
		t.Fatal("sidecar increased reservation")
	}
	got := want.DeepCopy()
	got.UID = types.UID(uuid.NewString())
	got.ResourceVersion = "1"
	got.Spec.Priority = ptr(sandboxPriority)
	got.Spec.PreemptionPolicy = ptr(core.PreemptNever)
	if e = ValidateAdmission(want, got, testClass(p.Sandbox)); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*core.Pod){func(x *core.Pod) {
		x.Spec.Containers[0].VolumeMounts = append(x.Spec.Containers[0].VolumeMounts, x.Spec.InitContainers[0].VolumeMounts[0])
	}, func(x *core.Pod) { x.Spec.InitContainers[0].Image = p.RunnerImage }, func(x *core.Pod) { x.Spec.InitContainers[0].SecurityContext.RunAsUser = ptr(int64(0)) }, func(x *core.Pod) { x.Spec.Containers[0].Env[2].ValueFrom.SecretKeyRef.Name = bridgeSecretName(x.Name) }} {
		m := got.DeepCopy()
		mutate(m)
		if ValidateAdmission(want, m, testClass(p.Sandbox)) == nil {
			t.Fatal("unsafe admission accepted")
		}
	}
	for _, mutate := range []func(*OpenCodeFixturePolicy){func(x *OpenCodeFixturePolicy) { x.RunnerImage = "runner:latest" }, func(x *OpenCodeFixturePolicy) { x.BrokerOrigin = "https://8.8.8.8:8443" }, func(x *OpenCodeFixturePolicy) { x.DeniedCanaries = []string{"10.2.3.4:8443", "10.2.3.5:8443"} }, func(x *OpenCodeFixturePolicy) {
		x.Sandbox.Routes = append(x.Sandbox.Routes, Route{Name: "artifact", Namespace: "test", Port: 9443})
	}} {
		m := fixturePolicy()
		mutate(&m)
		if _, e = BuildOpenCodeFixturePod(m, a); e == nil {
			t.Fatal("unsafe fixture policy accepted")
		}
	}
	a.MemoryMiB = 128
	if _, e = BuildOpenCodeFixturePod(p, a); e == nil {
		t.Fatal("sidecar exceeds reservation")
	}
}

type fakeSecrets struct {
	items            map[string]*core.Secret
	created, deleted []string
}

func (f *fakeSecrets) Get(_ context.Context, name string, _ meta.GetOptions) (*core.Secret, error) {
	s := f.items[name]
	if s == nil {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, name)
	}
	return s.DeepCopy(), nil
}
func (f *fakeSecrets) Create(_ context.Context, s *core.Secret, _ meta.CreateOptions) (*core.Secret, error) {
	if f.items[s.Name] != nil {
		return nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "secrets"}, s.Name)
	}
	s = s.DeepCopy()
	s.UID = types.UID(uuid.NewString())
	s.ResourceVersion = "1"
	f.items[s.Name] = s
	f.created = append(f.created, s.Name)
	return s.DeepCopy(), nil
}
func (f *fakeSecrets) Update(_ context.Context, s *core.Secret, _ meta.UpdateOptions) (*core.Secret, error) {
	old := f.items[s.Name]
	if old == nil || old.UID != s.UID || old.ResourceVersion != s.ResourceVersion || *old.Immutable {
		return nil, errors.New("incorrect CAS")
	}
	s = s.DeepCopy()
	s.ResourceVersion += "u"
	f.items[s.Name] = s
	return s.DeepCopy(), nil
}
func (f *fakeSecrets) Delete(_ context.Context, name string, o meta.DeleteOptions) error {
	s := f.items[name]
	if s == nil {
		return apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, name)
	}
	if o.Preconditions == nil || o.Preconditions.UID == nil || *o.Preconditions.UID != s.UID || o.Preconditions.ResourceVersion == nil || *o.Preconditions.ResourceVersion != s.ResourceVersion {
		return errors.New("unsafe secret delete")
	}
	delete(f.items, name)
	f.deleted = append(f.deleted, name)
	return nil
}
func fakeCredential(t *testing.T) FixtureCredentials {
	t.Helper()
	server := httptest.NewTLSServer(nil)
	t.Cleanup(server.Close)
	cert := server.TLS.Certificates[0]
	raw, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	return FixtureCredentials{LocalCapability: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Ticket: base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32))), BrokerCA: pemCert, Certificate: pemCert, PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})}
}
func TestOpenCodeFixtureLifecycle(t *testing.T) {
	ctx := t.Context()
	p, a := fixturePolicy(), fixtureAttempt()
	pods := &fakePods{rc: testClass(p.Sandbox)}
	secrets := &fakeSecrets{items: map[string]*core.Secret{}}
	c, e := NewOpenCodeFixtureController(pods, secrets, p, pods.rc, uuid.NewString(), testCA(t, 1))
	if e != nil {
		t.Fatal(e)
	}
	name, digest, e := c.PlanIdentity(a)
	if e != nil || len(digest) != 64 {
		t.Fatal(e)
	}
	secrets.items[bridgeSecretName(name)] = &core.Secret{}
	if _, e = c.Prepare(ctx, a); !errors.Is(e, ErrUncertain) || pods.creates != 0 {
		t.Fatal("preexisting secret allowed")
	}
	delete(secrets.items, bridgeSecretName(name))
	h, e := c.Prepare(ctx, a)
	if e != nil || h.Name != name {
		t.Fatal(e)
	}
	creds := fakeCredential(t)
	if e = c.InstallCredentials(ctx, h, a, creds); !errors.Is(e, ErrUncertain) {
		t.Fatal("gated pod received credentials")
	}
	if e = c.Activate(ctx, h, a); e != nil {
		t.Fatal(e)
	}
	pods.p.Spec.NodeName = "trusted-worker"
	pods.p.Status.Phase = core.PodPending
	pods.p.Spec.Containers[0].VolumeMounts = append(pods.p.Spec.Containers[0].VolumeMounts, core.VolumeMount{Name: "bridge-credentials", MountPath: "/bad"})
	if e = c.InstallCredentials(ctx, h, a, creds); !errors.Is(e, ErrUncertain) || len(secrets.items) != 0 {
		t.Fatal("modified pod received credentials")
	}
	pods.p.Spec.Containers[0].VolumeMounts = pods.p.Spec.Containers[0].VolumeMounts[:2]
	if e = c.InstallCredentials(ctx, h, a, creds); e != nil {
		t.Fatal(e)
	}
	if len(secrets.created) != 2 || secrets.created[0] != bridgeSecretName(h.Name) || secrets.created[1] != localSecretName(h.Name) {
		t.Fatal("local capability created before bridge")
	}
	if e = c.InstallCredentials(ctx, h, a, creds); e != nil {
		t.Fatal("idempotent installation failed", e)
	}
	if e = c.RenewTicket(ctx, h, a, creds.LocalCapability); !errors.Is(e, ErrUncertain) {
		t.Fatal("runner-visible local capability accepted as broker ticket")
	}
	// Calico ADD may race credential installation/renewal after assignment.
	// Only the same exact, non-authorizing metadata allowed by the workspace
	// controller may be ignored; no unexpected annotation or IP drift.
	if pods.p.Annotations == nil {
		pods.p.Annotations = map[string]string{}
	}
	pods.p.Status.PodIP = "192.168.10.2"
	pods.p.Status.PodIPs = []core.PodIP{{IP: "192.168.10.2"}}
	pods.p.Annotations["cni.projectcalico.org/containerID"] = strings.Repeat("a", 64)
	pods.p.Annotations["cni.projectcalico.org/podIP"] = "192.168.10.2/32"
	pods.p.Annotations["cni.projectcalico.org/podIPs"] = "192.168.10.2/32"
	rotated := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	for _, mutate := range []func(*core.Pod){
		func(p *core.Pod) { p.Annotations["cni.projectcalico.org/podIP"] = "192.168.10.3/32" },
		func(p *core.Pod) { p.Annotations["cni.projectcalico.org/ipAddrs"] = "unexpected" },
		func(p *core.Pod) { p.Annotations["unrelated.example.test/metadata"] = "unexpected" },
		func(p *core.Pod) { p.Spec.NodeName = "" },
		func(p *core.Pod) {
			p.Spec.Containers[0].VolumeMounts = append(p.Spec.Containers[0].VolumeMounts, core.VolumeMount{Name: "bridge-credentials", MountPath: "/bad"})
		},
	} {
		saved := pods.p.DeepCopy()
		mutate(pods.p)
		if e := c.RenewTicket(ctx, h, a, rotated); !errors.Is(e, ErrUncertain) || string(secrets.items[bridgeSecretName(h.Name)].Data["broker-ticket"]) != creds.Ticket {
			t.Fatal("invalid active Pod metadata/spec caused a credential write", e)
		}
		pods.p = saved
	}
	if e = c.RenewTicket(ctx, h, a, rotated); e != nil || string(secrets.items[bridgeSecretName(h.Name)].Data["broker-ticket"]) != rotated || string(secrets.items[localSecretName(h.Name)].Data["local-capability"]) != creds.LocalCapability {
		t.Fatal("rotation failed", e)
	}
	terminal(pods.p)
	pods.p.Status.ContainerStatuses[0].Name = "opencode"
	if _, e = c.ReleaseTerminated(ctx, h); !errors.Is(e, ErrNotTerminated) || len(secrets.items) != 2 {
		t.Fatal("released before sidecar termination")
	}
	sidecar := pods.p.Status.ContainerStatuses[0].DeepCopy()
	sidecar.Name = "inference-bridge"
	pods.p.Status.InitContainerStatuses = []core.ContainerStatus{*sidecar}
	secrets.items[bridgeSecretName(h.Name)].OwnerReferences[0].UID = types.UID(uuid.NewString())
	if _, e = c.ReleaseTerminated(ctx, h); !errors.Is(e, ErrUncertain) || pods.p == nil || secrets.items[bridgeSecretName(h.Name)] == nil {
		t.Fatal("foreign secret deleted or pod released")
	}
	secrets.items[bridgeSecretName(h.Name)].OwnerReferences[0].UID = h.UID
	if done, e := c.ReleaseTerminated(ctx, h); e != nil || !done || pods.p != nil || len(secrets.items) != 0 {
		t.Fatal("verified terminal cleanup failed", e, done)
	}
}
