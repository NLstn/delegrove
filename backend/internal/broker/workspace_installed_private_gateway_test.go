package broker

// A disposable data-plane qualification with no Kubernetes controller or
// service-account token in the gateway. The untrusted test pod can reach
// only the same destination but is denied by the API ingress policy.
import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
)

const privateGatewayFixtureLabel = "delegrove.io/private-gateway-fixture"
const privateGatewayAllowedPod = "private-envoy"
const privateGatewayDeniedPod = "other-envoy"

func privateGatewayFixturePod(ns, name string) *core.Pod {
	labels := map[string]string{privateGatewayFixtureLabel: "true", "delegrove.io/gateway-role": name}
	return &core.Pod{ObjectMeta: meta.ObjectMeta{Namespace: ns, Name: name, Labels: labels}, Spec: core.PodSpec{
		ServiceAccountName: "private-envoy", AutomountServiceAccountToken: combinedPtr(false), EnableServiceLinks: combinedPtr(false), RestartPolicy: core.RestartPolicyNever,
		SecurityContext: &core.PodSecurityContext{RunAsNonRoot: combinedPtr(true), RunAsUser: combinedPtr(int64(65532)), RunAsGroup: combinedPtr(int64(65532)), SeccompProfile: &core.SeccompProfile{Type: core.SeccompProfileTypeRuntimeDefault}},
		Containers: []core.Container{{
			Name: "envoy", Image: privateGatewayEnvoyImage, ImagePullPolicy: core.PullIfNotPresent,
			Args:            []string{"-c", "/fixture/gateway.json", "--concurrency", "1", "--disable-hot-restart", "--log-level", "error"},
			SecurityContext: &core.SecurityContext{AllowPrivilegeEscalation: combinedPtr(false), ReadOnlyRootFilesystem: combinedPtr(true), Capabilities: &core.Capabilities{Drop: []core.Capability{"ALL"}}},
			Ports:           []core.ContainerPort{{Name: "tls", ContainerPort: 8443, Protocol: core.ProtocolTCP}},
			ReadinessProbe:  &core.Probe{ProbeHandler: core.ProbeHandler{TCPSocket: &core.TCPSocketAction{Port: intstr.FromInt32(8443)}}, PeriodSeconds: 1, TimeoutSeconds: 1},
			Resources:       core.ResourceRequirements{Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("100m"), core.ResourceMemory: resource.MustParse("64Mi")}, Limits: core.ResourceList{core.ResourceCPU: resource.MustParse("500m"), core.ResourceMemory: resource.MustParse("256Mi")}},
			VolumeMounts:    []core.VolumeMount{{Name: "fixture", MountPath: "/fixture", ReadOnly: true}},
		}},
		Volumes: []core.Volume{{Name: "fixture", VolumeSource: core.VolumeSource{ConfigMap: &core.ConfigMapVolumeSource{LocalObjectReference: core.LocalObjectReference{Name: "private-envoy"}, DefaultMode: combinedPtr(int32(0444))}}}},
	}}
}

func privateGatewayPodIdentity(p *core.Pod, ns, name string) string {
	if p == nil || p.Namespace != ns || p.Name != name || p.UID == "" || p.DeletionTimestamp != nil || p.Labels[privateGatewayFixtureLabel] != "true" || p.Labels["delegrove.io/gateway-role"] != name ||
		p.Spec.AutomountServiceAccountToken == nil || *p.Spec.AutomountServiceAccountToken || p.Spec.EnableServiceLinks == nil || *p.Spec.EnableServiceLinks || p.Spec.ServiceAccountName != "private-envoy" ||
		p.Spec.HostNetwork || p.Spec.HostPID || p.Spec.HostIPC || p.Status.Phase != core.PodRunning || len(p.Spec.Containers) != 1 || len(p.Spec.InitContainers) != 0 || len(p.Spec.EphemeralContainers) != 0 || len(p.Status.ContainerStatuses) != 1 || len(p.Spec.Volumes) != 1 {
		return ""
	}
	v := p.Spec.Volumes[0]
	c := p.Spec.Containers[0]
	if v.Name != "fixture" || v.ConfigMap == nil || v.ConfigMap.Name != "private-envoy" || c.Name != "envoy" || c.Image != privateGatewayEnvoyImage || len(c.VolumeMounts) != 1 || !c.VolumeMounts[0].ReadOnly || c.VolumeMounts[0].Name != "fixture" || c.VolumeMounts[0].MountPath != "/fixture" ||
		len(c.Env) != 0 || len(c.EnvFrom) != 0 || len(c.Command) != 0 || !reflect.DeepEqual(c.Args, privateGatewayFixturePod(ns, name).Spec.Containers[0].Args) || c.SecurityContext == nil || c.SecurityContext.AllowPrivilegeEscalation == nil || *c.SecurityContext.AllowPrivilegeEscalation || c.SecurityContext.ReadOnlyRootFilesystem == nil || !*c.SecurityContext.ReadOnlyRootFilesystem || c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged ||
		c.SecurityContext.Capabilities == nil || len(c.SecurityContext.Capabilities.Add) != 0 || !reflect.DeepEqual(c.SecurityContext.Capabilities.Drop, []core.Capability{"ALL"}) ||
		p.Spec.SecurityContext == nil || p.Spec.SecurityContext.RunAsNonRoot == nil || !*p.Spec.SecurityContext.RunAsNonRoot ||
		p.Spec.SecurityContext.RunAsUser == nil || *p.Spec.SecurityContext.RunAsUser != 65532 ||
		p.Spec.SecurityContext.RunAsGroup == nil || *p.Spec.SecurityContext.RunAsGroup != 65532 ||
		p.Spec.SecurityContext.SeccompProfile == nil || p.Spec.SecurityContext.SeccompProfile.Type != core.SeccompProfileTypeRuntimeDefault {
		return ""
	}
	st := p.Status.ContainerStatuses[0]
	if st.Name != "envoy" || !validGatewayImageID(st.ImageID) || !st.Ready || st.RestartCount != 0 || st.State.Running == nil || !regexp.MustCompile(`^containerd://[a-f0-9]{64}$`).MatchString(st.ContainerID) {
		return ""
	}
	for _, c := range p.Status.Conditions {
		if c.Type == core.PodReady && c.Status == core.ConditionTrue {
			return st.ContainerID
		}
	}
	return ""
}

func validGatewayImageID(id string) bool {
	// Kubernetes/containerd may report the pinned index or its exact
	// independently verified linux/amd64 image manifest.
	for _, digest := range []string{
		"sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded",
		"sha256:16e0d4dac937ffa34103aa6ba1013dc2030b9de2a249273c8d23c7c5c2989664",
	} {
		if id == digest || id == "docker.io/envoyproxy/envoy@"+digest || id == "docker-pullable://envoyproxy/envoy@"+digest || id == "docker-pullable://docker.io/envoyproxy/envoy@"+digest {
			return true
		}
	}
	return false
}

func TestInstalledPrivateGatewayIdentity(t *testing.T) {
	ns := "delegrove-gateway-installed-fixture"
	p := privateGatewayFixturePod(ns, privateGatewayAllowedPod)
	p.UID = "fixture"
	p.Status = core.PodStatus{Phase: core.PodRunning, Conditions: []core.PodCondition{{Type: core.PodReady, Status: core.ConditionTrue}}, ContainerStatuses: []core.ContainerStatus{{Name: "envoy", Ready: true, ImageID: "docker.io/envoyproxy/envoy@sha256:16e0d4dac937ffa34103aa6ba1013dc2030b9de2a249273c8d23c7c5c2989664", ContainerID: "containerd://" + strings.Repeat("a", 64), State: core.ContainerState{Running: &core.ContainerStateRunning{}}}}}
	if privateGatewayPodIdentity(p, ns, privateGatewayAllowedPod) == "" {
		t.Fatal("exact fixture gateway rejected")
	}
	for _, mutate := range []func(*core.Pod){
		func(p *core.Pod) { p.Spec.AutomountServiceAccountToken = combinedPtr(true) },
		func(p *core.Pod) { p.Spec.Containers[0].Image = "other" },
		func(p *core.Pod) { p.Status.ContainerStatuses[0].ImageID = "other" },
		func(p *core.Pod) { p.Spec.Containers[0].SecurityContext.ReadOnlyRootFilesystem = combinedPtr(false) },
		func(p *core.Pod) {
			p.Spec.Containers[0].Env = append(p.Spec.Containers[0].Env, core.EnvVar{Name: "SECRET", Value: "synthetic"})
		},
		func(p *core.Pod) {
			p.Spec.Volumes = append(p.Spec.Volumes, core.Volume{Name: "secret", VolumeSource: core.VolumeSource{Secret: &core.SecretVolumeSource{SecretName: "other"}}})
		},
		func(p *core.Pod) { p.Spec.HostNetwork = true },
		func(p *core.Pod) { p.Labels["delegrove.io/gateway-role"] = "other" },
		func(p *core.Pod) { p.Status.ContainerStatuses[0].RestartCount = 1 },
		func(p *core.Pod) { p.UID = "" },
	} {
		q := p.DeepCopy()
		mutate(q)
		if privateGatewayPodIdentity(q, ns, privateGatewayAllowedPod) != "" {
			t.Fatal("unexpected gateway pod accepted")
		}
	}
	d := &apps.Deployment{ObjectMeta: meta.ObjectMeta{Name: installedDesktopAPIDeployment, Namespace: "delegrove-api-installed-fixture", UID: "deployment"}, Spec: apps.DeploymentSpec{Replicas: combinedPtr(int32(2)), Template: core.PodTemplateSpec{Spec: core.PodSpec{Containers: []core.Container{{Name: "api", Image: "fixture-image"}}}}}, Status: apps.DeploymentStatus{ReadyReplicas: 2}}
	s := &core.Service{ObjectMeta: meta.ObjectMeta{Name: installedDesktopAPIDeployment, Namespace: d.Namespace, UID: "service"}, Spec: core.ServiceSpec{Type: core.ServiceTypeClusterIP, ClusterIP: "10.96.0.5", Ports: []core.ServicePort{{Name: "https", Port: 8080, TargetPort: intstr.FromString("https"), Protocol: core.ProtocolTCP}}, Selector: map[string]string{"app.kubernetes.io/name": "delegrove", "app.kubernetes.io/instance": "installed-api", "app.kubernetes.io/component": "api"}}}
	if !validGatewayBackend(d, s, d.UID, "fixture-image") {
		t.Fatal("valid pinned fixture backend rejected")
	}
	for _, mutate := range []func(*core.Service){func(s *core.Service) { s.Spec.Type = core.ServiceTypeLoadBalancer }, func(s *core.Service) { s.Spec.Selector["unexpected"] = "label" }, func(s *core.Service) { s.Spec.Ports[0].TargetPort = intstr.FromInt32(80) }, func(s *core.Service) { s.Spec.ExternalIPs = []string{"192.0.2.1"} }} {
		q := s.DeepCopy()
		mutate(q)
		if validGatewayBackend(d, q, d.UID, "fixture-image") {
			t.Fatal("unexpected service accepted")
		}
	}
}

func installedPrivateGateway(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, apiNS string, apiUID, deploymentUID types.UID, kubeconfig, kubeContext, kubectl, image string, roots *x509.CertPool, original *installedAPI) *installedAPI {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || !strings.HasPrefix(apiNS, "delegrove-api-installed-") ||
		!filepath.IsAbs(kubectl) || apiUID == "" || deploymentUID == "" || roots == nil || original == nil || !original.directTLS || original.alice == nil || original.bob == nil {
		t.Fatal("not a disposable private gateway qualification")
	}
	const serviceName = installedDesktopAPIDeployment
	checkAPI := func(c context.Context) *core.Service {
		n, e := admin.CoreV1().Namespaces().Get(c, apiNS, meta.GetOptions{})
		combinedMust(t, e)
		d, e := admin.AppsV1().Deployments(apiNS).Get(c, installedDesktopAPIDeployment, meta.GetOptions{})
		combinedMust(t, e)
		s, e := admin.CoreV1().Services(apiNS).Get(c, serviceName, meta.GetOptions{})
		combinedMust(t, e)
		if n.UID != apiUID || n.Labels["pod-security.kubernetes.io/enforce"] != "restricted" || !validGatewayBackend(d, s, deploymentUID, image) {
			t.Fatal("wrong installed private gateway backend")
		}
		return s
	}
	svc := checkAPI(ctx)
	originalPolicies, e := admin.NetworkingV1().NetworkPolicies(apiNS).List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	if len(originalPolicies.Items) != 3 {
		t.Fatal("unexpected installed preview policy inventory")
	}
	policyPins := map[string]networking.NetworkPolicy{}
	for _, policy := range originalPolicies.Items {
		if policy.UID == "" || len(policy.Spec.Ingress) != 0 {
			t.Fatal("installed API did not start with deny-all ingress")
		}
		policyPins[policy.Name] = policy
	}
	ip, e := netip.ParseAddr(svc.Spec.ClusterIP)
	combinedMust(t, e)
	config, e := privateGatewayConfig("0.0.0.0", 8443, netip.AddrPortFrom(ip, 8080), 16)
	combinedMust(t, e)
	ns := "delegrove-gateway-installed-" + strings.TrimPrefix(apiNS, "delegrove-api-installed-")
	n, e := admin.CoreV1().Namespaces().Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: ns, Labels: map[string]string{"pod-security.kubernetes.io/enforce": "restricted"}}}, meta.CreateOptions{})
	combinedMust(t, e)
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if e := admin.CoreV1().Namespaces().Delete(c, ns, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &n.UID}}); e != nil {
			t.Error("private gateway fixture namespace cleanup failed")
		}
	})
	checkNS := func(c context.Context) {
		current, e := admin.CoreV1().Namespaces().Get(c, ns, meta.GetOptions{})
		combinedMust(t, e)
		if current.UID != n.UID || current.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
			t.Fatal("private gateway fixture namespace identity changed")
		}
	}
	_, e = admin.CoreV1().ServiceAccounts(ns).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: "private-envoy", Namespace: ns}, AutomountServiceAccountToken: combinedPtr(false)}, meta.CreateOptions{})
	combinedMust(t, e)
	_, e = admin.CoreV1().ConfigMaps(ns).Create(ctx, &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: "private-envoy", Namespace: ns}, Immutable: combinedPtr(true), Data: map[string]string{"gateway.json": string(config)}}, meta.CreateOptions{})
	combinedMust(t, e)
	apiSelector := meta.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/name": "delegrove", "app.kubernetes.io/instance": "installed-api", "app.kubernetes.io/component": "api"}}
	gatewaySelector := meta.LabelSelector{MatchLabels: map[string]string{privateGatewayFixtureLabel: "true", "delegrove.io/gateway-role": privateGatewayAllowedPod}}
	port := networking.NetworkPolicyPort{Protocol: combinedPtr(core.ProtocolTCP), Port: combinedPtr(intstr.FromInt32(8080))}
	// Existing API ingress remains deny-all. Add exactly one temporary policy
	// for the verified fixture namespace and selected gateway pod labels.
	allow, e := admin.NetworkingV1().NetworkPolicies(apiNS).Create(ctx, &networking.NetworkPolicy{
		ObjectMeta: meta.ObjectMeta{Name: "private-envoy-fixture-ingress", Namespace: apiNS},
		Spec: networking.NetworkPolicySpec{PodSelector: apiSelector, PolicyTypes: []networking.PolicyType{networking.PolicyTypeIngress}, Ingress: []networking.NetworkPolicyIngressRule{{
			From: []networking.NetworkPolicyPeer{{NamespaceSelector: &meta.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": ns}}, PodSelector: &gatewaySelector}}, Ports: []networking.NetworkPolicyPort{port},
		}}},
	}, meta.CreateOptions{})
	combinedMust(t, e)
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if e := admin.NetworkingV1().NetworkPolicies(apiNS).Delete(c, allow.Name, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &allow.UID}}); e != nil {
			t.Error("private gateway fixture ingress cleanup failed")
		}
	})
	_, e = admin.NetworkingV1().NetworkPolicies(ns).Create(ctx, &networking.NetworkPolicy{ObjectMeta: meta.ObjectMeta{Name: "default-deny", Namespace: ns}, Spec: networking.NetworkPolicySpec{PodSelector: meta.LabelSelector{}, PolicyTypes: []networking.PolicyType{networking.PolicyTypeIngress, networking.PolicyTypeEgress}}}, meta.CreateOptions{})
	combinedMust(t, e)
	// Both synthetic pods may attempt the same exact API destination. Only
	// the named gateway role is allowed by the separate API ingress policy.
	_, e = admin.NetworkingV1().NetworkPolicies(ns).Create(ctx, &networking.NetworkPolicy{ObjectMeta: meta.ObjectMeta{Name: "fixture-api-only", Namespace: ns}, Spec: networking.NetworkPolicySpec{
		PodSelector: meta.LabelSelector{MatchLabels: map[string]string{privateGatewayFixtureLabel: "true"}},
		PolicyTypes: []networking.PolicyType{networking.PolicyTypeEgress}, Egress: []networking.NetworkPolicyEgressRule{{
			To: []networking.NetworkPolicyPeer{{NamespaceSelector: &meta.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": apiNS}}, PodSelector: &apiSelector}}, Ports: []networking.NetworkPolicyPort{port},
		}},
	}}, meta.CreateOptions{})
	combinedMust(t, e)
	pods := admin.CoreV1().Pods(ns)
	active := map[string]*core.Pod{}
	for _, name := range []string{privateGatewayAllowedPod, privateGatewayDeniedPod} {
		active[name], e = pods.Create(ctx, privateGatewayFixturePod(ns, name), meta.CreateOptions{})
		combinedMust(t, e)
	}
	for deadline := time.Now().Add(90 * time.Second); ; {
		checkNS(ctx)
		ready := true
		for name, created := range active {
			p, e := pods.Get(ctx, name, meta.GetOptions{})
			combinedMust(t, e)
			if p.UID != created.UID {
				t.Fatal("gateway pod replaced")
			}
			if privateGatewayPodIdentity(p, ns, name) == "" {
				ready = false
			} else {
				active[name] = p
			}
		}
		if ready {
			break
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			t.Fatal("private fixture gateways did not become ready")
		}
		time.Sleep(250 * time.Millisecond)
	}
	verify := func(c context.Context) {
		checkNS(c)
		currentService := checkAPI(c)
		if currentService.UID != svc.UID || currentService.Spec.ClusterIP != svc.Spec.ClusterIP {
			t.Fatal("private gateway backend service replaced")
		}
		policy, e := admin.NetworkingV1().NetworkPolicies(apiNS).Get(c, allow.Name, meta.GetOptions{})
		combinedMust(t, e)
		if policy.UID != allow.UID || policy.Generation != allow.Generation || !reflect.DeepEqual(policy.Spec, allow.Spec) {
			t.Fatal("private gateway fixture ingress policy replaced")
		}
		currentPolicies, e := admin.NetworkingV1().NetworkPolicies(apiNS).List(c, meta.ListOptions{})
		combinedMust(t, e)
		if len(currentPolicies.Items) != len(policyPins)+1 {
			t.Fatal("installed API policy inventory changed")
		}
		for _, p := range currentPolicies.Items {
			if p.Name == allow.Name {
				continue
			}
			pin, ok := policyPins[p.Name]
			if !ok || p.UID != pin.UID || p.Generation != pin.Generation || !reflect.DeepEqual(p.Spec, pin.Spec) {
				t.Fatal("original installed API policy changed")
			}
		}
		for name, original := range active {
			p, e := pods.Get(c, name, meta.GetOptions{})
			combinedMust(t, e)
			if p.UID != original.UID || privateGatewayPodIdentity(p, ns, name) != privateGatewayPodIdentity(original, ns, name) {
				t.Fatal("exact private fixture gateway identity changed")
			}
		}
	}
	verify(ctx)
	forward := func(name string) string {
		if name != privateGatewayAllowedPod && name != privateGatewayDeniedPod {
			t.Fatal("wrong private gateway target")
		}
		return installedFixtureLoopbackForward(t, ctx, kubectl, kubeconfig, kubeContext, ns, "pod/"+name, 8443)
	}
	// kubectl's port-forward multiplexer can close its entire stream when
	// a remote TCP rejection returns an error on one forwarded connection.
	// Use independent *exact pod* forwards for rejection probes, and
	// independently witness an established local TCP connection before
	// classifying any TLS rejection. A refused local dial cannot pass a negative.
	freshAllowed := func() string { return forward(privateGatewayAllowedPod) }
	connect := func(endpoint, server string, certs *x509.CertPool) error {
		u, e := url.Parse(endpoint)
		combinedMust(t, e)
		raw, e := net.DialTimeout("tcp", u.Host, 3*time.Second)
		if e != nil {
			t.Fatalf("private gateway TCP tunnel unavailable: %T: %v", e, e)
		}
		defer raw.Close()
		combinedMust(t, raw.SetDeadline(time.Now().Add(5*time.Second)))
		if server == "" {
			// A numeric IP deliberately emits no SNI, but still verifies
			// certificates if the gateway unexpectedly forwards it.
			server = "127.0.0.1"
		}
		client := tls.Client(raw, &tls.Config{ServerName: server, RootCAs: certs, MinVersion: tls.VersionTLS12})
		defer client.Close()
		return client.HandshakeContext(ctx)
	}
	checkAllowed := func() {
		combinedMust(t, connect(freshAllowed(), "delegrove.example.test", roots))
	}
	checkAllowed()
	// Certificate rejection must be a real x509 verification failure,
	// not a connection refusal, timeout, or an earlier SNI test's reset.
	if e := connect(freshAllowed(), "delegrove.example.test", x509.NewCertPool()); e == nil {
		t.Fatal("private gateway accepted untrusted TLS")
	} else {
		var certErr *tls.CertificateVerificationError
		if !errors.As(e, &certErr) {
			t.Fatalf("untrusted CA test failed for a reason other than backend certificate verification: %T: %v", e, e)
		}
	}
	for _, name := range []string{"wrong.example.test", ""} {
		checkAllowed()
		e := connect(freshAllowed(), name, roots)
		if !privateGatewayPeerClosed(e) {
			t.Fatalf("wrong SNI not rejected before backend certificate: %T: %v", e, e)
		}
	}
	checkAllowed()
	denied := forward(privateGatewayDeniedPod)
	if e := connect(denied, "delegrove.example.test", roots); e == nil {
		t.Fatal("foreign gateway reached installed API despite ingress restriction")
	} else {
		var timeout net.Error
		if !privateGatewayPeerClosed(e) && !(errors.As(e, &timeout) && timeout.Timeout()) {
			t.Fatalf("foreign gateway did not exhibit network denial: %T: %v", e, e)
		}
	}
	checkAllowed()
	plainURL, e := url.Parse(freshAllowed())
	combinedMust(t, e)
	plain, e := net.DialTimeout("tcp", plainURL.Host, 3*time.Second)
	combinedMust(t, e)
	_ = plain.SetDeadline(time.Now().Add(3 * time.Second))
	_, e = plain.Write([]byte("GET /readyz HTTP/1.1\r\nHost: delegrove.example.test\r\nX-Forwarded-Proto: https\r\n\r\n"))
	combinedMust(t, e)
	var one [1]byte
	nread, readErr := plain.Read(one[:])
	_ = plain.Close()
	if nread != 0 || !privateGatewayPeerClosed(readErr) {
		t.Fatalf("plaintext not positively rejected by installed private gateway: %T: %v", readErr, readErr)
	}
	// The separate excess connection may be reset without tearing down the
	// held allowed connections. Start the forwards before the handshakes
	// and establish the held sockets concurrently (API header timeout 5s).
	capURL, e := url.Parse(freshAllowed())
	combinedMust(t, e)
	excessForward := freshAllowed()
	type dialResult struct {
		conn *tls.Conn
		err  error
	}
	dials := make(chan dialResult, 16)
	holdStart := time.Now()
	for i := 0; i < cap(dials); i++ {
		go func() {
			c, e := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", capURL.Host, &tls.Config{ServerName: "delegrove.example.test", RootCAs: roots, MinVersion: tls.VersionTLS12})
			dials <- dialResult{c, e}
		}()
	}
	held := make([]*tls.Conn, 0, cap(dials))
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	var dialErr error
	for i := 0; i < cap(dials); i++ {
		r := <-dials
		if r.err != nil {
			dialErr = r.err
		} else {
			held = append(held, r.conn)
		}
	}
	combinedMust(t, dialErr)
	if e := connect(excessForward, "delegrove.example.test", roots); !privateGatewayPeerClosed(e) {
		t.Fatalf("installed gateway did not reject the excess TLS connection: %T: %v", e, e)
	}
	// Positively prove those 16 established sockets survived the excess
	// rejection; a stale or broken port-forward must not fake capacity.
	requirePrivateGatewayHeldReady(t, held, holdStart, "/readyz")
	for _, c := range held {
		_ = c.Close()
	}
	held = nil
	time.Sleep(100 * time.Millisecond)
	checkAllowed()
	allowed := freshAllowed()
	verify(ctx)
	a := &installedAPI{base: installedPublicOrigin, directTLS: true, alice: original.alice, bob: original.bob, desktopIdentity: verify, client: &http.Client{Timeout: 100 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: installedDesktopTransport(t, allowed, roots)}}
	t.Cleanup(a.client.CloseIdleConnections)
	a.request(t, "GET", "/readyz", nil, uuid.Nil, 204)
	t.Log("Actual tokenless pinned private Envoy pod: exact backend TLS, wrong SNI, plaintext and foreign-pod denial, aggregate cap and reacquisition verified")
	return a
}

// Verify existing TLS transports without dialing a replacement. The
// loopback actual-Envoy test exercises the same positive witness.
func requirePrivateGatewayHeldReady(t *testing.T, held []*tls.Conn, holdStart time.Time, healthPath string) {
	t.Helper()
	if time.Since(holdStart) >= 4*time.Second {
		t.Fatal("capacity probe exceeded its bounded API header-timeout window")
	}
	results := make(chan error, len(held))
	for _, c := range held {
		go func(conn *tls.Conn) {
			req, e := http.NewRequest("GET", installedPublicOrigin+healthPath, nil)
			if e == nil {
				e = conn.SetDeadline(holdStart.Add(5 * time.Second))
			}
			if e == nil {
				e = req.Write(conn)
			}
			if e == nil {
				var res *http.Response
				res, e = http.ReadResponse(bufio.NewReader(conn), req)
				if e == nil {
					res.Body.Close()
					if res.StatusCode != 204 {
						e = fmt.Errorf("held TLS connection returned %d", res.StatusCode)
					}
				}
			}
			results <- e
		}(c)
	}
	var heldErr error
	for range held {
		if e := <-results; e != nil {
			heldErr = e
		}
	}
	combinedMust(t, heldErr)
}

// A peer close/reset during an established TCP probe is an actual
// transport rejection. Refused local connections, certificate errors and
// arbitrary timeouts are not substitutes for the expected rejection.
func privateGatewayPeerClosed(e error) bool {
	return errors.Is(e, io.EOF) || errors.Is(e, io.ErrUnexpectedEOF) || errors.Is(e, syscall.ECONNRESET)
}

func validGatewayBackend(d *apps.Deployment, s *core.Service, uid types.UID, image string) bool {
	return d != nil && s != nil && d.UID == uid && d.Name == installedDesktopAPIDeployment && d.Namespace == s.Namespace && d.Spec.Replicas != nil && *d.Spec.Replicas == 2 && d.Status.ReadyReplicas == 2 &&
		len(d.Spec.Template.Spec.Containers) == 1 && d.Spec.Template.Spec.Containers[0].Name == "api" && d.Spec.Template.Spec.Containers[0].Image == image &&
		s.Name == installedDesktopAPIDeployment && s.UID != "" && s.Spec.Type == core.ServiceTypeClusterIP && len(s.Spec.ExternalIPs) == 0 && s.Spec.ExternalName == "" && s.Spec.ClusterIP != "" && s.Spec.ClusterIP != "None" &&
		len(s.Spec.Ports) == 1 && s.Spec.Ports[0].Name == "https" && s.Spec.Ports[0].Port == 8080 && s.Spec.Ports[0].TargetPort == intstr.FromString("https") && s.Spec.Ports[0].Protocol == core.ProtocolTCP && reflect.DeepEqual(s.Spec.Selector, map[string]string{"app.kubernetes.io/name": "delegrove", "app.kubernetes.io/instance": "installed-api", "app.kubernetes.io/component": "api"})
}
