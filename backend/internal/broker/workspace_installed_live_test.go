package broker

// Full two-team task flow through the actual chart-installed private control
// and worker on the guarded disposable kind cluster, never public dispatch.
import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/pilotpackage"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	clientapi "k8s.io/client-go/tools/clientcmd/api"
)

const installedControlIP = "10.96.88.20"
const installedGitHubIP = "10.96.88.21"

func installedChartRelays(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, ns, run string) (net.IP, net.IP) {
	t.Helper()
	image := os.Getenv("DELEGROVE_WORKSPACE_LIVE_RELAY_IMAGE")
	if !strings.HasPrefix(image, "delegrove-workspace-ci-"+run+"-registry:5000/") || !regexp.MustCompile(`@sha256:[a-f0-9]{64}$`).MatchString(image) {
		t.Fatal("wrong installed chart relay image")
	}
	create := func(route string, port int) net.IP {
		name := "installed-" + route + "-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
		pod := &core.Pod{ObjectMeta: meta.ObjectMeta{Name: name, Labels: map[string]string{kube.RouteLabel: route}}, Spec: core.PodSpec{
			RestartPolicy: core.RestartPolicyNever, AutomountServiceAccountToken: combinedPtr(false),
			SecurityContext: &core.PodSecurityContext{RunAsNonRoot: combinedPtr(true), RunAsUser: combinedPtr(int64(10001)), SeccompProfile: &core.SeccompProfile{Type: core.SeccompProfileTypeRuntimeDefault}},
			Containers: []core.Container{{Name: "relay", Image: image, ImagePullPolicy: core.PullAlways, Args: []string{"--target", net.JoinHostPort(installedControlIP, strconv.Itoa(port))},
				SecurityContext: &core.SecurityContext{AllowPrivilegeEscalation: combinedPtr(false), ReadOnlyRootFilesystem: combinedPtr(true), Capabilities: &core.Capabilities{Drop: []core.Capability{"ALL"}}},
				Resources:       core.ResourceRequirements{Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("50m"), core.ResourceMemory: resource.MustParse("32Mi")}, Limits: core.ResourceList{core.ResourceCPU: resource.MustParse("100m"), core.ResourceMemory: resource.MustParse("64Mi")}},
				ReadinessProbe:  &core.Probe{ProbeHandler: core.ProbeHandler{TCPSocket: &core.TCPSocketAction{Port: intstr.FromInt32(8443)}}},
			}},
		}}
		_, e := admin.CoreV1().Pods(ns).Create(ctx, pod, meta.CreateOptions{})
		combinedMust(t, e)
		for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline) && ctx.Err() == nil; {
			p, e := admin.CoreV1().Pods(ns).Get(ctx, name, meta.GetOptions{})
			combinedMust(t, e)
			for _, c := range p.Status.Conditions {
				if c.Type == core.PodReady && c.Status == core.ConditionTrue {
					ip := net.ParseIP(p.Status.PodIP)
					if ip != nil && ip.IsPrivate() {
						return ip
					}
				}
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatal("installed chart relay not ready")
		return nil
	}
	return create("artifact", 9443), create("broker", 8443)
}

// Synthetic official hostname resolution remains confined to the unique
// fixture cluster. The service redirects only TCP 443 to the private mock
// endpoint. No actual GitHub address or credential is present.
func installedGitHubDNS(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, ns string, endpoint string) ([]map[string]any, []map[string]any) {
	t.Helper()
	u, e := url.Parse(endpoint)
	combinedMust(t, e)
	ip := net.ParseIP(u.Hostname())
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1 || port > 65535 || ip == nil || !ip.IsPrivate() {
		t.Fatal("wrong synthetic GitHub endpoint")
	}
	name := "installed-synthetic-github"
	_, e = admin.CoreV1().Services(ns).Create(ctx, &core.Service{ObjectMeta: meta.ObjectMeta{Name: name}, Spec: core.ServiceSpec{Type: core.ServiceTypeClusterIP, ClusterIP: installedGitHubIP, Ports: []core.ServicePort{{Name: "https", Protocol: core.ProtocolTCP, Port: 443, TargetPort: intstr.FromInt32(int32(port))}}}}, meta.CreateOptions{})
	combinedMust(t, e)
	_, e = admin.DiscoveryV1().EndpointSlices(ns).Create(ctx, &discovery.EndpointSlice{ObjectMeta: meta.ObjectMeta{Name: name, Labels: map[string]string{discovery.LabelServiceName: name, discovery.LabelManagedBy: "delegrove-disposable-pilot"}}, AddressType: discovery.AddressTypeIPv4, Ports: []discovery.EndpointPort{{Name: combinedPtr("https"), Protocol: combinedPtr(core.ProtocolTCP), Port: combinedPtr(int32(port))}}, Endpoints: []discovery.Endpoint{{Addresses: []string{ip.String()}, Conditions: discovery.EndpointConditions{Ready: combinedPtr(true)}}}}, meta.CreateOptions{})
	combinedMust(t, e)
	cm, e := admin.CoreV1().ConfigMaps("kube-system").Get(ctx, "coredns", meta.GetOptions{})
	combinedMust(t, e)
	original := cm.Data["Corefile"]
	if !strings.Contains(original, ".:53 {") || strings.Contains(original, "api.github.com") || strings.Contains(original, "hosts {") {
		t.Fatal("unexpected disposable CoreDNS config")
	}
	cm.Data["Corefile"] = strings.Replace(original, ".:53 {", ".:53 {\n    hosts {\n       "+installedGitHubIP+" api.github.com\n       fallthrough\n    }", 1)
	_, e = admin.CoreV1().ConfigMaps("kube-system").Update(ctx, cm, meta.UpdateOptions{})
	combinedMust(t, e)
	restart := func(c context.Context) error {
		d, e := admin.AppsV1().Deployments("kube-system").Get(c, "coredns", meta.GetOptions{})
		if e != nil {
			return e
		}
		if d.Spec.Template.Annotations == nil {
			d.Spec.Template.Annotations = map[string]string{}
		}
		d.Spec.Template.Annotations["delegrove.io/synthetic-dns-restart"] = uuid.NewString()
		_, e = admin.AppsV1().Deployments("kube-system").Update(c, d, meta.UpdateOptions{})
		return e
	}
	t.Cleanup(func() {
		c, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		live, e := admin.CoreV1().ConfigMaps("kube-system").Get(c, "coredns", meta.GetOptions{})
		if e == nil {
			live.Data["Corefile"] = original
			_, e = admin.CoreV1().ConfigMaps("kube-system").Update(c, live, meta.UpdateOptions{})
		}
		if e != nil || restart(c) != nil {
			t.Error("could not restore disposable CoreDNS")
		}
	})
	combinedMust(t, restart(ctx))
	dnsService, e := admin.CoreV1().Services("kube-system").Get(ctx, "kube-dns", meta.GetOptions{})
	combinedMust(t, e)
	dns := []map[string]any{}
	record := func(ip string) {
		if net.ParseIP(ip) == nil {
			t.Fatal("expected actual DNS IP")
		}
		for _, protocol := range []string{"UDP", "TCP"} {
			dns = append(dns, map[string]any{"cidr": ip + "/32", "port": 53, "protocol": protocol})
		}
	}
	record(dnsService.Spec.ClusterIP)
	for deadline := time.Now().Add(120 * time.Second); ; {
		d, e := admin.AppsV1().Deployments("kube-system").Get(ctx, "coredns", meta.GetOptions{})
		combinedMust(t, e)
		if d.Status.ObservedGeneration >= d.Generation && d.Spec.Replicas != nil && d.Status.UpdatedReplicas == *d.Spec.Replicas && d.Status.AvailableReplicas == *d.Spec.Replicas && d.Status.Replicas == *d.Spec.Replicas {
			pods, e := admin.CoreV1().Pods("kube-system").List(ctx, meta.ListOptions{LabelSelector: "k8s-app=kube-dns"})
			combinedMust(t, e)
			count := 0
			for _, p := range pods.Items {
				if p.DeletionTimestamp == nil && p.Status.Phase == core.PodRunning && p.Status.PodIP != "" {
					record(p.Status.PodIP)
					count++
				}
			}
			if count != int(*d.Spec.Replicas) {
				t.Fatal("unexpected fixture DNS Pod count")
			}
			break
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			t.Fatal("synthetic DNS rollout did not settle")
		}
		time.Sleep(time.Second)
	}
	return dns, []map[string]any{{"cidr": installedGitHubIP + "/32", "port": 443, "protocol": "TCP"}, {"cidr": ip.String() + "/32", "port": port, "protocol": "TCP"}}
}

func installedFixtureSecret(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, ns, name string, data map[string][]byte) {
	t.Helper()
	_, e := admin.CoreV1().Secrets(ns).Create(ctx, &core.Secret{ObjectMeta: meta.ObjectMeta{Name: name}, Immutable: combinedPtr(true), Data: data}, meta.CreateOptions{})
	if e != nil {
		t.Fatal("synthetic installed fixture secret failed")
	}
}

func installedObservationClaim(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, ns, node string) {
	t.Helper()
	name := "obs-" + strings.TrimPrefix(ns, "delegrove-trusted-installed-")
	capacity := core.ResourceList{core.ResourceStorage: resource.MustParse("1Gi")}
	pv := &core.PersistentVolume{ObjectMeta: meta.ObjectMeta{Name: name}, Spec: core.PersistentVolumeSpec{Capacity: capacity, AccessModes: []core.PersistentVolumeAccessMode{core.ReadWriteOnce}, PersistentVolumeReclaimPolicy: core.PersistentVolumeReclaimRetain, StorageClassName: "", ClaimRef: &core.ObjectReference{Namespace: ns, Name: "observations"}, PersistentVolumeSource: core.PersistentVolumeSource{Local: &core.LocalVolumeSource{Path: "/var/lib/delegrove-host-evidence"}}, NodeAffinity: &core.VolumeNodeAffinity{Required: &core.NodeSelector{NodeSelectorTerms: []core.NodeSelectorTerm{{MatchExpressions: []core.NodeSelectorRequirement{{Key: "kubernetes.io/hostname", Operator: core.NodeSelectorOpIn, Values: []string{node}}}}}}}}}
	_, e := admin.CoreV1().PersistentVolumes().Create(ctx, pv, meta.CreateOptions{})
	combinedMust(t, e)
	_, e = admin.CoreV1().PersistentVolumeClaims(ns).Create(ctx, &core.PersistentVolumeClaim{ObjectMeta: meta.ObjectMeta{Name: "observations"}, Spec: core.PersistentVolumeClaimSpec{AccessModes: []core.PersistentVolumeAccessMode{core.ReadWriteOnce}, StorageClassName: combinedPtr(""), VolumeName: name, Resources: core.VolumeResourceRequirements{Requests: capacity}}}, meta.CreateOptions{})
	combinedMust(t, e)
}

type installedFiles map[string][]byte

func installedPEMCert(b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})
}
func (f installedFiles) put(t *testing.T, name string, raw []byte) string {
	t.Helper()
	if _, exists := f[name]; exists {
		t.Fatalf("duplicate installed fixture file: %s", name)
	}
	f[name] = raw
	return filepath.Join(pilotpackage.Files, name)
}
func (f installedFiles) signer(t *testing.T, name string, key *ecdsa.PrivateKey) string {
	raw, e := x509.MarshalPKCS8PrivateKey(key)
	combinedMust(t, e)
	defer clear(raw)
	return f.put(t, name, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
}
func (f installedFiles) listener(t *testing.T, name, ip string, bindPort, originPort int) map[string]string {
	identity := processControlIdentityWithLifetime(t, net.ParseIP(ip), 3*time.Hour, 4*time.Hour)
	return map[string]string{"Address": net.JoinHostPort("127.0.0.1", strconv.Itoa(bindPort)), "Origin": "https://" + net.JoinHostPort(ip, strconv.Itoa(originPort)), "CertificateFile": f.put(t, name+"-cert.pem", installedPEMCert(identity.Certificate[0])), "KeyFile": f.signer(t, name+"-key.pem", identity.PrivateKey.(*ecdsa.PrivateKey)), "CAFile": f.put(t, name+"-ca.pem", installedPEMCert(identity.Certificate[1]))}
}

// Keep the phase signer separate from the TLS listener's server key.
func (f installedFiles) phaseIssuer(t *testing.T, ca workloadCA) (string, string) {
	t.Helper()
	return f.put(t, "phase-issuer.pem", installedPEMCert(ca.cert.Raw)), f.signer(t, "phase-issuer-key.pem", ca.key)
}

func TestInstalledFixtureTLSMaterial(t *testing.T) {
	files := installedFiles{}
	listener := files.listener(t, "phase", "10.96.88.20", 9443, 8443)
	issuer := makeWorkloadCAWithLifetime(t, 4*time.Hour)
	caPath, keyPath := files.phaseIssuer(t, issuer)
	if listener["KeyFile"] == keyPath || listener["CAFile"] == caPath || len(files) != 5 {
		t.Fatal("phase signer and TLS listener must use distinct files")
	}
	cert, e := tls.X509KeyPair(files[filepath.Base(listener["CertificateFile"])], files[filepath.Base(listener["KeyFile"])])
	combinedMust(t, e)
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	combinedMust(t, e)
	if !time.Now().Add(time.Hour).Before(leaf.NotAfter) || !time.Now().Add(time.Hour).Before(issuer.cert.NotAfter) {
		t.Fatal("packaged startup requires an hour of remaining fixture validity")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(files[filepath.Base(listener["CAFile"])]) {
		t.Fatal("missing TLS listener CA")
	}
	_, e = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "10.96.88.20"})
	combinedMust(t, e)
	if leaf.CheckSignatureFrom(issuer.cert) == nil {
		t.Fatal("phase authority must not sign listener TLS identity")
	}
	signingBlock, rest := pem.Decode(files[filepath.Base(keyPath)])
	if signingBlock == nil || len(rest) != 0 {
		t.Fatal("incorrect phase signing key")
	}
	key, e := x509.ParsePKCS8PrivateKey(signingBlock.Bytes)
	combinedMust(t, e)
	if k, ok := key.(*ecdsa.PrivateKey); !ok || !k.PublicKey.Equal(issuer.cert.PublicKey) {
		t.Fatal("phase signer does not match the separate phase CA")
	}
}

// Preserve bounded startup diagnostics before the fixture uninstalls its
// own release. These processes contain only synthetic fixture material; do
// not read Secret objects or unrelated workload logs.
func installedPilotDiagnostics(t *testing.T, admin *kubernetes.Clientset, namespace, release string) {
	t.Helper()
	if !strings.HasPrefix(namespace, "delegrove-trusted-installed-") || release != "installed-pilot" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pods, e := admin.CoreV1().Pods(namespace).List(ctx, meta.ListOptions{LabelSelector: "app.kubernetes.io/name=delegrove-private,app.kubernetes.io/instance=" + release})
	if e != nil {
		t.Log("Installed process diagnostics unavailable")
		return
	}
	for _, pod := range pods.Items {
		role := pod.Labels["app.kubernetes.io/component"]
		if role != "control" && role != "worker" && role != "worker-secondary" {
			continue
		}
		containerRole := role
		if role == "worker-secondary" {
			containerRole = "worker"
		}
		statuses := append(append([]core.ContainerStatus(nil), pod.Status.InitContainerStatuses...), pod.Status.ContainerStatuses...)
		for _, status := range statuses {
			if status.Name != "prepare-package" && status.Name != "check-package" && status.Name != containerRole {
				continue
			}
			if status.State.Waiting != nil {
				t.Logf("Installed %s/%s waiting: %s", role, status.Name, status.State.Waiting.Reason)
			}
			if status.State.Terminated != nil {
				t.Logf("Installed %s/%s exited: %s (%d)", role, status.Name, status.State.Terminated.Reason, status.State.Terminated.ExitCode)
			}
			for _, previous := range []bool{false, true} {
				if previous && status.RestartCount == 0 {
					continue
				}
				log, e := admin.CoreV1().Pods(namespace).GetLogs(pod.Name, &core.PodLogOptions{Container: status.Name, Previous: previous, TailLines: combinedPtr(int64(30)), LimitBytes: combinedPtr(int64(4096))}).DoRaw(ctx)
				if e == nil && len(log) > 0 {
					t.Logf("Installed synthetic %s/%s (previous=%t): %q", role, status.Name, previous, log)
				}
			}
		}
	}
}

// The fixture can signal only the exact chart-created trusted worker of this
// disposable kind run. It never uses exec into an agent or edits lease state.
func installedReadyPod(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, ns, release, role string) *core.Pod {
	t.Helper()
	if !strings.HasPrefix(ns, "delegrove-trusted-installed-") || release != "installed-pilot" || (role != "worker" && role != "control" && role != "worker-secondary") {
		t.Fatal("wrong installed pod scope")
	}
	pods, e := admin.CoreV1().Pods(ns).List(ctx, meta.ListOptions{LabelSelector: "app.kubernetes.io/instance=" + release + ",app.kubernetes.io/component=" + role})
	combinedMust(t, e)
	if len(pods.Items) != 1 {
		t.Fatal("expected exactly one installed pod")
	}
	pod := &pods.Items[0]
	if pod.UID == "" || pod.DeletionTimestamp != nil || pod.Status.Phase != core.PodRunning {
		t.Fatal("installed pod is not running")
	}
	containerRole := role
	if role == "worker-secondary" {
		containerRole = "worker"
	}
	for _, c := range pod.Status.Conditions {
		if c.Type == core.PodReady && c.Status == core.ConditionTrue {
			if len(pod.Status.ContainerStatuses) != 1 || pod.Status.ContainerStatuses[0].Name != containerRole || pod.Status.ContainerStatuses[0].State.Running == nil || pod.Status.ContainerStatuses[0].RestartCount != 0 || !regexp.MustCompile(`^containerd://[a-f0-9]{64}$`).MatchString(pod.Status.ContainerStatuses[0].ContainerID) {
				t.Fatal("installed role lacks exact running container identity")
			}
			return pod
		}
	}
	t.Fatal("installed pod is not ready")
	return nil
}

func installedWorkerPID(raw []byte, p *core.Pod, id string) (int, error) {
	var runtime struct {
		Status struct {
			ID     string
			Labels map[string]string
			State  string
		}
		Info struct{ Pid int }
	}
	if e := json.Unmarshal(raw, &runtime); e != nil {
		return 0, e
	}
	if runtime.Status.ID != id || runtime.Status.Labels["io.kubernetes.pod.uid"] != string(p.UID) || runtime.Status.Labels["io.kubernetes.pod.namespace"] != p.Namespace || runtime.Status.Labels["io.kubernetes.pod.name"] != p.Name || runtime.Status.Labels["io.kubernetes.container.name"] != "worker" || runtime.Status.State != "CONTAINER_RUNNING" || runtime.Info.Pid < 2 {
		return 0, errors.New("CRI process did not match the exact installed worker")
	}
	return runtime.Info.Pid, nil
}

func TestInstalledWorkerPIDIdentity(t *testing.T) {
	pod := &core.Pod{ObjectMeta: meta.ObjectMeta{UID: "synthetic-uid", Namespace: "delegrove-trusted-installed-fixture", Name: "synthetic-worker"}}
	id := strings.Repeat("a", 64)
	labels := map[string]string{"io.kubernetes.pod.uid": string(pod.UID), "io.kubernetes.pod.namespace": pod.Namespace, "io.kubernetes.pod.name": pod.Name, "io.kubernetes.container.name": "worker"}
	raw := func(id, state string, pid int, labels map[string]string) []byte {
		data, e := json.Marshal(map[string]any{"status": map[string]any{"id": id, "state": state, "labels": labels}, "info": map[string]any{"pid": pid}})
		combinedMust(t, e)
		return data
	}
	if pid, e := installedWorkerPID(raw(id, "CONTAINER_RUNNING", 4321, labels), pod, id); e != nil || pid != 4321 {
		t.Fatal("exact synthetic CRI worker rejected", e)
	}
	for name, payload := range map[string][]byte{
		"wrong-container": raw(strings.Repeat("b", 64), "CONTAINER_RUNNING", 4321, labels),
		"stopped":         raw(id, "CONTAINER_EXITED", 4321, labels),
		"namespace-init":  raw(id, "CONTAINER_RUNNING", 1, labels),
		"missing-label":   raw(id, "CONTAINER_RUNNING", 4321, nil),
	} {
		t.Run(name, func(t *testing.T) {
			if _, e := installedWorkerPID(payload, pod, id); e == nil {
				t.Fatal("unverified process accepted")
			}
		})
	}
	for _, field := range []string{"io.kubernetes.pod.uid", "io.kubernetes.pod.namespace", "io.kubernetes.pod.name", "io.kubernetes.container.name"} {
		t.Run(field, func(t *testing.T) {
			other := map[string]string{}
			for k, v := range labels {
				other[k] = v
			}
			other[field] = "other"
			if _, e := installedWorkerPID(raw(id, "CONTAINER_RUNNING", 4321, other), pod, id); e == nil {
				t.Fatal("foreign process accepted")
			}
		})
	}
}

func stopInstalledWorker(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, node, ns, release string, original *core.Pod) {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || node != "delegrove-workspace-ci-"+os.Getenv("GITHUB_RUN_ID")+"-"+os.Getenv("GITHUB_RUN_ATTEMPT")+"-control-plane" || os.Getenv("GITHUB_RUN_ID") == "" || os.Getenv("GITHUB_RUN_ATTEMPT") == "" {
		t.Fatal("refusing to signal outside unique hosted fixture")
	}
	p := installedReadyPod(t, ctx, admin, ns, release, "worker")
	if p.UID != original.UID || p.Status.ContainerStatuses[0].ContainerID != original.Status.ContainerStatuses[0].ContainerID || p.Spec.NodeName != node || len(p.Status.ContainerStatuses) != 1 || len(p.OwnerReferences) != 1 {
		t.Fatal("installed worker identity changed before loss fixture")
	}
	status := p.Status.ContainerStatuses[0]
	id := strings.TrimPrefix(status.ContainerID, "containerd://")
	if status.Name != "worker" || status.State.Running == nil || status.RestartCount != 0 || !strings.HasPrefix(status.ContainerID, "containerd://") || !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(id) {
		t.Fatal("not the exact running installed worker container")
	}
	// Anchor the worker ReplicaSet to this release's Deployment UID.
	d, e := admin.AppsV1().Deployments(ns).Get(ctx, release+"-private-worker", meta.GetOptions{})
	combinedMust(t, e)
	owner := p.OwnerReferences[0]
	rs, e := admin.AppsV1().ReplicaSets(ns).Get(ctx, owner.Name, meta.GetOptions{})
	combinedMust(t, e)
	if owner.Kind != "ReplicaSet" || owner.Controller == nil || !*owner.Controller || owner.UID != rs.UID || len(rs.OwnerReferences) != 1 || rs.OwnerReferences[0].Kind != "Deployment" || rs.OwnerReferences[0].UID != d.UID || rs.OwnerReferences[0].Controller == nil || !*rs.OwnerReferences[0].Controller || d.Spec.Replicas == nil || *d.Spec.Replicas != 1 || d.Status.ReadyReplicas != 1 {
		t.Fatal("installed worker is not owned by exact fixture deployment")
	}

	// Verify CRI identity independently of Kubernetes metadata before using
	// the containerd task PID inside the dedicated kind node.
	raw, e := exec.CommandContext(ctx, "docker", "exec", node, "crictl", "inspect", id).Output()
	combinedMust(t, e)
	pidValue, e := installedWorkerPID(raw, p, id)
	combinedMust(t, e)
	pid := strconv.Itoa(pidValue)
	// All signal arguments are exact verified identifiers. Use proc start
	// ticks plus executable and the task mapping to reject PID reuse.
	const guard = `set -eu
id="$1"; p="$2"
test "$(ctr -n k8s.io tasks list | awk -v id="$id" '$1==id {print $2}')" = "$p"
test "/proc/$p/exe" -ef "/proc/$p/root/usr/local/bin/delegrove-workspace-worker"
start="$(awk '{print $22}' "/proc/$p/stat")"
test -n "$start"
`
	raw, e = exec.CommandContext(ctx, "docker", "exec", node, "sh", "-ec", guard+`kill -STOP "$p"
i=0
while test "$(awk '{print $3}' "/proc/$p/stat")" != T; do
  i=$((i+1)); test "$i" -lt 50; sleep 0.1
done
printf '%s' "$start"`, "fixture", id, pid).Output()
	combinedMust(t, e)
	ticks := string(raw)
	if !regexp.MustCompile("^[0-9]+$").MatchString(ticks) {
		t.Fatal("could not prove stopped worker process")
	}

	// Scale to zero before killing the stopped process to prevent kubelet
	// restarting the same holder. Keep control and agent Pods untouched.
	d.Spec.Replicas = combinedPtr(int32(0))
	updated, e := admin.AppsV1().Deployments(ns).Update(ctx, d, meta.UpdateOptions{})
	combinedMust(t, e)
	if updated.UID != d.UID || updated.Spec.Replicas == nil || *updated.Spec.Replicas != 0 {
		t.Fatal("fixture worker scale-down not observed")
	}
	// The ReplicaSet must observe scale-down and the original Pod must be
	// deleting before sending KILL, not just before changing desired state.
	for deadline := time.Now().Add(10 * time.Second); ; {
		current, e := admin.AppsV1().ReplicaSets(ns).Get(ctx, rs.Name, meta.GetOptions{})
		combinedMust(t, e)
		if current.UID != rs.UID {
			t.Fatal("fixture ReplicaSet replaced during scale-down")
		}
		pending, e := admin.CoreV1().Pods(ns).Get(ctx, p.Name, meta.GetOptions{})
		combinedMust(t, e)
		if pending.UID != p.UID {
			t.Fatal("fixture Pod replaced during scale-down")
		}
		if current.Spec.Replicas != nil && *current.Spec.Replicas == 0 && pending.DeletionTimestamp != nil {
			break
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			t.Fatal("scale-down did not mark exact Pod for deletion")
		}
		time.Sleep(100 * time.Millisecond)
	}
	combinedMust(t, exec.CommandContext(ctx, "docker", "exec", node, "sh", "-ec", guard+`test "$start" = "$3"
test "$(awk '{print $3}' "/proc/$p/stat")" = T
kill -KILL "$p"`, "fixture", id, pid, ticks).Run())
	// Exact original Pod and task must disappear. No new old-holder Pod may
	// be present before the independent successor is created.
	for deadline := time.Now().Add(60 * time.Second); ; {
		pods, e := admin.CoreV1().Pods(ns).List(ctx, meta.ListOptions{LabelSelector: "app.kubernetes.io/instance=" + release + ",app.kubernetes.io/component=worker"})
		combinedMust(t, e)
		for _, candidate := range pods.Items {
			if candidate.UID != p.UID {
				t.Fatal("unexpected old-holder replacement")
			}
		}
		raw, e := exec.CommandContext(ctx, "docker", "exec", node, "ctr", "-n", "k8s.io", "tasks", "list").Output()
		combinedMust(t, e)
		taskPresent := false
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 && fields[0] == id {
				taskPresent = true
			}
		}
		procGone := exec.CommandContext(ctx, "docker", "exec", node, "sh", "-ec", `p="$1"; ticks="$2"; if test -e "/proc/$p/stat"; then current="$(awk '{print $22}' "/proc/$p/stat")" && test -n "$current" && test "$current" != "$ticks"; fi`, "fixture", pid, ticks).Run() == nil
		if len(pods.Items) == 0 && !taskPresent && procGone {
			break
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			t.Fatal("installed worker process or Pod did not disappear")
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Log("Exact chart-installed worker stopped, SIGKILLed, and its original Pod and runtime task disappeared")
}

func runInstalledWorkspacePilot(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, allocation kube.WorkspacePlan, controlNS string, controlUID types.UID, actorNS, trustedNS, audience string, ref workspace.Ref, controllerCA, workloadCA, phaseCA workloadCA, key []byte, controlRole, controlDSN string, phaseIP, inferenceIP net.IP, transferImage, agentImage, bridgeImage string, f *githubBrokerFixture, m *mcpFixture, results *artifact.ResultStore, text *twoTeamTextFixture, upstreams *installedProviders, receiptsPath string, first, second liveTeamCase, reserved *installedInteractiveQualification) {
	t.Helper()
	if actorNS != trustedNS || upstreams == nil || (text == nil) == (reserved == nil) || !strings.HasPrefix(trustedNS, "delegrove-trusted-installed-") {
		t.Fatal("wrong installed pilot scope")
	}
	multi := os.Getenv("DELEGROVE_WORKSPACE_LIVE_MULTI") == "1"
	if multi && reserved != nil {
		t.Fatal("multi-worker fixture is one-shot only")
	}
	node := os.Getenv("DELEGROVE_WORKSPACE_LIVE_PROCESS_NODE")
	expected := "delegrove-workspace-ci-" + os.Getenv("GITHUB_RUN_ID") + "-" + os.Getenv("GITHUB_RUN_ATTEMPT") + "-control-plane"
	if node != expected || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Fatal("not a disposable hosted installation")
	}
	image := os.Getenv("DELEGROVE_WORKSPACE_LIVE_CHART_IMAGE")
	if !strings.HasPrefix(image, strings.TrimSuffix(node, "-control-plane")+"-registry:5000/") || !regexp.MustCompile(`@sha256:[a-f0-9]{64}$`).MatchString(image) {
		t.Fatal("unapproved installed chart image")
	}
	helm := os.Getenv("DELEGROVE_WORKSPACE_LIVE_HELM")
	kubeconfig := os.Getenv("DELEGROVE_WORKSPACE_FIXTURE_KUBECONFIG")
	if !filepath.IsAbs(helm) || !filepath.IsAbs(kubeconfig) {
		t.Fatal("missing fixed fixture tools")
	}
	kubeContext := "kind-" + strings.TrimSuffix(node, "-control-plane")
	n, e := admin.CoreV1().Nodes().Get(ctx, node, meta.GetOptions{})
	combinedMust(t, e)
	n.Labels["delegrove.io/trusted-pool"] = "workspace-chart-fixture"
	_, e = admin.CoreV1().Nodes().Update(ctx, n, meta.UpdateOptions{})
	combinedMust(t, e)
	installedObservationClaim(t, ctx, admin, trustedNS, node)
	dnsEgress, upstreamEgress := installedGitHubDNS(t, ctx, admin, trustedNS, upstreams.githubEndpoint.URL)
	endpointRule := func(endpoint string) map[string]any {
		u, e := url.Parse(endpoint)
		combinedMust(t, e)
		ip := net.ParseIP(u.Hostname())
		port, e := strconv.Atoi(u.Port())
		if e != nil || ip == nil || !ip.IsPrivate() {
			t.Fatal("wrong synthetic upstream destination")
		}
		return map[string]any{"cidr": ip.String() + "/32", "port": port, "protocol": "TCP"}
	}
	upstreamEgress = append(upstreamEgress, endpointRule(upstreams.vaultEndpoint.URL), endpointRule(m.gateway.URL), endpointRule(m.jira.URL))
	cfiles := installedFiles{}
	var management *installedManagementFixture
	if reserved != nil {
		management = provisionInstalledManagementFixture(t, ctx, admin, f.f.db, controlRole, trustedNS, ref.Binding, cfiles)
		management.restorable = reserved.restorable
	}
	browserAPI := startInstalledAPI(t, ctx, admin, trustedNS, kubeconfig, kubeContext, helm, image, upstreams, f, key, upstreamEgress, management)

	// The same reviewed probe identity is used by independently verified
	// processes with independently issued short-lived tokens; static storage,
	// manager and inspection identities stay separate.
	processProbeRoles(t, ctx, admin, policy, actorNS)
	token := func(account string) string {
		tok, e := admin.CoreV1().ServiceAccounts(actorNS).CreateToken(ctx, account, &auth.TokenRequest{Spec: auth.TokenRequestSpec{Audiences: []string{audience}, ExpirationSeconds: combinedPtr(int64(1800))}}, meta.CreateOptions{})
		combinedMust(t, e)
		if tok.Status.Token == "" || time.Until(tok.Status.ExpirationTimestamp.Time) < 15*time.Minute {
			t.Fatal("fixture token lifetime invalid")
		}
		return tok.Status.Token
	}
	outer, e := clientcmd.LoadFromFile(kubeconfig)
	combinedMust(t, e)
	cfg, e := clientcmd.NewNonInteractiveClientConfig(*outer, kubeContext, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
	combinedMust(t, e)
	svc, e := admin.CoreV1().Services("default").Get(ctx, "kubernetes", meta.GetOptions{})
	combinedMust(t, e)
	apiIP := svc.Spec.ClusterIP
	if ip := net.ParseIP(apiIP); ip == nil || !ip.IsPrivate() {
		t.Fatal("wrong API Service IP")
	}
	runnerOrigin := "https://" + net.JoinHostPort(apiIP, "443")
	probe := func() []byte {
		inner := clientapi.Config{CurrentContext: kubeContext, Contexts: map[string]*clientapi.Context{kubeContext: {Cluster: "fixture", AuthInfo: "probe"}}, Clusters: map[string]*clientapi.Cluster{"fixture": {Server: runnerOrigin, CertificateAuthorityData: cfg.CAData}}, AuthInfos: map[string]*clientapi.AuthInfo{"probe": {Token: token("probe")}}}
		raw, e := clientcmd.Write(inner)
		combinedMust(t, e)
		return raw
	}
	template := allocation
	template.ExecutionID, template.LaunchFence, template.SizeMiB = uuid.Nil, 0, 0
	allow := strings.Split(os.Getenv("DELEGROVE_WORKSPACE_LIVE_PROBE_ALLOW"), ",")
	deny := strings.Split(os.Getenv("DELEGROVE_WORKSPACE_LIVE_PROBE_DENY"), ",")
	verification := []map[string]any{}
	for _, ep := range append(append([]string(nil), allow...), deny...) {
		verification = append(verification, endpointRule("https://"+ep))
	}
	if e = pilotpackage.ValidateVerificationEndpoints(allow, deny, strings.Join(append(append([]string(nil), allow...), deny...), ",")); e != nil {
		t.Fatal("wrong installed baseline canaries")
	}
	wfiles := installedFiles{}
	ctrl := cfiles.listener(t, "control", installedControlIP, 9444, 9444)
	phase := cfiles.listener(t, "phase", phaseIP.String(), 9443, 8443)
	inference := cfiles.listener(t, "inference", inferenceIP.String(), 8443, 8443)
	policyBytes, e := json.Marshal(f.policy)
	combinedMust(t, e)
	combinedMust(t, ValidatePolicy(f.policy))
	vaultToken, e := os.ReadFile(upstreams.vaultTokenPath)
	combinedMust(t, e)
	keyring, e := json.Marshal(artifact.ResultKeyring{Active: "combined-fixture", Keys: map[string][]byte{"combined-fixture": key}})
	combinedMust(t, e)
	phaseIssuerCA, phaseIssuerKey := cfiles.phaseIssuer(t, phaseCA)
	// Compare against the already-qualified control-only 40/80 budget.
	// Only the disposable control's acquisition batch changes from one
	// separately committed stage per request to at most two. Worker
	// limits, concurrency, workload, checks and retirement are unchanged.
	const controlAPIQPS, controlAPIBurst = 40, 80
	t.Logf("Installed capability acquisition batch experiment: control=%d QPS/%d burst; each worker=20 QPS/40 burst; management concurrency=4; acquisition batch=2", controlAPIQPS, controlAPIBurst)
	control := map[string]any{
		"ExpectedBinding": ref.Binding, "Sandbox": policy, "RuntimeImages": kube.WorkspaceRuntimeImages{Transfer: transferImage, Agent: agentImage, Bridge: bridgeImage}, "StorageTemplate": template,
		"ControlNamespace": controlNS, "ControlNamespaceUID": controlUID, "ManagementAccount": map[string]string{"Namespace": actorNS, "Name": "manager"}, "InspectionAccount": map[string]string{"Namespace": actorNS, "Name": "inspector"}, "ProbeAccount": map[string]string{"Namespace": actorNS, "Name": "probe"},
		"RunnerAPIOrigin": runnerOrigin, "RunnerAPICAFile": cfiles.put(t, "api-ca.pem", cfg.CAData), "ManagementTokenFile": cfiles.put(t, "manager-token", []byte(token("manager"))), "InspectionTokenFile": cfiles.put(t, "inspector-token", []byte(token("inspector"))), "ProbeKubeconfig": cfiles.put(t, "probe.yaml", probe()), "ProbeContext": kubeContext, "HostObservations": pilotpackage.Observations, "AllowCanaries": allow, "DenyCanaries": deny, "APIAudience": audience, "APIQPS": controlAPIQPS, "APIBurst": controlAPIBurst, "ManagementConcurrency": 4, "ManagementAcquisitionSteps": 2, "DatabaseRole": controlRole,
		"ControllerCAFile": cfiles.put(t, "controller-issuer.pem", installedPEMCert(controllerCA.cert.Raw)), "WorkloadCAFile": cfiles.put(t, "workload-issuer.pem", installedPEMCert(workloadCA.cert.Raw)), "WorkloadKeyFile": cfiles.signer(t, "workload-key.pem", workloadCA.key), "PhaseCAFile": phaseIssuerCA, "PhaseKeyFile": phaseIssuerKey,
		"Controller": ctrl, "Transfer": phase, "Inference": inference, "BrokerPolicyFile": cfiles.put(t, "policy.json", policyBytes), "VaultOrigin": upstreams.vaultEndpoint.URL, "VaultMount": "secret", "VaultTokenFile": cfiles.put(t, "vault-token", vaultToken), "TrustedCAFile": cfiles.put(t, "upstream-ca.pem", installedPEMCert(upstreams.root.cert.Raw)), "InferenceConnection": "litellm-personal", "ResultKeyringFile": cfiles.put(t, "result-keyring.json", keyring), "TransferParent": pilotpackage.TransferParent, "WorkspaceTextCatalogDir": pilotpackage.Catalog,
	}
	// The installed multi-session fixture can take the full 29-minute Go
	// test deadline under shared CI load. Use a disposable controller leaf
	// that covers the complete bounded test; production credential lifetimes
	// and all per-execution/phase capability deadlines remain unchanged.
	cert := controllerCredentialWithLifetime(t, controllerCA, ref.Binding, ref.HolderID, 45*time.Minute)
	worker := map[string]any{
		"ExpectedBinding": ref.Binding, "Sandbox": policy, "ProbeKubeconfig": wfiles.put(t, "probe.yaml", probe()), "ProbeContext": kubeContext, "HostObservations": pilotpackage.Observations, "AllowCanaries": allow, "DenyCanaries": deny, "StorageTemplate": template,
		"RunnerAPIOrigin": runnerOrigin, "RunnerAPICAPath": wfiles.put(t, "api-ca.pem", cfg.CAData), "StorageTokenPath": wfiles.put(t, "storage-token", []byte(token("provisioner"))),
		"TransferImage": transferImage, "TransferOrigin": phase["Origin"], "TransferCAPath": wfiles.put(t, "phase-ca.pem", cfiles["phase-ca.pem"]), "BridgeImage": bridgeImage, "InferenceOrigin": inference["Origin"], "InferenceCAPath": wfiles.put(t, "inference-ca.pem", cfiles["inference-ca.pem"]),
		"ControllerOrigin": ctrl["Origin"], "ControllerServerCAPath": wfiles.put(t, "control-ca.pem", cfiles["control-ca.pem"]), "ControllerCertPath": wfiles.put(t, "client-cert.pem", installedPEMCert(cert.Certificate[0])), "ControllerKeyPath": wfiles.signer(t, "client-key.pem", cert.PrivateKey.(*ecdsa.PrivateKey)), "ControllerIssuerPath": wfiles.put(t, "controller-issuer.pem", installedPEMCert(controllerCA.cert.Raw)), "WorkloadIssuerPath": wfiles.put(t, "workload-issuer.pem", installedPEMCert(workloadCA.cert.Raw)), "PhaseIssuerPath": wfiles.put(t, "phase-issuer.pem", installedPEMCert(phaseCA.cert.Raw)), "ControlNamespace": controlNS, "ControlNamespaceUID": controlUID, "LeaseSeconds": 120, "RuntimeSeconds": 600, "APIQPS": 20, "APIBurst": 40,
	}
	if reserved != nil {
		control["OwnerManagement"] = map[string]any{"Listener": management.listener, "ClientCAFile": management.clientCAPath}

		delete(control, "WorkloadKeyFile")
		delete(cfiles, "workload-key.pem")
		delete(control, "WorkspaceTextCatalogDir")
		control["RuntimeImages"] = kube.WorkspaceRuntimeImages{Transfer: transferImage, Agent: agentImage, Bridge: bridgeImage, RunMode: env.WorkspaceInteractiveV1, InteractiveInstallation: ref.Binding, InteractiveIssuerDigest: reserved.issuerDigest()}
		control["InteractiveCAFile"] = cfiles.put(t, "interactive-issuer.pem", installedPEMCert(reserved.issuer.cert.Raw))
		control["InteractiveKeyFile"] = cfiles.signer(t, "interactive-key.pem", reserved.issuer.key)
		rawRuntime, e := json.Marshal(artifact.ResultKeyring{Active: "interactive-fixture", Keys: map[string][]byte{"interactive-fixture": reserved.runtimeRoot}})
		combinedMust(t, e)
		control["InteractiveRuntimeKeyringFile"] = cfiles.put(t, "interactive-runtime-keyring.json", rawRuntime)
		worker["RunMode"] = env.WorkspaceInteractiveV1
		if reserved.restorable {
			control["RestoredInteractive"] = true
			worker["RestoredInteractive"] = true
		}
		worker["InteractiveIssuerPath"] = wfiles.put(t, "interactive-issuer.pem", installedPEMCert(reserved.issuer.cert.Raw))
		worker["InteractiveIssuerDigest"] = reserved.issuerDigest()
	}
	var secondaryID uuid.UUID
	var additional []map[string]any
	if multi {
		secondaryID = uuid.New()
		worker["ExpectedHolderID"] = ref.HolderID.String()
		fresh := controllerCredentialWithLifetime(t, controllerCA, ref.Binding, secondaryID, 45*time.Minute)
		proof, e := VerifyWorkspaceControllerIdentity(fresh, controllerCA.cert)
		combinedMust(t, e)
		if proof.Binding != ref.Binding || proof.HolderID != secondaryID || secondaryID == ref.HolderID {
			t.Fatal("wrong independent secondary worker holder")
		}
		bundle := installedFiles{}
		for name, content := range wfiles {
			switch name {
			case "config.json", "probe.yaml", "storage-token", "client-cert.pem", "client-key.pem":
				continue
			default:
				bundle.put(t, name, content)
			}
		}
		newConfig := make(map[string]any, len(worker))
		for name, value := range worker {
			newConfig[name] = value
		}
		newConfig["ExpectedHolderID"] = secondaryID.String()
		newConfig["ProbeKubeconfig"] = bundle.put(t, "probe.yaml", probe())
		newConfig["StorageTokenPath"] = bundle.put(t, "storage-token", []byte(token("provisioner")))
		newConfig["ControllerCertPath"] = bundle.put(t, "client-cert.pem", installedPEMCert(fresh.Certificate[0]))
		newConfig["ControllerKeyPath"] = bundle.signer(t, "client-key.pem", fresh.PrivateKey.(*ecdsa.PrivateKey))
		encoded, e := json.Marshal(newConfig)
		combinedMust(t, e)
		bundle.put(t, "config.json", encoded)
		installedFixtureSecret(t, ctx, admin, trustedNS, "secondary-bundle", bundle)
		installedFixtureSecret(t, ctx, admin, trustedNS, "secondary-db", map[string][]byte{"database-url": []byte(processRole(t, f.f.db))})
		additional = []map[string]any{{"name": "secondary", "holderID": secondaryID.String(), "bundleSecretRef": "secondary-bundle", "databaseSecretRef": "secondary-db"}}
	}
	raw, e := json.Marshal(control)
	combinedMust(t, e)
	cfiles.put(t, "config.json", raw)
	raw, e = json.Marshal(worker)
	combinedMust(t, e)
	wfiles.put(t, "config.json", raw)
	installedFixtureSecret(t, ctx, admin, trustedNS, "control-bundle", cfiles)
	installedFixtureSecret(t, ctx, admin, trustedNS, "worker-bundle", wfiles)
	installedFixtureSecret(t, ctx, admin, trustedNS, "control-db", map[string][]byte{"database-url": []byte(controlDSN)})
	installedFixtureSecret(t, ctx, admin, trustedNS, "worker-db", map[string][]byte{"database-url": []byte(processRole(t, f.f.db))})
	if reserved == nil {
		catalog := map[string][]byte{}
		for _, a := range append(append([]env.WorkspaceTextAsset(nil), text.alpha...), text.beta...) {
			path := text.path(a)
			b, e := os.ReadFile(path)
			combinedMust(t, e)
			catalog[filepath.Base(path)] = b
		}
		installedFixtureSecret(t, ctx, admin, trustedNS, "text-catalog", catalog)
	}

	_, e = admin.CoreV1().ConfigMaps(trustedNS).Create(ctx, &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: "synthetic-system-trust"}, Immutable: combinedPtr(true), Data: map[string]string{"ca-bundle.pem": string(installedPEMCert(upstreams.root.cert.Raw))}}, meta.CreateOptions{})
	combinedMust(t, e)
	nodeIP := ""
	for _, a := range n.Status.Addresses {
		if a.Type == core.NodeInternalIP {
			nodeIP = a.Address
			break
		}
	}
	if ip := net.ParseIP(nodeIP); ip == nil || !ip.IsPrivate() {
		t.Fatal("wrong fixture node address")
	}
	values := map[string]any{"confirmDisposable": true, "image": image, "trustedNodePool": "workspace-chart-fixture", "gatewayNamespace": policy.Routes[0].Namespace, "observationsClaim": "observations",
		"databaseEgress": []map[string]any{{"cidr": os.Getenv("DELEGROVE_WORKSPACE_LIVE_PG_IP") + "/32", "port": 5432, "protocol": "TCP"}}, "runnerAPIEgress": []map[string]any{{"cidr": apiIP + "/32", "port": 443, "protocol": "TCP"}, {"cidr": nodeIP + "/32", "port": 6443, "protocol": "TCP"}}, "verificationEgress": verification, "dnsEgress": dnsEgress,
		"control": map[string]any{"serviceIP": installedControlIP, "bundleSecretRef": "control-bundle", "databaseSecretRef": "control-db", "textCatalogSecretRef": "text-catalog", "systemTrustBundleConfigMap": "synthetic-system-trust", "upstreamEgress": upstreamEgress}, "worker": map[string]any{"enabled": false, "bundleSecretRef": "worker-bundle", "databaseSecretRef": "worker-db"},
	}
	if multi {
		values["worker"].(map[string]any)["holderID"] = ref.HolderID.String()
		values["worker"].(map[string]any)["additional"] = additional
	}
	if reserved != nil {
		values["ownerManagement"] = map[string]any{"enabled": true, "serviceIP": management.serviceIP, "apiNamespace": management.apiNamespace, "apiRelease": "installed-api"}

		values["agentRunMode"] = env.WorkspaceInteractiveV1
		if reserved.restorable {
			values["restorableInteractive"] = true
		}
		delete(values["control"].(map[string]any), "textCatalogSecretRef")
	}
	dir := t.TempDir()
	vfile := filepath.Join(dir, "values.json")
	raw, e = json.Marshal(values)
	combinedMust(t, e)
	combinedMust(t, os.WriteFile(vfile, raw, 0600))
	chart, e := filepath.Abs("../../../deploy/helm/delegrove-private")
	combinedMust(t, e)
	release := "installed-pilot"
	helmRun := func(c context.Context, args ...string) (string, error) {
		flags := []string{"--kubeconfig", kubeconfig, "--kube-context", kubeContext, "-n", trustedNS}
		raw, e := exec.CommandContext(c, helm, append(flags, args...)...).CombinedOutput()
		return string(raw), e
	}
	t.Cleanup(func() {
		if t.Failed() {
			installedPilotDiagnostics(t, admin, trustedNS, release)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if _, e := helmRun(ctx, "uninstall", release, "--wait", "--timeout", "75s", "--ignore-not-found"); e != nil {
			t.Error("installed synthetic chart cleanup failed")
		}
	})
	install := func(enabled bool, bundle string, wait bool) {
		args := []string{"upgrade", "--install", release, chart, "-f", vfile, "--set", fmt.Sprintf("worker.enabled=%t", enabled), "--set-string", "worker.bundleSecretRef=" + bundle, "--timeout", "5m"}
		if multi && !enabled {
			args = append(args, "--set-json", "worker.additional=[]")
		}
		if wait {
			args = append(args, "--wait")
		}
		out, e := helmRun(ctx, args...)
		if e != nil {
			t.Fatalf("actual installed chart startup failed: %v %s", e, out)
		}
	}
	install(false, "worker-bundle", true)
	if multi {
		second = queueLiveTeamCase(t, f, second, ref.Binding, secondaryID, func(c liveTeamCase, body []byte) []byte {
			return browserAPI.admit(t, c, body)
		})
		// Hold only the two exact migration-owner fixture assignments until
		// both independently provisioned worker processes pass startup.
		// Public admission remains demo-only; no active lease is edited.
		combinedMust(t, transitionParallelFixtureAssignments(f.f.db, first, second, true))
	}
	if reserved != nil {
		x := m.inferenceFixture
		reserved.firstModel = &interactivePilotModel{initial: interactiveLivePrompt(first), path: "/workspace/source/nested/source.txt", source: "private synthetic source " + first.Repo.binding.Owner, edit: first.Edit}
		hook := reserved.firstModel.hook
		reserved.beforeChat = x.chatCalls.Load()
		x.interactiveChat.Store(&hook)
	}
	install(true, "worker-bundle", true)
	controlPod := installedReadyPod(t, ctx, admin, trustedNS, release, "control")
	originalWorker := installedReadyPod(t, ctx, admin, trustedNS, release, "worker")
	if multi {
		secondary := installedReadyPod(t, ctx, admin, trustedNS, release, "worker-secondary")
		if secondary.UID == originalWorker.UID || secondary.Status.ContainerStatuses[0].ContainerID == originalWorker.Status.ContainerStatuses[0].ContainerID || secondary.Spec.ServiceAccountName == originalWorker.Spec.ServiceAccountName {
			t.Fatal("independent installed workers did not have distinct process identities")
		}
		var leases int64
		combinedMust(t, f.f.db.Model(&model.WorkerLease{}).Count(&leases).Error)
		if leases != 0 {
			t.Fatal("parked fixture tasks were claimed early")
		}
		ready := func() {
			for role, expected := range map[string]*core.Pod{"control": controlPod, "worker": originalWorker, "worker-secondary": secondary} {
				got := installedReadyPod(t, ctx, admin, trustedNS, release, role)
				if got.UID != expected.UID || got.Status.ContainerStatuses[0].ContainerID != expected.Status.ContainerStatuses[0].ContainerID {
					t.Fatal("installed concurrent actor replaced unexpectedly")
				}
			}
		}
		combinedMust(t, transitionParallelFixtureAssignments(f.f.db, first, second, false))
		verifyInstalledParallelPilot(t, ctx, admin, policy, node, f, m, results, receiptsPath, first, second, browserAPI, ref.HolderID, secondaryID, ready)
		ready()
		install(false, "worker-bundle", true)
		if _, e = helmRun(ctx, "uninstall", release, "--wait", "--timeout", "75s"); e != nil {
			t.Fatal("installed multi-worker chart cleanup failed")
		}
		return
	}
	if reserved != nil {
		verifyInstalledManagementEgress(t, ctx, kubeconfig, kubeContext, trustedNS, originalWorker.Name, management.serviceIP)
		verifyInstalledInteractivePilot(t, ctx, admin, policy, node, f, m, results, receiptsPath, first, second, browserAPI, reserved, func() {
			p := installedReadyPod(t, ctx, admin, trustedNS, release, "worker")
			if p.UID != originalWorker.UID || p.Status.ContainerStatuses[0].ContainerID != originalWorker.Status.ContainerStatuses[0].ContainerID {
				t.Fatal("installed interactive worker replaced unexpectedly")
			}
		})
		unchanged := installedReadyPod(t, ctx, admin, trustedNS, release, "control")
		if unchanged.UID != controlPod.UID || unchanged.Status.ContainerStatuses[0].ContainerID != controlPod.Status.ContainerStatuses[0].ContainerID {
			t.Fatal("installed interactive control replaced unexpectedly")
		}
		install(false, "worker-bundle", true)
		if _, e = helmRun(ctx, "uninstall", release, "--wait", "--timeout", "75s"); e != nil {
			t.Fatal("installed interactive cleanup failed")
		}
		return
	}
	recoverWorker := func(lost liveTeamCase, before model.WorkerLease) (uuid.UUID, time.Time) {
		stopInstalledWorker(t, ctx, admin, node, trustedNS, release, originalWorker)
		var abandoned model.WorkerLease
		combinedMust(t, f.f.db.Take(&abandoned, "execution_id = ?", lost.Ref.ExecutionID).Error)
		if abandoned.HolderID != ref.HolderID || abandoned.Fence != before.Fence || abandoned.Phase != "executing" || abandoned.ExpiresAt.Before(before.ExpiresAt) {
			t.Fatal("installed worker loss prematurely changed the live reservation")
		}
		var prematureUsage int64
		combinedMust(t, f.f.db.Model(&model.ExecutionUsage{}).Where("execution_id = ?", lost.Ref.ExecutionID).Count(&prematureUsage).Error)
		if prematureUsage != 0 {
			t.Fatal("installed worker death released capacity without cleanup")
		}
		// New immutable bundle, distinct holder and fresh static tokens,
		// all issued only after exact original process and Pod death.
		successor := uuid.New()
		fresh := controllerCredentialWithLifetime(t, controllerCA, ref.Binding, successor, 45*time.Minute)
		proof, e := VerifyWorkspaceControllerIdentity(fresh, controllerCA.cert)
		combinedMust(t, e)
		if proof.Binding != ref.Binding || proof.HolderID != successor || successor == ref.HolderID || !proof.ExpiresAt.After(time.Now().Add(13*time.Minute)) {
			t.Fatal("invalid successor controller identity")
		}
		bundle := installedFiles{}
		for name, content := range wfiles {
			switch name {
			case "config.json", "probe.yaml", "storage-token", "client-cert.pem", "client-key.pem":
				continue
			default:
				bundle.put(t, name, content)
			}
		}
		newConfig := make(map[string]any, len(worker))
		for name, value := range worker {
			newConfig[name] = value
		}
		newConfig["ProbeKubeconfig"] = bundle.put(t, "probe.yaml", probe())
		newConfig["StorageTokenPath"] = bundle.put(t, "storage-token", []byte(token("provisioner")))
		newConfig["ControllerCertPath"] = bundle.put(t, "client-cert.pem", installedPEMCert(fresh.Certificate[0]))
		newConfig["ControllerKeyPath"] = bundle.signer(t, "client-key.pem", fresh.PrivateKey.(*ecdsa.PrivateKey))
		raw, e := json.Marshal(newConfig)
		combinedMust(t, e)
		bundle.put(t, "config.json", raw)
		installedFixtureSecret(t, ctx, admin, trustedNS, "successor-bundle", bundle)
		// Do not wait for readiness before observing the old lease: the
		// successor has to encounter the genuine, not rewritten, expiry.
		install(true, "successor-bundle", false)
		t.Log("Minted distinct installed successor controller credential after actual worker death")
		return successor, abandoned.ExpiresAt
	}
	verifyInstalledPilotTasks(t, ctx, admin, policy, node, f, m, results, receiptsPath, first, second, browserAPI, func() {
		p := installedReadyPod(t, ctx, admin, trustedNS, release, "worker")
		if p.UID != originalWorker.UID || p.Status.ContainerStatuses[0].ContainerID != originalWorker.Status.ContainerStatuses[0].ContainerID {
			t.Fatal("actual installed worker unexpectedly replaced")
		}
	}, recoverWorker)
	replacement := installedReadyPod(t, ctx, admin, trustedNS, release, "worker")
	unchangedControl := installedReadyPod(t, ctx, admin, trustedNS, release, "control")
	if replacement.UID == originalWorker.UID || unchangedControl.UID != controlPod.UID || unchangedControl.Status.ContainerStatuses[0].ContainerID != controlPod.Status.ContainerStatuses[0].ContainerID {
		t.Fatal("installed recovery must replace only the worker")
	}
	install(false, "successor-bundle", true)
	for deadline := time.Now().Add(60 * time.Second); ; {
		p, e := admin.CoreV1().Pods(trustedNS).List(ctx, meta.ListOptions{LabelSelector: "app.kubernetes.io/instance=" + release + ",app.kubernetes.io/component=worker"})
		combinedMust(t, e)
		if len(p.Items) == 0 {
			break
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			t.Fatal("installed worker did not drain")
		}
		time.Sleep(250 * time.Millisecond)
	}
	if _, e = helmRun(ctx, "uninstall", release, "--wait", "--timeout", "75s"); e != nil {
		t.Fatal("installed pilot chart cleanup failed")
	}
	t.Log("Actual installed private chart completed two isolated synthetic team tasks using real TLS OpenBao, fixed-host synthetic GitHub, model and Jira, own approved text, active revocation, actual installed worker loss and exact cleanup")
}

func verifyInstalledPilotTasks(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, node string, f *githubBrokerFixture, m *mcpFixture, results *artifact.ResultStore, receiptsPath string, first, second liveTeamCase, browserAPI *installedAPI, ready func(), recoverWorker func(liveTeamCase, model.WorkerLease) (uuid.UUID, time.Time)) {
	t.Helper()
	ref := first.Ref
	x := m.inferenceFixture
	admit := func(c liveTeamCase, body []byte) []byte { return browserAPI.admit(t, c, body) }
	var waiting liveTeamCase
	var queued, cancelled bool
	poll := func(c liveTeamCase, isFirst bool) string {
		t.Helper()
		ref := c.Ref
		bridgeID := ""
		lastPhase := ""
		for {
			ready()
			select {
			case <-ctx.Done():
				t.Fatalf("worker fixture timed out\n%s", "installed chart worker")
			default:
			}
			agentPod := workspace.ExpectedPhaseName(ref.ExecutionID, ref.Fence, workspace.Agent)
			pod, e := admin.CoreV1().Pods(policy.Namespace).Get(ctx, agentPod, meta.GetOptions{})
			if e == nil {
				for _, status := range pod.Status.InitContainerStatuses {
					if status.Name == "inference-bridge" && status.ContainerID != "" {
						bridgeID = strings.TrimPrefix(status.ContainerID, "containerd://")
					}
				}
			} else if !apierrors.IsNotFound(e) {
				combinedMust(t, e)
			}
			if isFirst && !queued {
				var collector model.WorkspacePhase
				err := f.f.db.Take(&collector, "execution_id = ? AND phase = ?", ref.ExecutionID, workspace.Collector).Error
				if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
					combinedMust(t, err)
				}
				if err == nil && collector.ActivatedAt != nil {
					waiting = queueLiveTeamCase(t, f, first, ref.Binding, ref.HolderID, admit)
					second = queueLiveTeamCase(t, f, second, ref.Binding, ref.HolderID, admit)
					if !waiting.CreatedAt.Before(second.CreatedAt) {
						t.Fatal("fairness fixture needs older queued Alice task")
					}
					queued = true
					t.Log("Two teams queued behind Alice's active collector; Alice's additional task is older")
				}
			}
			var lease model.WorkerLease
			e = f.f.db.Take(&lease, "execution_id = ?", ref.ExecutionID).Error
			if e == nil {
				if lease.HolderID != ref.HolderID || lease.Fence != ref.Fence || lease.Binding != ref.Binding || lease.OwnerID == nil || *lease.OwnerID != c.Scope.Owner || lease.TeamID == nil || *lease.TeamID != c.Scope.Team {
					var phases []model.WorkspacePhase
					combinedMust(t, f.f.db.Where("execution_id = ?", ref.ExecutionID).Find(&phases).Error)
					for _, p := range phases {
						t.Logf("phase %s: planned=%ds bound=%t activateRequested=%t activated=%t credentialRequested=%t secretRequested=%t absent=%t", p.Phase, p.RunSeconds, p.BoundAt != nil, p.ActivationRequestedAt != nil, p.ActivatedAt != nil, p.AgentCredentialRequestedAt != nil, p.SecretCreateRequestedAt != nil, p.AbsentAt != nil)
					}
					t.Fatalf("worker claim identity was not exact: holderMatch=%t fence=%d bindingMatch=%t\n%s", lease.HolderID == ref.HolderID, lease.Fence, lease.Binding == ref.Binding, "installed chart worker")
				}
				if lease.Phase != lastPhase {
					t.Logf("Actual worker %s lease phase %s", c.GatewayTeam, lease.Phase)
					lastPhase = lease.Phase
				}
				if !isFirst && !cancelled {
					if !queued {
						t.Fatal("second team claimed without fixture queue")
					}
					var pending model.Session
					combinedMust(t, f.f.db.Take(&pending, "id = ?", waiting.Ref.SessionID).Error)
					var waitingLeases int64
					combinedMust(t, f.f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", waiting.Ref.ExecutionID).Count(&waitingLeases).Error)
					if pending.Status != model.Queued || waitingLeases != 0 {
						t.Fatal("older already-served team took the unscheduled team's fair turn")
					}
					var execution model.Execution
					combinedMust(t, f.f.db.Take(&execution, "id = ?", ref.ExecutionID).Error)
					if execution.StartedAt == nil || execution.StartedAt.Before(waiting.CreatedAt) || execution.StartedAt.Sub(waiting.CreatedAt) >= 2*time.Minute {
						t.Fatal("fairness fixture crossed the queue aging boundary")
					}
					browserAPI.requestBody(t, "POST", "/odata/Sessions("+waiting.Ref.SessionID.String()+")/Delegrove.Cancel", browserAPI.bob, second.Scope.Team, []byte("{}"), 404)
					browserAPI.requestBody(t, "POST", "/odata/Sessions("+waiting.Ref.SessionID.String()+")/Delegrove.Cancel", browserAPI.alice, waiting.Scope.Team, []byte("{}"), 204)
					cancelled = true
					t.Log("Bob received the fair turn ahead of Alice's older queued task; Alice cancelled her own unclaimed task")
				}
				if lease.Phase == "terminal" {
					if lease.Result != model.Succeeded {
						// Only bounded metadata from this exact synthetic execution.
						// Do not log prompts, credential values, patches or provider bodies.
						var phases []model.WorkspacePhase
						combinedMust(t, f.f.db.Where("execution_id = ?", ref.ExecutionID).Order("phase").Find(&phases).Error)
						var journal model.ExecutionWorkspace
						combinedMust(t, f.f.db.Take(&journal, "execution_id = ?", ref.ExecutionID).Error)
						for _, p := range phases {
							var stop kube.WorkspacePhaseStopReceipt
							if json.Unmarshal([]byte(p.ProviderStopJSON), &stop) == nil {
								t.Logf("installed phase %s: stop=%s phase=%s exit=%d, success=%t, absent=%t", p.Phase, stop.Kind, stop.Phase, stop.ExitCode, p.TerminalSuccess, p.AbsentAt != nil)
							}
						}
						t.Logf("installed failure: reason=%s staged=%t collected=%t artifact=%t reclaimed=%t, model calls=%d jira=%d", lease.EndReason, journal.StageSenderDigest != "" && journal.StageSenderDigest == journal.StageReceiverDigest, journal.CollectorDigest != "", journal.ArtifactID != nil, journal.ReclaimedAt != nil, x.chatCalls.Load(), m.aliceCalls.Load()+m.bobCalls.Load())
						t.Fatalf("worker %s terminal outcome %s\n%s", c.GatewayTeam, lease.Result, "installed chart worker")
					}
					if isFirst && !queued {
						t.Fatal("did not observe first collector before terminal completion")
					}
					return bridgeID
				}
			} else if !errors.Is(e, gorm.ErrRecordNotFound) {
				combinedMust(t, e)
			}
			if queued {
				var active int64
				combinedMust(t, f.f.db.Model(&model.WorkerLease{}).Where("phase <> ?", "terminal").Count(&active).Error)
				if active > 1 {
					t.Fatal("single private worker overlapped reservations")
				}
				if !isFirst && !cancelled {
					var count int64
					combinedMust(t, f.f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", waiting.Ref.ExecutionID).Count(&count).Error)
					if count != 0 {
						t.Fatal("older previously served team took fair turn")
					}
				}
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	firstBridge := poll(first, true)
	secondBridge := poll(second, false)
	ready()
	if !x.workspaceWrite.Load() || !x.workspaceEdited.Load() || x.chatCalls.Load() < 8 || !cancelled {
		t.Fatal("actual two-team tool round trips or queued cancellation not observed")
	}
	idsA, usageA := verifyLiveTeamResult(t, ctx, admin, policy, node, f, results, first, second.Scope, firstBridge)
	idsB, usageB := verifyLiveTeamResult(t, ctx, admin, policy, node, f, results, second, first.Scope, secondBridge)
	browserAPI.verifyCompleted(t, first, second, results, ctx)
	if usageA.ReleasedAt.After(*usageB.ReservedAt) {
		t.Fatal("worker reserved second task before first cleanup released capacity")
	}
	var cancelledUsage model.ExecutionUsage
	combinedMust(t, f.f.db.Take(&cancelledUsage, "execution_id = ?", waiting.Ref.ExecutionID).Error)
	if cancelledUsage.EndReason != model.UsageCancelledBeforeClaim || cancelledUsage.Outcome != model.Cancelled || cancelledUsage.ReservedAt != nil || cancelledUsage.AllocatedMicros == nil || *cancelledUsage.AllocatedMicros != 0 || cancelledUsage.OwnerID != waiting.Scope.Owner || cancelledUsage.TeamID != waiting.Scope.Team {
		t.Fatal("queued cancellation charged compute or was attributed incorrectly")
	}
	var aliceCursor, bobCursor model.SchedulingCursor
	combinedMust(t, f.f.db.Take(&aliceCursor, "team_id = ? AND owner_id = ?", first.Scope.Team, uuid.Nil).Error)
	combinedMust(t, f.f.db.Take(&bobCursor, "team_id = ? AND owner_id = ?", second.Scope.Team, uuid.Nil).Error)
	if !aliceCursor.LastClaimedAt.Before(bobCursor.LastClaimedAt) {
		t.Fatal("durable fair scheduling cursors were not advanced in order")
	}
	revoked := queueLiveTeamCase(t, f, first, ref.Binding, ref.HolderID, admit)
	hold := newHeldInferenceFixture(revoked.Ref.ExecutionID)
	x.hold.Store(hold)
	joined := false
	idsRevoked := verifyRevokedLiveCase(t, ctx, admin, policy, node, f, results, first, second, revoked, hold, nil, &joined, func() string { return "installed chart worker" })
	browserAPI.verifyRevoked(t, first, second)
	ready()
	lost := queueLiveTeamCase(t, f, second, ref.Binding, ref.HolderID, admit)
	lostHold := newHeldInferenceFixture(lost.Ref.ExecutionID)
	x.hold.Store(lostHold)
	lostBridge, leaseBefore := observeHeldLiveCase(t, ctx, admin, policy, f, lost, lostHold, nil, &joined, func() string { return "installed chart worker" })
	successorHolder, originalExpiry := recoverWorker(lost, leaseBefore)
	idsLost := verifyLostLiveCase(t, ctx, admin, policy, node, f, results, lost, lostHold, lostBridge, successorHolder, originalExpiry, nil, &joined, func() string { return "installed successor" })
	var count int64
	combinedMust(t, f.f.db.Model(&model.WorkerLease{}).Where("execution_id = ? OR phase <> ?", waiting.Ref.ExecutionID, "terminal").Count(&count).Error)
	if count != 0 {
		t.Fatal("unexpected live reservation or preclaim cancellation lease")
	}
	combinedMust(t, f.f.db.Model(&model.ExecutionUsage{}).Count(&count).Error)
	if count != 5 {
		t.Fatal("not exactly one compute receipt per submitted task")
	}
	combinedMust(t, f.f.db.Model(&model.ExecutionArtifact{}).Count(&count).Error)
	if count != 2 {
		t.Fatal("cancelled task retained an artifact or completed artifact missing")
	}
	pods, e := admin.CoreV1().Pods(policy.Namespace).List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	secrets, e := admin.CoreV1().Secrets(policy.Namespace).List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	if len(pods.Items) != 0 || len(secrets.Items) != 0 {
		t.Fatal("worker retained pods or secrets")
	}
	ids := append(append(append(idsA, idsB...), idsRevoked...), idsLost...)
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatal("two sessions reused container identity")
		}
		seen[id] = true
	}
	if len(ids) != 14 || f.unexpected.Load() != 0 || m.unexpected.Load() != 0 || m.aliceCalls.Load() < 1 || m.bobCalls.Load() < 1 {
		t.Fatal("incorrect runtime evidence or unexpected upstream operation")
	}
	logLivePilotMeasurements(t, f.f.db, []struct {
		label     string
		execution uuid.UUID
	}{
		{"alpha-success", first.Ref.ExecutionID}, {"beta-success", second.Ref.ExecutionID}, {"preclaim-cancel", waiting.Ref.ExecutionID}, {"active-revoke", revoked.Ref.ExecutionID}, {"worker-lost", lost.Ref.ExecutionID},
	})
	browserAPI.logout(t, second)
	combinedMust(t, os.WriteFile(receiptsPath, []byte(strings.Join(ids, "\n")+"\n"), 0600))
}
