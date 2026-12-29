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
		if role != "control" && role != "worker" {
			continue
		}
		statuses := append(append([]core.ContainerStatus(nil), pod.Status.InitContainerStatuses...), pod.Status.ContainerStatuses...)
		for _, status := range statuses {
			if status.Name != "prepare-package" && status.Name != "check-package" && status.Name != role {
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

func runInstalledWorkspacePilot(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, allocation kube.WorkspacePlan, controlNS string, controlUID types.UID, actorNS, trustedNS, audience string, ref workspace.Ref, controllerCA, workloadCA, phaseCA workloadCA, key []byte, controlRole, controlDSN string, phaseIP, inferenceIP net.IP, transferImage, agentImage, bridgeImage string, f *githubBrokerFixture, m *mcpFixture, results *artifact.ResultStore, text *twoTeamTextFixture, upstreams *installedProviders, receiptsPath string, first, second liveTeamCase) {
	t.Helper()
	if actorNS != trustedNS || upstreams == nil || text == nil || !strings.HasPrefix(trustedNS, "delegrove-trusted-installed-") {
		t.Fatal("wrong installed pilot scope")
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
	cfiles := installedFiles{}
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
	control := map[string]any{
		"ExpectedBinding": ref.Binding, "Sandbox": policy, "RuntimeImages": kube.WorkspaceRuntimeImages{Transfer: transferImage, Agent: agentImage, Bridge: bridgeImage}, "StorageTemplate": template,
		"ControlNamespace": controlNS, "ControlNamespaceUID": controlUID, "ManagementAccount": map[string]string{"Namespace": actorNS, "Name": "manager"}, "InspectionAccount": map[string]string{"Namespace": actorNS, "Name": "inspector"}, "ProbeAccount": map[string]string{"Namespace": actorNS, "Name": "probe"},
		"RunnerAPIOrigin": runnerOrigin, "RunnerAPICAFile": cfiles.put(t, "api-ca.pem", cfg.CAData), "ManagementTokenFile": cfiles.put(t, "manager-token", []byte(token("manager"))), "InspectionTokenFile": cfiles.put(t, "inspector-token", []byte(token("inspector"))), "ProbeKubeconfig": cfiles.put(t, "probe.yaml", probe()), "ProbeContext": kubeContext, "HostObservations": pilotpackage.Observations, "AllowCanaries": allow, "DenyCanaries": deny, "APIAudience": audience, "APIQPS": 20, "APIBurst": 40, "ManagementConcurrency": 4, "DatabaseRole": controlRole,
		"ControllerCAFile": cfiles.put(t, "controller-issuer.pem", installedPEMCert(controllerCA.cert.Raw)), "WorkloadCAFile": cfiles.put(t, "workload-issuer.pem", installedPEMCert(workloadCA.cert.Raw)), "WorkloadKeyFile": cfiles.signer(t, "workload-key.pem", workloadCA.key), "PhaseCAFile": phaseIssuerCA, "PhaseKeyFile": phaseIssuerKey,
		"Controller": ctrl, "Transfer": phase, "Inference": inference, "BrokerPolicyFile": cfiles.put(t, "policy.json", policyBytes), "VaultOrigin": upstreams.vaultEndpoint.URL, "VaultMount": "secret", "VaultTokenFile": cfiles.put(t, "vault-token", vaultToken), "TrustedCAFile": cfiles.put(t, "upstream-ca.pem", installedPEMCert(upstreams.root.cert.Raw)), "InferenceConnection": "litellm-personal", "ResultKeyringFile": cfiles.put(t, "result-keyring.json", keyring), "TransferParent": pilotpackage.TransferParent, "WorkspaceTextCatalogDir": pilotpackage.Catalog,
	}
	cert := controllerCredential(t, controllerCA, ref.Binding, ref.HolderID)
	worker := map[string]any{
		"ExpectedBinding": ref.Binding, "Sandbox": policy, "ProbeKubeconfig": wfiles.put(t, "probe.yaml", probe()), "ProbeContext": kubeContext, "HostObservations": pilotpackage.Observations, "AllowCanaries": allow, "DenyCanaries": deny, "StorageTemplate": template,
		"RunnerAPIOrigin": runnerOrigin, "RunnerAPICAPath": wfiles.put(t, "api-ca.pem", cfg.CAData), "StorageTokenPath": wfiles.put(t, "storage-token", []byte(token("provisioner"))),
		"TransferImage": transferImage, "TransferOrigin": phase["Origin"], "TransferCAPath": wfiles.put(t, "phase-ca.pem", cfiles["phase-ca.pem"]), "BridgeImage": bridgeImage, "InferenceOrigin": inference["Origin"], "InferenceCAPath": wfiles.put(t, "inference-ca.pem", cfiles["inference-ca.pem"]),
		"ControllerOrigin": ctrl["Origin"], "ControllerServerCAPath": wfiles.put(t, "control-ca.pem", cfiles["control-ca.pem"]), "ControllerCertPath": wfiles.put(t, "client-cert.pem", installedPEMCert(cert.Certificate[0])), "ControllerKeyPath": wfiles.signer(t, "client-key.pem", cert.PrivateKey.(*ecdsa.PrivateKey)), "ControllerIssuerPath": wfiles.put(t, "controller-issuer.pem", installedPEMCert(controllerCA.cert.Raw)), "WorkloadIssuerPath": wfiles.put(t, "workload-issuer.pem", installedPEMCert(workloadCA.cert.Raw)), "PhaseIssuerPath": wfiles.put(t, "phase-issuer.pem", installedPEMCert(phaseCA.cert.Raw)), "ControlNamespace": controlNS, "ControlNamespaceUID": controlUID, "LeaseSeconds": 120, "RuntimeSeconds": 600, "APIQPS": 20, "APIBurst": 40,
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
	catalog := map[string][]byte{}
	for _, a := range append(append([]env.WorkspaceTextAsset(nil), text.alpha...), text.beta...) {
		path := text.path(a)
		b, e := os.ReadFile(path)
		combinedMust(t, e)
		catalog[filepath.Base(path)] = b
	}
	installedFixtureSecret(t, ctx, admin, trustedNS, "text-catalog", catalog)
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
	install := func(enabled bool) {
		out, e := helmRun(ctx, "upgrade", "--install", release, chart, "-f", vfile, "--set", fmt.Sprintf("worker.enabled=%t", enabled), "--wait", "--timeout", "5m")
		if e != nil {
			t.Fatalf("actual installed chart startup failed: %v %s", e, out)
		}
	}
	install(false)
	install(true)
	verifyInstalledPilotTasks(t, ctx, admin, policy, node, f, m, results, receiptsPath, first, second, func() {
		d, e := admin.AppsV1().Deployments(trustedNS).Get(ctx, release+"-private-worker", meta.GetOptions{})
		combinedMust(t, e)
		if d.Status.ReadyReplicas != 1 {
			t.Fatal("actual installed worker no longer Ready")
		}
	})
	install(false)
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
	t.Log("Actual installed private chart completed two isolated synthetic team tasks using real TLS OpenBao, fixed-host synthetic GitHub, model and Jira, own approved text, active revocation and exact cleanup")
}

func verifyInstalledPilotTasks(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, node string, f *githubBrokerFixture, m *mcpFixture, results *artifact.ResultStore, receiptsPath string, first, second liveTeamCase, ready func()) {
	t.Helper()
	ref := first.Ref
	x := m.inferenceFixture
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
					waiting = queueLiveTeamCase(t, f, first, ref.Binding, ref.HolderID)
					second = queueLiveTeamCase(t, f, second, ref.Binding, ref.HolderID)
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
					f.f.request(t, second.Scope, "POST", "/odata/Sessions("+waiting.Ref.SessionID.String()+")/Delegrove.Cancel", "{}", 404)
					f.f.request(t, waiting.Scope, "POST", "/odata/Sessions("+waiting.Ref.SessionID.String()+")/Delegrove.Cancel", "{}", 204)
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
	revoked := queueLiveTeamCase(t, f, first, ref.Binding, ref.HolderID)
	hold := newHeldInferenceFixture(revoked.Ref.ExecutionID)
	x.hold.Store(hold)
	joined := false
	idsRevoked := verifyRevokedLiveCase(t, ctx, admin, policy, node, f, results, first, second, revoked, hold, nil, &joined, func() string { return "installed chart worker" })
	ready()
	var count int64
	combinedMust(t, f.f.db.Model(&model.WorkerLease{}).Where("execution_id = ? OR phase <> ?", waiting.Ref.ExecutionID, "terminal").Count(&count).Error)
	if count != 0 {
		t.Fatal("unexpected live reservation or preclaim cancellation lease")
	}
	combinedMust(t, f.f.db.Model(&model.ExecutionUsage{}).Count(&count).Error)
	if count != 4 {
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
	ids := append(append(idsA, idsB...), idsRevoked...)
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatal("two sessions reused container identity")
		}
		seen[id] = true
	}
	if len(ids) != 11 || f.unexpected.Load() != 0 || m.unexpected.Load() != 0 || m.aliceCalls.Load() < 1 || m.bobCalls.Load() < 1 {
		t.Fatal("incorrect runtime evidence or unexpected upstream operation")
	}
	logLivePilotMeasurements(t, f.f.db, []struct {
		label     string
		execution uuid.UUID
	}{
		{"alpha-success", first.Ref.ExecutionID}, {"beta-success", second.Ref.ExecutionID}, {"preclaim-cancel", waiting.Ref.ExecutionID}, {"active-revoke", revoked.Ref.ExecutionID},
	})
	combinedMust(t, os.WriteFile(receiptsPath, []byte(strings.Join(ids, "\n")+"\n"), 0600))
}
