package main

// Real deployment qualification on the explicitly named disposable kind
// cluster. No external provider connection or shared task is submitted.
import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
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
	"github.com/nlstn/delegrove/backend/internal/leaseworker"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/pilotpackage"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	clientapi "k8s.io/client-go/tools/clientcmd/api"
)

// Provision only the separate worker role on the already-disposable schema
// created by fixtureLiveControlDB. This helper never targets a named user DB.
func fixtureHelmWorkerDB(t *testing.T, pgURL, controlDSN string) (string, *gorm.DB) {
	t.Helper()
	adminURL, e := url.Parse(pgURL)
	must(t, e)
	controlURL, e := url.Parse(controlDSN)
	must(t, e)
	schema := controlURL.Query().Get("search_path")
	if adminURL.User == nil {
		t.Fatal("missing disposable fixture DB user")
	}
	if !regexp.MustCompile(`^control_fixture_[a-f0-9]{32}$`).MatchString(schema) || adminURL.Host != controlURL.Host || adminURL.Path != "/delegrove_test" || adminURL.User.Username() != "delegrove_test" {
		t.Fatal("wrong disposable worker DB scope")
	}
	q := adminURL.Query()
	q.Set("search_path", schema)
	adminURL.RawQuery = q.Encode()
	db, e := gorm.Open(postgres.Open(adminURL.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	must(t, e)
	pool, e := db.DB()
	must(t, e)
	t.Cleanup(func() { _ = pool.Close() })
	role, pw := "worker_fixture_"+strings.ReplaceAll(uuid.NewString(), "-", ""), strings.ReplaceAll(uuid.NewString(), "-", "")
	must(t, db.Exec("CREATE ROLE "+role+" LOGIN PASSWORD '"+pw+"' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").Error)
	t.Cleanup(func() {
		if db.Exec("DROP OWNED BY "+role).Error != nil || db.Exec("DROP ROLE "+role).Error != nil {
			t.Error("disposable worker role cleanup failed")
		}
	})
	must(t, db.Exec("GRANT USAGE ON SCHEMA "+schema+" TO "+role).Error)
	grants, e := os.ReadFile("../../../scripts/workspace-worker-grants.sql")
	must(t, e)
	var lines []string
	for _, line := range strings.Split(string(grants), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "--") {
			lines = append(lines, line)
		}
	}
	must(t, db.Transaction(func(tx *gorm.DB) error {
		for _, stmt := range strings.Split(strings.Join(lines, "\n"), ";") {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" || stmt == "BEGIN" || stmt == "COMMIT" {
				continue
			}
			if e := tx.Exec(strings.ReplaceAll(stmt, "delegrove_workspace_worker", role)).Error; e != nil {
				return fmt.Errorf("disposable worker role grant failed")
			}
		}
		return nil
	}))
	adminURL.User = url.UserPassword(role, pw)
	return adminURL.String(), db
}

// The exact role creation helper is also exercised against an independent
// disposable PostgreSQL schema in ordinary CI, without a live cluster.
func TestHelmFixtureWorkerRestrictions(t *testing.T) {
	dsn := os.Getenv("DELEGROVE_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	base, e := url.Parse(dsn)
	must(t, e)
	if base.User == nil || base.User.Username() != "delegrove_test" || base.Path != "/delegrove_test" {
		t.Skip("requires dedicated disposable fixture role/database")
	}
	admin, e := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	must(t, e)
	pool, e := admin.DB()
	must(t, e)
	t.Cleanup(func() { _ = pool.Close() })
	schema := "control_fixture_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	must(t, admin.Exec("CREATE SCHEMA "+schema).Error)
	t.Cleanup(func() {
		if admin.Exec("DROP SCHEMA "+schema+" CASCADE").Error != nil {
			t.Error("fixture schema cleanup failed")
		}
	})
	q := base.Query()
	q.Set("search_path", schema)
	base.RawQuery = q.Encode()
	scoped, e := gorm.Open(postgres.Open(base.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	must(t, e)
	sp, e := scoped.DB()
	must(t, e)
	t.Cleanup(func() { _ = sp.Close() })
	must(t, model.MigrateManaged(scoped))
	workerDSN, _ := fixtureHelmWorkerDB(t, dsn, base.String())
	worker, e := gorm.Open(postgres.Open(workerDSN), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	must(t, e)
	wp, e := worker.DB()
	must(t, e)
	t.Cleanup(func() { _ = wp.Close() })
	must(t, leaseworker.CheckWorkspaceWorkerRole(t.Context(), worker))
	if e = worker.Exec("SELECT 1 FROM credentials LIMIT 1").Error; e == nil {
		t.Fatal("chart worker read private credentials")
	}
}

func createHelmFixtureBundle(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, ns, name string, c any, files map[string][]byte) {
	t.Helper()
	raw, e := json.Marshal(c)
	must(t, e)
	files["config.json"] = raw
	secret := &core.Secret{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: ns}, Immutable: livePtr(true), Type: core.SecretTypeOpaque, Data: files}
	_, e = admin.CoreV1().Secrets(ns).Create(ctx, secret, meta.CreateOptions{})
	if e != nil {
		t.Fatal("disposable fixture bundle creation failed")
	}
}

// Convert only the exact synthetic file paths from this test to flat keys.
func helmControlFiles(t *testing.T, c *config) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	paths := []*string{&c.RunnerAPICAFile, &c.ManagementTokenFile, &c.InspectionTokenFile, &c.ProbeKubeconfig, &c.ControllerCAFile, &c.WorkloadCAFile, &c.WorkloadKeyFile, &c.PhaseCAFile, &c.PhaseKeyFile, &c.Controller.CertificateFile, &c.Controller.KeyFile, &c.Controller.CAFile, &c.Transfer.CertificateFile, &c.Transfer.KeyFile, &c.Transfer.CAFile, &c.Inference.CertificateFile, &c.Inference.KeyFile, &c.Inference.CAFile, &c.BrokerPolicyFile, &c.VaultTokenFile, &c.ResultKeyringFile}
	if c.TrustedCAFile != "" {
		paths = append(paths, &c.TrustedCAFile)
	}
	for _, p := range paths {
		name := filepath.Base(*p)
		if files[name] != nil {
			t.Fatal("duplicate synthetic bundle key")
		}
		b, e := os.ReadFile(*p)
		must(t, e)
		files[name] = b
		*p = filepath.Join(pilotpackage.Files, name)
	}
	c.TransferParent = pilotpackage.TransferParent
	c.HostObservations = pilotpackage.Observations
	return files
}

func helmWorkerBundle(t *testing.T, c config, probe []byte, storageToken, root string, controllerCA *x509.Certificate, controllerKey *ecdsa.PrivateKey) (map[string]any, map[string][]byte) {
	t.Helper()
	id := liveClientCert(t, controllerCA, controllerKey, "spiffe://delegrove/controller/"+strings.TrimPrefix(c.ExpectedBinding, "sha256:")+"/"+uuid.NewString())
	raw, e := x509.MarshalPKCS8PrivateKey(id.PrivateKey)
	must(t, e)
	defer clear(raw)
	files := map[string][]byte{"probe.yaml": probe, "storage-token": []byte(storageToken), "client-cert.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.Certificate[0]}), "client-key.pem": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})}
	copyFile := func(name, path string) string {
		b, e := os.ReadFile(path)
		must(t, e)
		files[name] = b
		return filepath.Join(root, name)
	}
	return map[string]any{
		"ExpectedBinding": c.ExpectedBinding, "Sandbox": c.Sandbox, "StorageTemplate": c.StorageTemplate, "ControlNamespace": c.ControlNamespace, "ControlNamespaceUID": c.ControlNamespaceUID,
		"ProbeKubeconfig": filepath.Join(root, "probe.yaml"), "ProbeContext": c.ProbeContext, "HostObservations": pilotpackage.Observations, "AllowCanaries": c.AllowCanaries, "DenyCanaries": c.DenyCanaries,
		"RunnerAPIOrigin": c.RunnerAPIOrigin, "RunnerAPICAPath": copyFile("runner-ca.pem", c.RunnerAPICAFile), "StorageTokenPath": filepath.Join(root, "storage-token"),
		"TransferImage": c.RuntimeImages.Transfer, "TransferOrigin": c.Transfer.Origin, "TransferCAPath": copyFile("transfer-ca.pem", c.Transfer.CAFile),
		"BridgeImage": c.RuntimeImages.Bridge, "InferenceOrigin": c.Inference.Origin, "InferenceCAPath": copyFile("inference-ca.pem", c.Inference.CAFile),
		"ControllerOrigin": c.Controller.Origin, "ControllerServerCAPath": copyFile("control-server-ca.pem", c.Controller.CAFile), "ControllerCertPath": filepath.Join(root, "client-cert.pem"), "ControllerKeyPath": filepath.Join(root, "client-key.pem"),
		"ControllerIssuerPath": copyFile("control-issuer.pem", c.ControllerCAFile), "WorkloadIssuerPath": copyFile("workload-issuer.pem", c.WorkloadCAFile), "PhaseIssuerPath": copyFile("phase-issuer.pem", c.PhaseCAFile), "LeaseSeconds": 60, "RuntimeSeconds": 120, "APIQPS": 20, "APIBurst": 40,
	}, files
}

// Exercise the exact generated worker JSON with the real executable and
// fixture credentials; file validation must not contact a database or API.
func TestHelmGeneratedWorkerBundleCommand(t *testing.T) {
	bin := os.Getenv("DELEGROVE_WORKSPACE_WORKER_BINARY")
	if bin == "" {
		t.Skip("requires actual compiled private worker")
	}
	c := fixtureConfig(t)
	ca, key, rawCA := fixtureCA(t)
	put(t, c.ControllerCAFile, rawCA, 0600)
	probe, e := os.ReadFile(c.ProbeKubeconfig)
	must(t, e)
	dir := t.TempDir()
	cfg, files := helmWorkerBundle(t, c, probe, "synthetic-helm-storage-token", dir, ca, key)
	for name, data := range files {
		must(t, os.WriteFile(filepath.Join(dir, name), data, 0600))
	}
	raw, e := json.Marshal(cfg)
	must(t, e)
	path := put(t, filepath.Join(dir, "config.json"), raw, 0600)
	cmd := exec.CommandContext(t.Context(), bin, "--confirm-disposable", "--config", path, "--check-config")
	cmd.Env = append(os.Environ(), "WORKSPACE_WORKER_DATABASE_URL=postgres://synthetic:unreachable@127.0.0.1:1/synthetic?sslmode=disable")
	out, e := cmd.CombinedOutput()
	if e != nil || !bytes.Contains(out, []byte("files and controller identity validated")) {
		t.Fatalf("actual generated worker bundle check failed: %v %s", e, out)
	}
}

// Forward only through the explicitly selected disposable kubeconfig and
// loopback listener. TLS still terminates at the actual service behind the
// relay. The relay's outbound CNI policy must permit the data route.
func helmLiveForward(t *testing.T, ctx context.Context, kubectl, kubeconfig, kubeContext, ns, target string, port int) string {
	t.Helper()
	log, e := os.CreateTemp(t.TempDir(), "forward-*.log")
	must(t, e)
	defer log.Close()
	processCtx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(processCtx, kubectl, "--kubeconfig", kubeconfig, "--context", kubeContext, "-n", ns, "port-forward", target, fmt.Sprintf(":%d", port), "--address", "127.0.0.1")
	cmd.Stdout, cmd.Stderr = log, log
	must(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("fixture port forward did not stop")
		}
	})
	pattern := regexp.MustCompile(`Forwarding from 127\.0\.0\.1:([0-9]+) -> ` + fmt.Sprint(port))
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		raw, _ := os.ReadFile(log.Name())
		if m := pattern.FindStringSubmatch(string(raw)); len(m) == 2 {
			return "127.0.0.1:" + m[1]
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("fixture private port forward did not become ready")
	return ""
}

func helmFixturePod(name string, labels map[string]string, uid int64, container core.Container) *core.Pod {
	container.ImagePullPolicy = core.PullAlways
	container.SecurityContext = &core.SecurityContext{
		AllowPrivilegeEscalation: livePtr(false), ReadOnlyRootFilesystem: livePtr(true),
		Capabilities: &core.Capabilities{Drop: []core.Capability{"ALL"}},
	}
	container.Resources = core.ResourceRequirements{
		Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("50m"), core.ResourceMemory: resource.MustParse("32Mi")},
		Limits:   core.ResourceList{core.ResourceCPU: resource.MustParse("100m"), core.ResourceMemory: resource.MustParse("64Mi")},
	}
	return &core.Pod{
		ObjectMeta: meta.ObjectMeta{Name: name, Labels: labels},
		Spec: core.PodSpec{
			RestartPolicy: core.RestartPolicyNever, AutomountServiceAccountToken: livePtr(false),
			SecurityContext: &core.PodSecurityContext{RunAsNonRoot: livePtr(true), RunAsUser: livePtr(uid), SeccompProfile: &core.SeccompProfile{Type: core.SeccompProfileTypeRuntimeDefault}},
			Containers:      []core.Container{container},
		},
	}
}

// Verify actual Calico enforcement from distinct protected gateway labels.
// A positive TCP connection establishes the listeners are reachable; the
// cross-route and control ports must time out, not merely return a TLS error.
func helmRouteNetworkWitness(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, gatewayNS, image, serviceIP, suffix string) {
	t.Helper()
	for _, route := range []string{"artifact", "broker"} {
		correct, other := "9443", "8443"
		if route == "broker" {
			correct, other = other, correct
		}
		name := "chart-route-" + route + "-" + suffix
		script := `set -eu
    timeout 3 bash -ec 'exec 3<>/dev/tcp/"$1"/"$2"' _ "$1" "$2"
    for port in "$3" 9444; do
      rc=0; timeout 3 bash -ec 'exec 3<>/dev/tcp/"$1"/"$2"' _ "$1" "$port" || rc=$?
      test "$rc" = 124
    done
    echo 'exact gateway route allowed; foreign ports denied'`
		pod := helmFixturePod(name, map[string]string{kube.RouteLabel: route}, 65532, core.Container{
			Name: "route-verifier", Image: image, Command: []string{"/bin/bash", "-ec"},
			Args: []string{script, "fixture", serviceIP, correct, other},
		})
		_, e := admin.CoreV1().Pods(gatewayNS).Create(ctx, pod, meta.CreateOptions{})
		must(t, e)
		for deadline := time.Now().Add(60 * time.Second); ; {
			p, e := admin.CoreV1().Pods(gatewayNS).Get(ctx, name, meta.GetOptions{})
			must(t, e)
			if p.Status.Phase == core.PodSucceeded {
				break
			}
			if p.Status.Phase == core.PodFailed || time.Now().After(deadline) || ctx.Err() != nil {
				t.Fatalf("actual chart %s route witness failed: %s", route, p.Status.Phase)
			}
			time.Sleep(250 * time.Millisecond)
		}
		logs, e := admin.CoreV1().Pods(gatewayNS).GetLogs(name, &core.PodLogOptions{Container: "route-verifier"}).DoRaw(ctx)
		must(t, e)
		if !bytes.Contains(logs, []byte("exact gateway route allowed; foreign ports denied")) {
			t.Fatal("missing CNI route witness")
		}
	}
}

// Preserve bounded startup diagnostics for the exact synthetic Helm release
// before cleanup. No Secrets or unrelated workload logs are requested.
func helmStartupDiagnostics(t *testing.T, admin *kubernetes.Clientset, namespace, release string) {
	t.Helper()
	if !strings.HasPrefix(namespace, "delegrove-trusted-control-") || release != "private-live" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pods, e := admin.CoreV1().Pods(namespace).List(ctx, meta.ListOptions{LabelSelector: "app.kubernetes.io/name=delegrove-private,app.kubernetes.io/instance=" + release})
	if e != nil {
		t.Log("Private chart diagnostics unavailable")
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
				t.Logf("Private chart %s/%s waiting: %s", role, status.Name, status.State.Waiting.Reason)
			}
			if status.State.Terminated != nil {
				t.Logf("Private chart %s/%s exited: %s (%d)", role, status.Name, status.State.Terminated.Reason, status.State.Terminated.ExitCode)
			}
			if last := status.LastTerminationState.Terminated; last != nil {
				t.Logf("Private chart %s/%s previous exit: %s (%d)", role, status.Name, last.Reason, last.ExitCode)
			}
			for _, previous := range []bool{false, true} {
				if previous && status.RestartCount == 0 {
					continue
				}
				log, e := admin.CoreV1().Pods(namespace).GetLogs(pod.Name, &core.PodLogOptions{Container: status.Name, Previous: previous, TailLines: livePtr(int64(30)), LimitBytes: livePtr(int64(4096))}).DoRaw(ctx)
				if e == nil && len(log) > 0 {
					t.Logf("Private chart synthetic %s/%s (previous=%t): %q", role, status.Name, previous, log)
				}
			}
		}
	}
}

func testInstalledPrivateHelm(t *testing.T, admin *kubernetes.Clientset, c config, controllerCA *x509.Certificate, controllerKey *ecdsa.PrivateKey, workloadCA *x509.Certificate, workloadKey *ecdsa.PrivateKey, phaseCA *x509.Certificate, phaseKey *ecdsa.PrivateKey, node, nodeIP, controlDSN string) {
	t.Helper()
	image := os.Getenv("DELEGROVE_WORKSPACE_LIVE_CHART_IMAGE")
	if image == "" {
		t.Skip("requires actual disposable Helm package image")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Minute)
	defer cancel()
	helm, kubectl := os.Getenv("DELEGROVE_WORKSPACE_LIVE_HELM"), os.Getenv("DELEGROVE_WORKSPACE_LIVE_KUBECTL")
	kubeconfig := os.Getenv("DELEGROVE_WORKSPACE_FIXTURE_KUBECONFIG")
	kubeContext := "kind-" + strings.TrimSuffix(node, "-control-plane")
	prefix := strings.TrimSuffix(node, "-control-plane") + "-registry:5000/"
	relayImage := os.Getenv("DELEGROVE_WORKSPACE_LIVE_RELAY_IMAGE")
	for _, v := range []string{image, relayImage} {
		if !strings.HasPrefix(v, prefix) || !regexp.MustCompile(`@sha256:[a-f0-9]{64}$`).MatchString(v) {
			t.Fatal("fixture image not pinned")
		}
	}
	if !filepath.IsAbs(helm) || !filepath.IsAbs(kubectl) || !filepath.IsAbs(kubeconfig) {
		t.Fatal("missing explicit fixture tooling")
	}
	ns := c.ManagementAccount.Namespace
	gatewayNS := c.Sandbox.Routes[0].Namespace
	if !strings.HasPrefix(ns, "delegrove-trusted-control-") || gatewayNS != "delegrove-workspace-gateways" {
		t.Fatal("wrong fixture namespace")
	}
	// This is a one-node CI fixture, never a production trusted-node topology.
	trusted, e := admin.CoreV1().Namespaces().Get(ctx, ns, meta.GetOptions{})
	must(t, e)
	if trusted.Labels == nil {
		trusted.Labels = map[string]string{}
	}
	trusted.Labels["pod-security.kubernetes.io/enforce"] = "restricted"
	trusted.Labels["pod-security.kubernetes.io/enforce-version"] = "v1.35"
	_, e = admin.CoreV1().Namespaces().Update(ctx, trusted, meta.UpdateOptions{})
	must(t, e)
	n, e := admin.CoreV1().Nodes().Get(ctx, node, meta.GetOptions{})
	must(t, e)
	n.Labels["delegrove.io/trusted-pool"] = "workspace-chart-fixture"
	_, e = admin.CoreV1().Nodes().Update(ctx, n, meta.UpdateOptions{})
	must(t, e)
	const serviceIP = "10.96.88.10"
	svc, e := admin.CoreV1().Services("default").Get(ctx, "kubernetes", meta.GetOptions{})
	must(t, e)
	apiIP := svc.Spec.ClusterIP
	if net.ParseIP(apiIP) == nil || !net.ParseIP(apiIP).IsPrivate() {
		t.Fatal("expected private Kubernetes Service")
	}
	// Retain the single verified installer CA and use the exact API Service IP,
	// which is included in kind's API SAN. Explicit post-DNAT node endpoint
	// also appears in the reviewable network allowlist.
	c.RunnerAPIOrigin = "https://" + net.JoinHostPort(apiIP, "443")
	readCA, e := os.ReadFile(c.RunnerAPICAFile)
	must(t, e)
	freshToken := func(a account) string {
		tok, e := admin.CoreV1().ServiceAccounts(a.Namespace).CreateToken(ctx, a.Name, &auth.TokenRequest{Spec: auth.TokenRequestSpec{Audiences: []string{c.APIAudience}, ExpirationSeconds: livePtr(int64(1800))}}, meta.CreateOptions{})
		must(t, e)
		if tok.Status.Token == "" || time.Until(tok.Status.ExpirationTimestamp.Time) < 15*time.Minute {
			t.Fatal("fixture static token unavailable")
		}
		return tok.Status.Token
	}
	probeBytes := func() []byte {
		cfg := clientapi.Config{CurrentContext: c.ProbeContext, Contexts: map[string]*clientapi.Context{c.ProbeContext: {Cluster: "fixture", AuthInfo: "probe"}}, Clusters: map[string]*clientapi.Cluster{"fixture": {Server: c.RunnerAPIOrigin, CertificateAuthorityData: readCA}}, AuthInfos: map[string]*clientapi.AuthInfo{"probe": {Token: freshToken(c.ProbeAccount)}}}
		raw, e := clientcmd.Write(cfg)
		must(t, e)
		return raw
	}
	put(t, c.ProbeKubeconfig, probeBytes(), 0600)
	put(t, c.ManagementTokenFile, []byte(freshToken(c.ManagementAccount)), 0600)
	put(t, c.InspectionTokenFile, []byte(freshToken(c.InspectionAccount)), 0600)
	// Independent static storage role, never manager/probe token reuse.
	storageAccount := account{ns, "chart-storage"}
	_, e = admin.CoreV1().ServiceAccounts(ns).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: storageAccount.Name}}, meta.CreateOptions{})
	must(t, e)
	objects, e := storageRoleObjects(c, storageAccount)
	must(t, e)
	liveControlObjects(t, ctx, admin, objects)
	// Mount only the live synthetic observation journal, via an operator static
	// local PV. The private chart never grants a hostPath to a workload.
	cap := core.ResourceList{core.ResourceStorage: resource.MustParse("1Gi")}
	pvName := "chart-observations-" + strings.TrimPrefix(ns, "delegrove-trusted-control-")
	volume := &core.PersistentVolume{
		ObjectMeta: meta.ObjectMeta{Name: pvName},
		Spec: core.PersistentVolumeSpec{
			Capacity: cap, AccessModes: []core.PersistentVolumeAccessMode{core.ReadWriteOnce},
			PersistentVolumeReclaimPolicy: core.PersistentVolumeReclaimRetain,
			StorageClassName:              "", ClaimRef: &core.ObjectReference{Namespace: ns, Name: "chart-observations"},
			PersistentVolumeSource: core.PersistentVolumeSource{Local: &core.LocalVolumeSource{Path: "/var/lib/delegrove-host-evidence"}},
			NodeAffinity: &core.VolumeNodeAffinity{Required: &core.NodeSelector{NodeSelectorTerms: []core.NodeSelectorTerm{{
				MatchExpressions: []core.NodeSelectorRequirement{{Key: "kubernetes.io/hostname", Operator: core.NodeSelectorOpIn, Values: []string{node}}},
			}}}},
		},
	}
	_, e = admin.CoreV1().PersistentVolumes().Create(ctx, volume, meta.CreateOptions{})
	must(t, e)
	claim := &core.PersistentVolumeClaim{
		ObjectMeta: meta.ObjectMeta{Name: "chart-observations"},
		Spec: core.PersistentVolumeClaimSpec{AccessModes: []core.PersistentVolumeAccessMode{core.ReadWriteOnce},
			StorageClassName: livePtr(""), VolumeName: pvName, Resources: core.VolumeResourceRequirements{Requests: cap}},
	}
	_, e = admin.CoreV1().PersistentVolumeClaims(ns).Create(ctx, claim, meta.CreateOptions{})
	must(t, e)
	relay := func(namespace, name string, labels map[string]string, port int) (string, string) {
		p := helmFixturePod(name, labels, 10001, core.Container{
			Name: "relay", Image: relayImage, Args: []string{"--target", net.JoinHostPort(serviceIP, fmt.Sprint(port))},
			ReadinessProbe: &core.Probe{ProbeHandler: core.ProbeHandler{TCPSocket: &core.TCPSocketAction{Port: intstr.FromInt32(8443)}}},
		})
		_, e := admin.CoreV1().Pods(namespace).Create(ctx, p, meta.CreateOptions{})
		must(t, e)
		for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline) && ctx.Err() == nil; {
			p, e = admin.CoreV1().Pods(namespace).Get(ctx, name, meta.GetOptions{})
			must(t, e)
			for _, cond := range p.Status.Conditions {
				if cond.Type == core.PodReady && cond.Status == core.ConditionTrue {
					if ip := net.ParseIP(p.Status.PodIP); ip != nil && ip.IsPrivate() {
						return name, p.Status.PodIP
					}
				}
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatal("chart relay not ready")
		return "", ""
	}
	suffix := strings.TrimPrefix(ns, "delegrove-trusted-control-")
	phasePod, phaseIP := relay(gatewayNS, "chart-artifact-"+suffix, map[string]string{kube.RouteLabel: "artifact"}, 9443)
	inferPod, inferIP := relay(gatewayNS, "chart-broker-"+suffix, map[string]string{kube.RouteLabel: "broker"}, 8443)
	dir := t.TempDir()
	c.Controller = fixtureServer(t, dir, "chart-control", "127.0.0.1:9444", "https://"+net.JoinHostPort(serviceIP, "9444"), serviceIP)
	c.Transfer = fixtureServer(t, dir, "chart-transfer", "127.0.0.1:9443", "https://"+net.JoinHostPort(phaseIP, "8443"), phaseIP)
	c.Inference = fixtureServer(t, dir, "chart-inference", "127.0.0.1:8443", "https://"+net.JoinHostPort(inferIP, "8443"), inferIP)
	workerDSN, db := fixtureHelmWorkerDB(t, os.Getenv("DELEGROVE_TEST_POSTGRES"), controlDSN)
	worker, workerFiles := helmWorkerBundle(t, c, probeBytes(), freshToken(storageAccount), pilotpackage.Files, controllerCA, controllerKey)
	createHelmFixtureBundle(t, ctx, admin, ns, "chart-worker-bundle", worker, workerFiles)
	original := c
	controlFiles := helmControlFiles(t, &c)
	createHelmFixtureBundle(t, ctx, admin, ns, "chart-control-bundle", c, controlFiles)
	bad := c
	bad.StorageTemplate.NamespaceUID, bad.ControlNamespaceUID = c.ControlNamespaceUID, c.StorageTemplate.NamespaceUID
	// Independent immutable Secret, not a mutation of the running bundle.
	badFiles := map[string][]byte{}
	for k, v := range controlFiles {
		if k != "config.json" {
			badFiles[k] = v
		}
	}
	createHelmFixtureBundle(t, ctx, admin, ns, "chart-bad-control", bad, badFiles)
	for name, dsn := range map[string]string{"chart-control-db": controlDSN, "chart-worker-db": workerDSN} {
		_, e = admin.CoreV1().Secrets(ns).Create(ctx, &core.Secret{ObjectMeta: meta.ObjectMeta{Name: name}, Immutable: livePtr(true), Data: map[string][]byte{"database-url": []byte(dsn)}}, meta.CreateOptions{})
		if e != nil {
			t.Fatal("fixture role Secret failed")
		}
	}
	endpoints := []map[string]any{{"cidr": apiIP + "/32", "port": 443, "protocol": "TCP"}, {"cidr": nodeIP + "/32", "port": 6443, "protocol": "TCP"}}
	verificationEgress := []map[string]any{}
	for _, ep := range append(append([]string(nil), c.AllowCanaries...), c.DenyCanaries...) {
		host, port, e := net.SplitHostPort(ep)
		must(t, e)
		n, e := strconv.Atoi(port)
		must(t, e)
		verificationEgress = append(verificationEgress, map[string]any{"cidr": host + "/32", "port": n, "protocol": "TCP"})
	}
	values := map[string]any{
		"confirmDisposable": true, "image": image, "trustedNodePool": "workspace-chart-fixture",
		"gatewayNamespace": gatewayNS, "observationsClaim": "chart-observations",
		"databaseEgress":  []map[string]any{{"cidr": os.Getenv("DELEGROVE_WORKSPACE_LIVE_PG_IP") + "/32", "port": 5432, "protocol": "TCP"}},
		"runnerAPIEgress": endpoints, "verificationEgress": verificationEgress,
		"control": map[string]any{"serviceIP": serviceIP, "bundleSecretRef": "chart-control-bundle", "databaseSecretRef": "chart-control-db"},
		"worker":  map[string]any{"enabled": false, "bundleSecretRef": "chart-worker-bundle", "databaseSecretRef": "chart-worker-db"},
	}
	vraw, e := json.Marshal(values)
	must(t, e)
	vfile := put(t, filepath.Join(dir, "values.json"), vraw, 0600)
	chart, e := filepath.Abs("../../../deploy/helm/delegrove-private")
	must(t, e)
	release := "private-live"
	defer func() {
		if t.Failed() {
			helmStartupDiagnostics(t, admin, ns, release)
		}
	}()
	helmRun := func(c context.Context, args ...string) (string, error) {
		flags := []string{"--kubeconfig", kubeconfig, "--kube-context", kubeContext, "-n", ns}
		cmd := exec.CommandContext(c, helm, append(flags, args...)...)
		raw, e := cmd.CombinedOutput()
		return string(raw), e
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 90*time.Second)
		defer stop()
		if _, e := helmRun(cleanup, "uninstall", release, "--wait", "--timeout", "75s", "--ignore-not-found"); e != nil {
			t.Error("disposable Helm cleanup failed")
		}
	})
	install := func(extra ...string) {
		args := append([]string{"upgrade", "--install", release, chart, "-f", vfile, "--wait", "--timeout", "5m"}, extra...)
		if out, e := helmRun(ctx, args...); e != nil {
			t.Fatalf("actual private chart rollout failed: %v\n%s", e, out)
		}
	}
	deploymentName := release + "-private-control"
	// Confirm no task rows are introduced by actual package startup.
	empty := func() {
		for _, table := range []string{"sessions", "executions", "worker_leases", "execution_usage", "workspace_capability_grants"} {
			var n int64
			must(t, db.Table(table).Count(&n).Error)
			if n != 0 {
				t.Fatalf("unexpected synthetic startup row in %s", table)
			}
		}
	}
	empty()
	install()
	readyPod := func(role, bundle string) *core.Pod {
		list, e := admin.CoreV1().Pods(ns).List(ctx, meta.ListOptions{LabelSelector: "app.kubernetes.io/instance=" + release + ",app.kubernetes.io/component=" + role})
		must(t, e)
		if len(list.Items) != 1 {
			t.Fatalf("expected one actual chart %s pod", role)
		}
		p := &list.Items[0]
		ready := false
		for _, cond := range p.Status.Conditions {
			if cond.Type == core.PodReady && cond.Status == core.ConditionTrue {
				ready = true
			}
		}
		if !ready || p.Spec.Containers[0].Image != image {
			t.Fatal("wrong or unready chart process")
		}
		for _, v := range p.Spec.Volumes {
			if v.Name == "input" && v.Secret != nil && v.Secret.SecretName == bundle {
				return p
			}
		}
		t.Fatal("wrong chart bundle")
		return nil
	}
	readyPod("control", "chart-control-bundle")
	helmRouteNetworkWitness(t, ctx, admin, gatewayNS, image, serviceIP, strings.TrimPrefix(ns, "delegrove-trusted-control-"))
	good := liveClientCert(t, controllerCA, controllerKey, "spiffe://delegrove/controller/"+strings.TrimPrefix(c.ExpectedBinding, "sha256:")+"/"+uuid.NewString())
	wrong := liveClientCert(t, controllerCA, controllerKey, "spiffe://delegrove/controller/"+strings.Repeat("a", 64)+"/"+uuid.NewString())
	workloadURI := fmt.Sprintf("spiffe://delegrove/installation/%s/pod/%s/execution/%s", strings.TrimPrefix(c.ExpectedBinding, "sha256:"), uuid.NewString(), uuid.NewString())
	work := liveClientCert(t, workloadCA, workloadKey, workloadURI)
	phase := liveClientCert(t, phaseCA, phaseKey, workloadURI)
	checkTLS := func() {
		control, transfer, inference := original.Controller, original.Transfer, original.Inference
		// Port-forward dials loopback inside its target Pod. The control
		// binds only its private Pod IP, so use a separate trusted fixed
		// relay (matching the chart's worker ingress labels) and preserve
		// the pinned service-IP TLS identity. Remove it before starting
		// the real worker Deployment.
		relayName, _ := relay(ns, "chart-control-probe-"+strings.ReplaceAll(uuid.NewString(), "-", "")[:10], map[string]string{"app.kubernetes.io/name": "delegrove-private", "app.kubernetes.io/instance": release, "app.kubernetes.io/component": "worker"}, 9444)
		defer func() {
			if e := admin.CoreV1().Pods(ns).Delete(ctx, relayName, meta.DeleteOptions{GracePeriodSeconds: livePtr(int64(0))}); e != nil {
				t.Error("fixture trusted relay removal failed")
			}
			for deadline := time.Now().Add(20 * time.Second); ; {
				_, e := admin.CoreV1().Pods(ns).Get(ctx, relayName, meta.GetOptions{})
				if apierrors.IsNotFound(e) {
					break
				}
				if e != nil || time.Now().After(deadline) || ctx.Err() != nil {
					t.Error("fixture trusted relay did not disappear")
					break
				}
				time.Sleep(250 * time.Millisecond)
			}
		}()
		control.Address = helmLiveForward(t, ctx, kubectl, kubeconfig, kubeContext, ns, "pod/"+relayName, 8443)
		transfer.Address = helmLiveForward(t, ctx, kubectl, kubeconfig, kubeContext, gatewayNS, "pod/"+phasePod, 8443)
		inference.Address = helmLiveForward(t, ctx, kubectl, kubeconfig, kubeContext, gatewayNS, "pod/"+inferPod, 8443)
		liveControlRequest(t, control, nil, http.MethodGet, "/odata/Sessions", 0)
		liveControlRequest(t, control, &wrong, http.MethodPost, "/odata/Sessions", 401)
		liveControlRequest(t, control, &good, http.MethodPost, "/odata/Sessions", 404)
		liveControlRequest(t, transfer, &phase, http.MethodGet, "/odata/Sessions", 404)
		liveControlRequest(t, transfer, &work, http.MethodGet, "/workspace/v1/stage", 0)
		liveControlRequest(t, inference, &work, http.MethodGet, "/v1/models", 401)
		liveControlRequest(t, inference, &phase, http.MethodGet, "/v1/models", 0)
	}
	checkTLS()
	install("--set", "worker.enabled=true")
	workerPod := readyPod("worker", "chart-worker-bundle")
	workerLog, e := admin.CoreV1().Pods(ns).GetLogs(workerPod.Name, &core.PodLogOptions{Container: "worker"}).DoRaw(ctx)
	must(t, e)
	if !bytes.Contains(workerLog, []byte("Disposable private workspace worker started")) {
		t.Fatal("worker live verification not observed")
	}
	empty()
	// The worker is now a real verified private Pod, with its own readiness
	// marker. No real session was admitted. Stop it before changing control.
	install("--set", "worker.enabled=false")
	for deadline := time.Now().Add(60 * time.Second); ; {
		list, e := admin.CoreV1().Pods(ns).List(ctx, meta.ListOptions{LabelSelector: "app.kubernetes.io/instance=" + release + ",app.kubernetes.io/component=worker"})
		must(t, e)
		if len(list.Items) == 0 {
			break
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			t.Fatal("worker was not stopped before control upgrade")
		}
		time.Sleep(250 * time.Millisecond)
	}
	empty()
	out, e := helmRun(ctx, "history", release, "-o", "json")
	must(t, e)
	var history []struct {
		Revision int    `json:"revision"`
		Status   string `json:"status"`
	}
	must(t, json.Unmarshal([]byte(out), &history))
	if len(history) == 0 || history[len(history)-1].Status != "deployed" {
		t.Fatal("missing verified rollback revision")
	}
	revision := fmt.Sprint(history[len(history)-1].Revision)
	if _, e = helmRun(ctx, "upgrade", release, chart, "-f", vfile, "--set", "control.bundleSecretRef=chart-bad-control", "--wait", "--timeout", "90s"); e == nil {
		t.Fatal("bad installation pin became Ready")
	}
	badPod := func() *core.Pod {
		list, e := admin.CoreV1().Pods(ns).List(ctx, meta.ListOptions{LabelSelector: "app.kubernetes.io/instance=" + release + ",app.kubernetes.io/component=control"})
		must(t, e)
		if len(list.Items) != 1 {
			t.Fatal("unexpected bad chart pod count")
		}
		return &list.Items[0]
	}()
	badRef := false
	for _, v := range badPod.Spec.Volumes {
		if v.Name == "input" && v.Secret != nil && v.Secret.SecretName == "chart-bad-control" {
			badRef = true
		}
	}
	if !badRef {
		t.Fatal("did not test replacement bad bundle")
	}
	slices, e := admin.DiscoveryV1().EndpointSlices(ns).List(ctx, meta.ListOptions{LabelSelector: "kubernetes.io/service-name=" + deploymentName})
	must(t, e)
	for _, slice := range slices.Items {
		for _, endpoint := range slice.Endpoints {
			if endpoint.Conditions.Ready != nil && *endpoint.Conditions.Ready {
				t.Fatal("bad control left a ready endpoint")
			}
		}
	}
	for _, cond := range badPod.Status.Conditions {
		if cond.Type == core.PodReady && cond.Status == core.ConditionTrue {
			t.Fatal("bad chart Pod became Ready")
		}
	}
	badLogs, e := admin.CoreV1().Pods(ns).GetLogs(badPod.Name, &core.PodLogOptions{Container: "control"}).DoRaw(ctx)
	if e != nil || !bytes.Contains(badLogs, []byte("disposable Kubernetes identities, access or installation preflight failed")) {
		badLogs, e = admin.CoreV1().Pods(ns).GetLogs(badPod.Name, &core.PodLogOptions{Container: "control", Previous: true}).DoRaw(ctx)
	}
	if e != nil || !bytes.Contains(badLogs, []byte("disposable Kubernetes identities, access or installation preflight failed")) {
		t.Fatal("bad pin did not reach actual fail-closed control preflight")
	}
	if out, e = helmRun(ctx, "rollback", release, revision, "--wait", "--timeout", "5m"); e != nil {
		t.Fatalf("same-schema chart rollback failed: %v %s", e, out)
	}
	if restored := readyPod("control", "chart-control-bundle"); restored.UID == badPod.UID {
		t.Fatal("rollback did not restore a new verified pod")
	}
	checkTLS()
	empty()
	if _, e = helmRun(ctx, "uninstall", release, "--wait", "--timeout", "75s"); e != nil {
		t.Fatal("chart cleanup failed")
	}
	// Check actual managed schema revision remains usable without migrations.
	must(t, model.RequireManagedSchema(db))
	pods, e := admin.CoreV1().Pods(c.Sandbox.Namespace).List(ctx, meta.ListOptions{})
	must(t, e)
	if len(pods.Items) != 0 {
		t.Fatal("chart startup left a sandbox pod")
	}
	t.Log("Actual installed private Helm control/worker: live preflight, gateway mTLS relays, independent roles, bad pin fail-closed, same-schema rollback and clean drain; no dispatch")
}
