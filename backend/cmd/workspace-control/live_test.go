package main

// This test uses only the explicitly named hosted, disposable kind node and
// PostgreSQL job service. It runs the actual executable, not an in-process
// controller, using three separately issued service-account tokens and the
// reviewed PostgreSQL role. No upstream or reusable user credential is used.
import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	admission "k8s.io/api/admissionregistration/v1"
	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	storage "k8s.io/api/storage/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	clientapi "k8s.io/client-go/tools/clientcmd/api"
)

func livePtr[T any](v T) *T { return &v }

func fixtureLiveControlDB(t *testing.T, pgURL string) (string, string) {
	t.Helper()
	pg, e := url.Parse(pgURL)
	must(t, e)
	expected := os.Getenv("DELEGROVE_WORKSPACE_LIVE_PG_IP")
	if ip := net.ParseIP(expected); ip == nil || !ip.IsPrivate() || pg.Scheme != "postgres" || pg.Hostname() != expected || pg.Port() != "5432" || pg.Path != "/delegrove_test" || pg.User == nil || pg.User.Username() != "delegrove_test" {
		t.Fatal("only the disposable PostgreSQL job service is allowed")
	}
	if pw, ok := pg.User.Password(); !ok || pw != "ephemeral-ci-only" {
		t.Fatal("unexpected disposable DB identity")
	}
	admin, e := gorm.Open(postgres.Open(pg.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if e != nil {
		t.Fatal("cannot connect disposable DB")
	}
	pool, e := admin.DB()
	must(t, e)
	t.Cleanup(func() { _ = pool.Close() })
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")
	schema, role, pw := "control_fixture_"+suffix, "control_role_"+suffix, strings.ReplaceAll(uuid.NewString(), "-", "")
	must(t, admin.Exec("CREATE SCHEMA "+schema).Error)
	t.Cleanup(func() {
		if e := admin.Exec("DROP SCHEMA " + schema + " CASCADE").Error; e != nil {
			t.Error("fixture schema cleanup failed")
		}
	})
	must(t, admin.Exec("CREATE ROLE "+role+" LOGIN PASSWORD '"+pw+"' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").Error)
	t.Cleanup(func() {
		if e := admin.Exec("DROP OWNED BY " + role).Error; e != nil {
			t.Error("fixture role grants cleanup failed")
		}
		if e := admin.Exec("DROP ROLE " + role).Error; e != nil {
			t.Error("fixture role cleanup failed")
		}
	})
	q := pg.Query()
	q.Set("search_path", schema)
	pg.RawQuery = q.Encode()
	migration, e := gorm.Open(postgres.Open(pg.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if e != nil {
		t.Fatal("cannot connect fixture migration")
	}
	mp, e := migration.DB()
	must(t, e)
	defer mp.Close()
	must(t, model.MigrateManaged(migration))
	must(t, admin.Exec("GRANT USAGE ON SCHEMA "+schema+" TO "+role).Error)
	grant, e := os.ReadFile("../../../scripts/workspace-control-grants.sql")
	must(t, e)
	var lines []string
	for _, line := range strings.Split(string(grant), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "--") {
			lines = append(lines, line)
		}
	}
	must(t, migration.Transaction(func(tx *gorm.DB) error {
		for _, stmt := range strings.Split(strings.Join(lines, "\n"), ";") {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" || stmt == "BEGIN" || stmt == "COMMIT" {
				continue
			}
			if e := tx.Exec(strings.ReplaceAll(stmt, "delegrove_workspace_control", role)).Error; e != nil {
				return errors.New("fixture role grant failed")
			}
		}
		return nil
	}))
	pg.User = url.UserPassword(role, pw)
	return pg.String(), role
}

func liveControlObjects(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, objects []runtime.Object) {
	t.Helper()
	for _, obj := range objects {
		var e error
		switch v := obj.(type) {
		case *rbac.Role:
			_, e = admin.RbacV1().Roles(v.Namespace).Create(ctx, v, meta.CreateOptions{})
		case *rbac.RoleBinding:
			_, e = admin.RbacV1().RoleBindings(v.Namespace).Create(ctx, v, meta.CreateOptions{})
		case *rbac.ClusterRole:
			_, e = admin.RbacV1().ClusterRoles().Create(ctx, v, meta.CreateOptions{})
		case *rbac.ClusterRoleBinding:
			_, e = admin.RbacV1().ClusterRoleBindings().Create(ctx, v, meta.CreateOptions{})
		default:
			continue
		}
		must(t, e)
	}
}

func liveClientCert(t *testing.T, ca *x509.Certificate, signer *ecdsa.PrivateKey, uri string) tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	u, e := url.Parse(uri)
	must(t, e)
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	must(t, e)
	leaf := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(20 * time.Minute), URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, e := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, signer)
	must(t, e)
	return tls.Certificate{Certificate: [][]byte{der, ca.Raw}, PrivateKey: key}
}

func liveControlRequest(t *testing.T, c listenerConfig, cert *tls.Certificate, method, path string, want int, payload ...string) {
	t.Helper()
	raw, e := os.ReadFile(c.CAFile)
	must(t, e)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		t.Fatal("missing fixture CA")
	}
	target, e := url.Parse(c.Origin)
	must(t, e)
	tc := &tls.Config{RootCAs: roots, ServerName: target.Hostname(), MinVersion: tls.VersionTLS12}
	if cert != nil {
		tc.Certificates = []tls.Certificate{*cert}
	}
	tr := &http.Transport{TLSClientConfig: tc, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, c.Address)
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// GET probes must have no request body; otherwise the stage handler
	// rejects the request shape before it can check the phase credential.
	body := ""
	if method == http.MethodPost {
		body = "{}"
	}
	if len(payload) == 1 {
		body = payload[0]
	}
	req, e := http.NewRequestWithContext(t.Context(), method, c.Origin+path, bytes.NewBufferString(body))
	must(t, e)
	req.Header.Set("Content-Type", "application/json")
	r, e := client.Do(req)
	if want == 0 {
		if e == nil {
			r.Body.Close()
			t.Fatal("missing or foreign TLS credential accepted")
		}
		return
	}
	must(t, e)
	r.Body.Close()
	if r.StatusCode != want {
		t.Fatalf("private listener %s %s: got %d want %d", method, path, r.StatusCode, want)
	}
}

// The archive contains only bounded, explicitly generated fixture files,
// all relative to its private directory. Preserve restrictive permissions
// and use the root identity of the disposable kind node.
func protectedControlFixtureArchive(t *testing.T, dir string) []byte {
	t.Helper()
	var combined bytes.Buffer
	archive := tar.NewWriter(&combined)
	must(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == dir {
			return nil
		}
		info, e := d.Info()
		if e != nil {
			return e
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return errors.New("unexpected fixture file type")
		}
		rel, e := filepath.Rel(dir, path)
		if e != nil {
			return e
		}
		if filepath.IsAbs(rel) || strings.HasPrefix(rel, "..") || info.Size() > 1<<20 || combined.Len() > 2<<20 {
			return errors.New("invalid fixture path or size")
		}
		header, e := tar.FileInfoHeader(info, "")
		if e != nil {
			return e
		}
		header.Name = filepath.ToSlash(rel)
		header.Mode = int64(info.Mode().Perm())
		header.Uid, header.Gid, header.Uname, header.Gname = 0, 0, "", ""
		if e = archive.WriteHeader(header); e != nil {
			return e
		}
		if info.Mode().IsRegular() {
			data, e := os.ReadFile(path)
			if e != nil {
				return e
			}
			defer clear(data)
			_, e = archive.Write(data)
			return e
		}
		return nil
	}))
	must(t, archive.Close())
	return combined.Bytes()
}

func TestControlFixtureArchivePreservesPrivateModes(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "fixture-key"), []byte("synthetic"), 0600)
	must(t, os.Mkdir(filepath.Join(dir, "transfer"), 0700))
	raw := protectedControlFixtureArchive(t, dir)
	defer clear(raw)
	r := tar.NewReader(bytes.NewReader(raw))
	h, e := r.Next()
	must(t, e)
	if h.Name != "fixture-key" || h.Mode != 0600 || h.Uid != 0 || h.Gid != 0 {
		t.Fatal("fixture key archive mode/identity mismatch")
	}
	b, e := io.ReadAll(r)
	must(t, e)
	if string(b) != "synthetic" {
		t.Fatal("fixture key content mismatch")
	}
	h, e = r.Next()
	must(t, e)
	if h.Name != "transfer" || h.Typeflag != tar.TypeDir || h.Mode != 0700 {
		t.Fatal("fixture transfer directory is not private")
	}
	if _, e = r.Next(); e != io.EOF {
		t.Fatal("unexpected archive object")
	}
}

func TestControlLiveStandaloneProcess(t *testing.T) {
	node := os.Getenv("DELEGROVE_WORKSPACE_LIVE_PROCESS_NODE")
	if node == "" {
		t.Skip("requires disposable hosted workspace cluster")
	}
	run := os.Getenv("GITHUB_RUN_ID") + "-" + os.Getenv("GITHUB_RUN_ATTEMPT")
	expected := "delegrove-workspace-ci-" + run + "-control-plane"
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || !regexp.MustCompile(`^[0-9]+-[0-9]+$`).MatchString(run) || node != expected {
		t.Fatal("only the disposable hosted node is supported")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Minute)
	defer cancel()
	outer, e := clientcmd.LoadFromFile(os.Getenv("DELEGROVE_WORKSPACE_FIXTURE_KUBECONFIG"))
	must(t, e)
	contextName := "kind-" + strings.TrimSuffix(node, "-control-plane")
	if outer.CurrentContext != contextName || len(outer.Contexts) != 1 || len(outer.Clusters) != 1 || len(outer.AuthInfos) != 1 {
		t.Fatal("unexpected fixture kubeconfig")
	}
	cfg, e := clientcmd.NewNonInteractiveClientConfig(*outer, contextName, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
	must(t, e)
	origin, e := url.Parse(cfg.Host)
	must(t, e)
	if ip := net.ParseIP(origin.Hostname()); origin.Scheme != "https" || ip == nil || !ip.IsLoopback() || cfg.Insecure || len(cfg.CAData) == 0 {
		t.Fatal("unexpected outer API")
	}
	cfg.Timeout = 10 * time.Second
	admin, e := kubernetes.NewForConfig(cfg)
	must(t, e)
	nodes, e := admin.CoreV1().Nodes().List(ctx, meta.ListOptions{})
	must(t, e)
	if len(nodes.Items) != 1 || nodes.Items[0].Name != node || nodes.Items[0].Labels["delegrove.io/workspace-ci"] != "true" {
		t.Fatal("wrong cluster")
	}
	raw, e := clientcmd.LoadFromFile(os.Getenv("DELEGROVE_WORKSPACE_LIVE_INTERNAL_KUBECONFIG"))
	must(t, e)
	if raw.CurrentContext != contextName || len(raw.Contexts) != 1 || len(raw.Clusters) != 1 || len(raw.AuthInfos) != 1 {
		t.Fatal("unexpected internal kubeconfig")
	}
	inside, e := clientcmd.NewNonInteractiveClientConfig(*raw, contextName, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
	must(t, e)
	inOrigin, e := url.Parse(inside.Host)
	must(t, e)
	if inOrigin.Scheme != "https" || inOrigin.Hostname() != node || inOrigin.Port() != "6443" || inside.Insecure || !bytes.Equal(inside.CAData, cfg.CAData) {
		t.Fatal("unexpected inner runner API")
	}
	// All credentials are issued for this exact synthetic namespace and node.
	c := fixtureConfig(t)
	dir := filepath.Dir(c.RunnerAPICAFile)
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	image := os.Getenv("DELEGROVE_WORKSPACE_LIVE_PROBE_IMAGE")
	if !strings.HasPrefix(image, "delegrove-workspace-ci-"+run+"-registry:5000/") || !strings.Contains(image, "@sha256:") {
		t.Fatal("not a pinned local probe")
	}
	gatewayNS := "delegrove-workspace-gateways"
	c.RuntimeImages = kube.WorkspaceRuntimeImages{Transfer: os.Getenv("DELEGROVE_WORKSPACE_LIVE_TRANSFER_IMAGE"), Agent: os.Getenv("DELEGROVE_WORKSPACE_LIVE_AGENT_IMAGE"), Bridge: os.Getenv("DELEGROVE_WORKSPACE_LIVE_BRIDGE_IMAGE")}
	c.Sandbox = kube.Policy{Namespace: "delegrove-sandbox-control-" + suffix, RuntimeClass: "delegrove-workspace-gvisor", Handler: "runsc", Pool: "workspace-ci", ProbeImage: image, PIDLimit: 128, Routes: []kube.Route{{Name: "artifact", Namespace: gatewayNS, Port: 8443}, {Name: "broker", Namespace: gatewayNS, Port: 8443}}}
	c.ControlNamespace = "delegrove-workspace-control-" + suffix
	trusted := "delegrove-trusted-control-" + suffix
	c.ManagementAccount = account{trusted, "manager"}
	c.InspectionAccount = account{trusted, "inspector"}
	c.ProbeAccount = account{trusted, "probe"}
	ns, e := admin.CoreV1().Namespaces().Create(ctx, c.Sandbox.NamespaceObject(), meta.CreateOptions{})
	must(t, e)
	control, e := admin.CoreV1().Namespaces().Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: c.ControlNamespace, Labels: map[string]string{"delegrove.io/workspace-control": "true"}}}, meta.CreateOptions{})
	must(t, e)
	_, e = admin.CoreV1().Namespaces().Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: trusted}}, meta.CreateOptions{})
	must(t, e)
	c.ControlNamespaceUID = control.UID
	_, e = admin.CoreV1().ServiceAccounts(ns.Name).Create(ctx, c.Sandbox.WorkloadAccount(), meta.CreateOptions{})
	must(t, e)
	for _, p := range c.Sandbox.NetworkPolicies() {
		_, e = admin.NetworkingV1().NetworkPolicies(ns.Name).Create(ctx, p, meta.CreateOptions{})
		must(t, e)
	}
	_, e = admin.SchedulingV1().PriorityClasses().Create(ctx, c.Sandbox.PriorityClass(), meta.CreateOptions{})
	must(t, e)
	class, e := admin.StorageV1().StorageClasses().Create(ctx, &storage.StorageClass{ObjectMeta: meta.ObjectMeta{Name: "delegrove-control-" + suffix}, Provisioner: "hostpath.csi.k8s.io", Parameters: map[string]string{"csi.storage.k8s.io/fstype": "ext4"}, ReclaimPolicy: livePtr(core.PersistentVolumeReclaimDelete), VolumeBindingMode: livePtr(storage.VolumeBindingImmediate), AllowVolumeExpansion: livePtr(false)}, meta.CreateOptions{})
	must(t, e)
	driver, e := admin.StorageV1().CSIDrivers().Get(ctx, class.Provisioner, meta.GetOptions{})
	must(t, e)
	pin, e := kube.InspectWorkspaceStorage(class, driver, "ext4", 1024)
	must(t, e)
	c.StorageTemplate = kube.WorkspacePlan{Namespace: ns.Name, NamespaceUID: ns.UID, Storage: pin}
	c.ExpectedBinding, e = kube.InstallationBinding(c.Sandbox, string(ns.UID), inside.CAData)
	must(t, e)
	c.RunnerAPIOrigin = inside.Host
	c.ProbeContext = contextName
	c.RunnerAPICAFile = put(t, c.RunnerAPICAFile, inside.CAData, 0600)
	c.HostObservations = "/var/lib/delegrove-host-evidence/observations.jsonl"
	c.AllowCanaries = strings.Split(os.Getenv("DELEGROVE_WORKSPACE_LIVE_PROBE_ALLOW"), ",")
	c.DenyCanaries = strings.Split(os.Getenv("DELEGROVE_WORKSPACE_LIVE_PROBE_DENY"), ",")
	token := func(a account) string {
		_, e := admin.CoreV1().ServiceAccounts(a.Namespace).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: a.Name}}, meta.CreateOptions{})
		must(t, e)
		tok, e := admin.CoreV1().ServiceAccounts(a.Namespace).CreateToken(ctx, a.Name, &auth.TokenRequest{Spec: auth.TokenRequestSpec{Audiences: []string{c.APIAudience}, ExpirationSeconds: livePtr(int64(1800))}}, meta.CreateOptions{})
		must(t, e)
		if tok.Status.Token == "" || time.Until(tok.Status.ExpirationTimestamp.Time) < 15*time.Minute {
			t.Fatal("missing/short-lived fixture token")
		}
		return tok.Status.Token
	}
	put(t, c.ManagementTokenFile, []byte(token(c.ManagementAccount)), 0600)
	put(t, c.InspectionTokenFile, []byte(token(c.InspectionAccount)), 0600)
	probeConfig := clientapi.Config{CurrentContext: contextName, Contexts: map[string]*clientapi.Context{contextName: {Cluster: "fixture", AuthInfo: "probe"}}, Clusters: map[string]*clientapi.Cluster{"fixture": {Server: inside.Host, CertificateAuthorityData: inside.CAData}}, AuthInfos: map[string]*clientapi.AuthInfo{"probe": {Token: token(c.ProbeAccount)}}}
	probeRaw, e := clientcmd.Write(probeConfig)
	must(t, e)
	put(t, c.ProbeKubeconfig, probeRaw, 0600)
	manager, e := kube.WorkspaceManagementAccessObjects(c.StorageTemplate, c.ControlNamespace, c.ControlNamespaceUID, trusted, c.ManagementAccount.Name)
	must(t, e)
	inspection, e := kube.WorkspaceInspectionAccessObjects(c.StorageTemplate, trusted, c.InspectionAccount.Name)
	must(t, e)
	probe, e := c.Sandbox.Objects(trusted, c.ProbeAccount.Name)
	must(t, e)
	liveControlObjects(t, ctx, admin, append(append(manager, inspection...), probe...))
	// The node's private docker network is reachable only from this fixture.
	ipRaw, e := exec.CommandContext(ctx, "docker", "inspect", "--format", `{{(index .NetworkSettings.Networks "kind").IPAddress}}`, node).Output()
	must(t, e)
	nodeIP := strings.TrimSpace(string(ipRaw))
	if ip := net.ParseIP(nodeIP); ip == nil || !ip.IsPrivate() {
		t.Fatal("not a private kind node address")
	}
	endpoint := func(route string) string {
		p, e := admin.CoreV1().Pods(gatewayNS).Get(ctx, route+"-relay", meta.GetOptions{})
		must(t, e)
		if ip := net.ParseIP(p.Status.PodIP); ip == nil || !ip.IsPrivate() || p.Labels[kube.RouteLabel] != route || p.Status.Phase != core.PodRunning {
			t.Fatal("invalid fixture route")
		}
		return p.Status.PodIP
	}
	phaseIP, inferenceIP := endpoint("artifact"), endpoint("broker")
	c.Controller = fixtureServer(t, dir, "live-control", net.JoinHostPort(nodeIP, "19444"), "https://"+net.JoinHostPort(nodeIP, "19444"), nodeIP)
	c.Transfer = fixtureServer(t, dir, "live-transfer", net.JoinHostPort(nodeIP, "19443"), "https://"+net.JoinHostPort(phaseIP, "8443"), phaseIP)
	c.Inference = fixtureServer(t, dir, "live-inference", net.JoinHostPort(nodeIP, "18443"), "https://"+net.JoinHostPort(inferenceIP, "8443"), inferenceIP)
	// Separate client roots, with private signing keys used only by this test.
	controllerCA, controllerKey, controllerRaw := fixtureCA(t)
	put(t, c.ControllerCAFile, controllerRaw, 0600)
	workloadCA, workloadKey, workloadRaw := fixtureCA(t)
	put(t, c.WorkloadCAFile, workloadRaw, 0600)
	put(t, c.WorkloadKeyFile, keyPEM(t, workloadKey), 0600)
	phaseCA, phaseKey, phaseRaw := fixtureCA(t)
	put(t, c.PhaseCAFile, phaseRaw, 0600)
	put(t, c.PhaseKeyFile, keyPEM(t, phaseKey), 0600)
	dsn, role := fixtureLiveControlDB(t, os.Getenv("DELEGROVE_TEST_POSTGRES"))
	c.DatabaseRole = role
	// Test the real startup path: negative storage pin first, then a verified
	// live startup. Mount only the generated private files, not admin config.
	configPath := filepath.Join(dir, "control.json")
	badPath := filepath.Join(dir, "bad-control.json")
	bad := c
	bad.StorageTemplate.NamespaceUID = control.UID
	bad.ControlNamespaceUID = ns.UID
	// Both are well-formed UUIDs, but map to the wrong live namespaces.
	b, e := json.Marshal(bad)
	must(t, e)
	put(t, badPath, b, 0600)
	b, e = json.Marshal(c)
	must(t, e)
	put(t, configPath, b, 0600)
	must(t, exec.CommandContext(ctx, "docker", "exec", node, "mkdir", "-p", dir).Run())
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		_ = exec.CommandContext(cleanup, "docker", "exec", node, "rm", "-rf", "--", dir).Run()
	}()
	// Stream the generated fixture rather than relying on docker cp to
	// resolve the host test directory. No host admin kubeconfig is included.
	rawArchive := protectedControlFixtureArchive(t, dir)
	defer clear(rawArchive)
	copyFiles := exec.CommandContext(ctx, "docker", "exec", "-i", node, "sh", "-ec", `umask 077; chmod 700 "$1"; tar -xf - -C "$1"`, "fixture", dir)
	copyFiles.Stdin = bytes.NewReader(rawArchive)
	if output, e := copyFiles.CombinedOutput(); e != nil {
		t.Fatalf("protected fixture transfer failed: %v (%s)", e, output)
	}

	const binary = "/usr/local/bin/delegrove-fixture-workspace-control"
	closed := func() {
		for _, l := range []listenerConfig{c.Controller, c.Transfer, c.Inference} {
			conn, e := net.DialTimeout("tcp", l.Address, 300*time.Millisecond)
			if e == nil {
				conn.Close()
				t.Fatal("private listener opened before successful preflight or after exit")
			}
		}
	}
	closed()
	failed := exec.CommandContext(ctx, "docker", "exec", "-e", "WORKSPACE_CONTROL_DATABASE_URL", node, binary, "--config", badPath, "--confirm-disposable")
	failed.Env = append(os.Environ(), "WORKSPACE_CONTROL_DATABASE_URL="+dsn)
	output, e := failed.CombinedOutput()
	if e == nil || !strings.Contains(string(output), "disposable Kubernetes identities, access or installation preflight failed") {
		t.Fatalf("bad pin did not fail closed: %v %s", e, output)
	}
	closed()
	// Good pins are insufficient without the independently installed guard.
	failed = exec.CommandContext(ctx, "docker", "exec", "-e", "WORKSPACE_CONTROL_DATABASE_URL", node, binary, "--config", configPath, "--confirm-disposable")
	failed.Env = append(os.Environ(), "WORKSPACE_CONTROL_DATABASE_URL="+dsn)
	output, e = failed.CombinedOutput()
	if e == nil || !strings.Contains(string(output), "disposable Kubernetes identities, access or installation preflight failed") {
		t.Fatalf("missing admission guard did not fail closed: %v %s", e, output)
	}
	closed()
	admissionObjects, e := kube.WorkspaceManagementAdmissionObjects(c.StorageTemplate, c.ControlNamespace, c.ControlNamespaceUID, trusted, c.ManagementAccount.Name)
	must(t, e)
	markedNamespace, e := admin.CoreV1().Namespaces().Get(ctx, ns.Name, meta.GetOptions{})
	must(t, e)
	if markedNamespace.UID != ns.UID {
		t.Fatal("fixture namespace UID changed")
	}
	markedNamespace.Labels[kube.WorkspaceRuntimeUIDLabel] = string(ns.UID)
	_, e = admin.CoreV1().Namespaces().Update(ctx, markedNamespace, meta.UpdateOptions{})
	must(t, e)
	runtimeObjects, e := kube.WorkspaceRuntimeAdmissionObjects(c.Sandbox, c.RuntimeImages, c.StorageTemplate, c.ControlNamespace, c.ControlNamespaceUID, c.ProbeAccount.Namespace, c.ProbeAccount.Name)
	must(t, e)
	admissionObjects = append(admissionObjects, runtimeObjects...)
	for _, o := range admissionObjects {
		switch v := o.(type) {
		case *admission.ValidatingAdmissionPolicy:
			_, e = admin.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, v, meta.CreateOptions{})
		case *admission.ValidatingAdmissionPolicyBinding:
			_, e = admin.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, v, meta.CreateOptions{})
		default:
			t.Fatal("unexpected admission fixture type")
		}
		must(t, e)
	}
	reader := kube.WorkspaceAdmissionReader{Policies: admin.AdmissionregistrationV1().ValidatingAdmissionPolicies(), Bindings: admin.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings()}
	deadline := time.Now().Add(60 * time.Second)
	for reader.Check(ctx, admissionObjects) != nil {
		if time.Now().After(deadline) || ctx.Err() != nil {
			for _, o := range admissionObjects {
				if v, ok := o.(*admission.ValidatingAdmissionPolicy); ok {
					p, _ := admin.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, v.Name, meta.GetOptions{})
					if p != nil {
						t.Logf("admission policy type checking: %+v", p.Status.TypeChecking)
					}
				}
			}
			t.Fatal("admission guard did not become ready")
		}
		time.Sleep(time.Second)
	}
	pidFile := filepath.Join(dir, "process.pid")
	logFile, e := os.CreateTemp(t.TempDir(), "control-process-*.log")
	must(t, e)
	defer logFile.Close()
	cmd := exec.CommandContext(ctx, "docker", "exec", "-e", "WORKSPACE_CONTROL_DATABASE_URL", node, "sh", "-ec", `umask 077; echo $$ > "$1"; exec "$2" --config "$3" --confirm-disposable`, "fixture", pidFile, binary, configPath)
	cmd.Env = append(os.Environ(), "WORKSPACE_CONTROL_DATABASE_URL="+dsn)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	must(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	joined := false
	logText := func() string { out, _ := os.ReadFile(logFile.Name()); return string(out) }
	stop := func() {
		if joined {
			return
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		s := exec.CommandContext(cleanup, "docker", "exec", node, "sh", "-ec", `if test -f "$1"; then p="$(cat "$1")"; case "$p" in (*[!0-9]*|"") exit 1;; esac; if test "$(readlink "/proc/$p/exe" 2>/dev/null || true)" = "$2"; then kill -TERM "$p"; fi; rm -f -- "$1"; fi`, "fixture", pidFile, binary)
		if e := s.Run(); e != nil {
			t.Error("failed to stop exact disposable control")
		}
		select {
		case e := <-done:
			joined = true
			if e != nil {
				t.Errorf("control process exit: %v\n%s", e, logText())
			}
		case <-cleanup.Done():
			t.Error("control did not stop")
			_ = cmd.Process.Kill()
			<-done
			joined = true
		}
	}
	defer stop()
	for {
		select {
		case e := <-done:
			joined = true
			t.Fatalf("control stopped before startup: %v\n%s", e, logText())
		case <-ctx.Done():
			t.Fatalf("control startup timed out\n%s", logText())
		default:
		}
		if strings.Contains(logText(), "Disposable private control, phase and inference listeners started") {
			break
		}
		// Before the verifier succeeds no socket may be bound. Once it has
		// succeeded, binding all three sockets precedes the final log marker.
		if !strings.Contains(logText(), "Synthetic verification passed for this installation") {
			closed()
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !strings.Contains(logText(), "Synthetic verification passed for this installation") {
		t.Fatal("no real startup verification")
	}
	binding := strings.TrimPrefix(c.ExpectedBinding, "sha256:")
	good := liveClientCert(t, controllerCA, controllerKey, "spiffe://delegrove/controller/"+binding+"/"+uuid.NewString())
	wrong := liveClientCert(t, controllerCA, controllerKey, "spiffe://delegrove/controller/"+strings.Repeat("a", 64)+"/"+uuid.NewString())
	workloadURI := fmt.Sprintf("spiffe://delegrove/installation/%s/pod/%s/execution/%s", binding, uuid.NewString(), uuid.NewString())
	work := liveClientCert(t, workloadCA, workloadKey, workloadURI)
	phase := liveClientCert(t, phaseCA, phaseKey, workloadURI) // wrong phase purpose, valid TLS issuer
	for _, l := range []listenerConfig{c.Controller, c.Transfer, c.Inference} {
		liveControlRequest(t, l, nil, http.MethodGet, "/odata/Sessions", 0)
	}
	liveControlRequest(t, c.Controller, &wrong, http.MethodPost, "/odata/Sessions", 401)
	liveControlRequest(t, c.Controller, &good, http.MethodPost, "/odata/Sessions", 404)
	liveControlRequest(t, c.Controller, &good, http.MethodPost, "/v1/models", 404)
	liveControlRequest(t, c.Controller, &good, http.MethodPost, "/internal/workspaces/agent-input", 403, fmt.Sprintf(`{"execution_id":"%s","session_id":"%s","fence":1}`, uuid.NewString(), uuid.NewString()))
	liveControlRequest(t, c.Transfer, &work, http.MethodGet, "/workspace/v1/stage", 0)
	liveControlRequest(t, c.Transfer, &phase, http.MethodGet, "/odata/Sessions", 404)
	// Independently assert malformed request rejection and the bodyless
	// request\'s phase-purpose authentication check.
	liveControlRequest(t, c.Transfer, &phase, http.MethodGet, "/workspace/v1/stage", 400, "{}")
	liveControlRequest(t, c.Transfer, &phase, http.MethodGet, "/workspace/v1/stage", 401)
	liveControlRequest(t, c.Inference, &phase, http.MethodGet, "/v1/models", 0)
	liveControlRequest(t, c.Inference, &work, http.MethodGet, "/v1/models", 401)
	stop()
	closed()
	pods, e := admin.CoreV1().Pods(c.Sandbox.Namespace).List(ctx, meta.ListOptions{})
	must(t, e)
	if len(pods.Items) != 0 {
		t.Fatal("startup probe pods were not reclaimed")
	}
	t.Log("Actual standalone private control process: restricted DB and independent K8s identities, rejected stale pins, six live probes, distinct TLS route boundaries, clean shutdown")
	t.Run("private-helm", func(t *testing.T) {
		testInstalledPrivateHelm(t, admin, c, controllerCA, controllerKey, workloadCA, workloadKey, phaseCA, phaseKey, node, nodeIP, dsn)
	})
}
