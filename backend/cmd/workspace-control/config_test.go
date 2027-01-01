package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/broker"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientapi "k8s.io/client-go/tools/clientcmd/api"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func put(t *testing.T, path string, b []byte, mode os.FileMode) string {
	t.Helper()
	must(t, os.WriteFile(path, b, mode))
	return path
}
func certPEM(raw []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
}
func keyPEM(t *testing.T, key *ecdsa.PrivateKey) []byte {
	raw, e := x509.MarshalPKCS8PrivateKey(key)
	must(t, e)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
}
func fixtureCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(4 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	must(t, e)
	parsed, e := x509.ParseCertificate(der)
	must(t, e)
	return parsed, key, certPEM(der)
}
func fixtureServer(t *testing.T, dir, name, addr, origin, ip string) listenerConfig {
	t.Helper()
	ca, caKey, rawCA := fixtureCA(t)
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(3 * time.Hour), IPAddresses: []net.IP{net.ParseIP(ip)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	must(t, e)
	return listenerConfig{Address: addr, Origin: origin, CertificateFile: put(t, filepath.Join(dir, name+"-cert"), certPEM(raw), 0600), KeyFile: put(t, filepath.Join(dir, name+"-key"), keyPEM(t, key), 0600), CAFile: put(t, filepath.Join(dir, name+"-ca"), rawCA, 0600)}
}
func fixtureConfig(t *testing.T) config {
	t.Helper()
	dir := t.TempDir()
	_, _, runnerCA := fixtureCA(t)
	_, _, controllerCA := fixtureCA(t)
	_, workloadKey, workloadCA := fixtureCA(t)
	_, phaseKey, phaseCA := fixtureCA(t)
	sandbox := kube.Policy{Namespace: "delegrove-sandbox-control-fixture", RuntimeClass: "delegrove-gvisor", Handler: "runsc", Pool: "fixture-pool", ProbeImage: "registry.example.test/probe@sha256:" + strings.Repeat("a", 64), PIDLimit: 64, Routes: []kube.Route{{Name: "artifact", Namespace: "delegrove-gateways", Port: 9443}, {Name: "broker", Namespace: "delegrove-gateways", Port: 8443}}}
	storage := kube.WorkspacePlan{Namespace: sandbox.Namespace, NamespaceUID: types.UID(uuid.NewString()), Storage: kube.WorkspaceStorage{ClassName: "workspace-fixture", ClassUID: types.UID(uuid.NewString()), ClassDigest: strings.Repeat("a", 64), DriverName: "fixture.csi.example", DriverUID: types.UID(uuid.NewString()), DriverDigest: strings.Repeat("b", 64), Filesystem: "ext4", MaxMiB: 1024}}
	c := config{ExpectedBinding: "sha256:" + strings.Repeat("b", 64), Sandbox: sandbox, RuntimeImages: kube.WorkspaceRuntimeImages{Transfer: "registry.example.test/delegrove/transfer@sha256:" + strings.Repeat("c", 64), Agent: "registry.example.test/delegrove/agent@sha256:" + strings.Repeat("d", 64), Bridge: "registry.example.test/delegrove/bridge@sha256:" + strings.Repeat("e", 64)}, StorageTemplate: storage, ControlNamespace: "delegrove-workspace-control-fixture", ControlNamespaceUID: types.UID(uuid.NewString()), ManagementAccount: account{"trusted-fixture", "manager"}, InspectionAccount: account{"trusted-fixture", "inspection"}, ProbeAccount: account{"trusted-fixture", "probe"}, RunnerAPIOrigin: "https://127.0.0.1:6443", RunnerAPICAFile: put(t, filepath.Join(dir, "runner-ca"), runnerCA, 0600), ManagementTokenFile: put(t, filepath.Join(dir, "manage-token"), []byte("synthetic-management-token"), 0600), InspectionTokenFile: put(t, filepath.Join(dir, "inspect-token"), []byte("synthetic-inspection-token"), 0600), ProbeContext: "fixture", HostObservations: put(t, filepath.Join(dir, "host-evidence"), []byte("synthetic fixture only\n"), 0600), AllowCanaries: []string{"10.0.0.2:9443", "10.0.0.3:8443"}, DenyCanaries: []string{"10.0.0.4:8443"}, APIAudience: "https://kubernetes.default.svc.cluster.local", APIQPS: 20, APIBurst: 40, ManagementConcurrency: 4, DatabaseRole: "delegrove_workspace_control", ControllerCAFile: put(t, filepath.Join(dir, "controller-ca"), controllerCA, 0600), WorkloadCAFile: put(t, filepath.Join(dir, "workload-ca"), workloadCA, 0600), WorkloadKeyFile: put(t, filepath.Join(dir, "workload-key"), keyPEM(t, workloadKey), 0600), PhaseCAFile: put(t, filepath.Join(dir, "phase-ca"), phaseCA, 0600), PhaseKeyFile: put(t, filepath.Join(dir, "phase-key"), keyPEM(t, phaseKey), 0600), Controller: fixtureServer(t, dir, "control-listener", "127.0.0.1:19444", "https://127.0.0.1:19444", "127.0.0.1"), Transfer: fixtureServer(t, dir, "transfer", "127.0.0.1:19443", "https://10.0.0.2:9443", "10.0.0.2"), Inference: fixtureServer(t, dir, "inference", "127.0.0.1:18443", "https://10.0.0.3:8443", "10.0.0.3"), VaultOrigin: "https://vault.example.test", VaultMount: "secret", VaultTokenFile: put(t, filepath.Join(dir, "vault-token"), []byte("synthetic-vault-token"), 0600), InferenceConnection: "litellm-personal", TransferParent: filepath.Join(dir, "transfer-scratch")}
	must(t, os.Mkdir(c.TransferParent, 0700))
	raw := clientapi.Config{CurrentContext: c.ProbeContext, Contexts: map[string]*clientapi.Context{c.ProbeContext: {Cluster: "fixture", AuthInfo: "probe"}}, Clusters: map[string]*clientapi.Cluster{"fixture": {Server: c.RunnerAPIOrigin, CertificateAuthorityData: runnerCA}}, AuthInfos: map[string]*clientapi.AuthInfo{"probe": {Token: "synthetic-probe-token"}}}
	encoded, e := clientcmd.Write(raw)
	must(t, e)
	c.ProbeKubeconfig = put(t, filepath.Join(dir, "probe.yaml"), encoded, 0600)
	owner, team := uuid.New(), uuid.New()
	policy := broker.Policy{Bindings: []broker.Binding{{Provider: "litellm", Name: "litellm-personal", Label: "Model", Audience: "https://model.example.test", ModelAliases: map[string]string{"small": "fixture-model"}, Mappings: []broker.Mapping{{OwnerID: owner, TeamID: team, Subject: "synthetic-user", Team: "synthetic-team"}}}, {Provider: "github-app", Name: "github-personal", Label: "Source", Audience: "https://api.github.com", Mappings: []broker.Mapping{{OwnerID: owner, TeamID: team, Subject: "1", GitHubRepositories: []artifact.GitHubBinding{{UserID: 1, AppID: 9, InstallationID: 101, OwnerID: 10, RepositoryID: 1001, Owner: "fixture", Repository: "repo", Branch: "main"}}}}}}}
	policyBytes, e := json.Marshal(policy)
	must(t, e)
	c.BrokerPolicyFile = put(t, filepath.Join(dir, "broker-policy"), policyBytes, 0600)
	key := make([]byte, 32)
	_, e = rand.Read(key)
	must(t, e)
	rawKeys, e := json.Marshal(artifact.ResultKeyring{Active: "fixture", Keys: map[string][]byte{"fixture": key}})
	must(t, e)
	clear(key)
	c.ResultKeyringFile = put(t, filepath.Join(dir, "keyring"), rawKeys, 0600)
	return c
}
func TestControlExplicitPrivateConfigAndCommand(t *testing.T) {
	c := fixtureConfig(t)
	c.WorkspaceTextCatalogDir = t.TempDir()
	must(t, os.Chmod(c.WorkspaceTextCatalogDir, 0700))
	raw, e := json.Marshal(c)
	must(t, e)
	path := put(t, filepath.Join(t.TempDir(), "config.json"), raw, 0600)
	parsed, e := readConfig(path)
	must(t, e)
	s, e := parsed.load()
	must(t, e)
	defer s.clearKeys()
	must(t, broker.ValidatePolicy(s.policy))
	must(t, artifact.ValidateResultKeyring(s.keyring))
	if !supportedPolicy(s.policy, c.InferenceConnection) || s.verifier.ExpectedBinding != c.ExpectedBinding || s.verifier.APIBudget == nil {
		t.Fatal("unexpected prepared config")
	}
	verificationREST, e := s.verifier.APIBudget.Apply(&rest.Config{})
	must(t, e)
	if verificationREST.RateLimiter == nil || verificationREST.RateLimiter != s.management.RateLimiter || verificationREST.RateLimiter != s.inspection.RateLimiter || verificationREST.RateLimiter != s.probe.RateLimiter {
		t.Fatal("verification not sharing the process API budget")
	}
	must(t, os.Chmod(c.WorkspaceTextCatalogDir, 0755))
	if _, e = c.load(); e == nil {
		t.Fatal("public text catalog accepted")
	}
	must(t, os.Chmod(c.WorkspaceTextCatalogDir, 0700))
	for _, mutate := range []func(*config){
		func(x *config) { x.WorkspaceTextCatalogDir = "relative-catalog" },
		func(x *config) { x.WorkspaceTextCatalogDir = x.TransferParent },
		func(x *config) { x.RuntimeImages.Agent = "" },
		func(x *config) { x.RuntimeImages.Bridge = x.RuntimeImages.Agent },
		func(x *config) { x.RuntimeImages.Transfer = x.Sandbox.ProbeImage },
		func(x *config) { x.Controller.Address = "0.0.0.0:19444" }, func(x *config) { x.Transfer.Origin = "https://203.0.113.1:9443" }, func(x *config) { x.Transfer.Origin = "https://10.0.0.2:8443" }, func(x *config) { x.Inference.Origin = "https://10.0.0.9:8443" }, func(x *config) { x.ManagementAccount.Namespace = x.ControlNamespace }, func(x *config) { x.InspectionAccount = x.ManagementAccount }, func(x *config) { x.ManagementTokenFile = x.InspectionTokenFile }, func(x *config) { x.ManagementConcurrency = 8 }, func(x *config) { x.ControlNamespaceUID = x.StorageTemplate.NamespaceUID }, func(x *config) { x.RunnerAPIOrigin = "https://127.0.0.1:6444" }, func(x *config) { x.PhaseCAFile = x.WorkloadCAFile }, func(x *config) { x.PhaseKeyFile = "relative-key" },
	} {
		bad := c
		mutate(&bad)
		if x, e := bad.load(); e == nil {
			x.clearKeys()
			t.Fatal("unsafe config accepted")
		}
	}
	must(t, os.Chmod(c.ManagementTokenFile, 0644))
	if _, e = c.load(); e == nil {
		t.Fatal("public token file accepted")
	}
	must(t, os.Chmod(c.ManagementTokenFile, 0600))
	must(t, os.WriteFile(c.InspectionTokenFile, []byte("synthetic-management-token"), 0600))
	if _, e = c.load(); e == nil {
		t.Fatal("reused token accepted")
	}
	must(t, os.WriteFile(c.InspectionTokenFile, []byte("synthetic-inspection-token"), 0600))
	for _, bad := range []string{`{"Unknown":true}`, `{"ExpectedBinding":"x","ExpectedBinding":"x"}`, string(raw) + "{}"} {
		must(t, os.WriteFile(path, []byte(bad), 0600))
		if _, e = readConfig(path); e == nil {
			t.Fatal("non-strict JSON accepted")
		}
	}
	must(t, os.WriteFile(path, raw, 0600))
	if bin := os.Getenv("DELEGROVE_WORKSPACE_CONTROL_BINARY"); bin != "" {
		if e = exec.Command(bin, "--config", path, "--check-config").Run(); e == nil {
			t.Fatal("implicit disposable confirmation accepted")
		}
		for _, args := range [][]string{
			{"--render-storage-roles"},
			{"--render-storage-roles", "--storage-namespace", c.ManagementAccount.Namespace, "--storage-account", c.ManagementAccount.Name},
			{"--render-storage-roles", "--storage-namespace", c.ControlNamespace, "--storage-account", "provisioner"},
			{"--render-storage-roles", "--storage-namespace", "trusted-workers", "--storage-account", "dg-cap-untrusted"},
			{"--render-storage-roles", "--storage-namespace", "trusted-workers", "--storage-account", "provisioner", "--render-admission"},
			{"--check-config", "--storage-account", "provisioner"},
		} {
			cmd := exec.Command(bin, append([]string{"--config", path, "--confirm-disposable"}, args...)...)
			if e = cmd.Run(); e == nil {
				t.Fatalf("invalid storage render options accepted: %v", args)
			}
		}
		out, e := exec.Command(bin, "--config", path, "--confirm-disposable", "--render-storage-roles", "--storage-namespace", "trusted-workers", "--storage-account", "provisioner").CombinedOutput()
		if e != nil {
			t.Fatal("actual storage role render failed", e, string(out))
		}
		if !strings.Contains(string(out), "delegrove-workspace-provisioner") || !strings.Contains(string(out), "persistentvolumeclaims") || !strings.Contains(string(out), "trusted-workers") || strings.Contains(string(out), "synthetic-management-token") || strings.Contains(string(out), `"secrets"`) || strings.Contains(string(out), `"pods"`) {
			t.Fatal("unexpected storage roles")
		}
		for _, override := range []string{"PATH=" + t.TempDir(), "TMPDIR=" + filepath.Join(t.TempDir(), "absent")} {
			cmd := exec.Command(bin, "--config", path, "--confirm-disposable", "--check-config")
			cmd.Env = append(os.Environ(), override)
			out, e := cmd.CombinedOutput()
			if e == nil || !strings.Contains(string(out), "requires Git and writable isolated patch scratch") {
				t.Fatal("packaged control accepted missing patch runtime")
			}
		}
		for _, mode := range []string{"--check-config", "--render-roles", "--render-admission"} {
			out, e := exec.Command(bin, "--config", path, "--confirm-disposable", mode).CombinedOutput()
			if e != nil {
				t.Fatal("actual private command failed", e, string(out))
			}
			if strings.Contains(string(out), "synthetic-management-token") || strings.Contains(string(out), "synthetic-vault-token") {
				t.Fatal("command exposed secret")
			}
			if mode == "--render-admission" && (!strings.Contains(string(out), "ValidatingAdmissionPolicyBinding") || !strings.Contains(string(out), "workspace manager may only mutate") || !strings.Contains(string(out), "workspace Pod creation requires exact named authorization") || !strings.Contains(string(out), "workspace Secret requires exact named authorization")) {
				t.Fatal("wrong static admission render")
			}
			if mode == "--render-roles" && (!strings.Contains(string(out), "ClusterRoleBinding") || strings.Contains(string(out), "escalate") || strings.Contains(string(out), `"kind": "Namespace"`) || strings.Contains(string(out), `"kind": "NetworkPolicy"`)) {
				t.Fatal("wrong static role render")
			}
		}
	}
}

func TestControlStaticStorageRolesMatchRuntime(t *testing.T) {
	c := fixtureConfig(t)
	subject := account{"trusted-workers", "provisioner"}
	actual, e := storageRoleObjects(c, subject)
	must(t, e)
	p := c.StorageTemplate
	p.ExecutionID, p.LaunchFence, p.SizeMiB = uuid.New(), 7, 128
	expected, e := kube.WorkspaceAccessObjects(p, subject.Namespace, subject.Name)
	must(t, e)
	if len(actual) != 4 || !reflect.DeepEqual(actual, expected) {
		t.Fatal("operator storage renderer drifted from the live fixture's static role")
	}
	for _, bad := range []account{c.ManagementAccount, c.ProbeAccount, c.InspectionAccount, {c.ControlNamespace, "provisioner"}, {c.Sandbox.Namespace, "provisioner"}, {"default", "provisioner"}, {"trusted-workers", "dg-cap-transfer-unsafe"}} {
		if _, e := storageRoleObjects(c, bad); e == nil {
			t.Fatalf("unsafe static storage account accepted: %v", bad)
		}
	}
}

func TestControlRoleChecksDoNotContradictRenderedGrants(t *testing.T) {
	c := fixtureConfig(t)
	management, inspection, probe, e := roleChecks(c)
	must(t, e)
	for _, checks := range [][]accessCheck{management, inspection, probe} {
		for _, deny := range checks {
			if deny.allow {
				continue
			}
			for _, allow := range checks {
				if !allow.allow {
					continue
				}
				if deny.group == allow.group && deny.resource == allow.resource && deny.sub == allow.sub && deny.verb == allow.verb && deny.namespace == allow.namespace && (allow.name == "" || allow.name == deny.name) {
					t.Fatalf("denied check contradicts rendered permission: %+v", deny)
				}
			}
		}
	}
}

func TestControlExplicitInteractiveConfiguration(t *testing.T) {
	c := fixtureConfig(t)
	dir := t.TempDir()
	ca, key, raw := fixtureCA(t)
	c.InteractiveCAFile = put(t, filepath.Join(dir, "interactive-ca"), raw, 0600)
	c.InteractiveKeyFile = put(t, filepath.Join(dir, "interactive-key"), keyPEM(t, key), 0600)
	roots, e := json.Marshal(artifact.ResultKeyring{Active: "private-runtime", Keys: map[string][]byte{"private-runtime": bytes.Repeat([]byte{92}, 32)}})
	must(t, e)
	c.InteractiveRuntimeKeyringFile = put(t, filepath.Join(dir, "runtime-root"), roots, 0600)
	if _, e = c.load(); e == nil {
		t.Fatal("ordinary configuration accepted interactive files")
	}
	c.RuntimeImages.RunMode = env.WorkspaceInteractiveV1
	c.RuntimeImages.InteractiveInstallation = c.ExpectedBinding
	digest := sha256.Sum256(ca.Raw)
	c.RuntimeImages.InteractiveIssuerDigest = hex.EncodeToString(digest[:])
	c.WorkloadKeyFile = ""
	prepared, e := c.load()
	must(t, e)
	defer prepared.clearKeys()
	if prepared.workloadKey != nil || prepared.interactiveKey == nil || prepared.interactiveCA == nil || prepared.runtimeKeys == nil || prepared.runtimeKeys.CheckDistinctRoots(prepared.keyring.Keys) != nil {
		t.Fatal("invalid explicit reserved startup")
	}
	for _, bad := range []func(*config){
		func(x *config) { x.RuntimeImages.InteractiveInstallation = "sha256:" + strings.Repeat("0", 64) },
		func(x *config) { x.RuntimeImages.InteractiveIssuerDigest = strings.Repeat("a", 64) },
		func(x *config) { x.InteractiveCAFile = x.WorkloadCAFile },
		func(x *config) { x.InteractiveRuntimeKeyringFile = x.ResultKeyringFile },
		func(x *config) { x.WorkloadKeyFile = c.InteractiveKeyFile },
		func(x *config) { x.WorkspaceTextCatalogDir = t.TempDir() },
	} {
		changed := c
		bad(&changed)
		if s, e := changed.load(); e == nil {
			s.clearKeys()
			t.Fatal("unsafe reserved startup")
		}
	}
	_, _, managementCA := fixtureCA(t)
	management := ownerManagementConfig{
		Listener:     fixtureServer(t, dir, "owner-management", "127.0.0.1:19445", "https://127.0.0.1:19445", "127.0.0.1"),
		ClientCAFile: put(t, filepath.Join(dir, "management-client-ca"), managementCA, 0600),
	}
	configured := c
	configured.OwnerManagement = &management
	restored := configured
	restored.RestoredInteractive = true
	if e := restored.validate(); e != nil {
		t.Fatal(e)
	}
	a, e := configured.runtimeAdmissionObjects()
	must(t, e)
	b, e := restored.runtimeAdmissionObjects()
	must(t, e)
	ordinaryJSON, e := json.Marshal(a)
	must(t, e)
	restoredJSON, e := json.Marshal(b)
	must(t, e)
	if bytes.Contains(ordinaryJSON, []byte("/restored-interactive-agent")) || !bytes.Contains(restoredJSON, []byte("/restored-interactive-agent")) {
		t.Fatal("restored admission shape not independently pinned")
	}
	restored.OwnerManagement = nil
	if restored.validate() == nil {
		t.Fatal("restored mode without owner management accepted")
	}

	ms, e := configured.load()
	must(t, e)
	defer ms.clearKeys()
	if ms.ownerManagementCA == nil || len(ms.ownerManagementTLS.Certificate) == 0 {
		t.Fatal("management TLS files not loaded")
	}
	ordinary := fixtureConfig(t)
	ordinary.OwnerManagement = &management
	if ordinary.validate() == nil {
		t.Fatal("ordinary one-shot configuration accepted management listener")
	}
	for _, bad := range []func(*ownerManagementConfig){
		func(x *ownerManagementConfig) { x.Listener.Address = c.Inference.Address },
		func(x *ownerManagementConfig) { x.Listener.Origin = c.Transfer.Origin },
		func(x *ownerManagementConfig) { x.ClientCAFile = c.InteractiveCAFile },
		func(x *ownerManagementConfig) { x.Listener.Address = "0.0.0.0:19445" },
	} {
		m := management
		bad(&m)
		changed := c
		changed.OwnerManagement = &m
		if loaded, e := changed.load(); e == nil {
			loaded.clearKeys()
			t.Fatal("unsafe management listener accepted")
		}
	}
	// A different path cannot conceal identical result/runtime root bytes.
	result, e := os.ReadFile(c.ResultKeyringFile)
	must(t, e)
	must(t, os.WriteFile(c.InteractiveRuntimeKeyringFile, result, 0600))
	if s, e := c.load(); e == nil {
		s.clearKeys()
		t.Fatal("aliased runtime root")
	}
}
