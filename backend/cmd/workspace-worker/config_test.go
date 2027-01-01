package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	core "k8s.io/api/core/v1"
	storage "k8s.io/api/storage/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/clientcmd"
	clientapi "k8s.io/client-go/tools/clientcmd/api"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func ptr[T any](v T) *T { return &v }
func put(t *testing.T, path string, b []byte, mode os.FileMode) string {
	t.Helper()
	must(t, os.WriteFile(path, b, mode))
	return path
}
func makeCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(2 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	must(t, e)
	parsed, e := x509.ParseCertificate(der)
	must(t, e)
	return parsed, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
func storageFixture(t *testing.T) (kube.WorkspacePlan, *storage.StorageClass, *storage.CSIDriver) {
	t.Helper()
	sc := &storage.StorageClass{ObjectMeta: meta.ObjectMeta{Name: "fixture-class", UID: types.UID(uuid.NewString())}, Provisioner: "fixture.csi.test", ReclaimPolicy: ptr(core.PersistentVolumeReclaimDelete), VolumeBindingMode: ptr(storage.VolumeBindingImmediate), Parameters: map[string]string{"csi.storage.k8s.io/fstype": "ext4"}}
	driver := &storage.CSIDriver{ObjectMeta: meta.ObjectMeta{Name: sc.Provisioner, UID: types.UID(uuid.NewString())}, Spec: storage.CSIDriverSpec{VolumeLifecycleModes: []storage.VolumeLifecycleMode{storage.VolumeLifecyclePersistent}}}
	pin, e := kube.InspectWorkspaceStorage(sc, driver, "ext4", 1024)
	must(t, e)
	return kube.WorkspacePlan{Namespace: "delegrove-sandbox-workspace-test", NamespaceUID: types.UID(uuid.NewString()), Storage: pin}, sc, driver
}
func fixtureConfig(t *testing.T) config {
	t.Helper()
	dir := t.TempDir()
	cert, key, issuer := makeCA(t)
	_, _, phase := makeCA(t)
	_, _, workload := makeCA(t)
	_, _, server := makeCA(t)
	binding := "sha256:" + strings.Repeat("a", 64)
	leafKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	uri, e := url.Parse("spiffe://delegrove/controller/" + strings.TrimPrefix(binding, "sha256:") + "/" + uuid.NewString())
	must(t, e)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri}}
	der, e := x509.CreateCertificate(rand.Reader, leaf, cert, &leafKey.PublicKey, key)
	must(t, e)
	keyDER, e := x509.MarshalPKCS8PrivateKey(leafKey)
	must(t, e)
	plan, _, _ := storageFixture(t)
	c := config{ExpectedBinding: binding, Sandbox: kube.Policy{Namespace: plan.Namespace, RuntimeClass: "delegrove-gvisor", Handler: "runsc", Pool: "fixture-pool", ProbeImage: "registry.example.test/probe@sha256:" + strings.Repeat("a", 64), PIDLimit: 64, Routes: []kube.Route{{Name: "artifact", Namespace: "delegrove-gateways", Port: 9443}, {Name: "broker", Namespace: "delegrove-gateways", Port: 8443}}},
		ProbeContext: "disposable-fixture", HostObservations: filepath.Join(dir, "observations"), AllowCanaries: []string{"10.0.0.2:9443", "10.0.0.3:8443"}, DenyCanaries: []string{"10.0.0.4:8443"},
		StorageTemplate: plan, RunnerAPIOrigin: "https://127.0.0.1:6443", RunnerAPICAPath: put(t, filepath.Join(dir, "api.pem"), server, 0600),
		StorageTokenPath: put(t, filepath.Join(dir, "storage-token"), []byte("synthetic-storage-token"), 0600),
		TransferImage:    "registry.example.test/helper@sha256:" + strings.Repeat("b", 64), TransferOrigin: "https://10.0.0.2:9443", TransferCAPath: put(t, filepath.Join(dir, "transfer.pem"), server, 0600),
		BridgeImage: "registry.example.test/bridge@sha256:" + strings.Repeat("c", 64), InferenceOrigin: "https://10.0.0.3:8443", InferenceCAPath: put(t, filepath.Join(dir, "inference.pem"), server, 0600),
		ControllerOrigin: "https://127.0.0.1:9444", ControllerServerCAPath: put(t, filepath.Join(dir, "controller-server.pem"), server, 0600),
		ControllerCertPath:   put(t, filepath.Join(dir, "controller-client.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600),
		ControllerKeyPath:    put(t, filepath.Join(dir, "controller-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600),
		ControllerIssuerPath: put(t, filepath.Join(dir, "controller-issuer.pem"), issuer, 0600), WorkloadIssuerPath: put(t, filepath.Join(dir, "workload.pem"), workload, 0600), PhaseIssuerPath: put(t, filepath.Join(dir, "phase.pem"), phase, 0600),
		ControlNamespace: "delegrove-workspace-control-fixture", ControlNamespaceUID: types.UID(uuid.NewString()), LeaseSeconds: 60, RuntimeSeconds: 300, APIQPS: 20, APIBurst: 40}
	raw := clientapi.Config{CurrentContext: c.ProbeContext, Contexts: map[string]*clientapi.Context{c.ProbeContext: {Cluster: "fixture", AuthInfo: "probe"}}, Clusters: map[string]*clientapi.Cluster{"fixture": {Server: c.RunnerAPIOrigin, CertificateAuthorityData: server}}, AuthInfos: map[string]*clientapi.AuthInfo{"probe": {Token: "synthetic-probe-token"}}}
	rawBytes, e := clientcmd.Write(raw)
	must(t, e)
	c.ProbeKubeconfig = put(t, filepath.Join(dir, "probe.yaml"), rawBytes, 0600)
	return c
}

func fixtureHolder(t *testing.T, c config) string {
	t.Helper()
	raw, e := os.ReadFile(c.ControllerCertPath)
	must(t, e)
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("fixture certificate missing")
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	must(t, e)
	if len(cert.URIs) != 1 {
		t.Fatal("wrong fixture identity")
	}
	return filepath.Base(cert.URIs[0].Path)
}

func TestDisposableWorkspaceHolderPin(t *testing.T) {
	c := fixtureConfig(t)
	c.ExpectedHolderID = fixtureHolder(t, c)
	if _, _, _, e := c.loadStartup(); e != nil {
		t.Fatal("matching independently pinned holder rejected", e)
	}
	for _, bad := range []string{uuid.NewString(), uuid.Nil.String(), strings.ToUpper(c.ExpectedHolderID), "not-a-holder"} {
		x := c
		x.ExpectedHolderID = bad
		if _, _, _, e := x.loadStartup(); e == nil {
			t.Fatal("wrong or noncanonical certificate holder accepted")
		}
	}
}

func TestDisposableWorkspaceConfiguration(t *testing.T) {
	c := fixtureConfig(t)
	raw, e := json.Marshal(c)
	must(t, e)
	path := put(t, filepath.Join(t.TempDir(), "config.json"), raw, 0600)
	parsed, e := readConfig(path)
	must(t, e)
	o, v, token, e := parsed.loadStartup()
	must(t, e)
	if token != "synthetic-storage-token" || v.ExpectedBinding != c.ExpectedBinding || o.StorageTemplate != c.StorageTemplate || o.Verification != nil || o.RuntimeClass != nil || !v.ConfirmDisposable || v.APIBudget == nil || v.APIBudget != o.APIBudget {
		t.Fatal("incorrect startup pin or claim enabled")
	}
	for _, bad := range []func(*config){
		func(x *config) { x.ExpectedBinding = "sha256:" + strings.Repeat("e", 64) },
		func(x *config) { x.StorageTemplate.NamespaceUID = x.ControlNamespaceUID },
		func(x *config) { x.LeaseSeconds = 59 },
		func(x *config) { x.APIQPS = 0 },
		func(x *config) { x.ControllerOrigin = "http://127.0.0.1:1234" },
		func(x *config) { x.ControllerKeyPath = "relative.pem" },
		func(x *config) { x.WorkloadIssuerPath = x.ControllerIssuerPath },
		func(x *config) { x.RunnerAPIOrigin = "https://127.0.0.1:6444" },
	} {
		changed := c
		bad(&changed)
		if _, _, _, e = changed.loadStartup(); e == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
	// A broad wrong-purpose or insecure credential may not be inherited.
	must(t, os.Chmod(c.StorageTokenPath, 0644))
	if _, _, _, e = c.loadStartup(); e == nil {
		t.Fatal("world-readable storage credential accepted")
	}
	must(t, os.Chmod(c.StorageTokenPath, 0600))
	must(t, os.WriteFile(c.StorageTokenPath, []byte("synthetic-probe-token"), 0600))
	if _, _, _, e = c.loadStartup(); e == nil {
		t.Fatal("same verifier/storage identity accepted")
	}
	for _, malformed := range []string{`{"Unknown":true}`, `{"ExpectedBinding":"a","ExpectedBinding":"b"}`, string(raw) + "{}"} {
		must(t, os.WriteFile(path, []byte(malformed), 0600))
		if _, e = readConfig(path); e == nil {
			t.Fatal("non-strict JSON accepted")
		}
	}
}

func TestDisposableWorkspaceCheckConfigCommand(t *testing.T) {
	bin := os.Getenv("DELEGROVE_WORKSPACE_WORKER_BINARY")
	if bin == "" {
		t.Skip("requires compiled private worker binary")
	}
	c := fixtureConfig(t)
	raw, e := json.Marshal(c)
	must(t, e)
	path := put(t, filepath.Join(t.TempDir(), "config.json"), raw, 0600)
	run := func(extraEnv []string, args ...string) ([]byte, error) {
		cmd := exec.Command(bin, append([]string{"--config", path}, args...)...)
		// No DB URL, no ambient credentials. A live path must not be used by
		// check-config even when a bogus URL is present.
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "WORKSPACE_WORKER_DATABASE_URL=postgres://127.0.0.1:1/never?connect_timeout=1"}, extraEnv...)
		return cmd.CombinedOutput()
	}
	out, e := run(nil, "--confirm-disposable", "--check-config")
	if e != nil || !strings.Contains(string(out), "no live installation or database verified") || strings.Contains(string(out), "synthetic-storage-token") || strings.Contains(string(out), "synthetic-probe-token") {
		t.Fatal("unsafe or failed local worker check", e, string(out))
	}
	if _, e = run(nil, "--check-config"); e == nil {
		t.Fatal("implicit disposable confirmation accepted")
	}
	if _, e = run([]string{"ALLOW_LOCAL_DEV=1"}, "--confirm-disposable", "--check-config"); e == nil {
		t.Fatal("local development accepted")
	}
	must(t, os.Chmod(c.StorageTokenPath, 0644))
	if _, e = run(nil, "--confirm-disposable", "--check-config"); e == nil {
		t.Fatal("insecure token accepted")
	}
}

func TestWorkerExplicitInteractiveConfiguration(t *testing.T) {
	c := fixtureConfig(t)
	ca, _, raw := makeCA(t)
	c.InteractiveIssuerPath = put(t, filepath.Join(t.TempDir(), "interactive-issuer"), raw, 0600)
	digest := sha256.Sum256(ca.Raw)
	c.InteractiveIssuerDigest = hex.EncodeToString(digest[:])
	if _, _, _, e := c.loadStartup(); e == nil {
		t.Fatal("ordinary config accepted reserved issuer")
	}
	c.RunMode = env.WorkspaceInteractiveV1
	o, _, _, e := c.loadStartup()
	must(t, e)
	if o.InteractiveIssuer == nil || string(o.InteractiveIssuer.Raw) != string(ca.Raw) {
		t.Fatal("worker issuer pin missing")
	}
	if o.RestoredInteractive {
		t.Fatal("ordinary interactive worker enabled resume")
	}
	restored := c
	restored.RestoredInteractive = true
	o, _, _, e = restored.loadStartup()
	must(t, e)
	if !o.RestoredInteractive {
		t.Fatal("restore option missing")
	}
	restored.RunMode = ""
	if restored.validate() == nil {
		t.Fatal("ordinary worker accepted restore")
	}

	for _, bad := range []func(*config){
		func(x *config) { x.RunMode = "unknown" },
		func(x *config) { x.InteractiveIssuerDigest = strings.Repeat("0", 64) },
		func(x *config) { x.InteractiveIssuerPath = x.ControllerIssuerPath },
		func(x *config) { x.InteractiveIssuerPath = x.ControllerKeyPath },
	} {
		changed := c
		bad(&changed)
		if _, _, _, e = changed.loadStartup(); e == nil {
			t.Fatal("invalid reserved worker config")
		}
	}
	// Same issuer public key under renamed path is still rejected.
	old, e := os.ReadFile(c.PhaseIssuerPath)
	must(t, e)
	must(t, os.WriteFile(c.InteractiveIssuerPath, old, 0600))
	oldCA, e := readIssuer(c.PhaseIssuerPath)
	must(t, e)
	oldDigest := sha256.Sum256(oldCA.Raw)
	c.InteractiveIssuerDigest = hex.EncodeToString(oldDigest[:])
	if _, _, _, e = c.loadStartup(); e == nil {
		t.Fatal("phase issuer reused")
	}
}
