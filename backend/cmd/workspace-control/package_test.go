package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreparePrivateControlPackage(t *testing.T) {
	t.Run("one-shot", func(t *testing.T) { testPreparePrivateControlPackage(t, false, false, false) })
	t.Run("interactive", func(t *testing.T) { testPreparePrivateControlPackage(t, true, false, false) })
	t.Run("interactive-management", func(t *testing.T) { testPreparePrivateControlPackage(t, true, true, false) })
	t.Run("restorable-management", func(t *testing.T) { testPreparePrivateControlPackage(t, true, true, true) })
}
func testPreparePrivateControlPackage(t *testing.T, private, management, restorable bool) {
	c := fixtureConfig(t)
	c.RestoredInteractive = restorable
	source, parent := t.TempDir(), t.TempDir()
	dest := filepath.Join(parent, "files")
	c.Controller = fixtureServer(t, t.TempDir(), "packaged-controller", "127.0.0.1:9444", "https://10.96.1.40:9444", "10.96.1.40")
	c.Transfer.Address = "127.0.0.1:9443"
	c.Inference.Address = "127.0.0.1:8443"
	c.TransferParent = filepath.Join(t.TempDir(), "private")
	paths := []*string{&c.RunnerAPICAFile, &c.ManagementTokenFile, &c.InspectionTokenFile, &c.ProbeKubeconfig, &c.ControllerCAFile, &c.WorkloadCAFile, &c.PhaseCAFile, &c.PhaseKeyFile, &c.Controller.CertificateFile, &c.Controller.KeyFile, &c.Controller.CAFile, &c.Transfer.CertificateFile, &c.Transfer.KeyFile, &c.Transfer.CAFile, &c.Inference.CertificateFile, &c.Inference.KeyFile, &c.Inference.CAFile, &c.BrokerPolicyFile, &c.VaultTokenFile, &c.ResultKeyringFile}
	expectedMode := ""
	if private {
		expectedMode = env.WorkspaceInteractiveV1
		ca, key, raw := fixtureCA(t)
		dir := t.TempDir()
		c.RuntimeImages.RunMode = expectedMode
		c.RuntimeImages.InteractiveInstallation = c.ExpectedBinding
		digest := sha256.Sum256(ca.Raw)
		c.RuntimeImages.InteractiveIssuerDigest = hex.EncodeToString(digest[:])
		c.WorkloadKeyFile = ""
		c.InteractiveCAFile = put(t, filepath.Join(dir, "interactive-ca"), raw, 0600)
		c.InteractiveKeyFile = put(t, filepath.Join(dir, "interactive-key"), keyPEM(t, key), 0600)
		runtime, e := json.Marshal(artifact.ResultKeyring{Active: "private", Keys: map[string][]byte{"private": bytes.Repeat([]byte{92}, 32)}})
		must(t, e)
		c.InteractiveRuntimeKeyringFile = put(t, filepath.Join(dir, "runtime-root"), runtime, 0600)
		paths = append(paths, &c.InteractiveCAFile, &c.InteractiveKeyFile, &c.InteractiveRuntimeKeyringFile)
	} else {
		paths = append(paths, &c.WorkloadKeyFile)
	}

	managementOrigin := ""
	if management {
		managementOrigin = "https://10.96.1.41:9445"
		dir := t.TempDir()
		_, _, ca := fixtureCA(t)
		c.OwnerManagement = &ownerManagementConfig{Listener: fixtureServer(t, dir, "management", "127.0.0.1:9445", managementOrigin, "10.96.1.41"), ClientCAFile: put(t, filepath.Join(dir, "client-ca"), ca, 0600)}
		m := c.OwnerManagement
		paths = append(paths, &m.ClientCAFile, &m.Listener.CertificateFile, &m.Listener.KeyFile, &m.Listener.CAFile)
	}

	for _, p := range paths {
		b, e := os.ReadFile(*p)
		must(t, e)
		name := filepath.Base(*p)
		must(t, os.WriteFile(filepath.Join(source, name), b, 0444))
		clear(b)
		*p = filepath.Join(dest, name)
	}
	raw, e := json.Marshal(c)
	must(t, e)
	must(t, os.WriteFile(filepath.Join(source, "config.json"), raw, 0444))
	for _, bad := range []struct{ ip, origin, ns string }{
		{"127.0.0.1", c.Controller.Origin, "delegrove-gateways"},
		{"8.8.8.8", c.Controller.Origin, "delegrove-gateways"},
		{"10.244.1.2", "https://10.96.1.41:9444", "delegrove-gateways"},
		{"10.244.1.2", c.Controller.Origin, "foreign-gateways"},
	} {
		if e = preparePackage(source, parent, "", bad.ip, c.HostObservations, c.TransferParent, bad.origin, bad.ns, strings.Join(append(append([]string(nil), c.AllowCanaries...), c.DenyCanaries...), ","), expectedMode); e == nil {
			t.Fatal("invalid bind or route accepted", bad)
		}
	}
	wrongMode := env.WorkspaceInteractiveV1
	if private {
		wrongMode = ""
	}
	endpoints := strings.Join(append(append([]string(nil), c.AllowCanaries...), c.DenyCanaries...), ",")
	if e = preparePackage(source, parent, "", "10.244.1.2", c.HostObservations, c.TransferParent, c.Controller.Origin, "delegrove-gateways", endpoints, wrongMode); e == nil {
		t.Fatal("mismatched chart mode accepted")
	}
	if management {
		for _, bad := range []string{"", "https://10.96.1.99:9445", "https://10.96.1.40:9445"} {
			if e = preparePackage(source, parent, "", "10.244.1.2", c.HostObservations, c.TransferParent, c.Controller.Origin, "delegrove-gateways", endpoints, expectedMode, bad); e == nil {
				t.Fatal("mismatched management Service accepted")
			}
		}
	}
	flag := ""
	if restorable {
		flag = "1"
	}
	wrongFlag := "1"
	if restorable {
		wrongFlag = ""
	}
	if e = preparePackage(source, parent, "", "10.244.1.2", c.HostObservations, c.TransferParent, c.Controller.Origin, "delegrove-gateways", endpoints, expectedMode, managementOrigin, wrongFlag); e == nil {
		t.Fatal("mismatched restore flag accepted")
	}
	must(t, preparePackage(source, parent, "", "10.244.1.2", c.HostObservations, c.TransferParent, c.Controller.Origin, "delegrove-gateways", endpoints, expectedMode, managementOrigin, flag))

	staged, e := readConfig(filepath.Join(dest, "config.json"))
	must(t, e)
	if staged.Controller.Address != "10.244.1.2:9444" || staged.Transfer.Address != "10.244.1.2:9443" || staged.Inference.Address != "10.244.1.2:8443" || staged.Controller.Origin != c.Controller.Origin || staged.ExpectedBinding != c.ExpectedBinding {
		t.Fatal("unexpected bind/identity change")
	}
	if staged.RestoredInteractive != restorable {
		t.Fatal("restore option lost")
	}
	if management && (staged.OwnerManagement == nil || staged.OwnerManagement.Listener.Address != "10.244.1.2:9445" || staged.OwnerManagement.Listener.Origin != managementOrigin) {
		t.Fatal("management bind incorrect")
	}
	startup, e := staged.load()
	must(t, e)
	defer startup.clearKeys()
	if private && (startup.interactiveKey == nil || startup.runtimeKeys == nil || startup.workloadKey != nil) {
		t.Fatal("reserved control startup lacks or mixes authorities")
	}
	if !supportedPolicy(startup.policy, c.InferenceConnection) {
		t.Fatal("prepared policy invalid")
	}
}

// Export only fresh disposable fixtures for the hosted Kubernetes packaging
// smoke. No operator credentials, no live control endpoint, no DB connection.
func TestExportPrivatePackageFixture(t *testing.T) {
	dir := os.Getenv("DELEGROVE_PRIVATE_PACKAGE_FIXTURES_DIR")
	if dir == "" {
		t.Skip("hosted package fixture only")
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || !filepath.IsAbs(dir) {
		t.Fatal("disposable hosted fixture required")
	}
	source := filepath.Join(dir, "control")
	must(t, os.Mkdir(source, 0700))
	c := fixtureConfig(t)
	c.Controller = fixtureServer(t, t.TempDir(), "packaged-controller", "127.0.0.1:9444", "https://10.96.1.40:9444", "10.96.1.40")
	c.Transfer.Address = "127.0.0.1:9443"
	c.Inference.Address = "127.0.0.1:8443"
	c.TransferParent = "/package-transfer/private"
	c.HostObservations = "/package-observations/host-observations.jsonl"
	for i := range c.Sandbox.Routes {
		c.Sandbox.Routes[i].Namespace = "delegrove-gateways-fixture"
	}
	paths := []*string{&c.RunnerAPICAFile, &c.ManagementTokenFile, &c.InspectionTokenFile, &c.ProbeKubeconfig, &c.ControllerCAFile, &c.WorkloadCAFile, &c.WorkloadKeyFile, &c.PhaseCAFile, &c.PhaseKeyFile, &c.Controller.CertificateFile, &c.Controller.KeyFile, &c.Controller.CAFile, &c.Transfer.CertificateFile, &c.Transfer.KeyFile, &c.Transfer.CAFile, &c.Inference.CertificateFile, &c.Inference.KeyFile, &c.Inference.CAFile, &c.BrokerPolicyFile, &c.VaultTokenFile, &c.ResultKeyringFile}
	for _, p := range paths {
		b, e := os.ReadFile(*p)
		must(t, e)
		name := filepath.Base(*p)
		must(t, os.WriteFile(filepath.Join(source, name), b, 0600))
		clear(b)
		*p = filepath.Join("/package-runtime/files", name)
	}
	c.WorkspaceTextCatalogDir = "/package-runtime/files/catalog"
	raw, e := json.Marshal(c)
	must(t, e)
	must(t, os.WriteFile(filepath.Join(source, "config.json"), raw, 0600))
}
