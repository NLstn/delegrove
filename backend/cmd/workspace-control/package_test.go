package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreparePrivateControlPackage(t *testing.T) {
	c := fixtureConfig(t)
	source, parent := t.TempDir(), t.TempDir()
	dest := filepath.Join(parent, "files")
	c.Controller = fixtureServer(t, t.TempDir(), "packaged-controller", "127.0.0.1:9444", "https://10.96.1.40:9444", "10.96.1.40")
	c.Transfer.Address = "127.0.0.1:9443"
	c.Inference.Address = "127.0.0.1:8443"
	c.TransferParent = filepath.Join(t.TempDir(), "private")
	paths := []*string{&c.RunnerAPICAFile, &c.ManagementTokenFile, &c.InspectionTokenFile, &c.ProbeKubeconfig, &c.ControllerCAFile, &c.WorkloadCAFile, &c.WorkloadKeyFile, &c.PhaseCAFile, &c.PhaseKeyFile, &c.Controller.CertificateFile, &c.Controller.KeyFile, &c.Controller.CAFile, &c.Transfer.CertificateFile, &c.Transfer.KeyFile, &c.Transfer.CAFile, &c.Inference.CertificateFile, &c.Inference.KeyFile, &c.Inference.CAFile, &c.BrokerPolicyFile, &c.VaultTokenFile, &c.ResultKeyringFile}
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
		if e = preparePackage(source, parent, "", bad.ip, c.HostObservations, c.TransferParent, bad.origin, bad.ns, strings.Join(append(append([]string(nil), c.AllowCanaries...), c.DenyCanaries...), ",")); e == nil {
			t.Fatal("invalid bind or route accepted", bad)
		}
	}
	must(t, preparePackage(source, parent, "", "10.244.1.2", c.HostObservations, c.TransferParent, c.Controller.Origin, "delegrove-gateways", strings.Join(append(append([]string(nil), c.AllowCanaries...), c.DenyCanaries...), ",")))
	staged, e := readConfig(filepath.Join(dest, "config.json"))
	must(t, e)
	if staged.Controller.Address != "10.244.1.2:9444" || staged.Transfer.Address != "10.244.1.2:9443" || staged.Inference.Address != "10.244.1.2:8443" || staged.Controller.Origin != c.Controller.Origin || staged.ExpectedBinding != c.ExpectedBinding {
		t.Fatal("unexpected bind/identity change")
	}
	startup, e := staged.load()
	must(t, e)
	defer startup.clearKeys()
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
