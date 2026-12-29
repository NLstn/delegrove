package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreparePrivateWorkerPackage(t *testing.T) {
	c := fixtureConfig(t)
	c.ControllerOrigin = "https://10.96.1.40:9444"
	// The private controller origin is the exact reviewed Service; fixture
	// trust roots identify the controller and are separately verified by load.
	source, parent := t.TempDir(), t.TempDir()
	dest := filepath.Join(parent, "files")
	paths := []*string{&c.ProbeKubeconfig, &c.RunnerAPICAPath, &c.StorageTokenPath, &c.TransferCAPath, &c.InferenceCAPath, &c.ControllerServerCAPath, &c.ControllerCertPath, &c.ControllerKeyPath, &c.ControllerIssuerPath, &c.WorkloadIssuerPath, &c.PhaseIssuerPath}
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
	if e = preparePackage(source, parent, c.HostObservations, "https://10.0.0.6:9444", "delegrove-gateways", strings.Join(append(append([]string(nil), c.AllowCanaries...), c.DenyCanaries...), ",")); e == nil {
		t.Fatal("unexpected controller origin accepted")
	}
	if e = preparePackage(source, parent, c.HostObservations, c.ControllerOrigin, "foreign-gateways", strings.Join(append(append([]string(nil), c.AllowCanaries...), c.DenyCanaries...), ",")); e == nil {
		t.Fatal("foreign route accepted")
	}
	must(t, preparePackage(source, parent, c.HostObservations, c.ControllerOrigin, "delegrove-gateways", strings.Join(append(append([]string(nil), c.AllowCanaries...), c.DenyCanaries...), ",")))
	staged, e := readConfig(filepath.Join(dest, "config.json"))
	must(t, e)
	if staged.ExpectedBinding != c.ExpectedBinding || staged.ControllerOrigin != c.ControllerOrigin {
		t.Fatal("binding changed")
	}
	_, _, _, e = staged.loadStartup()
	must(t, e)
}

func TestPackageReadyRequiresCurrentProcessStart(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "ready")
	start, e := processStart("/proc/self/stat")
	if e != nil {
		t.Skip("requires Linux procfs")
	}
	must(t, os.WriteFile(file, []byte(start), 0600))
	must(t, checkPackageReady(file, "/proc/self/stat"))
	must(t, os.WriteFile(file, []byte("0"), 0600))
	if e = checkPackageReady(file, "/proc/self/stat"); e == nil {
		t.Fatal("stale readiness accepted")
	}
	must(t, os.WriteFile(file, []byte(start), 0600))
	must(t, os.Chmod(file, 0644))
	if e = checkPackageReady(file, "/proc/self/stat"); e == nil {
		t.Fatal("unprotected readiness accepted")
	}
}

func TestExportPrivatePackageFixture(t *testing.T) {
	dir := os.Getenv("DELEGROVE_PRIVATE_PACKAGE_FIXTURES_DIR")
	if dir == "" {
		t.Skip("hosted package fixture only")
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || !filepath.IsAbs(dir) {
		t.Fatal("disposable hosted fixture required")
	}
	source := filepath.Join(dir, "worker")
	must(t, os.Mkdir(source, 0700))
	c := fixtureConfig(t)
	c.ControllerOrigin = "https://10.96.1.40:9444"
	c.HostObservations = "/package-observations/host-observations.jsonl"
	for i := range c.Sandbox.Routes {
		c.Sandbox.Routes[i].Namespace = "delegrove-gateways-fixture"
	}
	paths := []*string{&c.ProbeKubeconfig, &c.RunnerAPICAPath, &c.StorageTokenPath, &c.TransferCAPath, &c.InferenceCAPath, &c.ControllerServerCAPath, &c.ControllerCertPath, &c.ControllerKeyPath, &c.ControllerIssuerPath, &c.WorkloadIssuerPath, &c.PhaseIssuerPath}
	for _, p := range paths {
		b, e := os.ReadFile(*p)
		must(t, e)
		name := filepath.Base(*p)
		must(t, os.WriteFile(filepath.Join(source, name), b, 0600))
		clear(b)
		*p = filepath.Join("/package-runtime/files", name)
	}
	raw, e := json.Marshal(c)
	must(t, e)
	must(t, os.WriteFile(filepath.Join(source, "config.json"), raw, 0600))
}
