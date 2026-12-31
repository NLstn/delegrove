package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreparePrivateWorkerPackage(t *testing.T) {
	t.Run("one-shot", func(t *testing.T) { testPreparePrivateWorkerPackage(t, false, false, false) })
	t.Run("interactive", func(t *testing.T) { testPreparePrivateWorkerPackage(t, true, false, false) })
	t.Run("restorable", func(t *testing.T) { testPreparePrivateWorkerPackage(t, true, true, false) })
	t.Run("pinned-worker", func(t *testing.T) { testPreparePrivateWorkerPackage(t, false, false, true) })
}
func testPreparePrivateWorkerPackage(t *testing.T, private, restorable, pinned bool) {
	c := fixtureConfig(t)
	if pinned {
		c.ExpectedHolderID = fixtureHolder(t, c)
	}
	c.RestoredInteractive = restorable
	c.ControllerOrigin = "https://10.96.1.40:9444"
	// The private controller origin is the exact reviewed Service; fixture
	// trust roots identify the controller and are separately verified by load.
	source, parent := t.TempDir(), t.TempDir()
	dest := filepath.Join(parent, "files")
	paths := []*string{&c.ProbeKubeconfig, &c.RunnerAPICAPath, &c.StorageTokenPath, &c.TransferCAPath, &c.InferenceCAPath, &c.ControllerServerCAPath, &c.ControllerCertPath, &c.ControllerKeyPath, &c.ControllerIssuerPath, &c.WorkloadIssuerPath, &c.PhaseIssuerPath}
	expectedMode := ""
	if private {
		expectedMode = env.WorkspaceInteractiveV1
		ca, _, raw := makeCA(t)
		digest := sha256.Sum256(ca.Raw)
		c.RunMode = expectedMode
		c.InteractiveIssuerDigest = hex.EncodeToString(digest[:])
		c.InteractiveIssuerPath = put(t, filepath.Join(t.TempDir(), "interactive-issuer"), raw, 0600)
		paths = append(paths, &c.InteractiveIssuerPath)
		// Even an extra bundle file not referenced by the strict worker input
		// cannot become a runtime file. It is never required or consumed.
		must(t, os.WriteFile(filepath.Join(source, "unreferenced-private-root"), []byte("synthetic only"), 0444))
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
	if e = preparePackage(source, parent, c.HostObservations, "https://10.0.0.6:9444", "delegrove-gateways", strings.Join(append(append([]string(nil), c.AllowCanaries...), c.DenyCanaries...), ","), expectedMode); e == nil {
		t.Fatal("unexpected controller origin accepted")
	}
	if e = preparePackage(source, parent, c.HostObservations, c.ControllerOrigin, "foreign-gateways", strings.Join(append(append([]string(nil), c.AllowCanaries...), c.DenyCanaries...), ","), expectedMode); e == nil {
		t.Fatal("foreign route accepted")
	}
	wrongMode := env.WorkspaceInteractiveV1
	if private {
		wrongMode = ""
	}
	endpoints := strings.Join(append(append([]string(nil), c.AllowCanaries...), c.DenyCanaries...), ",")
	if e = preparePackage(source, parent, c.HostObservations, c.ControllerOrigin, "delegrove-gateways", endpoints, wrongMode); e == nil {
		t.Fatal("mismatched chart mode accepted")
	}
	flag := ""
	if restorable {
		flag = "1"
	}
	wrongFlag := "1"
	if restorable {
		wrongFlag = ""
	}
	if e = preparePackage(source, parent, c.HostObservations, c.ControllerOrigin, "delegrove-gateways", endpoints, expectedMode, wrongFlag); e == nil {
		t.Fatal("mismatched restore flag accepted")
	}
	if pinned {
		// Copying a correctly signed primary bundle to the secondary
		// workload with a different expected holder must fail staging.
		if e = preparePackage(source, parent, c.HostObservations, c.ControllerOrigin, "delegrove-gateways", endpoints, expectedMode, flag, "00000000-0000-4000-8000-000000000001"); e == nil {
			t.Fatal("different chart holder accepted")
		}
		if e = preparePackage(source, parent, c.HostObservations, c.ControllerOrigin, "delegrove-gateways", endpoints, expectedMode, flag); e == nil {
			t.Fatal("pinned bundle accepted without chart holder")
		}
	}
	must(t, preparePackage(source, parent, c.HostObservations, c.ControllerOrigin, "delegrove-gateways", endpoints, expectedMode, flag, c.ExpectedHolderID))

	staged, e := readConfig(filepath.Join(dest, "config.json"))
	must(t, e)
	if staged.ExpectedBinding != c.ExpectedBinding || staged.ControllerOrigin != c.ControllerOrigin || staged.ExpectedHolderID != c.ExpectedHolderID {
		t.Fatal("binding changed")
	}
	o, _, _, e := staged.loadStartup()
	must(t, e)
	if o.RestoredInteractive != restorable {
		t.Fatal("restore option lost")
	}
	if private {
		if o.InteractiveIssuer == nil {
			t.Fatal("staged public issuer missing")
		}
		if _, e = os.Stat(filepath.Join(dest, "unreferenced-private-root")); !os.IsNotExist(e) {
			t.Fatal("unreferenced private file projected")
		}
	}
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
