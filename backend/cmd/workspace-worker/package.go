package main

import (
	"bytes"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/pilotpackage"
)

func preparePackage(source, parent, observations, controllerOrigin, gatewayNamespace, verificationEndpoints string, expectedMode ...string) error {
	bundle, e := pilotpackage.OpenBundle(source)
	if e != nil {
		return errConfig
	}
	defer bundle.Close()
	raw, e := bundle.ReadConfig()
	if e != nil {
		return errConfig
	}
	defer clear(raw)
	c, e := env.DecodeStrict[config](bytes.NewReader(raw))
	if e != nil || c.HostObservations != observations || c.ControllerOrigin != controllerOrigin {
		return errConfig
	}
	origin, e := url.Parse(c.ControllerOrigin)
	if e != nil {
		return errConfig
	}
	ip := net.ParseIP(origin.Hostname())
	if ip == nil || !ip.IsPrivate() || ip.IsLoopback() || origin.Scheme != "https" || origin.Port() != "9444" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" {
		return errConfig
	}
	if e = pilotpackage.ValidateVerificationEndpoints(c.AllowCanaries, c.DenyCanaries, verificationEndpoints); e != nil {
		return errConfig
	}
	if e = pilotpackage.ValidateRoutes(c.Sandbox, gatewayNamespace); e != nil {
		return errConfig
	}
	mode := ""
	if len(expectedMode) > 3 {
		return errConfig
	}
	if len(expectedMode) >= 1 {
		mode = expectedMode[0]
	}
	if mode != "" && mode != env.WorkspaceInteractiveV1 || c.RunMode != mode {
		return errConfig
	}
	flag := ""
	if len(expectedMode) >= 2 {
		flag = expectedMode[1]
	}
	if (flag != "" && flag != "1") || c.RestoredInteractive != (flag == "1") {
		return errConfig
	}
	holder := ""
	if len(expectedMode) == 3 {
		holder = expectedMode[2]
	}
	// The chart pins each independently configured worker to its own
	// certificate holder; copying another bundle is not a scaling method.
	if holder != c.ExpectedHolderID {
		return errConfig
	}
	if e = c.validate(); e != nil {
		return errConfig
	}
	paths := []string{c.ProbeKubeconfig, c.RunnerAPICAPath, c.StorageTokenPath, c.TransferCAPath, c.InferenceCAPath, c.ControllerServerCAPath, c.ControllerCertPath, c.ControllerKeyPath, c.ControllerIssuerPath, c.WorkloadIssuerPath, c.PhaseIssuerPath}
	if c.RunMode == env.WorkspaceInteractiveV1 {
		paths = append(paths, c.InteractiveIssuerPath)
	}
	if e = bundle.Stage(parent, "", raw, paths); e != nil {
		return errConfig
	}
	return nil
}

func clearPackageReady() error {
	e := os.Remove(pilotpackage.ReadyFile)
	if e != nil && !os.IsNotExist(e) {
		return errConfig
	}
	return nil
}

// A marker left in the emptyDir after a crash must not make a new
// process ready before its fresh preflight. Compare Linux PID 1 start ticks.
func processStart(path string) (string, error) {
	b, e := os.ReadFile(path)
	if e != nil || len(b) > 16<<10 {
		return "", errConfig
	}
	end := strings.LastIndexByte(string(b), ')')
	if end < 0 {
		return "", errConfig
	}
	fields := strings.Fields(string(b[end+1:]))
	if len(fields) < 20 {
		return "", errConfig
	}
	n, e := strconv.ParseUint(fields[19], 10, 64)
	if e != nil || n == 0 {
		return "", errConfig
	}
	return strconv.FormatUint(n, 10), nil
}
func markPackageReady() error {
	if os.Getpid() != 1 {
		return errConfig
	}
	start, e := processStart("/proc/self/stat")
	if e != nil {
		return e
	}
	f, e := os.OpenFile(pilotpackage.ReadyFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return errConfig
	}
	_, e = f.WriteString(start)
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		return errConfig
	}
	return nil
}
func checkPackageReady(marker, proc string) error {
	start, e := processStart(proc)
	if e != nil {
		return e
	}
	b, e := readBounded(marker, 64, true)
	if e != nil || string(b) != start {
		return errConfig
	}
	return nil
}
