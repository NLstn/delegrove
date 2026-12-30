package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"

	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/pilotpackage"
)

// Package preparation is an init-only mode. The origin/certificates and
// runner identity remain exactly as provided; only the three local listener
// binds are substituted using the actual private Pod IP. No wildcard bind.
func preparePackage(source, parent, catalogSource, podIP, observations, transfer, controllerOrigin, gatewayNamespace, verificationEndpoints string, expectedMode ...string) error {
	bundle, e := pilotpackage.OpenBundle(source)
	if e != nil {
		return invalid
	}
	defer bundle.Close()
	raw, e := bundle.ReadConfig()
	if e != nil {
		return invalid
	}
	defer clear(raw)
	c, e := env.DecodeStrict[config](bytes.NewReader(raw))
	if e != nil {
		return invalid
	}
	ip := net.ParseIP(podIP)
	if ip == nil || !ip.IsPrivate() || ip.IsLoopback() {
		return invalid
	}
	if c.Controller.Address != "127.0.0.1:9444" || c.Transfer.Address != "127.0.0.1:9443" || c.Inference.Address != "127.0.0.1:8443" || c.HostObservations != observations || c.TransferParent != transfer {
		return invalid
	}
	c.Controller.Address = net.JoinHostPort(ip.String(), "9444")
	c.Transfer.Address = net.JoinHostPort(ip.String(), "9443")
	c.Inference.Address = net.JoinHostPort(ip.String(), "8443")
	// The controller origin is the pinned private Service address, not loopback.
	origin, e := privateOrigin(c.Controller.Origin, false)
	if e != nil || origin.Port() != "9444" || c.Controller.Origin != controllerOrigin {
		return invalid
	}
	if e = pilotpackage.ValidateVerificationEndpoints(c.AllowCanaries, c.DenyCanaries, verificationEndpoints); e != nil {
		return invalid
	}
	if e = pilotpackage.ValidateRoutes(c.Sandbox, gatewayNamespace); e != nil {
		return invalid
	}
	if c.WorkspaceTextCatalogDir != "" {
		if catalogSource == "" || c.WorkspaceTextCatalogDir != filepath.Join(parent, "files", "catalog") {
			return invalid
		}
	} else if catalogSource != "" {
		return invalid
	}
	mode := ""
	if len(expectedMode) > 3 {
		return invalid
	}
	if len(expectedMode) >= 1 {
		mode = expectedMode[0]
	}
	if mode != "" && mode != env.WorkspaceInteractiveV1 || c.RuntimeImages.RunMode != mode {
		return invalid
	}
	managementOrigin := ""
	if len(expectedMode) >= 2 {
		managementOrigin = expectedMode[1]
	}
	flag := ""
	if len(expectedMode) == 3 {
		flag = expectedMode[2]
	}
	if (flag != "" && flag != "1") || c.RestoredInteractive != (flag == "1") {
		return invalid
	}
	if managementOrigin == "" {
		if c.OwnerManagement != nil {
			return invalid
		}
	} else {
		m := c.OwnerManagement
		if mode != env.WorkspaceInteractiveV1 || m == nil || m.Listener.Address != "127.0.0.1:9445" || m.Listener.Origin != managementOrigin {
			return invalid
		}
		u, e := privateOrigin(managementOrigin, false)
		if e != nil || u.Port() != "9445" || u.Hostname() == origin.Hostname() {
			return invalid
		}
		m.Listener.Address = net.JoinHostPort(ip.String(), "9445")
	}

	if e = c.validate(); e != nil {
		return invalid
	}
	paths := []string{c.RunnerAPICAFile, c.ManagementTokenFile, c.InspectionTokenFile, c.ProbeKubeconfig, c.ControllerCAFile, c.WorkloadCAFile, c.PhaseCAFile, c.PhaseKeyFile, c.Controller.CertificateFile, c.Controller.KeyFile, c.Controller.CAFile, c.Transfer.CertificateFile, c.Transfer.KeyFile, c.Transfer.CAFile, c.Inference.CertificateFile, c.Inference.KeyFile, c.Inference.CAFile, c.BrokerPolicyFile, c.VaultTokenFile, c.ResultKeyringFile}
	if c.RuntimeImages.RunMode == env.WorkspaceInteractiveV1 {
		paths = append(paths, c.InteractiveCAFile, c.InteractiveKeyFile, c.InteractiveRuntimeKeyringFile)
	} else {
		paths = append(paths, c.WorkloadKeyFile)
	}
	if c.OwnerManagement != nil {
		m := c.OwnerManagement
		paths = append(paths, m.ClientCAFile, m.Listener.CertificateFile, m.Listener.KeyFile, m.Listener.CAFile)
	}

	if c.TrustedCAFile != "" {
		paths = append(paths, c.TrustedCAFile)
	}
	encoded, e := json.Marshal(c)
	if e != nil {
		return invalid
	}
	defer clear(encoded)
	// The dedicated transfer memory volume is writable by trusted control only.
	// Do not change permissions of preexisting operator paths or follow links.
	if e = os.Mkdir(transfer, 0700); e != nil && !errors.Is(e, os.ErrExist) {
		return invalid
	}
	st, e := os.Lstat(transfer)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return invalid
	}
	if e = bundle.Stage(parent, catalogSource, encoded, paths); e != nil {
		return invalid
	}
	return nil
}
