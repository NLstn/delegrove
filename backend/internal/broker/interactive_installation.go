package broker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
)

// PrivateInteractiveInstallation is explicit trusted disposable assembly,
// not workload/user configuration. It is mutually exclusive with the
// ordinary private controller mode and never enables public assignment.
type PrivateInteractiveInstallation struct {
	Controller, Transfer, Runtime            PrivateListener
	PhaseCA, LegacyWorkloadCA, InteractiveCA *x509.Certificate
	InteractiveKey                           *ecdsa.PrivateKey
	RuntimeKeys                              *runtimegrant.RuntimeCapabilityKeyring
	ResultKeys                               artifact.ResultKeyring
	ModelConnection                          string
	TransferParent                           string
	OwnerManagement                          *PrivateOwnerManagement
}

// PrivateOwnerManagement is an optional additional independently authenticated
// listener. It is never mounted on existing runtime, transfer or controller
// sockets, and requires the narrowly granted login projection role.
type PrivateOwnerManagement struct {
	Listener     PrivateListener
	ClientCA     *x509.Certificate
	DatabaseRole string
}
type PrivateListener struct {
	Address string
	TLS     tls.Certificate
}

// NewPrivateInteractiveServers assembles all three disjoint control,
// transfer and runtime listeners, but binds nothing. Result/event
// encryption and runtime derivation roots must be distinct. The same
// ordinary controller/transfer authorities cannot sign interactive leaves.
func NewPrivateInteractiveServers(s WorkspaceControlServices, o PrivateInteractiveInstallation) ([]*http.Server, error) {
	return newPrivateInteractiveServers(s, o, false)
}

// NewPrivateRestorableInteractiveServers assembles the separate reserved
// restored protocols only for an explicitly selected disposable
// installation. It binds nothing. The normal executable still uses the
// ordinary constructor; scheduler and external production dispatch are
// not enabled by this composition.
func NewPrivateRestorableInteractiveServers(s WorkspaceControlServices, o PrivateInteractiveInstallation) ([]*http.Server, error) {
	return newPrivateInteractiveServers(s, o, true)
}
func newPrivateInteractiveServers(s WorkspaceControlServices, o PrivateInteractiveInstallation, restorable bool) ([]*http.Server, error) {
	if !model.ValidExecutionBinding(s.Binding) || s.ControllerCA == nil || s.PhaseAuthority == nil || s.PhaseAuthority.Verifier() == nil || s.Journal == nil || s.Broker == nil || s.ResultStore == nil || s.Capabilities == nil || s.Capabilities.Binding() != s.Binding || s.WorkloadProvisioner != nil || s.TextCatalog != nil ||
		o.PhaseCA == nil || !s.PhaseAuthority.Verifier().IsIssuer(o.PhaseCA) || o.RuntimeKeys == nil || o.RuntimeKeys.CheckDistinctRoots(o.ResultKeys.Keys) != nil || !namePattern.MatchString(o.ModelConnection) || o.Controller.Address == o.Transfer.Address || o.Controller.Address == o.Runtime.Address || o.Transfer.Address == o.Runtime.Address {
		return nil, ErrInvalid
	}
	// A reissued certificate sharing an existing signing key is not a
	// separate authority. Server leaf keys cannot be client CA keys either.
	clientCAs := []*x509.Certificate{s.ControllerCA, o.PhaseCA, o.LegacyWorkloadCA, o.InteractiveCA}
	listeners := []PrivateListener{o.Controller, o.Transfer, o.Runtime}
	if m := o.OwnerManagement; m != nil {
		for _, listener := range listeners {
			_, port, e := net.SplitHostPort(listener.Address)
			_, managementPort, me := net.SplitHostPort(m.Listener.Address)
			if e != nil || me != nil || port == managementPort {
				return nil, ErrInvalid
			}
		}
		clientCAs = append(clientCAs, m.ClientCA)
		listeners = append(listeners, m.Listener)
	}
	seen := map[string]bool{}
	for _, issuer := range clientCAs {
		if issuer == nil || len(issuer.Raw) == 0 {
			return nil, ErrInvalid
		}
		parsed, e := x509.ParseCertificate(issuer.Raw)
		if e != nil || !parsed.BasicConstraintsValid || !parsed.IsCA || parsed.KeyUsage&x509.KeyUsageCertSign == 0 || seen[string(parsed.RawSubjectPublicKeyInfo)] {
			return nil, ErrInvalid
		}
		seen[string(parsed.RawSubjectPublicKeyInfo)] = true
	}
	for _, listener := range listeners {
		if len(listener.TLS.Certificate) == 0 || listener.TLS.PrivateKey == nil {
			return nil, ErrInvalid
		}
		leaf, e := x509.ParseCertificate(listener.TLS.Certificate[0])
		if e != nil || leaf.IsCA || seen[string(leaf.RawSubjectPublicKeyInfo)] {
			return nil, ErrInvalid
		}
		for _, issuer := range clientCAs {
			if leaf.CheckSignatureFrom(issuer) == nil {
				return nil, ErrInvalid
			}
			for _, der := range listener.TLS.Certificate[1:] {
				cert, e := x509.ParseCertificate(der)
				if e != nil || bytes.Equal(cert.RawSubjectPublicKeyInfo, issuer.RawSubjectPublicKeyInfo) {
					return nil, ErrInvalid
				}
			}
		}
		seen[string(leaf.RawSubjectPublicKeyInfo)] = true
	}
	authority, e := newInteractiveWorkloadAuthority(o.InteractiveCA, s.ControllerCA, o.LegacyWorkloadCA, o.PhaseCA, o.InteractiveKey, s.Binding)
	if e != nil {
		return nil, e
	}
	eventKeys, e := interactive.NewKeyring(o.ResultKeys)
	if e != nil {
		return nil, e
	}
	phase, e := WorkspacePhaseIssuerHandler(s.ControllerCA, s.PhaseAuthority, s.Journal)
	if e != nil {
		return nil, e
	}
	input, e := s.Broker.privateInteractiveInputHandler(s.ControllerCA, s.Binding, o.ModelConnection)
	if e != nil {
		return nil, e
	}
	issuer, e := authority.handler(s.Broker, o.ModelConnection, o.RuntimeKeys)
	if e != nil {
		return nil, e
	}
	checkpointCipher, e := artifact.NewWorkspaceCheckpointCipher(o.ResultKeys)
	if e != nil {
		return nil, e
	}
	collectionKeys := &suspendedCollectionKeys{native: eventKeys, workspace: checkpointCipher}
	settlement := &suspensionSettlement{broker: s.Broker, parent: o.TransferParent, keys: o.RuntimeKeys, checkpoints: collectionKeys}
	result, e := workspaceResultControllerHandler(s.ControllerCA, s.ResultStore, settlement)
	if e != nil {
		return nil, e
	}
	capability, e := WorkspaceCapabilityControllerHandler(s.ControllerCA, s.Capabilities)
	if e != nil {
		return nil, e
	}
	routes := map[string]http.Handler{
		workspacePhaseIssuePath: phase, privateInteractiveInputPath: input, privateInteractiveIssuePath: issuer,
		workspaceObserveResultPath: result, workspaceFinishResultPath: result, workspaceObserveSuspendPath: result, workspaceFinishSuspendPath: result,
		workspaceAcquireCapabilityPath: capability, workspaceRetireCapabilityPath: capability, workspaceActiveCapabilityPath: capability,
	}
	var resumeKeys *resumeStageKeys
	if restorable {
		resumeKeys = &resumeStageKeys{runtime: o.RuntimeKeys, native: eventKeys, workspace: checkpointCipher}
		restoredInput, e := s.Broker.privateResumeInputHandler(s.ControllerCA, s.Binding, resumeKeys)
		if e != nil {
			return nil, e
		}
		restoredIssuer, e := authority.restoredHandler(s.Broker, o.ModelConnection, resumeKeys)
		if e != nil {
			return nil, e
		}
		routes[privateResumeInputPath] = restoredInput
		routes[privateRestoredInteractiveIssuePath] = restoredIssuer
	}
	control, e := privateControllerRoutes(s.Binding, s.ControllerCA, routes)
	if e != nil {
		return nil, e
	}
	c, e := privateControllerServer(o.Controller.Address, o.Controller.TLS, s.ControllerCA, control)
	if e != nil {
		return nil, e
	}
	t, e := newWorkspaceTransferServerWithResume(o.Transfer.Address, o.Transfer.TLS, o.PhaseCA, s.Broker, o.TransferParent, s.ResultStore, o.RuntimeKeys, resumeKeys, collectionKeys)
	if e != nil {
		return nil, e
	}
	var r *http.Server
	if restorable {
		r, e = s.Broker.newResumeCapableInteractiveWorkloadServer(o.Runtime.Address, o.Runtime.TLS, authority.verifier, resumeKeys)
	} else {
		r, e = s.Broker.newInteractiveWorkloadServer(o.Runtime.Address, o.Runtime.TLS, authority.verifier, o.RuntimeKeys, eventKeys)
	}
	if e != nil {
		return nil, e
	}
	servers := []*http.Server{c, t, r}
	if m := o.OwnerManagement; m != nil {
		v, e := mw.NewVerifier(s.Binding, m.ClientCA, s.ControllerCA, o.LegacyWorkloadCA, o.PhaseCA, o.InteractiveCA)
		if e != nil {
			return nil, ErrInvalid
		}
		var h http.Handler
		if restorable {
			h, e = s.Broker.newResumeCapableManagementOwnerHandler(m.DatabaseRole, v, resumeKeys, o.TransferParent)
		} else {
			h, e = s.Broker.newManagementOwnerHandler(m.DatabaseRole, v, o.RuntimeKeys, eventKeys)
		}
		if e != nil {
			return nil, e
		}
		host, port, e := net.SplitHostPort(m.Listener.Address)
		n, pe := strconv.Atoi(port)
		ip := net.ParseIP(host)
		if e != nil || pe != nil || ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) || n < 1 || n > 65535 || m.Listener.Address != net.JoinHostPort(ip.String(), strconv.Itoa(n)) {
			return nil, ErrInvalid
		}
		roots := x509.NewCertPool()
		roots.AddCert(m.ClientCA)
		servers = append(servers, &http.Server{Addr: m.Listener.Address, Handler: h, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{m.Listener.TLS}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: privateManagementRequestTime + 10*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10})
	}
	return servers, nil
}
