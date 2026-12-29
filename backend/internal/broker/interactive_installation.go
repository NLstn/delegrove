package broker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"net/http"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/interactive"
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
	if !model.ValidExecutionBinding(s.Binding) || s.ControllerCA == nil || s.PhaseAuthority == nil || s.PhaseAuthority.Verifier() == nil || s.Journal == nil || s.Broker == nil || s.ResultStore == nil || s.Capabilities == nil || s.Capabilities.Binding() != s.Binding || s.WorkloadProvisioner != nil || s.TextCatalog != nil ||
		o.PhaseCA == nil || !s.PhaseAuthority.Verifier().IsIssuer(o.PhaseCA) || o.RuntimeKeys == nil || o.RuntimeKeys.CheckDistinctRoots(o.ResultKeys.Keys) != nil || !namePattern.MatchString(o.ModelConnection) || o.Controller.Address == o.Transfer.Address || o.Controller.Address == o.Runtime.Address || o.Transfer.Address == o.Runtime.Address {
		return nil, ErrInvalid
	}
	// A reissued certificate sharing an existing signing key is not a
	// separate authority. Server leaf keys cannot be client CA keys either.
	clientCAs := []*x509.Certificate{s.ControllerCA, o.PhaseCA, o.LegacyWorkloadCA, o.InteractiveCA}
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
	for _, listener := range []PrivateListener{o.Controller, o.Transfer, o.Runtime} {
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
	result, e := WorkspaceResultControllerHandler(s.ControllerCA, s.ResultStore)
	if e != nil {
		return nil, e
	}
	capability, e := WorkspaceCapabilityControllerHandler(s.ControllerCA, s.Capabilities)
	if e != nil {
		return nil, e
	}
	control, e := privateControllerRoutes(s.Binding, s.ControllerCA, map[string]http.Handler{
		workspacePhaseIssuePath: phase, privateInteractiveInputPath: input, privateInteractiveIssuePath: issuer,
		workspaceObserveResultPath: result, workspaceFinishResultPath: result,
		workspaceAcquireCapabilityPath: capability, workspaceRetireCapabilityPath: capability, workspaceActiveCapabilityPath: capability,
	})
	if e != nil {
		return nil, e
	}
	c, e := privateControllerServer(o.Controller.Address, o.Controller.TLS, s.ControllerCA, control)
	if e != nil {
		return nil, e
	}
	t, e := newWorkspaceTransferServer(o.Transfer.Address, o.Transfer.TLS, o.PhaseCA, s.Broker, o.TransferParent, s.ResultStore, o.RuntimeKeys)
	if e != nil {
		return nil, e
	}
	r, e := s.Broker.newInteractiveWorkloadServer(o.Runtime.Address, o.Runtime.TLS, authority.verifier, o.RuntimeKeys, eventKeys)
	if e != nil {
		return nil, e
	}
	return []*http.Server{c, t, r}, nil
}
