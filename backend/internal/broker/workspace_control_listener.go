package broker

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

// WorkspaceControlServices are established only by the trusted control
// plane. Management authority, result encryption/verification and phase
// signing are not given to the runner or browser server's public mux.
type WorkspaceControlServices struct {
	Binding             string
	ControllerCA        *x509.Certificate
	PhaseAuthority      *workspace.PhaseAuthority
	Journal             *workspace.Journal
	Broker              *Broker
	ResultStore         *artifact.ResultStore
	WorkloadProvisioner *Provisioner
	Capabilities        *workspace.CapabilityController
	TextCatalog         *env.WorkspaceTextCatalog
}

// NewWorkspaceControlHandler assembles only the exact private workspace
// operations. Every route independently verifies its current durable
// execution authorization; the outer handler also binds the controller
// TLS leaf to the designated installation and dedicated direct issuer.
// Never mount this handler on a public or workload listener.
func NewWorkspaceControlHandler(s WorkspaceControlServices) (http.Handler, error) {
	if !model.ValidExecutionBinding(s.Binding) || s.ControllerCA == nil || s.PhaseAuthority == nil || s.PhaseAuthority.Verifier() == nil || s.Journal == nil || s.Broker == nil || s.ResultStore == nil || s.WorkloadProvisioner == nil || s.WorkloadProvisioner.broker != s.Broker ||
		s.WorkloadProvisioner.issuer == nil || s.WorkloadProvisioner.jiraFixture || s.Capabilities == nil || s.Capabilities.Binding() != s.Binding ||
		bytes.Equal(s.WorkloadProvisioner.issuer.Raw, s.ControllerCA.Raw) || s.PhaseAuthority.Verifier().IsIssuer(s.ControllerCA) || s.PhaseAuthority.Verifier().IsIssuer(s.WorkloadProvisioner.issuer) {
		return nil, ErrInvalid
	}
	phase, e := WorkspacePhaseIssuerHandler(s.ControllerCA, s.PhaseAuthority, s.Journal)
	if e != nil {
		return nil, e
	}
	inputHandler := s.Broker.WorkspaceAgentInputControllerHandler
	if s.TextCatalog != nil {
		inputHandler = func(issuer *x509.Certificate) (http.Handler, error) {
			return s.Broker.WorkspaceAgentInputControllerHandlerWithText(issuer, s.TextCatalog)
		}
	}
	input, e := inputHandler(s.ControllerCA)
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
	return workspaceControlRoutes(s.Binding, s.ControllerCA, phase, input, result, capability, s.WorkloadProvisioner.workspaceHandler())
}

func workspaceControlRoutes(binding string, issuer *x509.Certificate, phase, input, result, capability, provision http.Handler) (http.Handler, error) {
	if !model.ValidExecutionBinding(binding) || issuer == nil || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || len(issuer.Raw) == 0 ||
		phase == nil || input == nil || result == nil || capability == nil || provision == nil {
		return nil, ErrInvalid
	}
	// Deliberately use exact dispatch, not a subtree/fallback mux. In
	// particular there is no workload renewal, inference, MCP, OData,
	// artifact download or administrative route on this listener.
	routes := map[string]http.Handler{
		workspacePhaseIssuePath:         phase,
		workspaceAgentInputPath:         input,
		workspaceObserveResultPath:      result,
		workspaceFinishResultPath:       result,
		workspaceAcquireCapabilityPath:  capability,
		workspaceRetireCapabilityPath:   capability,
		workspaceActiveCapabilityPath:   capability,
		"/internal/workloads/provision": provision,
	}
	return privateControllerRoutes(binding, issuer, routes)
}

// Private controller dispatch uses a finite exact route table with no
// fallback. The ordinary and reserved installations assemble disjoint
// input/issuance operations over the same authenticated controller identity.
func privateControllerRoutes(binding string, issuer *x509.Certificate, routes map[string]http.Handler) (http.Handler, error) {
	if !model.ValidExecutionBinding(binding) || issuer == nil || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || len(issuer.Raw) == 0 {
		return nil, ErrInvalid
	}
	pin, e := x509.ParseCertificate(bytes.Clone(issuer.Raw))
	if e != nil {
		return nil, ErrInvalid
	}
	for path, h := range routes {
		if path == "" || h == nil {
			return nil, ErrInvalid
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, e := verifiedPinnedWorkspaceController(r, pin)
		if e != nil || proof.binding != binding {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Authorization")) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		target := routes[r.URL.Path]
		if target == nil || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		target.ServeHTTP(w, r)
	}), nil
}

// NewWorkspaceControlServer returns an independently configured private
// mTLS listener, but does not bind or expose it. The operator must supply
// a separate listener address and server certificate. The bounded write
// deadline permits the guarded capability management budget without
// changing public server timeouts.
func NewWorkspaceControlServer(addr string, identity tls.Certificate, s WorkspaceControlServices) (*http.Server, error) {
	h, e := NewWorkspaceControlHandler(s)
	if e != nil {
		return nil, e
	}
	return privateControllerServer(addr, identity, s.ControllerCA, h)
}
func privateControllerServer(addr string, identity tls.Certificate, issuer *x509.Certificate, h http.Handler) (*http.Server, error) {
	if issuer == nil || h == nil {
		return nil, ErrInvalid
	}
	host, port, e := net.SplitHostPort(addr)
	n, pe := strconv.Atoi(port)
	if e != nil || pe != nil || host == "" || n < 0 || n > 65535 || len(identity.Certificate) == 0 || identity.PrivateKey == nil {
		return nil, ErrInvalid
	}
	pin, e := x509.ParseCertificate(bytes.Clone(issuer.Raw))
	if e != nil {
		return nil, ErrInvalid
	}
	roots := x509.NewCertPool()
	roots.AddCert(pin)
	return &http.Server{Addr: addr, Handler: h, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{identity}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: workspaceCapabilityHTTPTimeout + 10*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}, nil
}
