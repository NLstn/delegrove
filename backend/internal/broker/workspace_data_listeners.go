package broker

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

// NewWorkspaceTransferServer exposes only the three phase transfer routes on
// their own dedicated mTLS listener. Neither the control nor the workload
// inference routes are reachable through this server. The broker derives
// source/collection authority from the verified phase and journal.
func NewWorkspaceTransferServer(addr string, identity tls.Certificate, phaseCA *x509.Certificate, b *Broker, parent string, store *artifact.ResultStore) (*http.Server, error) {
	return newWorkspaceTransferServer(addr, identity, phaseCA, b, parent, store, nil)
}
func newWorkspaceTransferServer(addr string, identity tls.Certificate, phaseCA *x509.Certificate, b *Broker, parent string, store *artifact.ResultStore, keys *runtimegrant.RuntimeCapabilityKeyring, suspended ...*suspendedCollectionKeys) (*http.Server, error) {
	return newWorkspaceTransferServerWithResume(addr, identity, phaseCA, b, parent, store, keys, nil, suspended...)
}

// Restored transfer and collection are explicitly opted into. Ordinary
// listeners continue to deny restored receipts, and the distinct collector
// qualification requires an authenticated positively stopped successor.
func newWorkspaceTransferServerWithResume(addr string, identity tls.Certificate, phaseCA *x509.Certificate, b *Broker, parent string, store *artifact.ResultStore, keys *runtimegrant.RuntimeCapabilityKeyring, resume *resumeStageKeys, suspended ...*suspendedCollectionKeys) (*http.Server, error) {
	if resume != nil && (resume.runtime != keys || resume.native == nil || resume.workspace == nil || len(suspended) != 1 || suspended[0] == nil || suspended[0].native != resume.native || suspended[0].workspace != resume.workspace) {
		return nil, ErrInvalid
	}
	verifier, e := workspace.NewPhaseVerifier(phaseCA)
	if e != nil || b == nil {
		return nil, ErrInvalid
	}
	stage, e := b.workspaceStageHandler(verifier, parent, resume)
	if e != nil {
		return nil, e
	}
	collector, e := b.workspaceCollectorHandlerWithResume(verifier, parent, store, keys, resume, suspended...)
	if e != nil {
		return nil, e
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case workspaceStagePath, workspaceStageAckPath:
			stage.ServeHTTP(w, r)
		case workspaceCollectorPath:
			collector.ServeHTTP(w, r)
		default:
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	return privateDataServer(addr, identity, phaseCA, handler, 130*time.Second, 140*time.Second)
}

// NewPrivateInferenceServer keeps inference, renewal and approved MCP on the
// dedicated workload-CA listener, never on a public or controller mux.
func NewPrivateInferenceServer(addr string, identity tls.Certificate, workloadCA *x509.Certificate, b *Broker) (*http.Server, error) {
	if b == nil {
		return nil, ErrInvalid
	}
	return privateDataServer(addr, identity, workloadCA, b.InferenceHandler(), 20*time.Second, 130*time.Second)
}
func privateDataServer(addr string, identity tls.Certificate, ca *x509.Certificate, handler http.Handler, read, write time.Duration) (*http.Server, error) {
	host, port, e := net.SplitHostPort(addr)
	n, pe := strconv.Atoi(port)
	if e != nil || pe != nil || host == "" || n < 0 || n > 65535 || len(identity.Certificate) == 0 || identity.PrivateKey == nil || ca == nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 || handler == nil || read <= 0 || write <= 0 {
		return nil, ErrInvalid
	}
	pin, e := x509.ParseCertificate(ca.Raw)
	if e != nil {
		return nil, ErrInvalid
	}
	roots := x509.NewCertPool()
	roots.AddCert(pin)
	return &http.Server{Addr: addr, Handler: handler, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{identity}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: read, WriteTimeout: write, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}, nil
}
