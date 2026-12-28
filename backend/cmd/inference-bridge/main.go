// inference-bridge is provisioned only in a trusted, isolated runner's
// sidecar. It must not be exposed as a network service or given a reusable
// gateway credential. Current shared worker remains synthetic-only.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/nlstn/delegrove/backend/internal/runner"
)

func main() {
	if e := run(); e != nil {
		log.Fatal("inference bridge could not start")
	}
}
func run() error {
	bind := os.Getenv("INFERENCE_BRIDGE_ADDR")
	if bind == "" {
		bind = "127.0.0.1:8081"
	}
	host, _, e := net.SplitHostPort(bind)
	if e != nil || host != "127.0.0.1" {
		return errors.New("invalid bridge bind")
	}
	ca, e := os.ReadFile(os.Getenv("INFERENCE_BROKER_CA_FILE"))
	if e != nil {
		return e
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("invalid broker CA")
	}
	st, e := os.Stat(os.Getenv("INFERENCE_WORKLOAD_KEY_FILE"))
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0037 != 0 {
		return errors.New("invalid workload key file")
	}
	certificate, e := tls.LoadX509KeyPair(os.Getenv("INFERENCE_WORKLOAD_CERT_FILE"), os.Getenv("INFERENCE_WORKLOAD_KEY_FILE"))
	if e != nil {
		return e
	}
	transport, e := runner.InferenceTransport(roots, certificate)
	if e != nil {
		return e
	}
	defer transport.CloseIdleConnections()
	local, e := runner.ReadInferenceCapabilityFile(os.Getenv("INFERENCE_LOCAL_TOKEN_FILE"))
	if e != nil {
		return e
	}
	ticketFile := os.Getenv("INFERENCE_TICKET_FILE")
	if _, e = runner.ReadInferenceCapabilityFile(ticketFile); e != nil {
		return e
	}
	h, e := runner.InferenceBridge(os.Getenv("INFERENCE_BROKER_ORIGIN"), transport, runner.BridgeCredentials{LocalCapability: local, JiraFixture: os.Getenv("INFERENCE_JIRA_FIXTURE") == "1", Ticket: func(context.Context) (string, error) { return runner.ReadInferenceCapabilityFile(ticketFile) }})
	if e != nil {
		return e
	}
	server := &http.Server{Addr: bind, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 130 * time.Second, MaxHeaderBytes: 16 * 1024}
	return server.ListenAndServe()
}
