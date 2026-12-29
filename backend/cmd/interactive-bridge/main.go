// interactive-bridge owns only execution-scoped private control and
// inference credentials. The native agent never mounts its key.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/runner"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if run(ctx) != nil {
		log.Fatal("private interactive bridge could not continue")
	}
}
func run(ctx context.Context) error {
	ca, e := os.ReadFile("/run/bridge/broker-ca.pem")
	if e != nil {
		return e
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("invalid trust")
	}
	st, e := os.Stat("/run/bridge/workload-key.pem")
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0037 != 0 {
		return errors.New("invalid key file")
	}
	identity, e := tls.LoadX509KeyPair("/run/bridge/workload-cert.pem", "/run/bridge/workload-key.pem")
	if e != nil || len(identity.Certificate) == 0 {
		return errors.New("invalid identity")
	}
	leaf, e := x509.ParseCertificate(identity.Certificate[0])
	if e != nil {
		return e
	}
	deadline := time.Now().Add(600 * time.Second)
	if leaf.NotAfter.Before(deadline) {
		deadline = leaf.NotAfter
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	local, e := runner.ReadInferenceCapabilityFile("/run/local/local-capability")
	if e != nil {
		return e
	}
	password, e := runner.ReadInferenceCapabilityFile("/run/local/native-password")
	if e != nil {
		return e
	}
	bearer, e := runner.ReadInferenceCapabilityFile("/run/bridge/interactive-bearer")
	if e != nil || bearer == password || bearer == local || local == password {
		return errors.New("invalid purpose capability")
	}
	origin := os.Getenv("INTERACTIVE_CONTROL_ORIGIN")
	tr, e := runner.InteractiveInferenceTransport(roots, identity)
	if e != nil {
		return e
	}
	defer tr.CloseIdleConnections()
	h, e := runner.InteractiveInferenceBridge(origin, tr, local, bearer)
	if e != nil {
		return e
	}
	control, e := wire.NewClient(origin, roots, identity, bearer)
	if e != nil {
		return e
	}
	defer control.Close()
	return runner.RunPrivateInteractiveBridge(ctx, h, control, os.Getenv("INTERACTIVE_AGENT_INPUT_DIGEST"), local, password, os.Getenv("INTERACTIVE_MODEL_ALIAS"))
}
