// restored-interactive-bridge selects only the digest-pinned restored
// startup. It owns the private workload credential, with no workspace
// mount and no initial-prompt or raw native history input.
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
	if e := run(ctx); e != nil {
		log.Fatal("private restored interactive bridge failed code=" + runner.RestoredRuntimeFailureCode(e))
	}
}
func run(ctx context.Context) error {
	digest := os.Getenv("INTERACTIVE_AGENT_INPUT_DIGEST")
	raw, e := runner.ReadPrivateRestoredInputProjection("/run/agent/input.json", digest)
	if e != nil {
		return e
	}
	defer clear(raw)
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
	return runner.RunPrivateRestoredInteractiveBridge(ctx, h, control, raw, digest, local, password)
}
