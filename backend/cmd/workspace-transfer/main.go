// workspace-transfer is the fixed trusted one-shot helper. It is not an
// agent executable and is never given a reusable Git or inference key.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/runner"
)

func main() {
	if e := run(); e != nil {
		log.Fatal("workspace phase not confirmed: ", e)
	}
}

func run() error {
	if len(os.Args) != 2 || (os.Args[1] != "stage" && os.Args[1] != "collector") {
		return errors.New("invalid phase")
	}
	// The trusted Pod plan supplies only a bounded content ceiling, never a
	// filesystem path or URL from a user/session.
	content, e := strconv.ParseInt(os.Getenv("DELEGROVE_WORKSPACE_BYTES"), 10, 64)
	limits := artifact.DefaultLimits()
	if e != nil || content < 1 || content > limits.TotalBytes {
		return errors.New("invalid content ceiling")
	}
	limits.TotalBytes = content
	if limits.FileBytes > content {
		limits.FileBytes = content
	}
	ca, e := os.ReadFile("/run/phase/broker-ca.pem")
	if e != nil || len(ca) == 0 || len(ca) > 65536 {
		return errors.New("invalid broker CA")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("invalid broker CA")
	}
	st, e := os.Stat("/run/phase/workload-key.pem")
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0037 != 0 {
		return errors.New("invalid phase key")
	}
	identity, e := tls.LoadX509KeyPair("/run/phase/workload-cert.pem", "/run/phase/workload-key.pem")
	if e != nil {
		return errors.New("invalid phase certificate")
	}
	client, e := runner.NewWorkspacePhaseClient(os.Getenv("DELEGROVE_WORKSPACE_BROKER"), roots, identity)
	if e != nil {
		return e
	}
	defer client.Close()
	mount, e := os.OpenRoot("/workspace")
	if e != nil {
		return e
	}
	defer mount.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if os.Args[1] == "stage" {
		return client.Stage(ctx, mount, limits)
	}
	return client.Collect(ctx, mount, limits)
}
