// sandbox-check renders the installation baseline and runs fixed synthetic
// isolation probes against an explicitly selected, disposable cluster. It
// never enables shared tasks or reads a task, repository or model credential.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/nlstn/delegrove/backend/internal/sandbox/verification"
	"k8s.io/apimachinery/pkg/runtime"
)

type addresses []string

func (a *addresses) String() string     { return fmt.Sprint([]string(*a)) }
func (a *addresses) Set(s string) error { *a = append(*a, s); return nil }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "sandbox check failed:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, w io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: sandbox-check render|verify [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	policyPath := fs.String("policy", "", "explicit non-secret policy JSON file")
	switch args[0] {
	case "render":
		ns := fs.String("controller-namespace", "", "trusted controller namespace")
		account := fs.String("controller-account", "", "trusted controller service account")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("unexpected arguments")
		}
		p, err := verification.ReadPolicy(*policyPath)
		if err != nil {
			return err
		}
		objects, err := p.Objects(*ns, *account)
		if err != nil {
			return err
		}
		list := struct {
			APIVersion string           `json:"apiVersion"`
			Kind       string           `json:"kind"`
			Items      []runtime.Object `json:"items"`
		}{"v1", "List", objects}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	case "verify":
		config := fs.String("kubeconfig", "", "explicit disposable cluster kubeconfig")
		name := fs.String("context", "", "explicit disposable cluster context")
		confirm := fs.Bool("confirm-disposable", false, "confirm this is a disposable cluster, namespace and synthetic canaries")
		hostObs := fs.String("host-limit-observations", "", "protected JSONL from an independent administrator-controlled node observer (never a workload)")
		var allow, deny addresses
		fs.Var(&allow, "allow-canary", "approved synthetic IP:port (repeatable)")
		fs.Var(&deny, "deny-canary", "unapproved synthetic IP:port reachable by trusted verifier (repeatable)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || !*confirm || *config == "" || *name == "" {
			return fmt.Errorf("verify requires explicit --kubeconfig, --context and --confirm-disposable")
		}
		p, err := verification.ReadPolicy(*policyPath)
		if err != nil {
			return err
		}
		_, err = verification.Verify(ctx, verification.Options{Policy: p, Kubeconfig: *config, Context: *name, ConfirmDisposable: *confirm, Allow: allow, Deny: deny, HostObservations: *hostObs}, w)
		return err
	default:
		return fmt.Errorf("usage: sandbox-check render|verify [flags]")
	}
}
