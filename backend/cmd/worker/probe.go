package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/leaseworker"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/sandbox/verification"
	"gorm.io/gorm"
)

type probeConfig struct {
	policyPath   string
	verification verification.Options
}

func probeConfiguration(get func(string) string) (probeConfig, error) {
	binding := get("SANDBOX_BINDING")
	split := func(value string) []string {
		if strings.TrimSpace(value) == "" {
			return nil
		}
		parts := strings.Split(value, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		return parts
	}
	o := verification.Options{Kubeconfig: get("SANDBOX_KUBECONFIG"), Context: get("SANDBOX_CONTEXT"), ConfirmDisposable: get("SANDBOX_CONFIRM_DISPOSABLE") == "1",
		ExpectedBinding: binding, HostObservations: get("SANDBOX_HOST_LIMIT_OBSERVATIONS"), Allow: split(get("SANDBOX_ALLOW_CANARIES")), Deny: split(get("SANDBOX_DENY_CANARIES"))}
	p := get("SANDBOX_POLICY_PATH")
	if p == "" || !model.ValidExecutionBinding(binding) || !o.ConfirmDisposable || o.Kubeconfig == "" || o.Context == "" || len(o.Allow) == 0 || len(o.Deny) == 0 || o.HostObservations == "" {
		return probeConfig{}, errors.New("synthetic Kubernetes worker requires explicit disposable confirmation, policy, kubeconfig/context, verified binding, positive/negative canaries and trusted host observations")
	}
	return probeConfig{policyPath: p, verification: o}, nil
}

func runProbeWorker(ctx context.Context, db *gorm.DB, get func(string) string, out io.Writer) error {
	conf, err := probeConfiguration(get)
	if err != nil {
		return err
	}
	conf.verification.Policy, err = verification.ReadPolicy(conf.policyPath)
	if err != nil {
		return errors.New("invalid synthetic sandbox policy")
	}
	store, err := leaseworker.NewProbeStore(db, uuid.New(), 15*time.Second, 30*time.Minute, conf.verification.ExpectedBinding)
	if err != nil {
		return errors.New("invalid synthetic sandbox store")
	}
	if !db.Migrator().HasTable("external_workloads") {
		return errors.New("run the API schema migration before starting the synthetic sandbox worker")
	}
	// Every process must establish its own actual verification. No persisted
	// flag, static object check or user-supplied attestation enables claims.
	verifyCtx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	v, err := verification.Verify(verifyCtx, conf.verification, out)
	cancel()
	if err != nil {
		return errors.New("synthetic sandbox live verification failed; no shared workload claimed")
	}
	worker, err := leaseworker.NewProbeWorker(ctx, store, v, get("SANDBOX_USAGE_OBSERVATIONS"))
	if err != nil {
		return errors.New("verified sandbox assignment is unavailable")
	}
	fmt.Fprintln(out, "Verified disposable synthetic Kubernetes worker started; no user task or provider access.")
	worker.Run(ctx)
	return nil
}
