package main

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"time"

	"github.com/nlstn/delegrove/backend/internal/broker"
	environment "github.com/nlstn/delegrove/backend/internal/environment"
	"gorm.io/gorm"
)

func brokerConfigured(get func(string) string) bool {
	for _, name := range []string{"BROKER_POLICY_FILE", "BROKER_VAULT_ADDR", "BROKER_VAULT_MOUNT", "BROKER_VAULT_TOKEN_FILE", "BROKER_CA_FILE"} {
		if get(name) != "" {
			return true
		}
	}
	return false
}
func configuredBroker(ctx context.Context, db *gorm.DB, get func(string) string) (*broker.Broker, error) {
	if !brokerConfigured(get) {
		return nil, nil
	}
	invalid := errors.New("connection broker requires a valid operator policy and HTTPS KV-v2 configuration")
	file, err := os.Open(get("BROKER_POLICY_FILE"))
	if err != nil {
		return nil, invalid
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, invalid
	}
	policy, err := environment.DecodeStrict[broker.Policy](file)
	if err != nil {
		return nil, invalid
	}
	var roots *x509.CertPool
	if path := get("BROKER_CA_FILE"); path != "" {
		ca, e := os.Open(path)
		if e != nil {
			return nil, invalid
		}
		defer ca.Close()
		pem, e := io.ReadAll(io.LimitReader(ca, (1<<20)+1))
		if e != nil || len(pem) > 1<<20 {
			return nil, invalid
		}
		roots, e = x509.SystemCertPool()
		if e != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, invalid
		}
	}
	store, err := broker.NewKV2WithRoots(get("BROKER_VAULT_ADDR"), get("BROKER_VAULT_MOUNT"), get("BROKER_VAULT_TOKEN_FILE"), roots)
	if err != nil {
		return nil, invalid
	}
	b, err := broker.NewWithRoots(db, store, policy, roots)
	if err != nil {
		return nil, invalid
	}
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			work, cancel := context.WithTimeout(ctx, 25*time.Second)
			// Cleanup status is durable and visible to owners; never log vault
			// response bodies, token data or upstream metadata.
			_ = b.Sweep(work)
			cancel()
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return b, nil
}
