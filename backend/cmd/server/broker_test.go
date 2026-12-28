package main

import (
	"context"
	"testing"
)

func TestBrokerConfigurationDisabledByDefault(t *testing.T) {
	if b, e := configuredBroker(context.Background(), nil, func(string) string { return "" }); e != nil || b != nil {
		t.Fatal("unexpected enabled broker", e)
	}
	// Partial configuration must fail startup rather than silently enabling
	// insecure fallback behavior.
	if _, e := configuredBroker(context.Background(), nil, func(k string) string {
		if k == "BROKER_VAULT_ADDR" {
			return "https://vault.example.test"
		}
		return ""
	}); e == nil {
		t.Fatal("partial configuration accepted")
	}
	t.Setenv("BROKER_POLICY_FILE", "synthetic-policy")
	if e := validateMode(true, "127.0.0.1:8080"); e == nil {
		t.Fatal("local development accepted broker policy")
	}
}

func TestUsageReconciliationRequiresExplicitBrokerConfiguration(t *testing.T) {
	if brokerConfigured(func(key string) string {
		if key == "BROKER_RECONCILE_USAGE" {
			return "0"
		}
		return ""
	}) {
		t.Fatal("disabled option enabled broker")
	}
	for _, value := range []string{"1", "unexpected"} {
		if _, e := configuredBroker(context.Background(), nil, func(key string) string {
			if key == "BROKER_RECONCILE_USAGE" {
				return value
			}
			return ""
		}); e == nil {
			t.Fatal("usage option accepted without complete configuration")
		}
	}
	t.Setenv("BROKER_RECONCILE_USAGE", "1")
	if e := validateMode(true, "127.0.0.1:8080"); e == nil {
		t.Fatal("shared usage polling accepted in local mode")
	}
}
