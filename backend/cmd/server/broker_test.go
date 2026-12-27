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
