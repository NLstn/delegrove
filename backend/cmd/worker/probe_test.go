package main

import (
	"strings"
	"testing"
)

func TestProbeConfiguration(t *testing.T) {
	values := map[string]string{
		"SANDBOX_BINDING": "sha256:" + strings.Repeat("a", 64), "SANDBOX_CONFIRM_DISPOSABLE": "1", "SANDBOX_POLICY_PATH": "/fixture/policy.json", "SANDBOX_KUBECONFIG": "/fixture/kubeconfig", "SANDBOX_CONTEXT": "fixture", "SANDBOX_ALLOW_CANARIES": "10.0.0.1:8443", "SANDBOX_DENY_CANARIES": "10.0.0.2:8443", "SANDBOX_HOST_LIMIT_OBSERVATIONS": "/fixture/observations.jsonl",
	}
	get := func(s string) string { return values[s] }
	if _, err := probeConfiguration(get); err != nil {
		t.Fatal(err)
	}
	for key, v := range values {
		delete(values, key)
		if _, err := probeConfiguration(get); err == nil {
			t.Fatalf("missing %s accepted", key)
		}
		values[key] = v
	}
	values["SANDBOX_BINDING"] = "invalid"
	if _, err := probeConfiguration(get); err == nil {
		t.Fatal("invalid binding accepted")
	}
}
