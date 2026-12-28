package main

import (
	"github.com/nlstn/delegrove/backend/internal/model"
	"strings"
	"testing"
)

func TestSharedAssignment(t *testing.T) {
	m := map[string]string{}
	get := func(k string) string { return m[k] }
	a, b, err := sharedAssignment(get)
	if err != nil || a != model.DemoAdapter || b != "" {
		t.Fatal("default changed")
	}
	m["SHARED_EXECUTION_ADAPTER"] = model.KubernetesProbeAdapter
	m["SHARED_EXECUTION_BINDING"] = "sha256:" + strings.Repeat("a", 64)
	if _, _, err = sharedAssignment(get); err == nil {
		t.Fatal("unconfirmed probe accepted")
	}
	m["SHARED_CONFIRM_SYNTHETIC_PROBE"] = "1"
	if a, b, err = sharedAssignment(get); err != nil || a != model.KubernetesProbeAdapter || b != m["SHARED_EXECUTION_BINDING"] {
		t.Fatal(err)
	}
	m["SHARED_EXECUTION_ADAPTER"] = model.KubernetesOpenCodeAdapter
	if _, _, err = sharedAssignment(get); err == nil {
		t.Fatal("real adapter accepted")
	}
}
