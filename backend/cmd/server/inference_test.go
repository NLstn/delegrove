package main

import (
	"testing"
)

func TestInferenceRequiresBrokerAndDedicatedTLS(t *testing.T) {
	if s, e := inferenceServer(nil, func(string) string { return "" }); e != nil || s != nil {
		t.Fatal("unexpected enabled listener")
	}
	if s, e := inferenceServer(nil, func(k string) string {
		if k == "INFERENCE_LISTEN_ADDR" {
			return "127.0.0.1:8444"
		}
		return ""
	}); s != nil || e == nil {
		t.Fatal("listener enabled without broker")
	}
	t.Setenv("INFERENCE_LISTEN_ADDR", "127.0.0.1:8444")
	if e := validateMode(true, "127.0.0.1:8080"); e == nil {
		t.Fatal("inference permitted in local-development mode")
	}
}
