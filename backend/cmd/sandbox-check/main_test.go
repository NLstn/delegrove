package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func policyFixture(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.json")
	raw := `{"namespace":"delegrove-sandbox-fixture","runtimeClass":"delegrove-gvisor","handler":"runsc","pool":"fixture","probeImage":"registry.example.test/sandbox-probe@sha256:` + strings.Repeat("a", 64) + `","pidLimit":128,"routes":[{"name":"broker","namespace":"delegrove-fixtures","port":8443}]}`
	if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRenderAndExplicitVerify(t *testing.T) {
	p := policyFixture(t)
	var b bytes.Buffer
	ctx := context.Background()
	if err := run(ctx, []string{"render", "--policy", p, "--controller-namespace", "delegrove-control", "--controller-account", "controller"}, &b); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Kind  string
		Items []json.RawMessage
	}
	if err := json.Unmarshal(b.Bytes(), &list); err != nil || list.Kind != "List" || len(list.Items) != 9 {
		t.Fatalf("invalid manifest: %v", err)
	}
	for _, args := range [][]string{
		{"verify", "--policy", p},
		{"verify", "--policy", p, "--kubeconfig", "/nonexistent", "--context", "test"},
		{"verify", "--policy", p, "--confirm-disposable", "--context", "test"},
		{"verify", "--policy", p, "--confirm-disposable", "--kubeconfig", "/nonexistent"},
	} {
		if err := run(ctx, args, &b); err == nil || !strings.Contains(err.Error(), "verify requires explicit") {
			t.Fatalf("missing explicit confirmation not refused: %v", err)
		}
	}
	if err := run(ctx, []string{"render", "--policy", p, "--controller-namespace", "delegrove-sandbox-fixture", "--controller-account", "controller"}, &b); err == nil {
		t.Fatal("workload namespace granted control role")
	}
}
