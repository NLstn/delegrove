package main

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/sandbox/hostlimits"
	sb "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestTrustedResourceProofCannotBeReplacedByGenericFailure(t *testing.T) {
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "observations.jsonl")
	uid := uuid.NewString()
	p := &core.Pod{ObjectMeta: meta.ObjectMeta{UID: types.UID(uid)}, Spec: core.PodSpec{NodeName: "fixture-worker", Containers: []core.Container{{Name: "probe"}}},
		Status: core.PodStatus{Phase: core.PodFailed, ContainerStatuses: []core.ContainerStatus{{Name: "probe", ContainerID: "synthetic://fixture",
			State: core.ContainerState{Terminated: &core.ContainerStateTerminated{ContainerID: "synthetic://fixture", StartedAt: meta.NewTime(now.Add(-time.Second)), FinishedAt: meta.NewTime(now), Reason: "Error", ExitCode: 128}}}}}}
	var out bytes.Buffer
	v := verifier{policy: sb.Policy{PIDLimit: 128}, out: &out, hostObservations: path}
	a := sb.Attempt{MemoryMiB: 128}
	write := func(o hostlimits.Observation) {
		t.Helper()
		b, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, append(b, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	event := hostlimits.Observation{PodUID: uid, Node: p.Spec.NodeName, Resource: "pids", Limit: 128, Event: "max", Count: 1, ObservedAt: now}
	write(event)
	if err := v.verifyHostLimit(context.Background(), a, sb.Probe{Mode: "processes"}, p, now.Add(-time.Second), ""); err != nil {
		t.Fatal("actual host PID event not accepted", err)
	}
	if err := v.verifyHostLimit(context.Background(), a, sb.Probe{Mode: "processes"}, p, now.Add(-time.Second), "process fixture exceeded its configured ceiling"); err == nil {
		t.Fatal("explicit surviving process fixture accepted")
	}
	bad := event
	bad.PodUID = uuid.NewString()
	write(bad)
	short, stop := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer stop()
	if err := v.verifyHostLimit(short, a, sb.Probe{Mode: "processes"}, p, now.Add(-time.Second), ""); err == nil {
		t.Fatal("generic exit or unrelated Pod event accepted")
	}
	event.Resource = "memory"
	event.Limit = 128 * 1024 * 1024
	event.Event = "oom_kill"
	write(event)
	if err := v.verifyHostLimit(context.Background(), a, sb.Probe{Mode: "memory"}, p, now.Add(-time.Second), ""); err != nil {
		t.Fatal("actual host OOM kill event not accepted", err)
	}
	if err := v.verifyHostLimit(context.Background(), a, sb.Probe{Mode: "memory"}, p, now.Add(-time.Second), "memory cap did not terminate fixture"); err == nil {
		t.Fatal("explicit surviving allocation accepted")
	}
	p.Status.Phase = core.PodSucceeded
	p.Status.ContainerStatuses[0].State.Terminated.ExitCode = 0
	if err := v.verifyHostLimit(context.Background(), a, sb.Probe{Mode: "memory"}, p, now.Add(-time.Second), ""); err == nil {
		t.Fatal("successful memory allocation accepted even with OOM event")
	}
}
