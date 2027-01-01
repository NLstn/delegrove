package verification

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
	"k8s.io/client-go/rest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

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

func TestVerificationCannotBeImpliedByConfiguration(t *testing.T) {
	var zero Verified
	if _, _, err := zero.Recheck(context.Background()); err == nil || zero.Binding() != "" {
		t.Fatal("empty verification result accepted")
	}
	if guard, err := zero.WorkspaceLaunchGuard(sb.Policy{}, "synthetic", "synthetic"); guard != nil || err == nil {
		t.Fatal("configuration-only workspace guard accepted")
	}
	var out bytes.Buffer
	if v, err := Verify(context.Background(), Options{}, &out); err == nil || v != nil {
		t.Fatal("missing explicit confirmation accepted")
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"namespace":"legitimate","NAMESPACE":"conflicting"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPolicy(path); err == nil {
		t.Fatal("ambiguous operator policy accepted")
	}
}

func TestVerificationUsesExistingBoundedBudget(t *testing.T) {
	base := &rest.Config{Host: "https://127.0.0.1:6443", BearerToken: "synthetic-verifier-token", TLSClientConfig: rest.TLSClientConfig{CAData: []byte("synthetic-ca")}}
	plain, err := verificationAPIConfig(base, nil)
	if err != nil || plain != base || plain.RateLimiter != nil {
		t.Fatal("standalone verification changed")
	}
	budget, err := sb.NewWorkspaceAPIBudget(40, 80)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := budget.Apply(&rest.Config{})
	if err != nil {
		t.Fatal(err)
	}
	configured, err := verificationAPIConfig(base, budget)
	if err != nil || configured == base || configured.RateLimiter == nil || configured.RateLimiter != shared.RateLimiter || configured.QPS != 40 || configured.Burst != 80 || configured.Host != base.Host || configured.BearerToken != base.BearerToken || !bytes.Equal(configured.CAData, base.CAData) || base.RateLimiter != nil {
		t.Fatal("verification did not preserve the exact trusted configuration and shared limit")
	}
	if _, err = verificationAPIConfig(configured, budget); err == nil {
		t.Fatal("verification replaced an existing limiter")
	}
	if _, err = verificationAPIConfig(base, &sb.WorkspaceAPIBudget{}); err == nil {
		t.Fatal("unconfigured budget accepted")
	}
}
