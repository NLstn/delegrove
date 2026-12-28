package kubernetes

import (
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/flowcontrol"
	"math"
	"testing"
)

func TestWorkspaceAPIBudgetSharedBoundedLimiter(t *testing.T) {
	for _, v := range []float32{0, -1, 51, float32(math.NaN()), float32(math.Inf(1))} {
		if _, e := NewWorkspaceAPIBudget(v, 40); e == nil {
			t.Fatal("unbounded rate accepted")
		}
	}
	for _, v := range []int{0, -1, 101} {
		if _, e := NewWorkspaceAPIBudget(20, v); e == nil {
			t.Fatal("unbounded burst accepted")
		}
	}
	b, e := NewWorkspaceAPIBudget(20, 40)
	if e != nil {
		t.Fatal(e)
	}
	in := &rest.Config{Host: "https://fixture.example.test", BearerToken: "fixture-only"}
	a, e := b.Apply(in)
	if e != nil {
		t.Fatal(e)
	}
	c, e := b.Apply(in)
	if e != nil {
		t.Fatal(e)
	}
	if a == in || a.RateLimiter != c.RateLimiter || a.QPS != 20 || a.Burst != 40 || in.RateLimiter != nil || a.Host != in.Host || a.BearerToken != in.BearerToken {
		t.Fatal("budget changed scope or was not shared")
	}
	// Immediate requests from either client consume ONE burst, not a
	// new burst for every independently scoped Kubernetes identity.
	small, e := NewWorkspaceAPIBudget(1, 1)
	if e != nil {
		t.Fatal(e)
	}
	x, e := small.Apply(in)
	if e != nil {
		t.Fatal(e)
	}
	y, e := small.Apply(in)
	if e != nil {
		t.Fatal(e)
	}
	if !x.RateLimiter.TryAccept() || y.RateLimiter.TryAccept() {
		t.Fatal("separate clients multiplied burst")
	}
	foreign := rest.CopyConfig(in)
	foreign.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(5, 10)
	if _, e = b.Apply(foreign); e == nil {
		t.Fatal("foreign limiter overwritten")
	}
}
