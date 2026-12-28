package kubernetes

import (
	"math"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/flowcontrol"
)

// WorkspaceAPIBudget is an explicit trusted-process API throttle shared
// across management, storage-reader and scoped actor clients targeting
// one runner installation. It is not a workload quota and confers no
// API authorization. Each process must size its budget for the cluster.
type WorkspaceAPIBudget struct {
	qps     float32
	burst   int
	limiter flowcontrol.RateLimiter
}

// NewWorkspaceAPIBudget rejects zero/unlimited and unbounded bursts.
// Operators can tune within this conservative envelope after measuring
// the runner cluster. Existing callers without a budget keep client-go
// defaults. A shared limiter avoids multiplying QPS on every new token.
func NewWorkspaceAPIBudget(qps float32, burst int) (*WorkspaceAPIBudget, error) {
	if math.IsNaN(float64(qps)) || math.IsInf(float64(qps), 0) || qps < 1 || qps > 50 || burst < 1 || burst > 100 {
		return nil, ErrUncertain
	}
	return &WorkspaceAPIBudget{qps: qps, burst: burst, limiter: flowcontrol.NewTokenBucketRateLimiter(qps, burst)}, nil
}

// Apply copies the supplied trusted API configuration without changing its
// credentials or origin. Never replace an independently configured
// limiter; copy an already budgeted config for another trusted client.
func (b *WorkspaceAPIBudget) Apply(config *rest.Config) (*rest.Config, error) {
	if b == nil || b.limiter == nil || config == nil || config.RateLimiter != nil {
		return nil, ErrUncertain
	}
	out := rest.CopyConfig(config)
	out.QPS, out.Burst, out.RateLimiter = b.qps, b.burst, b.limiter
	return out, nil
}
