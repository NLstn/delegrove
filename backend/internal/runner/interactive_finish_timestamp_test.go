package runner

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestInteractiveFinishWaitsForProviderTimestamp(t *testing.T) {
	// Reproduce second-resolution Kubernetes JSON: a fast exit in the
	// same timestamp bucket can appear before millisecond authorization.
	accepted := time.UnixMilli(1800000000750).UTC()
	wire, err := json.Marshal(meta.NewTime(accepted.Add(time.Millisecond)))
	if err != nil {
		t.Fatal(err)
	}
	var coarse meta.Time
	if err = json.Unmarshal(wire, &coarse); err != nil || !coarse.Time.Before(accepted) {
		t.Fatal("expected provider timestamp to round before authorization", err)
	}
	// The actual cancellable barrier must elapse at least a full bucket.
	received := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if err = waitProviderFinishTimestamp(ctx); err != nil {
		t.Fatal(err)
	}
	if time.Since(received) < time.Second {
		t.Fatal("provider precision barrier returned early")
	}
	wire, err = json.Marshal(meta.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(wire, &coarse); err != nil || coarse.UnixMilli() < received.UnixMilli() {
		t.Fatal("post-barrier provider timestamp precedes receipt", err)
	}
}
func TestInteractiveFinishProviderTimestampCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := waitProviderFinishTimestamp(ctx); err == nil {
		t.Fatal("cancelled context authorized stop")
	}
	ctx, cancel = context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if err := waitProviderFinishTimestamp(ctx); err == nil {
		t.Fatal("deadline authorized stop")
	}
}
