package runner

import (
	"bytes"
	"context"
	"encoding/base64"
	"github.com/google/uuid"
	"strings"
	"testing"
	"time"
)

func TestPrivateNativeReadinessBarrier(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	digest := strings.Repeat("a", 64)
	g, e := StartNativeReadyGate("127.0.0.1:0", digest, token)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- WaitNativeReady(ctx, g.Origin(), digest, token) }()
	select {
	case <-done:
		t.Fatal("unready launcher passed")
	case <-time.After(200 * time.Millisecond):
	}
	other := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
	if e = WaitNativeReady(ctx, g.Origin(), digest, other); e == nil {
		t.Fatal("wrong readiness capability")
	}
	g.MarkReady()
	if e = <-done; e != nil {
		t.Fatal("positive exact readiness", e)
	}
	if e = WaitNativeReady(ctx, g.Origin(), strings.Repeat("b", 64), token); e == nil {
		t.Fatal("foreign digest ready")
	}
	request := uuid.New()
	if e = SignalFinishedNative(ctx, g.Origin(), digest, other, request); e == nil {
		t.Fatal("wrong stop capability")
	}
	if e = SignalFinishedNative(ctx, g.Origin(), strings.Repeat("b", 64), token, request); e == nil {
		t.Fatal("wrong stop input pin")
	}
	if e = SignalFinishedNative(ctx, g.Origin(), digest, token, request); e != nil {
		t.Fatal("local stop signal", e)
	}
	select {
	case id := <-g.FinishSignal():
		if id != request {
			t.Fatal("wrong local stop signal")
		}
	case <-ctx.Done():
		t.Fatal("stop signal missing")
	}
	if e = SignalFinishedNative(ctx, g.Origin(), digest, token, request); e != nil {
		t.Fatal("idempotent local stop", e)
	}
	select {
	case <-g.FinishSignal():
		t.Fatal("stop dispatched twice")
	default:
	}
	if e = SignalFinishedNative(ctx, g.Origin(), digest, token, uuid.New()); e == nil {
		t.Fatal("different local stop overwrote identity")
	}
	if _, e = StartNativeReadyGate("0.0.0.0:0", digest, token); e == nil {
		t.Fatal("public readiness bind")
	}
	g.Close()
	stopped, stop := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer stop()
	if e = WaitNativeReady(stopped, g.Origin(), digest, token); e == nil {
		t.Fatal("closed launcher still ready")
	}
}
