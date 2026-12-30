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

func TestPrivateNativeSuspendSignal(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	other := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
	digest := strings.Repeat("a", 64)
	g, e := StartNativeReadyGate("127.0.0.1:0", digest, token)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	id := uuid.New()
	now := time.Now().UnixMilli()
	if e = SignalSuspendedNative(ctx, g.Origin(), digest, token, id, now, now+3000); e == nil {
		t.Fatal("unready launcher allowed suspend")
	}
	g.MarkReady()
	for _, tc := range []struct {
		digest, token        string
		id                   uuid.UUID
		authorized, deadline int64
	}{
		{digest, other, id, now, now + 3000}, {strings.Repeat("b", 64), token, id, now, now + 3000},
		{digest, token, uuid.Nil, now, now + 3000}, {digest, token, id, now - 3000, now - 1},
		{digest, token, id, now, now + 16000}, {digest, token, id, now + 5000, now + 6000},
	} {
		if e = SignalSuspendedNative(ctx, g.Origin(), tc.digest, tc.token, tc.id, tc.authorized, tc.deadline); e == nil {
			t.Fatal("unqualified local suspend signal")
		}
	}
	if e = SignalSuspendedNative(ctx, g.Origin(), digest, token, id, now, now+3000); e != nil {
		t.Fatal(e)
	}
	select {
	case proof := <-g.SuspendSignal():
		if proof.CheckpointID != id || proof.AuthorizedMillis != now || proof.StopByMillis != now+3000 {
			t.Fatal("wrong local suspend receipt")
		}
	case <-ctx.Done():
		t.Fatal("suspend signal absent")
	}
	if e = SignalSuspendedNative(ctx, g.Origin(), digest, token, id, now, now+3000); e != nil {
		t.Fatal("exact local retry", e)
	}
	select {
	case <-g.SuspendSignal():
		t.Fatal("duplicate signal")
	default:
	}
	if e = SignalSuspendedNative(ctx, g.Origin(), digest, token, uuid.New(), now, now+3000); e == nil {
		t.Fatal("different checkpoint overwrote stop")
	}
	if e = SignalFinishedNative(ctx, g.Origin(), digest, token, uuid.New()); e == nil {
		t.Fatal("Finish raced past suspend signal")
	}
	select {
	case <-g.FinishSignal():
		t.Fatal("suspend manufactured Finish")
	default:
	}
	finishGate, e := StartNativeReadyGate("127.0.0.1:0", digest, token)
	if e != nil {
		t.Fatal(e)
	}
	defer finishGate.Close()
	finishGate.MarkReady()
	if e = SignalFinishedNative(ctx, finishGate.Origin(), digest, token, uuid.New()); e != nil {
		t.Fatal(e)
	}
	if e = SignalSuspendedNative(ctx, finishGate.Origin(), digest, token, id, now, now+3000); e == nil {
		t.Fatal("suspend raced past Finish")
	}
}

func TestRestoredNativeReadyGateOnlyFinish(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	digest := strings.Repeat("c", 64)
	g, e := startNativeReadyGate("127.0.0.1:0", digest, token, true)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	g.MarkReady()
	if e = WaitNativeReady(t.Context(), g.Origin(), digest, token); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UnixMilli()
	if e = SignalSuspendedNative(t.Context(), g.Origin(), digest, token, uuid.New(), now, now+3000); e == nil {
		t.Fatal("restored launcher accepted a second suspend")
	}
	select {
	case <-g.SuspendSignal():
		t.Fatal("restored suspend signal emitted")
	default:
	}
	id := uuid.New()
	if e = SignalFinishedNative(t.Context(), g.Origin(), digest, token, id); e != nil {
		t.Fatal(e)
	}
	select {
	case got := <-g.FinishSignal():
		if got != id {
			t.Fatal("wrong finish signal")
		}
	case <-time.After(time.Second):
		t.Fatal("finish signal missing")
	}
}
