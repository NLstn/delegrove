package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/runner"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
)

// Real pinned native process and actual sidecar loop on the same disposable
// host, with separate fixed numeric listeners. Production binaries invoke
// these same wrappers. No installed interactive Pod is implied.
func testActualInteractiveProcessLoop(t *testing.T, binary string, in runner.WorkspaceAgentInput, control *wire.Client, journal *interactive.Journal, scope interactive.Scope, secrets runtimegrant.RuntimeGrantSecrets, x *inferenceFixture, handler http.Handler) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	root, scratch := t.TempDir(), t.TempDir()
	if e := os.Mkdir(filepath.Join(root, "source"), 0700); e != nil {
		t.Fatal(e)
	}
	_, digest, e := runner.EncodeWorkspaceAgentInput(in)
	if e != nil {
		t.Fatal(e)
	}
	hook := func(w http.ResponseWriter, input map[string]json.RawMessage, target string) {
		// The actual process must send the original, exactly pinned owner
		// submission, not a test-injected or locally inferred prompt.
		if !bytes.Contains(input["messages"], []byte(in.Prompt)) {
			w.WriteHeader(422)
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		for _, part := range []map[string]any{{"index": 0, "delta": map[string]string{"role": "assistant", "content": "Synthetic process loop complete."}, "finish_reason": nil}, {"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}} {
			raw, _ := json.Marshal(map[string]any{"id": "chatcmpl-fixture", "object": "chat.completion.chunk", "created": 1, "model": target, "choices": []map[string]any{part}})
			fmt.Fprintf(w, "data: %s\n\n", raw)
			w.(http.Flusher).Flush()
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}
	x.interactiveChat.Store(&hook)
	defer x.interactiveChat.Store(nil)
	owner := fixtureMessageOwner(scope)
	agentDone, bridgeDone := make(chan error, 1), make(chan error, 1)
	go func() {
		bridgeDone <- runner.RunPrivateInteractiveBridge(ctx, handler, control, digest, secrets.LocalCapability, secrets.ServerPassword, "small")
	}()
	// Deliberately start the sidecar first. It must not consume creation
	// intent during the missing native runtime window.
	select {
	case e := <-bridgeDone:
		t.Fatal("bridge stopped before native launch", e)
	case <-time.After(300 * time.Millisecond):
	}
	if view, e := control.ReadNative(ctx); e != nil || view != nil {
		t.Fatal("startup raced durable native creation", e)
	}
	go func() {
		agentDone <- runner.RunPrivateInteractiveAgent(ctx, in, digest, root, scratch, binary, secrets.LocalCapability, secrets.ServerPassword)
	}()
	var requested uuid.UUID
	var bound *wire.Client
	for requested == uuid.Nil {
		select {
		case e := <-agentDone:
			t.Fatal("agent stopped before explicit finish", e)
		case e := <-bridgeDone:
			t.Fatal("sidecar stopped before explicit finish", e)
		default:
		}
		v, e := control.ReadNative(ctx)
		if e == nil && v != nil {
			bound, e = control.ForNativeSession(v.SessionID)
			if e != nil {
				t.Fatal(e)
			}
			probe, e := bound.ProbeFinish(ctx)
			if e == nil && probe != nil && probe.Status != nil && probe.Status.State == "ready" {
				id := uuid.New()
				status, e := journal.RequestFinish(ctx, owner, probe.Status.ReadyID, id)
				if e != nil || status.State != "requested" {
					t.Fatal("process loop owner request", e)
				}
				requested = id
			}
		}
		if requested == uuid.Nil {
			select {
			case <-ctx.Done():
				t.Fatal("process loop did not become ready")
			case <-time.After(300 * time.Millisecond):
			}
		}
	}
	select {
	case e := <-agentDone:
		if e != nil {
			t.Fatal("agent failed after positive owner finish", e)
		}
	case <-ctx.Done():
		t.Fatal("agent did not stop after explicit finish")
	}
	probe, e := bound.ProbeFinish(ctx)
	if e != nil || probe == nil || probe.Status == nil || probe.Status.State != "accepted" || probe.Status.RequestID == nil || *probe.Status.RequestID != requested {
		t.Fatal("process loop has no durable accepted finish", e)
	}
	initial, e := bound.AdmitInitialMessage(ctx)
	if e != nil || initial.ID != interactive.InitialMessageID(scope) || initial.State != "acknowledged" || initial.Sequence != 1 {
		t.Fatal("original submission did not reconcile idempotently", e)
	}
	cancel()
	select {
	case e := <-bridgeDone:
		if e != nil {
			t.Fatal("sidecar did not drain normally", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sidecar did not stop")
	}
	if x.chatCalls.Load() != 1 {
		t.Fatal("process loop model call duplicated")
	}
	t.Log("Actual native agent and trusted sidecar loops: sidecar-before-agent readiness, exact owner prompt, authenticated model request, explicit finish, positive local termination and drained bridge.")
}
