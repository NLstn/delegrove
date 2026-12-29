package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

// The actual pinned native server drives the real typed bridge/client,
// dedicated test TLS control handler, source reauthorization and journal.
// The model gateway, active agent receipt and owner callback are synthetic;
// no paid inference, real provider credentials, installed runner or
// production dispatch is involved.
func testActualTypedNativeBridge(t *testing.T, binary string, in runner.WorkspaceAgentInput, control *wire.Client, journal *interactive.Journal, scope interactive.Scope, secrets runtimegrant.RuntimeGrantSecrets, dropMessage, dropPermission, dropCompleted *atomic.Bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 70*time.Second)
	defer cancel()
	root, scratch := t.TempDir(), t.TempDir()
	source := filepath.Join(root, "source")
	if e := os.Mkdir(source, 0700); e != nil {
		t.Fatal(e)
	}
	marker := "DELEGROVE_PRIVATE_TYPED_BRIDGE_SYNTHETIC"
	if e := os.WriteFile(filepath.Join(source, "marker.txt"), []byte(marker), 0600); e != nil {
		t.Fatal(e)
	}
	var turns, reads atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secrets.LocalCapability {
			w.WriteHeader(403)
			return
		}
		if r.Method == "GET" && r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":[{"id":"small"}],"object":"list"}`)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/v1/chat/completions" {
			w.WriteHeader(404)
			return
		}
		var req struct {
			Model    string
			Stream   bool
			Messages []struct {
				Role    string
				Content json.RawMessage
			}
			Tools []struct{ Function struct{ Name string } }
		}
		if json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req) != nil || req.Model != "small" {
			w.WriteHeader(400)
			return
		}
		if !req.Stream {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"id":"fixture","object":"chat.completion","created":1,"model":"small","choices":[{"index":0,"message":{"role":"assistant","content":"Synthetic title"},"finish_reason":"stop"}]}`)
			return
		}
		turns.Add(1)
		read := false
		for i := len(req.Messages) - 1; i >= 0; i-- {
			m := req.Messages[i]
			if m.Role == "user" {
				break
			}
			if m.Role == "tool" {
				if !strings.Contains(string(m.Content), marker) {
					w.WriteHeader(400)
					return
				}
				read = true
			}
		}
		delta := map[string]any{"role": "assistant", "content": "Synthetic typed bridge read verified"}
		finish := "stop"
		if read {
			reads.Add(1)
		} else {
			hasRead := false
			for _, tool := range req.Tools {
				if tool.Function.Name == "read" {
					hasRead = true
				}
			}
			if !hasRead {
				w.WriteHeader(400)
				return
			}
			args, _ := json.Marshal(map[string]string{"path": filepath.Join(source, "marker.txt")})
			delta = map[string]any{"role": "assistant", "tool_calls": []map[string]any{{"index": 0, "id": "call_fixture", "type": "function", "function": map[string]string{"name": "read", "arguments": string(args)}}}}
			finish = "tool_calls"
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, choice := range []map[string]any{{"index": 0, "delta": delta, "finish_reason": nil}, {"index": 0, "delta": map[string]any{}, "finish_reason": finish}} {
			raw, _ := json.Marshal(map[string]any{"id": "chatcmpl-fixture", "object": "chat.completion.chunk", "created": 1, "model": "small", "choices": []map[string]any{choice}})
			fmt.Fprintf(w, "data: %s\n\n", raw)
			w.(http.Flusher).Flush()
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer mock.Close()
	native, e := runner.StartReservedWorkspaceRuntime(ctx, in, root, scratch, binary, mock.URL, secrets.LocalCapability, secrets.ServerPassword, 0)
	if e != nil {
		t.Fatal("actual reserved native startup", e)
	}
	defer native.Stop()
	// Establish the chosen native session in this fixture only. Production
	// needs its own durable native session creation/binding handshake.
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, "POST", native.Origin()+"/api/session", bytes.NewBufferString(`{"title":"Synthetic typed fixture","model":{"providerID":"delegrove","id":"small"}}`))
	if e != nil {
		t.Fatal(e)
	}
	req.SetBasicAuth("opencode", secrets.ServerPassword)
	req.Header.Set("Content-Type", "application/json")
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	var result struct{ Data struct{ ID string } }
	e = json.NewDecoder(io.LimitReader(res.Body, 512<<10)).Decode(&result)
	res.Body.Close()
	if e != nil || res.StatusCode != 200 || result.Data.ID == "" {
		t.Fatal("native fixture session creation", e)
	}
	bridge, e := runner.NewPrivateInteractiveBridge(control, native.Origin(), secrets.ServerPassword, secrets.LocalCapability, "small", result.Data.ID, "")
	if e != nil {
		t.Fatal(e)
	}
	defer bridge.Close()
	messageID := uuid.New()
	if _, e = journal.AdmitMessage(ctx, fixtureMessageOwner(scope), messageID, "Read the synthetic marker using the read tool."); e != nil {
		t.Fatal(e)
	}
	dropMessage.Store(true)
	if worked, e := bridge.PollCommand(ctx); worked || !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("lost message receipt not preserved", e)
	}
	// Recover through the native exact message GET, never a second POST.
	for {
		worked, e := bridge.PollCommand(ctx)
		if worked && e == nil {
			break
		}
		if e != nil && !errors.Is(e, interactive.ErrAmbiguous) {
			t.Fatal("read-only reconciliation", e)
		}
		select {
		case <-ctx.Done():
			t.Fatal("native prompt receipt unavailable")
		case <-time.After(100 * time.Millisecond):
		}
	}
	var pending wire.Registered
	for {
		requests, e := bridge.PublishPending(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if len(requests) == 1 {
			pending = requests[0]
			break
		}
		if len(requests) > 1 {
			t.Fatal("unexpected pending requests")
		}
		select {
		case <-ctx.Done():
			t.Fatal("native permission not observed")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if pending.State != "pending" {
		t.Fatal("native read not held")
	}
	decisionID := uuid.New()
	if _, e = journal.AdmitPermissionDecision(ctx, fixtureMessageOwner(scope), pending.ID, decisionID, "once", secrets.Canaries()); e != nil {
		t.Fatal(e)
	}
	dropPermission.Store(true)
	if worked, e := bridge.PollCommand(ctx); worked || !errors.Is(e, interactive.ErrAmbiguous) && !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("lost permission receipt not preserved", e)
	}
	// The bridge has exact positive 204 evidence from the native call.
	// Retrying that control receipt is allowed; native reply is NOT resent.
	if worked, e := bridge.PollCommand(ctx); !worked || e != nil {
		t.Fatal("positive receipt reconciliation", e)
	}
	dropCompleted.Store(true)
	lostCompleted := false
	for {
		n, advanced, e := bridge.ReconcileCompleted(ctx)
		if errors.Is(e, interactive.ErrUnavailable) && !lostCompleted {
			lostCompleted = true
			if advanced {
				t.Fatal("lost journal ACK advanced anchor")
			}
			continue
		}
		if e != nil {
			t.Fatal("typed complete-message reconciliation", e)
		}
		if advanced {
			if n != 1 || !lostCompleted {
				t.Fatal("unexpected completed messages or missing lost ACK", n)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("native turn did not settle")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if n, advanced, e := bridge.ReconcileCompleted(ctx); e != nil || n != 0 || advanced {
		t.Fatal("acknowledged anchor replayed", e)
	}
	replay, e := journal.Replay(ctx, model.Scope{Owner: scope.OwnerID, Team: scope.TeamID}, scope.SessionID, 0, func(*gorm.DB, model.Scope, uuid.UUID) error { return nil })
	if e != nil || len(replay.Items) == 0 || replay.Items[len(replay.Items)-1].Event.Text != "Synthetic typed bridge read verified" {
		t.Fatal("native typed output missing", e)
	}
	if reads.Load() != 1 || turns.Load() != 2 {
		t.Fatalf("native model/tool repeated: reads=%d turns=%d", reads.Load(), turns.Load())
	}
	// A second native read is held and rejected. The exact once/reject
	// types traverse the real authenticated protocol, not a local mock.
	rejectMessage := uuid.New()
	if _, e = journal.AdmitMessage(ctx, fixtureMessageOwner(scope), rejectMessage, "Read the synthetic marker again."); e != nil {
		t.Fatal(e)
	}
	if worked, e := bridge.PollCommand(ctx); !worked || e != nil {
		t.Fatal("native reject prompt", e)
	}
	var rejectPending wire.Registered
	for {
		requests, e := bridge.PublishPending(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if len(requests) == 1 {
			rejectPending = requests[0]
			break
		}
		if len(requests) > 1 {
			t.Fatal("unexpected reject pending")
		}
		select {
		case <-ctx.Done():
			t.Fatal("reject pending read not observed")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if _, e = journal.AdmitPermissionDecision(ctx, fixtureMessageOwner(scope), rejectPending.ID, uuid.New(), "reject", secrets.Canaries()); e != nil {
		t.Fatal(e)
	}
	if worked, e := bridge.PollCommand(ctx); !worked || e != nil {
		t.Fatal("native reject decision", e)
	}
	if reads.Load() != 1 {
		t.Fatal("rejected native read succeeded")
	}
	native.Stop()
	select {
	case <-native.Done():
	default:
		t.Fatal("native process not stopped")
	}
	t.Log("Actual pinned native interactive CLI through dedicated TLS typed bridge and scoped source journal; lost control message/permission receipts reconcile without repeating native actions.")
}
