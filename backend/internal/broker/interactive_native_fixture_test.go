package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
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
func testActualTypedNativeBridge(t *testing.T, binary string, in runner.WorkspaceAgentInput, control *wire.Client, journal *interactive.Journal, scope interactive.Scope, secrets runtimegrant.RuntimeGrantSecrets, dropMessage, dropPermission, dropCompleted, dropAdvance *atomic.Bool, lostCreate bool, x *inferenceFixture, inferenceOrigin string) {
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
	// The actual PINNED broker contract is exercised, not a local
	// shortcut around its provider identity and request validation.
	hook := func(w http.ResponseWriter, doc map[string]json.RawMessage, target string) {
		var req struct {
			Model    string
			Stream   bool
			Messages []struct {
				Role    string
				Content json.RawMessage
			}
			Tools []struct{ Function struct{ Name string } }
		}
		raw, e := json.Marshal(doc)
		if e != nil || json.Unmarshal(raw, &req) != nil || req.Model != target || !req.Stream {
			w.WriteHeader(400)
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
			raw, _ := json.Marshal(map[string]any{"id": "chatcmpl-fixture", "object": "chat.completion.chunk", "created": 1, "model": target, "choices": []map[string]any{choice}})
			fmt.Fprintf(w, "data: %s\n\n", raw)
			w.(http.Flusher).Flush()
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}
	x.interactiveChat.Store(&hook)
	defer x.interactiveChat.Store(nil)
	native, e := runner.StartReservedWorkspaceRuntime(ctx, in, root, scratch, binary, inferenceOrigin, secrets.LocalCapability, secrets.ServerPassword, 0)
	if e != nil {
		t.Fatal("actual reserved native startup", e)
	}
	defer native.Stop()
	if lostCreate {
		// The disposable proxy loses only the positive native POST
		// response, after actual pinned CLI creation. It is not the
		// production bridge route and never forwards beyond loopback.
		target, e := url.Parse(native.Origin())
		if e != nil {
			t.Fatal(e)
		}
		proxy := httputil.NewSingleHostReverseProxy(target)
		proxy.Transport = &http.Transport{Proxy: nil}
		var creates atomic.Int32
		proxy.ModifyResponse = func(r *http.Response) error {
			if r.Request.Method == "POST" && r.Request.URL.Path == "/api/session" {
				if r.StatusCode != 200 {
					return errors.New("native create did not succeed")
				}
				creates.Add(1)
				return errors.New("synthetic lost native creation response")
			}
			return nil
		}
		proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(503) }
		proxyServer := httptest.NewServer(proxy)
		defer proxyServer.Close()
		for i := 0; i < 2; i++ {
			bridge, e := runner.NewPrivateInteractiveBridge(ctx, control, proxyServer.URL, secrets.ServerPassword, secrets.LocalCapability, "small")
			if bridge != nil || !errors.Is(e, interactive.ErrAmbiguous) {
				t.Fatal("uncertain native creation not blocked", e)
			}
		}
		if creates.Load() != 1 {
			t.Fatal("native create repeated or not performed")
		}
		if _, e = control.ReadNative(ctx); !errors.Is(e, interactive.ErrAmbiguous) {
			t.Fatal("lost create not retained", e)
		}
		return
	}
	bridge, e := runner.NewPrivateInteractiveBridge(ctx, control, native.Origin(), secrets.ServerPassword, secrets.LocalCapability, "small")
	if e != nil {
		t.Fatal("native creation handshake", e)
	}
	defer func() { bridge.Close() }()
	initial, e := control.ReadNative(ctx)
	if e != nil || initial == nil || initial.Anchor != "" {
		t.Fatal("private binding not stored", e)
	}
	messageID := uuid.New()
	if _, e = journal.AdmitMessage(ctx, fixtureMessageOwner(scope), messageID, "Read the synthetic marker using the read tool."); e != nil {
		t.Fatal(e)
	}
	dropMessage.Store(true)
	if worked, e := bridge.PollCommand(ctx); worked || !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("lost message receipt not preserved", e)
	}
	bridge.Close()
	bridge, e = runner.NewPrivateInteractiveBridge(ctx, control, native.Origin(), secrets.ServerPassword, secrets.LocalCapability, "small")
	if e != nil {
		t.Fatal("restart bound bridge", e)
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
	dropAdvance.Store(true)
	lostCompleted, lostAdvance := false, false
	for {
		n, advanced, e := bridge.ReconcileCompleted(ctx)
		if errors.Is(e, interactive.ErrUnavailable) {
			if advanced {
				t.Fatal("lost ACK reported advancement")
			}
			// Compare DURABLE state, including after process restart.
			view, re := control.ReadNative(ctx)
			if re != nil || view == nil {
				t.Fatal("read durable checkpoint", re)
			}
			if !lostCompleted {
				lostCompleted = true
				if view.Revision != 2 || view.LastEventSequence != 0 {
					t.Fatal("lost append ACK advanced checkpoint")
				}
			} else if !lostAdvance {
				lostAdvance = true
				if view.Revision != 3 || view.LastEventSequence != 1 {
					t.Fatal("lost advance ACK did not commit")
				}
			} else {
				t.Fatal("unexpected repeated ACK loss")
			}
			bridge.Close()
			bridge, e = runner.NewPrivateInteractiveBridge(ctx, control, native.Origin(), secrets.ServerPassword, secrets.LocalCapability, "small")
			if e != nil {
				t.Fatal("restart after ACK loss", e)
			}
			if lostAdvance {
				break
			}
			continue
		}
		if e != nil {
			t.Fatal("typed complete-message reconciliation", e)
		}
		if advanced || n != 0 {
			t.Fatal("expected injected lost acknowledgement")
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
