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
func testActualTypedNativeBridge(t *testing.T, binary string, in runner.WorkspaceAgentInput, control *wire.Client, journal *interactive.Journal, scope interactive.Scope, secrets runtimegrant.RuntimeGrantSecrets, dropMessage, dropPermission, dropCompleted, dropAdvance, dropFinish *atomic.Bool, lostCreate, finishCase bool, x *inferenceFixture, inferenceOrigin string) {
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
	var rejectExpected atomic.Bool
	var plainFollowUp atomic.Bool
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
		read, rejected := false, false
		for i := len(req.Messages) - 1; i >= 0; i-- {
			m := req.Messages[i]
			if m.Role == "user" {
				break
			}
			if m.Role == "tool" {
				if !strings.Contains(string(m.Content), marker) {
					if !rejectExpected.Load() {
						w.WriteHeader(400)
						return
					}
					rejected = true
				} else {
					read = true
				}
			}
		}
		delta := map[string]any{"role": "assistant", "content": "Synthetic typed bridge read verified"}
		finish := "stop"
		if plainFollowUp.Load() {
			delta = map[string]any{"role": "assistant", "content": "Synthetic final status, no more tools."}
		} else if rejected {
			delta = map[string]any{"role": "assistant", "content": "Synthetic read was declined; no file content read."}
		} else if read {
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
	_, inputDigest, e := runner.EncodeWorkspaceAgentInput(in)
	if e != nil {
		t.Fatal(e)
	}
	gate, e := runner.StartNativeReadyGate("127.0.0.1:0", inputDigest, secrets.LocalCapability)
	if e != nil {
		t.Fatal(e)
	}
	defer gate.Close()
	// The init sidecar starts ahead of the actual native agent. Its
	// readiness probe must not allow creation intent before launcher proof.
	ready := make(chan error, 1)
	go func() { ready <- runner.WaitNativeReady(ctx, gate.Origin(), inputDigest, secrets.LocalCapability) }()
	select {
	case <-ready:
		t.Fatal("sidecar authorized before launch")
	case <-time.After(150 * time.Millisecond):
	}
	native, e := runner.StartReservedWorkspaceRuntime(ctx, in, root, scratch, binary, inferenceOrigin, secrets.LocalCapability, secrets.ServerPassword, 0)
	if e != nil {
		t.Fatal("actual reserved native startup", e)
	}
	defer native.Stop()
	gate.MarkReady()
	if e = <-ready; e != nil {
		t.Fatal("launcher readiness", e)
	}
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
	waitReady := func() *wire.FinishStatus {
		t.Helper()
		for {
			status, e := bridge.ReviewFinish(ctx)
			if e != nil && !errors.Is(e, interactive.ErrConflict) {
				t.Fatal("finish readiness", e)
			}
			if status != nil && status.State == "ready" {
				return status
			}
			select {
			case <-ctx.Done():
				t.Fatal("native idle readiness not observed")
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	firstReady := waitReady()
	if _, e = journal.RequestFinish(ctx, fixtureMessageOwner(scope), uuid.New(), uuid.New()); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("unknown readiness accepted", e)
	}
	// Reporting an idle turn cannot automatically finish the task;
	// another owner message invalidates this exact readiness receipt.
	if !finishCase {
		// A second native read is held and rejected. The exact once/reject
		// types traverse the real authenticated protocol, not a local mock.
		rejectMessage := uuid.New()
		if _, e = journal.AdmitMessage(ctx, fixtureMessageOwner(scope), rejectMessage, "Read the synthetic marker again."); e != nil {
			t.Fatal(e)
		}
		if _, e = journal.RequestFinish(ctx, fixtureMessageOwner(scope), firstReady.ReadyID, uuid.New()); !errors.Is(e, interactive.ErrConflict) {
			t.Fatal("stale idle accepted after new command", e)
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
		if status, e := bridge.ReviewFinish(ctx); e != nil || status != nil {
			t.Fatal("pending native permission passed finish readiness", e)
		}
		rejectExpected.Store(true)
		if _, e = journal.AdmitPermissionDecision(ctx, fixtureMessageOwner(scope), rejectPending.ID, uuid.New(), "reject", secrets.Canaries()); e != nil {
			t.Fatal(e)
		}
		if worked, e := bridge.PollCommand(ctx); !worked || e != nil {
			t.Fatal("native reject decision", e)
		}
		if reads.Load() != 1 {
			t.Fatal("rejected native read succeeded")
		}
		// Native rejection does not itself establish a positive latest
		// idle checkpoint. This case deliberately makes no finish claim.
		native.Stop()
		return
	}
	// A plain follow-up invalidates the first observed idle, then settles
	// as an actual additional native turn without a new tool request.
	plainFollowUp.Store(true)
	followUp := uuid.New()
	if _, e = journal.AdmitMessage(ctx, fixtureMessageOwner(scope), followUp, "Return a short synthetic final status without tools."); e != nil {
		t.Fatal(e)
	}
	if _, e = journal.RequestFinish(ctx, fixtureMessageOwner(scope), firstReady.ReadyID, uuid.New()); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("stale readiness accepted after follow-up", e)
	}
	if worked, e := bridge.PollCommand(ctx); !worked || e != nil {
		t.Fatal("native plain follow-up", e)
	}

	for {
		_, _, e := bridge.ReconcileCompleted(ctx)
		if e != nil {
			t.Fatal("reconcile final native turn", e)
		}
		status, e := bridge.ReviewFinish(ctx)
		if e != nil && !errors.Is(e, interactive.ErrConflict) {
			t.Fatal("final ready", e)
		}
		if status != nil && status.State == "ready" {
			if status.ReadyID == firstReady.ReadyID {
				t.Fatal("stale readiness reused")
			}
			id := uuid.New()
			req, e := journal.RequestFinish(ctx, fixtureMessageOwner(scope), status.ReadyID, id)
			if e != nil || req.State != "requested" {
				t.Fatal("explicit owner finish", e)
			}
			if _, e = journal.AdmitMessage(ctx, fixtureMessageOwner(scope), uuid.New(), "after finish"); !errors.Is(e, interactive.ErrDenied) {
				t.Fatal("new prompt after finish accepted", e)
			}
			// Native readiness must be reobserved after the owner
			// request. Commit positive finish, lose the response.
			dropFinish.Store(true)
			if v, e := bridge.ReviewFinish(ctx); v != nil || !errors.Is(e, interactive.ErrUnavailable) {
				t.Fatal("lost finish ACK not witnessed", e)
			}
			bridge.Close()
			bridge, e = runner.NewPrivateInteractiveBridge(ctx, control, native.Origin(), secrets.ServerPassword, secrets.LocalCapability, "small")
			if e != nil {
				t.Fatal("restart after finish ACK loss", e)
			}
			accepted, e := bridge.ReviewFinish(ctx)
			if e != nil || accepted == nil || accepted.State != "accepted" || accepted.RequestID == nil || *accepted.RequestID != id {
				t.Fatal("durable finish recovery", e)
			}
			retry, e := journal.RequestFinish(ctx, fixtureMessageOwner(scope), status.ReadyID, id)
			if e != nil || retry.State != "accepted" {
				t.Fatal("idempotent finish", e)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("final native idle not observed (model turns=%d, successful reads=%d)", turns.Load(), reads.Load())
		case <-time.After(100 * time.Millisecond):
		}
	}
	native.Stop()
	select {
	case <-native.Done():
	default:
		t.Fatal("native process not stopped")
	}
	t.Log("Actual pinned native interactive CLI through dedicated TLS typed bridge and scoped source journal; lost control message/permission receipts reconcile without repeating native actions.")
}
