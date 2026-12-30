package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
)

func runCheckpointFixtureCLI(t *testing.T, ctx context.Context, binary, password, dir string, args ...string) ([]byte, error) {
	t.Helper()
	cliHome := t.TempDir()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + cliHome, "PATH=/usr/local/bin:/usr/bin:/bin", "XDG_CONFIG_HOME=" + filepath.Join(cliHome, "config"), "XDG_DATA_HOME=" + filepath.Join(cliHome, "data"), "XDG_CACHE_HOME=" + filepath.Join(cliHome, "cache"), "XDG_STATE_HOME=" + filepath.Join(cliHome, "state"), "OPENCODE_DISABLE_AUTOUPDATE=true", "OPENCODE_DISABLE_MODELS_FETCH=true", "OPENCODE_DISABLE_DEFAULT_PLUGINS=true", "OPENCODE_DISABLE_PROJECT_CONFIG=true", "OPENCODE_CONFIG_PROJECT_DISABLE=1", "OPENCODE_DISABLE_CLAUDE_CODE=1", "OPENCODE_DISABLE_FILEWATCHER=1", "OPENCODE_DISABLE_FFF=1", "OPENCODE_SERVER_USERNAME=opencode", "OPENCODE_SERVER_PASSWORD=" + password, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "CI=true"}
	out, e := cmd.StdoutPipe()
	if e != nil {
		return nil, e
	}
	defer out.Close()
	cmd.Stderr = io.Discard
	if e = cmd.Start(); e != nil {
		return nil, e
	}
	raw, e := io.ReadAll(io.LimitReader(out, (64<<10)+1))
	if e != nil || len(raw) > 64<<10 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		clear(raw)
		return nil, errors.New("bounded synthetic native export exceeded")
	}
	if e = cmd.Wait(); e != nil {
		clear(raw)
		return nil, e
	}
	return raw, nil
}

// The actual native read+write tool result schema is a separate compatibility
// witness from the simpler read-only contract. All files and calls synthetic.
func TestPinnedOpenCodeCheckpointEditContract(t *testing.T) {
	binary := os.Getenv("DELEGROVE_TEST_OPENCODE")
	if binary == "" {
		t.Skip("no checksum-verified pinned CLI")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	mount, scratch := t.TempDir(), t.TempDir()
	work := filepath.Join(mount, "source")
	if e := os.Mkdir(work, 0700); e != nil {
		t.Fatal(e)
	}
	target := filepath.Join(work, "marker.txt")
	if e := os.WriteFile(target, []byte("synthetic before\n"), 0600); e != nil {
		t.Fatal(e)
	}
	sourceProof := func() artifact.TransferProof {
		root, e := os.OpenRoot(mount)
		if e != nil {
			t.Fatal(e)
		}
		defer root.Close()
		_, proof, e := artifact.CaptureWorkspaceTransfer(ctx, root, artifact.DefaultLimits(), nil)
		if e != nil {
			t.Fatal(e)
		}
		return proof
	}
	baseProof := sourceProof()

	capability := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	password := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	resumedCapability := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{6}, 32))
	resumedPassword := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
	var calls, unexpected, resumeClaims, resumeChecks atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+capability && r.Header.Get("Authorization") != "Bearer "+resumedCapability {
			unexpected.Add(1)
			w.WriteHeader(403)
			return
		}
		if r.Method == "GET" && r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":[{"id":"small"}],"object":"list"}`)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/v1/chat/completions" {
			unexpected.Add(1)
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
			Tools []struct {
				Function struct {
					Name       string
					Parameters struct{ Properties map[string]json.RawMessage }
				}
			}
		}
		if json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req) != nil || req.Model != "small" || !req.Stream {
			unexpected.Add(1)
			w.WriteHeader(422)
			return
		}
		n := calls.Add(1)
		outputs := []string{}
		for _, msg := range req.Messages {
			if msg.Role == "user" {
				outputs = nil
			}
			if msg.Role == "tool" {
				outputs = append(outputs, string(msg.Content))
			}
		}
		finish := "stop"
		delta := map[string]any{"role": "assistant", "content": "Synthetic write verified"}
		tool := func(name string, args map[string]string) bool {
			for _, v := range req.Tools {
				if v.Function.Name == name {
					field := "path"
					if _, ok := v.Function.Parameters.Properties["filePath"]; ok {
						field = "filePath"
					}
					args[field] = target
					raw, _ := json.Marshal(args)
					finish = "tool_calls"
					delta = map[string]any{"role": "assistant", "tool_calls": []map[string]any{{"index": 0, "id": "call_checkpoint_" + name, "type": "function", "function": map[string]string{"name": name, "arguments": string(raw)}}}}
					return true
				}
			}
			return false
		}
		switch n {
		case 1:
			if len(outputs) != 0 || !tool("read", map[string]string{}) {
				unexpected.Add(1)
				w.WriteHeader(422)
				return
			}
		case 2:
			if len(outputs) != 1 || !strings.Contains(outputs[0], "synthetic before") || !tool("write", map[string]string{"content": "synthetic after\n"}) {
				unexpected.Add(1)
				w.WriteHeader(422)
				return
			}
		case 3:
			if len(outputs) != 2 || strings.Contains(strings.ToLower(outputs[1]), "error") {
				unexpected.Add(1)
				w.WriteHeader(422)
				return
			}
		case 4:
			// Fresh runtime receives the previously imported user, tool and
			// assistant history plus only the newly admitted follow-up.
			var priorPrompt, priorTool, priorAssistant, newPrompt bool
			for _, msg := range req.Messages {
				switch msg.Role {
				case "user":
					priorPrompt = priorPrompt || strings.Contains(string(msg.Content), "Read the synthetic file then replace its contents.")
					newPrompt = newPrompt || strings.Contains(string(msg.Content), "Report the prior completed write.")
				case "tool":
					priorTool = priorTool || strings.Contains(string(msg.Content), "Wrote file successfully")
				case "assistant":
					priorAssistant = priorAssistant || strings.Contains(string(msg.Content), "Synthetic write verified")
				}
			}
			if resumeClaims.Load() != 1 || resumeChecks.Load() != 1 || r.Header.Get("Authorization") != "Bearer "+resumedCapability || len(outputs) != 0 || !priorPrompt || !priorTool || !priorAssistant || !newPrompt {
				unexpected.Add(1)
				w.WriteHeader(422)
				return
			}
			delta = map[string]any{"role": "assistant", "content": "Synthetic resumed follow-up verified"}
		default:
			unexpected.Add(1)
			w.WriteHeader(422)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, choice := range []map[string]any{{"index": 0, "delta": delta, "finish_reason": nil}, {"index": 0, "delta": map[string]any{}, "finish_reason": finish}} {
			raw, _ := json.Marshal(map[string]any{"id": "chatcmpl-fixture", "object": "chat.completion.chunk", "created": 1, "model": "small", "choices": []map[string]any{choice}})
			fmt.Fprintf(w, "data: %s\n\n", raw)
			w.(http.Flusher).Flush()
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()
	in := agentInputFixture(t)
	in.RunMode = environment.WorkspaceInteractiveV1
	runtime, e := startWorkspaceInteractive(ctx, in, mount, scratch, binary, server.URL, capability, password, 0)
	if e != nil {
		t.Fatal("native edit fixture start", e)
	}
	defer runtime.stop()
	native, e := runtime.client.create(ctx)
	if e != nil {
		t.Fatal(e)
	}
	prompt := "Read the synthetic file then replace its contents."
	messageID := "msg_dg_11111111111141118111111111111112"
	if e = native.prompt(ctx, messageID, prompt); e != nil {
		t.Fatal(e)
	}
	var anchor string
	approved := false
	for ctx.Err() == nil {
		pending, e := native.pending(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if len(pending) > 0 {
			if approved || len(pending) != 1 || pending[0].action != "read" || len(pending[0].resources) != 1 || pending[0].resources[0] != "marker.txt" {
				t.Fatal("unexpected pending edit fixture permission")
			}
			if e = native.reply(ctx, pending[0].id, "once"); e != nil {
				t.Fatal(e)
			}
			approved = true
		}
		snapshot, e := native.recentMessages(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if len(snapshot) > 0 && snapshot[0].kind == "idle" {
			if snapshot[0].outcome != "succeeded" {
				t.Fatal("native write fixture failed")
			}
			anchor = snapshot[0].id
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	actual, e := os.ReadFile(target)
	if e != nil || string(actual) != "synthetic after\n" || anchor == "" || !approved || calls.Load() != 3 || unexpected.Load() != 0 {
		t.Fatal("actual synthetic read/write not exactly completed", e)
	}
	raw, e := runCheckpointFixtureCLI(t, ctx, binary, password, work, "session", "export", "--server", runtime.client.origin, native.id)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	expected := interactive.NativeCheckpointExpectation{Scope: interactive.NativeScope{Scope: interactive.Scope{SessionID: uuid.New(), ExecutionID: uuid.New(), OwnerID: uuid.New(), TeamID: uuid.New(), Fence: 1}, Generation: uuid.New()}, CheckpointID: uuid.New(), RuntimeID: native.id, Anchor: anchor, ModelAlias: "small", WorkspaceDirectory: work, Prompts: []interactive.CheckpointPrompt{{ID: messageID, Text: prompt}}}
	canaries := [][]byte{[]byte(capability), []byte(password), []byte("opencode:" + password), []byte(resumedCapability), []byte(resumedPassword), []byte("opencode:" + resumedPassword)}
	direct, e := native.exportCheckpoint(ctx)
	if e != nil {
		t.Fatal("actual pinned direct HTTP export unavailable", e)
	}
	defer clear(direct)
	cliQualified, e := interactive.QualifyNativeCheckpoint(raw, expected, canaries)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(cliQualified)
	directQualified, e := interactive.QualifyNativeCheckpoint(direct, expected, canaries)
	if e != nil || !bytes.Equal(directQualified, cliQualified) || calls.Load() != 3 {
		t.Fatal("direct HTTP export differed from actual pinned CLI export or requested inference", e)
	}
	defer clear(directQualified)
	// Real bridge export against a disposable, typed loopback control
	// witness. Actual independent mTLS/provider/DB capture qualification
	// runs in the broker's separate fixture. Nothing stops the runtime.
	readyID, requestID, checkpointID := uuid.New(), uuid.New(), uuid.New()
	captureBy := time.Now().Add(20 * time.Second).UnixMilli()
	retainUntil := time.Now().Add(time.Hour).UnixMilli()
	var captures atomic.Int32
	var stopChecks atomic.Int32
	capturedMillis := time.Now().UnixMilli()
	var stale atomic.Bool
	controlServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+capability {
			w.WriteHeader(401)
			return
		}
		var response any
		switch r.URL.Path {
		case wire.SuspendProbePath:
			q := wire.Bound{Request: &wire.Empty{}}
			if wire.DecodeCanonical(r.Body, &q) != nil || q.SessionID != native.id {
				w.WriteHeader(400)
				return
			}
			observed := anchor
			if stale.Load() {
				observed = "msg_stale_idle"
			}
			response = wire.SuspendProbeResponse{Probe: &wire.SuspendProbe{Reservation: wire.SuspendReservation{ReadyID: readyID, RequestID: requestID, CheckpointID: checkpointID, CaptureByMillis: captureBy, RetainUntilMillis: retainUntil}, Challenge: wire.FinishChallenge{NativeRevision: 3, CommandSequence: 1, EventSequence: 1, Anchor: observed}}}
		case wire.SuspendCapturePath:
			req := &wire.SuspendCapture{}
			q := wire.Bound{Request: req}
			if wire.DecodeCaptureCanonical(r.Body, &q) != nil || q.SessionID != native.id || !req.Valid() || req.RequestID != requestID || req.CheckpointID != checkpointID {
				w.WriteHeader(400)
				return
			}
			defer clear(req.Export)
			candidate, err := interactive.QualifyNativeCheckpoint(req.Export, expected, canaries)
			if err != nil || !bytes.Equal(candidate, cliQualified) {
				clear(candidate)
				w.WriteHeader(400)
				return
			}
			clear(candidate)
			captures.Add(1)
			response = wire.SuspendCaptureReceipt{CheckpointID: checkpointID, CapturedMillis: capturedMillis, ExpiresMillis: retainUntil}
		case wire.SuspendStopPath:
			req := &wire.SuspendStopRequest{}
			q := wire.Bound{Request: req}
			if wire.DecodeCanonical(r.Body, &q) != nil || q.SessionID != native.id || !req.Valid() ||
				req.RequestID != requestID || req.Capture.CheckpointID != checkpointID || req.Capture.CapturedMillis != capturedMillis ||
				req.Challenge.Anchor != anchor || stale.Load() || captures.Load() != 1 {
				w.WriteHeader(400)
				return
			}
			stopChecks.Add(1)
			now := time.Now().UnixMilli()
			response = wire.SuspendStopAuthorization{CheckpointID: checkpointID, AuthorizedMillis: now, StopByMillis: min(now+10000, captureBy)}
		default:
			w.WriteHeader(404)
			return
		}
		raw, _ := json.Marshal(response)
		defer clear(raw)
		_, _ = w.Write(raw)
	}))
	defer controlServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(controlServer.Certificate())
	client, e := wire.NewClient(controlServer.URL, roots, controlServer.TLS.Certificates[0], capability)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	bound, e := client.ForNativeSession(native.id)
	if e != nil {
		t.Fatal(e)
	}
	bridge := &PrivateInteractiveBridge{control: bound, native: native}
	stale.Store(true)
	if r, e := bridge.ReviewSuspend(ctx); e != nil || r != nil || captures.Load() != 0 {
		t.Fatal("stale idle triggered native export", e)
	}
	stale.Store(false)
	captured, e := bridge.ReviewSuspend(ctx)
	if e != nil || captured == nil || captured.CheckpointID != checkpointID || captures.Load() != 1 || calls.Load() != 3 {
		t.Fatal("real pinned bridge did not capture exact export", e)
	}
	stale.Store(true)
	if authorization, err := bridge.ReviewSuspendStop(ctx, *captured); err != nil || authorization != nil || stopChecks.Load() != 0 {
		t.Fatal("stale post-capture idle triggered stop authorization", err)
	}
	stale.Store(false)
	authorization, err := bridge.ReviewSuspendStop(ctx, *captured)
	if err != nil || authorization == nil || authorization.CheckpointID != checkpointID || stopChecks.Load() != 1 || calls.Load() != 3 {
		t.Fatal("real post-capture quiet check missing", err)
	}
	// The separate local launcher gate accepts only this exact short
	// receipt, after provider timestamp precision barrier. This is a
	// loopback qualification, not an installed provider stop.
	digest := strings.Repeat("d", 64)
	gate, err := StartNativeReadyGate("127.0.0.1:0", digest, capability)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	gate.MarkReady()
	if err = waitProviderFinishTimestamp(ctx); err != nil {
		t.Fatal(err)
	}
	if err = SignalSuspendedNative(ctx, gate.Origin(), digest, capability, authorization.CheckpointID, authorization.AuthorizedMillis, authorization.StopByMillis); err != nil {
		t.Fatal(err)
	}
	select {
	case sig := <-gate.SuspendSignal():
		if sig.CheckpointID != checkpointID || !sig.valid(time.Now()) {
			t.Fatal("unexpected local stop permit")
		}
	case <-ctx.Done():
		t.Fatal("local suspend signal missing")
	}
	if err = SignalFinishedNative(ctx, gate.Origin(), digest, capability, uuid.New()); err == nil {
		t.Fatal("local Finish raced past suspend")
	}

	// No bridge success/stop signal: native still reachable, and no
	// inference was triggered by any capture operation.
	if _, e = native.recentMessages(ctx); e != nil || calls.Load() != 3 {
		t.Fatal("capture stopped native or invoked model", e)
	}

	keys, e := interactive.NewKeyring(artifact.ResultKeyring{Active: "fixture", Keys: map[string][]byte{"fixture": bytes.Repeat([]byte{25}, 32)}})
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	record, e := keys.SealNativeCheckpoint(raw, expected, now, now.Add(time.Hour), canaries)
	if e != nil {
		t.Fatal("actual pinned write checkpoint did not qualify", e)
	}
	opened, e := keys.OpenNativeCheckpoint(record, expected, now, canaries)
	if e != nil {
		t.Fatal("actual encrypted pinned write checkpoint did not open", e)
	}
	defer clear(opened)
	if !bytes.Contains(opened, []byte("synthetic after")) || !bytes.Contains(opened, []byte("Synthetic write verified")) || calls.Load() != 3 {
		t.Fatal("qualified checkpoint lost actual write history or triggered model")
	}

	// Synthetic fixed mount restoration in a fresh native runtime. Stop the
	// old one first, remove and recreate its synthetic source directory,
	// then import only the opened canonical export into a fresh HOME.
	runtime.stop()
	if e = os.RemoveAll(work); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(work, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(target, actual, 0600); e != nil {
		t.Fatal(e)
	}
	restoredProof := sourceProof()
	if restoredProof == baseProof {
		t.Fatal("restore fixture did not preserve actual edit")
	}
	resumeBinding := environment.WorkspaceResumeBinding{SessionID: expected.Scope.Scope.SessionID, ExecutionID: uuid.New(), Fence: 1, PredecessorExecutionID: expected.Scope.Scope.ExecutionID, PredecessorFence: expected.Scope.Scope.Fence, CheckpointID: expected.CheckpointID, IntentTag: strings.Repeat("a", 64), StageID: uuid.New(), StageDigest: strings.Repeat("b", 64), BaseCommit: strings.Repeat("c", 40), BaseTree: baseProof.GitTree, RestoredTree: restoredProof.GitTree, RestoredWireSHA256: restoredProof.WireSHA256}
	resumeBytes, resumeDigest, e := environment.EncodeWorkspaceResumeInput(environment.WorkspaceResumeInput{Kind: environment.WorkspaceResumeInputKind, Resolution: in.Resolution, Binding: resumeBinding})
	if e != nil {
		t.Fatal(e)
	}
	defer clear(resumeBytes)
	if _, e = DecodeWorkspaceAgentInput(resumeBytes, resumeDigest); e == nil {
		t.Fatal("ordinary input decoder accepted restored input")
	}
	resumed, e := startRestoredWorkspaceInteractive(ctx, resumeBytes, resumeDigest, mount, t.TempDir(), binary, server.URL, resumedCapability, resumedPassword, 0)
	if e != nil {
		t.Fatal("fresh restored native runtime failed", e)
	}
	defer resumed.stop()
	// A disposable control fixture sends the actual previously qualified
	// canonical export in the same private wire frame as the broker.
	// The local bridge must import and return the actual pinned native
	// re-export, not merely echo the received bytes. The real broker
	// mTLS/DB sender and ACK proof are tested independently.
	checksum := sha256.Sum256(opened)
	resumeBearer := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{22}, 32))
	header := wire.NativeResumeHeader{Binding: resumeBinding, InputDigest: resumeDigest, DeliveryID: uuid.New(), DeliveryTag: strings.Repeat("a", 64), RuntimeID: native.id, Anchor: anchor, ExportSHA256: hex.EncodeToString(checksum[:]), ExportBytes: int64(len(opened)), ExpiresMillis: time.Now().Add(20 * time.Second).UnixMilli()}
	footer := wire.NativeResumeFooter{ConfirmByMillis: header.ExpiresMillis + 20000, SentTag: strings.Repeat("d", 64)}
	prefix, _, frameLength, e := wire.EncodeNativeResumePrefix(header)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(prefix)
	finalFooter, e := wire.EncodeNativeResumeFooter(header, footer)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(finalFooter)
	var wireCalls, acks, activates, originIdles, commandAcks, appended, advances atomic.Int32
	var acceptedReceipt atomic.Pointer[wire.NativeResumeAckReceipt]
	var currentView atomic.Pointer[wire.NativeView]
	var latestSource atomic.Pointer[string]
	followupID := uuid.MustParse("11111111-1111-4111-8111-111111111113")
	followupNativeID := "msg_dg_" + strings.ReplaceAll(followupID.String(), "-", "")
	followupText := "Report the prior completed write."
	commandExpiry := time.Now().Add(35 * time.Second).UnixMilli()
	const oldCommandSequence int64 = 1
	const oldEventSequence int64 = 1

	resumeControl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+resumeBearer {
			w.WriteHeader(401)
			return
		}
		reply := func(v any) {
			raw, e := json.Marshal(v)
			if e != nil {
				w.WriteHeader(500)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
		}
		switch r.URL.Path {
		case wire.NativeResumeTransferPath:
			var request wire.Empty
			if wire.DecodeCanonical(r.Body, &request) != nil || wireCalls.Add(1) != 1 {
				w.WriteHeader(403)
				return
			}
			w.Header().Set("Content-Type", wire.NativeResumeMediaType)
			w.Header().Set("Content-Length", strconv.FormatInt(frameLength, 10))
			w.Write(prefix)
			w.Write(opened)
			w.Write(finalFooter)
		case wire.NativeResumeAckPath:
			var ack wire.NativeResumeAck
			defer clear(ack.ReExport)
			if wire.DecodeNativeResumeAckCanonical(r.Body, &ack) != nil || ack.Header != header || ack.Footer != footer || !keys.VerifyRestoredNativeCheckpoint(record, ack.ReExport, expected, time.Now(), canaries) || calls.Load() != 3 || acks.Add(1) != 1 {
				t.Error("actual native import acknowledgement did not match previous checkpoint")
				w.WriteHeader(403)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			receipt := wire.NativeResumeAckReceipt{DeliveryID: header.DeliveryID, ImportTag: strings.Repeat("e", 64), ImportedMillis: time.Now().UnixMilli()}
			acceptedReceipt.Store(&receipt)
			response, _ := json.Marshal(receipt)
			w.Write(response)
		case wire.NativeResumeActivatePath:
			var receipt wire.NativeResumeAckReceipt
			stored := acceptedReceipt.Load()
			if wire.DecodeCanonical(r.Body, &receipt) != nil || stored == nil || receipt != *stored || acks.Load() != 1 || calls.Load() != 3 || activates.Add(1) != 1 {
				w.WriteHeader(403)
				return
			}
			view := wire.NativeView{CreationID: header.DeliveryID, SessionID: header.RuntimeID, Anchor: header.Anchor, Revision: 2, LastEventSequence: oldEventSequence}
			currentView.Store(&view)
			w.Header().Set("Content-Type", "application/json")
			reply(wire.NativeResumeActivated{Native: view, OriginCommandSequence: oldCommandSequence})
		case wire.NativeResumeOriginIdlePath:
			var witness wire.OriginIdle
			bound := wire.Bound{Request: &witness}
			view := currentView.Load()
			if wire.DecodeCanonical(r.Body, &bound) != nil || bound.SessionID != header.RuntimeID || view == nil || witness != (wire.OriginIdle{Revision: 2, Anchor: header.Anchor, EventSequence: oldEventSequence, CommandSequence: oldCommandSequence}) || calls.Load() != 3 || originIdles.Add(1) != 1 {
				w.WriteHeader(403)
				return
			}
			updated := *view
			updated.Revision = 3
			currentView.Store(&updated)
			w.Header().Set("Content-Type", "application/json")
			reply(updated)
		case wire.NativeAnchorPath, wire.ClaimedMessagePath, wire.ClaimPath:
			var p wire.Empty
			bound := wire.Bound{Request: &p}
			view := currentView.Load()
			if wire.DecodeCanonical(r.Body, &bound) != nil || bound.SessionID != header.RuntimeID || view == nil || originIdles.Load() != 1 {
				w.WriteHeader(403)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case wire.NativeAnchorPath:
				reply(*view)
			case wire.ClaimedMessagePath:
				reply(wire.ClaimedResponse{})
			default:
				res := wire.ClaimResponse{}
				if resumeClaims.Load() == 0 {
					resumeClaims.Add(1)
					res.Command = &wire.Delivery{Message: &wire.Message{ID: followupID, Sequence: oldCommandSequence + 1, RuntimeMessageID: followupNativeID, Text: followupText, ExpiresMillis: commandExpiry}}
				}
				reply(res)
			}
		case wire.CheckClaimPath:
			var p wire.ClaimCheck
			sub := wire.Bound{Request: &p}
			if wire.DecodeCanonical(r.Body, &sub) != nil || sub.SessionID != header.RuntimeID || p.ID != followupID || p.Kind != "message" || resumeClaims.Load() != 1 || calls.Load() != 3 || resumeChecks.Add(1) != 1 {
				w.WriteHeader(403)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			reply(wire.Empty{})
		case wire.MessageReceiptPath:
			var p wire.MessageReceipt
			sub := wire.Bound{Request: &p}
			if wire.DecodeCanonical(r.Body, &sub) != nil || sub.SessionID != header.RuntimeID || p.ID != followupID || p.RuntimeMessageID != followupNativeID || p.Text != followupText || resumeChecks.Load() != 1 || commandAcks.Add(1) != 1 {
				w.WriteHeader(403)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			reply(wire.Status{ID: followupID, Sequence: oldCommandSequence + 1, State: "acknowledged", ExpiresMillis: commandExpiry})
		case wire.CompletedPath:
			var p wire.Completed
			sub := wire.Bound{Request: &p}
			if wire.DecodeCanonical(r.Body, &sub) != nil || sub.SessionID != header.RuntimeID || !p.Valid() || len(p.Parts) != 1 || p.Parts[0] != "Synthetic resumed follow-up verified" || commandAcks.Load() != 1 || appended.Add(1) != 1 {
				w.WriteHeader(403)
				return
			}
			latestSource.Store(&p.MessageID)
			w.Header().Set("Content-Type", "application/json")
			reply(wire.Appended{Sequence: oldEventSequence + 1})
		case wire.NativeAdvancePath:
			var p wire.Advance
			sub := wire.Bound{Request: &p}
			source := latestSource.Load()
			view := currentView.Load()
			if wire.DecodeCanonical(r.Body, &sub) != nil || sub.SessionID != header.RuntimeID || view == nil || source == nil || p.OldAnchor != view.Anchor || p.Revision != view.Revision || len(p.Receipts) != 1 || p.Receipts[0].MessageID != *source || p.Receipts[0].Sequence != oldEventSequence+1 || advances.Add(1) != 1 {
				w.WriteHeader(403)
				return
			}
			updated := *view
			updated.Revision++
			updated.Anchor = p.NewAnchor
			updated.LastEventSequence = oldEventSequence + 1
			currentView.Store(&updated)
			w.Header().Set("Content-Type", "application/json")
			reply(updated)
		default:
			w.WriteHeader(404)
		}
	}))
	defer resumeControl.Close()
	resumeRoots := x509.NewCertPool()
	resumeRoots.AddCert(resumeControl.Certificate())
	resumeClient, e := wire.NewClient(resumeControl.URL, resumeRoots, resumeControl.TLS.Certificates[0], resumeBearer)
	if e != nil {
		t.Fatal(e)
	}
	defer resumeClient.Close()
	restoredBridge, e := newPrivateRestoredInteractiveBridge(ctx, resumeClient, resumed.client.origin, resumedPassword, resumedCapability, in.Resolution.Manifest.ModelAlias, resumeBytes, resumeDigest, mount)
	if e != nil || restoredBridge == nil || calls.Load() != 3 || wireCalls.Load() != 1 || acks.Load() != 1 || activates.Load() != 1 || originIdles.Load() != 1 {
		t.Fatal("actual native import, private activation and current idle witness failed or triggered inference", e)
	}
	defer restoredBridge.Close()
	if _, e = newPrivateRestoredInteractiveBridge(ctx, resumeClient, resumed.client.origin, resumedPassword, resumedCapability, in.Resolution.Manifest.ModelAlias, resumeBytes, resumeDigest, mount); e == nil {
		t.Fatal("native import replay accepted")
	}
	if _, e = restoredBridge.ReviewSuspend(ctx); e == nil {
		t.Fatal("restored bridge permits a second suspension")
	}
	freshNative := restoredBridge.native
	snapshot, e := freshNative.recentMessages(ctx)
	if e != nil || len(snapshot) == 0 || snapshot[0].id != anchor || snapshot[0].kind != "idle" || snapshot[0].outcome != "succeeded" {
		t.Fatal("restored native idle anchor differed", e)
	}
	// Only the freshly claimed owner follow-up may now reach the actual
	// native runtime. No direct prompt bypass or original prompt replay.
	did, e := restoredBridge.PollCommand(ctx)
	if e != nil || !did || commandAcks.Load() != 1 {
		t.Fatal("restored typed follow-up failed", e)
	}
	for ctx.Err() == nil {
		snapshot, e = freshNative.recentMessages(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if len(snapshot) > 0 && snapshot[0].kind == "idle" && snapshot[0].id != anchor {
			if snapshot[0].outcome != "succeeded" {
				t.Fatal("resumed follow-up did not succeed")
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	events, advanced, e := restoredBridge.ReconcileCompleted(ctx)
	if e != nil || events != 1 || !advanced || appended.Load() != 1 || advances.Load() != 1 {
		t.Fatal("restored completed output was not uniquely appended", e)
	}
	events, advanced, e = restoredBridge.ReconcileCompleted(ctx)
	if e != nil || events != 0 || advanced || appended.Load() != 1 || advances.Load() != 1 {
		t.Fatal("imported or new output replayed", e)
	}
	final, e := os.ReadFile(target)
	if e != nil || !bytes.Equal(actual, final) || calls.Load() != 4 || unexpected.Load() != 0 || ctx.Err() != nil {
		t.Fatal("restoration replayed work or lost follow-up context", e)
	}
	t.Log("Actual pinned read+write checkpoint qualified, encrypted, imported and activated in a fresh native HOME; typed follow-up and unique output reconciliation passed")
}
