package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
)

// TestPinnedOpenCodeServerContract exercises the actual 2.2 server, not a
// replica of its API. Only disposable local data and an in-process model
// fixture are used. This is a contract test, not an interactive runner or
// permission to expose the OpenCode server to clients.
func TestPinnedOpenCodeServerContract(t *testing.T) {
	binary := os.Getenv("DELEGROVE_TEST_OPENCODE")
	if binary == "" {
		t.Skip("no checksum-verified pinned CLI")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
	defer cancel()
	mount, scratch := t.TempDir(), t.TempDir()
	work := filepath.Join(mount, "source")
	if e := os.Mkdir(work, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(work, "opencode.json"), []byte(`{"model":"unapproved/synthetic","plugins":["unapproved-synthetic@1.2.3"]}`), 0600); e != nil {
		t.Fatal(e)
	}
	marker := "DELEGROVE_INTERACTIVE_SYNTHETIC"
	if err := os.WriteFile(filepath.Join(work, "marker.txt"), []byte(marker), 0600); err != nil {
		t.Fatal(err)
	}
	capability := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	newCapability := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{6}, 32))
	var reads, turns, modelRequests atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+capability && r.Header.Get("Authorization") != "Bearer "+newCapability {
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
		modelRequests.Add(1)
		var req struct {
			Model    string
			Stream   bool
			Messages []struct {
				Role    string
				Content json.RawMessage
			}
			Tools []struct {
				Function struct {
					Name string
				}
			}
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
		seenRead := false
		for i := len(req.Messages) - 1; i >= 0; i-- {
			msg := req.Messages[i]
			if msg.Role == "user" {
				break
			}
			if msg.Role == "tool" {
				if !strings.Contains(string(msg.Content), marker) {
					w.WriteHeader(400)
					return
				}
				seenRead = true
			}
		}
		delta := map[string]any{"role": "assistant", "content": "Synthetic read verified"}
		finish := "stop"
		if seenRead {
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
			args, _ := json.Marshal(map[string]string{"path": filepath.Join(work, "marker.txt")})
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

	// Use the reusable reserved-mode launcher, not a bespoke test process.
	// Exact frozen configuration, distinct control-known synthetic secrets,
	// no prompt during startup and private numeric loopback only.
	in := agentInputFixture(t)
	in.RunMode = environment.WorkspaceInteractiveV1
	const pass = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"
	runtime, e := startWorkspaceInteractive(ctx, in, mount, scratch, binary, mock.URL, capability, pass, 0)
	if e != nil {
		t.Fatal("pinned interactive launcher failed", e)
	}
	defer runtime.stop()
	if turns.Load() != 0 || reads.Load() != 0 {
		t.Fatal("startup started model work")
	}
	root := runtime.client.origin
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	call := func(c context.Context, method, path string, body any, auth bool, last string) *http.Response {
		t.Helper()
		var b io.Reader
		if body != nil {
			encoded, e := json.Marshal(body)
			if e != nil {
				t.Fatal(e)
			}
			b = bytes.NewReader(encoded)
		}
		req, e := http.NewRequestWithContext(c, method, root+path, b)
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		if auth {
			req.SetBasicAuth("opencode", pass)
		}
		if last != "" {
			req.Header.Set("Last-Event-ID", last)
		}
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		return res
	}
	request := func(method, path string, body any, auth bool, status int) map[string]any {
		t.Helper()
		reqctx, end := context.WithTimeout(ctx, 10*time.Second)
		defer end()
		res := call(reqctx, method, path, body, auth, "")
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("%s %s: got %d want %d", method, path, res.StatusCode, status)
		}
		if status == 204 {
			return nil
		}
		if !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
			t.Fatal("API response is not JSON")
		}
		var out map[string]any
		if e := json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	request("GET", "/api/session", nil, false, 401)
	request("GET", "/api/event", nil, false, 401)
	newSession := func() string {
		t.Helper()
		out := request("POST", "/api/session", map[string]any{"title": "synthetic", "model": map[string]string{"providerID": "delegrove", "id": "small"}}, true, 200)
		data, ok := out["data"].(map[string]any)
		if !ok {
			t.Fatal("session data missing")
		}
		id, ok := data["id"].(string)
		if !ok || !strings.HasPrefix(id, "ses_") {
			t.Fatal("invalid session ID")
		}
		return id
	}
	owner, other := newSession(), newSession()
	type event struct {
		ID   string
		Type string
		Data struct {
			SessionID string
			ID        string
			RequestID string
			InboxID   string
			Action    string
			Resources []string
			Reply     string
			Text      string
			Delta     json.RawMessage
		}
		Durable *struct {
			AggregateID string
			Seq         int
			Version     int
		}
	}
	type stream struct {
		close  func()
		events <-chan event
	}
	connect := func(last string) stream {
		t.Helper()
		sctx, stop := context.WithCancel(ctx)
		res := call(sctx, "GET", "/api/event", nil, true, last)
		if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
			stop()
			res.Body.Close()
			t.Fatal("expected actual SSE stream")
		}
		events := make(chan event, 128)
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			defer close(events)
			defer res.Body.Close()
			sc := bufio.NewScanner(res.Body)
			sc.Buffer(make([]byte, 4096), 256<<10)
			for sc.Scan() {
				raw, ok := strings.CutPrefix(sc.Text(), "data: ")
				if !ok {
					continue
				}
				var e event
				if json.Unmarshal([]byte(raw), &e) != nil {
					return
				}
				select {
				case events <- e:
				case <-sctx.Done():
					return
				}
			}
		}()
		return stream{close: func() { stop(); <-finished }, events: events}
	}
	seen := map[string]bool{}
	lastSeq := 0
	wait := func(s stream, kind string) event {
		t.Helper()
		for {
			select {
			case e, ok := <-s.events:
				if !ok {
					t.Fatal("actual SSE stream closed before " + kind)
				}
				if e.ID == "" || seen[e.ID] {
					t.Fatal("missing or duplicate live event id")
				}
				seen[e.ID] = true
				if e.Data.SessionID == owner && e.Durable != nil {
					if e.Durable.AggregateID != owner || e.Durable.Seq <= lastSeq || e.Durable.Version < 1 {
						t.Fatal("invalid durable session sequence")
					}
					lastSeq = e.Durable.Seq
				}
				if e.Type == kind && (kind == "server.connected" || e.Data.SessionID == owner) {
					return e
				}
			case <-ctx.Done():
				t.Fatal("missing actual SSE event " + kind)
			}
		}
	}
	a := connect("")
	defer a.close()
	wait(a, "server.connected")
	path := "/api/session/" + owner
	prompt := func(id, value string) map[string]any {
		return request("POST", path+"/prompt", map[string]string{"id": id, "text": value}, true, 200)
	}
	first := prompt("msg_fixture_first", "Please read the marker.")
	asked := wait(a, "permission.asked")
	if asked.Data.Action != "read" || len(asked.Data.Resources) != 1 || asked.Data.Resources[0] != "marker.txt" || !strings.HasPrefix(asked.Data.ID, "per_") {
		t.Fatal("actual pending read incorrect")
	}
	// Disconnect while the read is held, not just when idle. Observe the
	// same pending request through the authenticated runtime state after reconnect.
	a.close()
	b := connect(asked.ID)
	defer b.close()
	wait(b, "server.connected")
	pending := request("GET", path+"/permission", nil, true, 200)
	data, ok := pending["data"].([]any)
	if !ok || len(data) != 1 {
		t.Fatal("pending read lost when subscription disconnected")
	}
	p, ok := data[0].(map[string]any)
	if !ok || p["id"] != asked.Data.ID {
		t.Fatal("pending read identity changed")
	}
	reply := map[string]string{"decision": "once"}
	request("POST", "/api/session/"+other+"/permission/"+asked.Data.ID+"/reply", reply, true, 404)
	request("POST", path+"/permission/"+asked.Data.ID+"/reply", reply, true, 204)
	request("POST", path+"/permission/"+asked.Data.ID+"/reply", reply, true, 404)
	replied := wait(b, "permission.replied")
	if replied.Data.RequestID != asked.Data.ID || replied.Data.Reply != "once" {
		t.Fatal("permission reply mismatch")
	}
	delta := wait(b, "session.text.delta")
	if len(delta.Data.Delta) == 0 || delta.Durable != nil {
		t.Fatal("expected volatile text delta")
	}
	text := wait(b, "session.text.ended")
	if text.Data.Text != "Synthetic read verified" {
		t.Fatal("model did not verify actual read")
	}
	wait(b, "session.execution.succeeded")
	if reads.Load() != 1 || turns.Load() != 2 {
		t.Fatal("expected exactly one read result and two inference calls")
	}
	// The native export/import contract is a prerequisite for a future
	// suspend checkpoint. It is not approval to store raw native data: the
	// fixture proves that tool output and paths survive an unsanitized export,
	// while --sanitize destroys even ordinary conversational content.
	cli := func(password, dir string, args ...string) ([]byte, error) {
		return runCheckpointFixtureCLI(t, ctx, binary, password, dir, args...)
	}
	beforeExport := modelRequests.Load()
	plain, e := cli(pass, work, "session", "export", "--server", root, owner)
	if e != nil {
		t.Fatal("pinned raw session export unavailable", e)
	}
	defer clear(plain)
	clean, e := cli(pass, work, "session", "export", "--sanitize", "--server", root, owner)
	if e != nil {
		t.Fatal("pinned sanitized export unavailable", e)
	}
	defer clear(clean)
	keys := func(raw []byte) []string {
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			return nil
		}
		var out []string
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	for _, v := range [][]byte{plain, clean} {
		if k := keys(v); len(k) != 2 || k[0] != "info" || k[1] != "messages" || bytes.Contains(v, []byte(capability)) || bytes.Contains(v, []byte(pass)) {
			t.Fatal("unexpected synthetic export shape or credential canary")
		}
	}
	for _, value := range []string{work, marker, "Please read the marker.", "Synthetic read verified"} {
		if !bytes.Contains(plain, []byte(value)) || bytes.Contains(clean, []byte(value)) {
			t.Fatal("native export or sanitizer contract changed")
		}
	}
	if modelRequests.Load() != beforeExport {
		t.Fatal("export performed model inference")
	}
	// The independently observed idle anchor scopes the narrow checkpoint
	// validator; the exact original admitted prompt is not taken from export.
	observed, e := (&openCodeServerSession{client: runtime.client, id: owner}).recentMessages(ctx)
	if e != nil || len(observed) == 0 || observed[0].kind != "idle" || observed[0].outcome != "succeeded" {
		t.Fatal("missing independently observed idle checkpoint anchor", e)
	}
	expected := interactive.NativeCheckpointExpectation{Scope: interactive.NativeScope{Scope: interactive.Scope{SessionID: uuid.New(), ExecutionID: uuid.New(), OwnerID: uuid.New(), TeamID: uuid.New(), Fence: 1}, Generation: uuid.New()}, CheckpointID: uuid.New(), RuntimeID: owner, Anchor: observed[0].id, ModelAlias: "small", WorkspaceDirectory: work, Prompts: []interactive.CheckpointPrompt{{ID: "msg_fixture_first", Text: "Please read the marker."}}}
	checkpointCanaries := [][]byte{[]byte(capability), []byte(pass), []byte("opencode:" + pass), []byte(newCapability)}
	qualified, e := interactive.QualifyNativeCheckpoint(plain, expected, checkpointCanaries)
	if e != nil {
		t.Fatal("actual pinned native export was not qualified", e)
	}
	clear(qualified)
	if _, e = interactive.QualifyNativeCheckpoint(clean, expected, checkpointCanaries); e == nil {
		t.Fatal("sanitized history incorrectly qualified as exact admitted context")
	}
	// Import only a local file into a fresh configured runtime with a new
	// local capability/password. No source tree or HOME is reused.
	targetMount, targetScratch := t.TempDir(), t.TempDir()
	targetWork := filepath.Join(targetMount, "source")
	if e = os.Mkdir(targetWork, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(targetWork, "marker.txt"), []byte(marker), 0600); e != nil {
		t.Fatal(e)
	}
	newPassword := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
	fresh, e := startWorkspaceInteractive(ctx, in, targetMount, targetScratch, binary, mock.URL, newCapability, newPassword, 0)
	if e != nil {
		t.Fatal("fresh native launch failed", e)
	}
	defer fresh.stop()
	exportPath := filepath.Join(t.TempDir(), "checkpoint.json")
	if e = os.WriteFile(exportPath, plain, 0600); e != nil {
		t.Fatal(e)
	}
	defer os.Remove(exportPath)
	imported, e := cli(newPassword, targetWork, "session", "import", "--server", fresh.client.origin, "--directory", targetWork, exportPath)
	if e != nil {
		t.Fatal("pinned raw import unavailable", e)
	}
	defer clear(imported)
	if !bytes.Contains(imported, []byte(owner)) || modelRequests.Load() != beforeExport {
		t.Fatal("import changed native identity or performed inference")
	}
	var state map[string]any
	if e = fresh.client.jsonCall(ctx, "GET", "/api/session", nil, 200, &state); e != nil {
		t.Fatal("imported session listing unavailable", e)
	}
	listing, _ := json.Marshal(state)
	defer clear(listing)
	if !bytes.Contains(listing, []byte(owner)) || bytes.Contains(listing, []byte(other)) || bytes.Contains(listing, []byte(work)) || !bytes.Contains(listing, []byte(targetWork)) {
		t.Fatal("native import did not scope listed session to fresh project")
	}
	reExport, e := cli(newPassword, targetWork, "session", "export", "--server", fresh.client.origin, owner)
	if e != nil {
		t.Fatal("native re-export unavailable", e)
	}
	defer clear(reExport)
	for _, value := range []string{work, targetWork, marker, "Please read the marker.", "Synthetic read verified"} {
		if !bytes.Contains(reExport, []byte(value)) {
			t.Fatal("raw imported history changed unexpectedly")
		}
	}
	for _, secret := range []string{capability, pass, newCapability, newPassword} {
		if bytes.Contains(reExport, []byte(secret)) {
			t.Fatal("synthetic credential canary present in imported fixture")
		}
	}
	if modelRequests.Load() != beforeExport {
		t.Fatal("checkpoint experiment triggered inference")
	}
	// Native import changes the project directory but not old tool-history
	// paths. A moved mount must not qualify as an equivalent checkpoint.
	expected.WorkspaceDirectory = targetWork
	if _, e = interactive.QualifyNativeCheckpoint(reExport, expected, checkpointCanaries); e == nil {
		t.Fatal("old tool path was accepted under a different mount")
	}
	fresh.stop()
	t.Log("Pinned native raw export/import preserved synthetic history and old nested paths, sanitizer erased context, no model request on transfer; raw export is not a safe credential-free checkpoint")
	// Duplicate source message ID returns the existing admission even with a
	// different body. Delegrove must independently reject conflicting retries.
	retry := prompt("msg_fixture_first", "Different retry body")
	firstData, firstOK := first["data"].(map[string]any)
	retryData, retryOK := retry["data"].(map[string]any)
	if !firstOK || !retryOK {
		t.Fatal("missing admission data")
	}
	// The observed source may refresh its returned timestamp. Match the
	// identity and actual admitted payload, not that response timestamp.
	for _, key := range []string{"id", "sessionID", "payload", "delivery"} {
		f, _ := json.Marshal(firstData[key])
		r, _ := json.Marshal(retryData[key])
		if !bytes.Equal(f, r) {
			t.Fatal("duplicate changed admitted " + key)
		}
	}
	prompt("msg_fixture_second", "Please read the marker again.")
	second := wait(b, "permission.asked")
	if second.Data.ID == asked.Data.ID || second.Data.Action != "read" {
		t.Fatal("permission was reused")
	}
	result := request("POST", path+"/interrupt", nil, true, 200)
	if result["interrupted"] != true {
		t.Fatal("interrupt did not stop pending tool")
	}
	wait(b, "session.execution.interrupted")
	request("POST", path+"/permission/"+second.Data.ID+"/reply", reply, true, 404)
	pending = request("GET", path+"/permission", nil, true, 200)
	if data, ok := pending["data"].([]any); !ok || len(data) != 0 {
		t.Fatal("stale authorization remains pending")
	}
	if reads.Load() != 1 || turns.Load() != 3 {
		t.Fatal("duplicate/interrupt repeated model or tool work")
	}
	// Run the versioned client itself against the real pinned process.
	// Neither this client nor the local mock is wired to production admission.
	privateClient, e := newOpenCodeServerClient(root, pass, "small")
	if e != nil {
		t.Fatal(e)
	}
	defer privateClient.close()
	privateSession, e := privateClient.create(ctx)
	if e != nil {
		t.Fatal(e)
	}
	privateStream, e := privateSession.events(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer privateStream.close()
	waitPrivate := func(kind string) *openCodeRuntimeEvent {
		t.Helper()
		for {
			event, e := privateStream.next()
			if e != nil {
				t.Fatal("private client stream:", e)
			}
			if event.kind == kind {
				return event
			}
		}
	}
	waitPrivate("server.connected")
	// Join the actual pinned runtime to the real private journal in this
	// local synthetic contract test. A successful POST is deliberately
	// not used as the durable ACK, simulating a lost admission response.
	journal := makePinnedJournal(t)
	commandID := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	promptText := "Read the marker using the versioned client."
	status, e := journal.j.AdmitMessage(ctx, journal.live, commandID, promptText)
	if e != nil || status.Sequence != 1 || status.State != "queued" {
		t.Fatal("durable synthetic admission", e)
	}
	delivery, e := journal.j.ClaimMessage(ctx, journal.live)
	if e != nil || delivery == nil || delivery.ID != commandID || delivery.RuntimeMessageID != "msg_dg_11111111111141118111111111111111" || delivery.Text != promptText {
		t.Fatal("durable claim", e)
	}
	if e = privateSession.prompt(ctx, delivery.RuntimeMessageID, delivery.Text); e != nil {
		t.Fatal(e)
	}
	if second, e := journal.j.ClaimMessage(ctx, journal.live); second != nil || !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("lost response allowed another prompt", e)
	}
	observedRef, e := journal.j.ClaimedMessage(ctx, journal.live)
	if e != nil || observedRef == nil || observedRef.RuntimeMessageID != delivery.RuntimeMessageID {
		t.Fatal("claimed source identity not recoverable", e)
	}
	permission := waitPrivate("permission.asked")
	_ = privateStream.close()
	privateStream, e = privateSession.events(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer privateStream.close()
	waitPrivate("server.connected")
	pendingList, e := privateSession.pending(ctx)
	if e != nil || len(pendingList) != 1 || pendingList[0].id != permission.permissionID || pendingList[0].action != "read" {
		t.Fatal("private client did not recover exact pending request", e)
	}
	projected, e := projectOpenCodeReadPermission(pendingList[0], [][]byte{[]byte(pass), []byte("opencode:" + pass), []byte(capability)})
	if e != nil || projected.runtimeID != permission.permissionID || len(projected.resources) != 1 || projected.resources[0] != "marker.txt" {
		t.Fatal("actual pinned read permission projection did not match", e)
	}
	// Positive source read of an exact already-assigned command reconciles a
	// lost admission response without sending a second prompt. A missing
	// or foreign result is not evidence that a retry is safe.
	receipt, e := privateSession.readAdmittedPrompt(ctx, "msg_dg_11111111111141118111111111111111")
	if e != nil || receipt == nil || receipt.id != "msg_dg_11111111111141118111111111111111" || receipt.text != "Read the marker using the versioned client." {
		t.Fatal("actual exact command receipt unavailable", e)
	}
	foreignSession := &openCodeServerSession{client: privateClient, id: other}
	if foreignReceipt, e := foreignSession.readAdmittedPrompt(ctx, receipt.id); e != nil || foreignReceipt != nil {
		t.Fatal("foreign runtime command receipt accepted", e)
	}
	if missing, e := privateSession.readAdmittedPrompt(ctx, "msg_dg_33333333333343338333333333333333"); e != nil || missing != nil {
		t.Fatal("missing source receipt did not remain unobserved", e)
	}
	ack, e := journal.j.ObserveMessageAdmission(ctx, journal.live, commandID, receipt.id, receipt.text)
	if e != nil || ack.State != "acknowledged" || ack.Sequence != 1 {
		t.Fatal("actual source receipt did not reconcile durable command", e)
	}
	if ref, e := journal.j.ClaimedMessage(ctx, journal.live); e != nil || ref != nil {
		t.Fatal("acknowledged command remains ambiguous", e)
	}
	again, e := journal.j.AdmitMessage(ctx, journal.live, commandID, promptText)
	if e != nil || again != ack {
		t.Fatal("durable retry changed acknowledged command", e)
	}
	// The native pending GET has recovered an exact held-read request.
	// Use a real durable permission row and one ordered owner command.
	permissionCanaries := [][]byte{[]byte(pass), []byte("opencode:" + pass), []byte(capability)}
	exactPending := interactive.ReadPermission{RuntimeID: projected.runtimeID, Resources: projected.resources}
	pendingView, e := journal.j.RegisterReadPermission(ctx, journal.live, exactPending, permissionCanaries)
	if e != nil || pendingView.State != "pending" || len(pendingView.Resources) != 1 || pendingView.Resources[0] != "marker.txt" {
		t.Fatal("durable pending permission", e)
	}
	decisionID := uuid.New()
	choice, e := journal.j.AdmitPermissionDecision(ctx, journal.live, pendingView.ID, decisionID, "once", permissionCanaries)
	if e != nil || choice.Sequence != 2 || choice.State != "queued" {
		t.Fatal("durable owner choice", e)
	}
	claimed, e := journal.j.ClaimCommand(ctx, journal.live, permissionCanaries)
	if e != nil || claimed.Permission == nil || claimed.Permission.ID != decisionID || claimed.Message != nil {
		t.Fatal("durable permission claim", e)
	}
	if duplicate, e := journal.j.ClaimCommand(ctx, journal.live, permissionCanaries); duplicate != nil || !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("permission claim repeated", e)
	}
	guard := func(context.Context) error { return nil } // synthetic fixture, not runtime authority
	wrong := *claimed.Permission
	wrong.Request.Resources = []string{"other.txt"}
	if e = privateSession.replyQualifiedReadPermission(ctx, wrong, permissionCanaries, guard); e == nil {
		t.Fatal("changed native read request accepted")
	}
	if e = foreignSession.replyQualifiedReadPermission(ctx, *claimed.Permission, permissionCanaries, guard); e == nil {
		t.Fatal("foreign native request accepted")
	}
	if e = privateSession.replyQualifiedReadPermission(ctx, *claimed.Permission, permissionCanaries, func(context.Context) error { return interactive.ErrDenied }); e == nil {
		t.Fatal("revoked guard accepted")
	}
	if e = privateSession.reply(ctx, permission.permissionID, "always"); e == nil {
		t.Fatal("private client accepted persistent authorization")
	}
	if e = privateSession.replyQualifiedReadPermission(ctx, *claimed.Permission, permissionCanaries, guard); e != nil {
		t.Fatal(e)
	}
	privateReplied := waitPrivate("permission.replied")
	if privateReplied.permissionID != exactPending.RuntimeID || privateReplied.decision != "once" {
		t.Fatal("wrong native reply witness")
	}
	permissionAck, e := journal.j.ObservePermissionAdmission(ctx, journal.live, decisionID, pendingView.ID, exactPending, "once")
	if e != nil || permissionAck.State != "acknowledged" {
		t.Fatal("durable permission admission witness", e)
	}
	if final := waitPrivate("session.text.ended"); final.finalText != "Synthetic read verified" || final.sourceSeq < 1 {
		t.Fatal("private client final text mismatch")
	}
	waitPrivate("session.execution.succeeded")
	// Recover final text from the actual bounded runtime snapshot without
	// forwarding the raw tool input/result, which contains filesystem paths.
	messages, e := privateSession.recentMessages(ctx)
	if e != nil {
		t.Fatal("private client snapshot", e)
	}
	foundText, foundUser, foundIdle := false, false, false
	for _, m := range messages {
		foundText = foundText || m.kind == "assistant" && len(m.finalText) == 1 && m.finalText[0] == "Synthetic read verified"
		foundUser = foundUser || m.kind == "user" && m.id == "msg_dg_11111111111141118111111111111111"
		foundIdle = foundIdle || m.kind == "idle" && m.outcome == "succeeded"
		if strings.Contains(fmt.Sprintf("%+v", m), "DELEGROVE_INTERACTIVE_SYNTHETIC") || strings.Contains(fmt.Sprintf("%+v", m), work) {
			t.Fatal("snapshot retained raw tool contents")
		}
	}
	if !foundText || !foundUser || !foundIdle {
		t.Fatal("runtime snapshot omitted expected final state")
	}
	// Publish only complete assistant messages from a known stable anchor;
	// individual text.ended blocks cannot establish whole-message or replay
	// identity. A lost journal ACK repeats exactly the same private source.
	plan, e := planCompletedOpenCodeMessages("msg_dg_11111111111141118111111111111111", messages)
	if e != nil || len(plan.messages) != 1 || strings.Join(plan.messages[0].parts, "") != "Synthetic read verified" || !strings.HasPrefix(plan.messages[0].source, "assistant-message:msg_") || plan.anchor == "msg_dg_11111111111141118111111111111111" {
		t.Fatal("pinned completed-message reconciliation", e)
	}
	snapshotAgain, e := privateSession.recentMessages(ctx)
	if e != nil {
		t.Fatal(e)
	}
	retryPlan, e := planCompletedOpenCodeMessages("msg_dg_11111111111141118111111111111111", snapshotAgain)
	if e != nil || len(retryPlan.messages) != 1 || retryPlan.messages[0].source != plan.messages[0].source || strings.Join(retryPlan.messages[0].parts, "") != "Synthetic read verified" || retryPlan.anchor != plan.anchor {
		t.Fatal("lost ACK did not reproduce the exact completed message identity", e)
	}
	// A repeated reconciled source is also deduplicated by actual private
	// encrypted event persistence, not just by this in-memory pure plan.
	canaries := [][]byte{[]byte(pass), []byte("opencode:" + pass), []byte(capability)}
	for i, attempt := range []openCodeReconcilePlan{plan, retryPlan} {
		for _, msg := range attempt.messages {
			saved, e := journal.j.AppendCompleted(ctx, journal.live, msg.source, msg.parts, canaries)
			if e != nil || saved.Sequence != 1 || saved.Duplicate != (i == 1) {
				t.Fatal("actual journal reconciliation mismatch", e)
			}
		}
	}
	replay, e := journal.j.Replay(ctx, journal.scope, 0, journal.ownerRead)
	if e != nil || replay.Gap || len(replay.Items) != 1 || replay.Items[0].Sequence != 1 || replay.Items[0].Event.Text != "Synthetic read verified" {
		t.Fatal("durable completed-message replay", e)
	}
	acknowledged, e := planCompletedOpenCodeMessages(plan.anchor, snapshotAgain)
	if e != nil || acknowledged.anchor != plan.anchor || len(acknowledged.messages) != 0 {
		t.Fatal("acknowledged completed prefix replayed", e)
	}
	if e = privateSession.prompt(ctx, "msg_dg_11111111111141118111111111111111", "Conflicting input"); e == nil {
		t.Fatal("private client accepted conflicting source admission")
	}
	if e = privateSession.prompt(ctx, "msg_dg_22222222222242228222222222222222", "Read the marker again using the versioned client."); e != nil {
		t.Fatal(e)
	}
	secondPermission := waitPrivate("permission.asked")
	secondPending, e := privateSession.pending(ctx)
	if e != nil || len(secondPending) != 1 || secondPending[0].id != secondPermission.permissionID {
		t.Fatal("second pending missing", e)
	}
	secondProjection, e := projectOpenCodeReadPermission(secondPending[0], permissionCanaries)
	if e != nil {
		t.Fatal(e)
	}
	cancelRequest := interactive.ReadPermission{RuntimeID: secondProjection.runtimeID, Resources: secondProjection.resources}
	cancelView, e := journal.j.RegisterReadPermission(ctx, journal.live, cancelRequest, permissionCanaries)
	if e != nil {
		t.Fatal(e)
	}
	cancelChoice, e := journal.j.AdmitPermissionDecision(ctx, journal.live, cancelView.ID, uuid.New(), "reject", permissionCanaries)
	if e != nil {
		t.Fatal(e)
	}
	cancelClaim, e := journal.j.ClaimCommand(ctx, journal.live, permissionCanaries)
	if e != nil || cancelClaim.Permission == nil || cancelClaim.Permission.ID != cancelChoice.ID {
		t.Fatal("cancel fixture claim", e)
	}
	if interrupted, e := privateSession.interrupt(ctx); e != nil || !interrupted {
		t.Fatal("private client interrupt", e)
	}
	waitPrivate("session.execution.interrupted")
	cancelledSnapshot, e := privateSession.recentMessages(ctx)
	if e != nil {
		t.Fatal(e)
	}
	cancelledPlan, e := planCompletedOpenCodeMessages(plan.anchor, cancelledSnapshot)
	if e != nil && !errors.Is(e, errOpenCodeHistoryGap) {
		t.Fatal("unexpected interrupted reconciliation error", e)
	}
	if len(cancelledPlan.messages) != 0 {
		t.Fatal("cancelled pending read invented completed assistant text")
	}
	if e = privateSession.reply(ctx, secondPermission.permissionID, "once"); e == nil {
		t.Fatal("private client accepted stale decision")
	}
	if e = privateSession.replyQualifiedReadPermission(ctx, *cancelClaim.Permission, permissionCanaries, guard); e == nil {
		t.Fatal("cancelled source accepted typed reply")
	}
	if next, e := journal.j.ClaimCommand(ctx, journal.live, permissionCanaries); next != nil || !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("cancelled missing source falsely resolved", e)
	}
	if reads.Load() != 2 || turns.Load() != 6 {
		t.Fatalf("private client repeated or leaked model/tool work: reads=%d turns=%d", reads.Load(), turns.Load())
	}
	// Independently qualify the native reject endpoint on a fresh actual
	// runtime session. A held synthetic file read is rejected exactly once.
	privateStream.close()
	rejectSession, e := privateClient.create(ctx)
	if e != nil {
		t.Fatal(e)
	}
	privateStream, e = rejectSession.events(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer privateStream.close()
	waitPrivate("server.connected")
	rejectJournal := makePinnedJournal(t)
	rejectMessage := uuid.New()
	_, e = rejectJournal.j.AdmitMessage(ctx, rejectJournal.live, rejectMessage, "Read the marker, then test a rejection.")
	if e != nil {
		t.Fatal(e)
	}
	rejectMessageDelivery, e := rejectJournal.j.ClaimMessage(ctx, rejectJournal.live)
	if e != nil || rejectMessageDelivery == nil {
		t.Fatal("reject prompt claim", e)
	}
	if e = rejectSession.prompt(ctx, rejectMessageDelivery.RuntimeMessageID, rejectMessageDelivery.Text); e != nil {
		t.Fatal(e)
	}
	rejectAsked := waitPrivate("permission.asked")
	positive, e := rejectSession.readAdmittedPrompt(ctx, rejectMessageDelivery.RuntimeMessageID)
	if e != nil || positive == nil {
		t.Fatal("reject prompt receipt", e)
	}
	if _, e = rejectJournal.j.ObserveMessageAdmission(ctx, rejectJournal.live, rejectMessage, positive.id, positive.text); e != nil {
		t.Fatal(e)
	}
	rejectPending, e := rejectSession.pending(ctx)
	if e != nil || len(rejectPending) != 1 || rejectPending[0].id != rejectAsked.permissionID {
		t.Fatal("reject pending read", e)
	}
	rejectProjection, e := projectOpenCodeReadPermission(rejectPending[0], permissionCanaries)
	if e != nil {
		t.Fatal(e)
	}
	rejectRequest := interactive.ReadPermission{RuntimeID: rejectProjection.runtimeID, Resources: rejectProjection.resources}
	rejectView, e := rejectJournal.j.RegisterReadPermission(ctx, rejectJournal.live, rejectRequest, permissionCanaries)
	if e != nil {
		t.Fatal(e)
	}
	rejectCommand, e := rejectJournal.j.AdmitPermissionDecision(ctx, rejectJournal.live, rejectView.ID, uuid.New(), "reject", permissionCanaries)
	if e != nil {
		t.Fatal(e)
	}
	rejectClaim, e := rejectJournal.j.ClaimCommand(ctx, rejectJournal.live, permissionCanaries)
	if e != nil || rejectClaim.Permission == nil || rejectClaim.Permission.ID != rejectCommand.ID {
		t.Fatal("reject decision claim", e)
	}
	if e = rejectSession.replyQualifiedReadPermission(ctx, *rejectClaim.Permission, permissionCanaries, guard); e != nil {
		t.Fatal("native reject", e)
	}
	rejectEvent := waitPrivate("permission.replied")
	if rejectEvent.permissionID != rejectRequest.RuntimeID || rejectEvent.decision != "reject" {
		t.Fatal("native rejection witness mismatch")
	}
	rejectAck, e := rejectJournal.j.ObservePermissionAdmission(ctx, rejectJournal.live, rejectCommand.ID, rejectView.ID, rejectRequest, "reject")
	if e != nil || rejectAck.State != "acknowledged" {
		t.Fatal("durable reject evidence", e)
	}
	if e = rejectSession.replyQualifiedReadPermission(ctx, *rejectClaim.Permission, permissionCanaries, guard); e == nil {
		t.Fatal("already replied native rejection accepted")
	}
	if reads.Load() != 2 {
		t.Fatal("rejected file read unexpectedly succeeded")
	}
	cancel()
	runtime.stop()
	runtime.stop() // idempotent, exact process exit observed
	select {
	case <-runtime.done:
	default:
		t.Fatal("private runtime did not stop")
	}
	probe, stopProbe := context.WithTimeout(context.Background(), time.Second)
	defer stopProbe()
	if _, e = runtime.client.create(probe); e == nil {
		t.Fatal("stopped runtime accepted another session")
	}
	t.Log("Pinned 2.2 reserved-mode launcher: exact config, private authenticated start/stop, durable once/reject, reconnect, follow-up and cancellation verified.")
}
