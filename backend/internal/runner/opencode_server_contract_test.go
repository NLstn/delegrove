package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nlstn/delegrove/backend/internal/environment"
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
	work, home := t.TempDir(), t.TempDir()
	marker := "DELEGROVE_INTERACTIVE_SYNTHETIC"
	if err := os.WriteFile(filepath.Join(work, "marker.txt"), []byte(marker), 0600); err != nil {
		t.Fatal(err)
	}
	const capability = "synthetic-loopback-only"
	var reads, turns atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+capability {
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

	raw, err := RenderOpenCodeInferenceConfig("small", mock.URL)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err = json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	// The production policy is unchanged. Intentionally request approval for
	// this fixture read so the actual server's pending decision is observable.
	cfg["permissions"] = []map[string]string{{"action": "read", "resource": "*", "effect": "ask"}}
	raw, err = json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(home, "opencode.json")
	if err = os.WriteFile(config, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"config", "data", "cache", "state", "tmp"} {
		if err = os.Mkdir(filepath.Join(home, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	const pass = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"
	env := []string{"HOME=" + home, "PATH=/usr/bin:/bin", "TMPDIR=" + filepath.Join(home, "tmp"), "XDG_CONFIG_HOME=" + filepath.Join(home, "config"), "XDG_DATA_HOME=" + filepath.Join(home, "data"), "XDG_CACHE_HOME=" + filepath.Join(home, "cache"), "XDG_STATE_HOME=" + filepath.Join(home, "state"), "OPENCODE_CONFIG_DIR=" + filepath.Join(home, "config"), "OPENCODE_CONFIG=" + config, "OPENCODE_DISABLE_AUTOUPDATE=true", "OPENCODE_DISABLE_MODELS_FETCH=true", "OPENCODE_DISABLE_DEFAULT_PLUGINS=true", "OPENCODE_DISABLE_PROJECT_CONFIG=true", "OPENCODE_CONFIG_PROJECT_DISABLE=1", "OPENCODE_DISABLE_CLAUDE_CODE=1", "OPENCODE_DISABLE_FILEWATCHER=1", "OPENCODE_DISABLE_FFF=1", "DELEGROVE_INFERENCE_TOKEN=" + capability, "OPENCODE_SERVER_USERNAME=opencode", "OPENCODE_SERVER_PASSWORD=" + pass, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "CI=true"}
	command := func(args ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, binary, args...)
		c.Dir, c.Env = work, env
		return c
	}
	version, err := command("--version").Output()
	if err != nil || strings.TrimSpace(string(version)) != "opencode v"+environment.OpenCodeVersion {
		t.Fatal("wrong pinned version", err)
	}
	cmd := command("serve", "--hostname", "127.0.0.1", "--port", "0")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = io.Discard
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	address := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 4096), 64<<10)
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "server listening on "); ok {
				u, e := url.Parse(strings.TrimSpace(v))
				if e == nil && u.Scheme == "http" && u.Hostname() == "127.0.0.1" && u.Port() != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == "" {
					select {
					case address <- u.String():
					default:
					}
				}
			}
		}
		_ = cmd.Wait()
	}()
	defer func() { cancel(); <-done }()
	var root string
	select {
	case root = <-address:
	case <-done:
		t.Fatal("pinned server exited")
	case <-ctx.Done():
		t.Fatal("pinned server startup timeout")
	}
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
	if e = privateSession.prompt(ctx, "msg_client_first", "Read the marker using the versioned client."); e != nil {
		t.Fatal(e)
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
	if e = privateSession.reply(ctx, permission.permissionID, "always"); e == nil {
		t.Fatal("private client accepted persistent authorization")
	}
	if e = privateSession.reply(ctx, permission.permissionID, "once"); e != nil {
		t.Fatal(e)
	}
	waitPrivate("permission.replied")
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
		foundUser = foundUser || m.kind == "user" && m.id == "msg_client_first"
		foundIdle = foundIdle || m.kind == "idle" && m.outcome == "succeeded"
		if strings.Contains(fmt.Sprintf("%+v", m), "DELEGROVE_INTERACTIVE_SYNTHETIC") || strings.Contains(fmt.Sprintf("%+v", m), work) {
			t.Fatal("snapshot retained raw tool contents")
		}
	}
	if !foundText || !foundUser || !foundIdle {
		t.Fatal("runtime snapshot omitted expected final state")
	}
	if e = privateSession.prompt(ctx, "msg_client_first", "Conflicting input"); e == nil {
		t.Fatal("private client accepted conflicting source admission")
	}
	if e = privateSession.prompt(ctx, "msg_client_second", "Read the marker again using the versioned client."); e != nil {
		t.Fatal(e)
	}
	secondPermission := waitPrivate("permission.asked")
	if interrupted, e := privateSession.interrupt(ctx); e != nil || !interrupted {
		t.Fatal("private client interrupt", e)
	}
	waitPrivate("session.execution.interrupted")
	if e = privateSession.reply(ctx, secondPermission.permissionID, "once"); e == nil {
		t.Fatal("private client accepted stale decision")
	}
	if reads.Load() != 2 || turns.Load() != 6 {
		t.Fatalf("private client repeated or leaked model/tool work: reads=%d turns=%d", reads.Load(), turns.Load())
	}
	t.Log("Pinned 2.2 private server: authenticated admission, source IDs, live events, one-shot read approval, foreign and stale decisions denied, duplicate admission, reconnect, follow-up, and interrupt verified.")
}
