package runner

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
)

func TestPrivateNativeImportAttemptFailsClosed(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "source")
	if e := os.Mkdir(directory, 0700); e != nil {
		t.Fatal(e)
	}
	in := agentInputFixture(t)
	binding := environment.WorkspaceResumeBinding{SessionID: uuid.New(), ExecutionID: uuid.New(), Fence: 1, PredecessorExecutionID: uuid.New(), PredecessorFence: 2, CheckpointID: uuid.New(), IntentTag: strings.Repeat("a", 64), StageID: uuid.New(), StageDigest: strings.Repeat("b", 64), BaseCommit: strings.Repeat("c", 40), BaseTree: strings.Repeat("d", 40), RestoredTree: strings.Repeat("e", 40), RestoredWireSHA256: strings.Repeat("f", 64)}
	raw, d, e := environment.EncodeWorkspaceResumeInput(environment.WorkspaceResumeInput{Kind: environment.WorkspaceResumeInputKind, Resolution: in.Resolution, Binding: binding})
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	model := in.Resolution.Manifest.ModelAlias
	expected := interactive.NativeCheckpointExpectation{Scope: interactive.NativeScope{Scope: interactive.Scope{SessionID: binding.SessionID, ExecutionID: binding.PredecessorExecutionID, OwnerID: uuid.New(), TeamID: uuid.New(), Fence: binding.PredecessorFence}, Generation: uuid.New()}, CheckpointID: binding.CheckpointID, RuntimeID: "ses_fixture", Anchor: "msg_idle1", ModelAlias: model, WorkspaceDirectory: directory, Prompts: []interactive.CheckpointPrompt{{ID: "msg_dg_prompt1", Text: "Synthetic prompt"}}}
	nativeModel := map[string]any{"id": model, "providerID": "delegrove", "variant": "default"}
	tokens := map[string]any{"input": 0, "output": 0, "reasoning": 0, "cache": map[string]any{"read": 0, "write": 0}}
	info := map[string]any{"id": expected.RuntimeID, "projectID": strings.Repeat("a", 40), "model": nativeModel, "cost": 0, "tokens": tokens, "outcome": "succeeded", "time": map[string]any{"created": 1, "updated": 8, "idle": 9}, "title": "Synthetic checkpoint", "location": map[string]any{"directory": directory}}
	messages := []any{map[string]any{"id": "msg_dg_prompt1", "type": "user", "time": map[string]any{"created": 2}, "text": "Synthetic prompt"}, map[string]any{"id": "msg_assist1", "type": "assistant", "time": map[string]any{"created": 3, "streamed": 4, "completed": 8}, "agent": "build", "model": nativeModel, "content": []any{map[string]any{"type": "text", "text": "Synthetic result"}}, "finish": "stop", "rawFinish": "stop", "cost": 0, "tokens": tokens}, map[string]any{"id": expected.Anchor, "type": "idle", "time": map[string]any{"created": 9}, "outcome": "succeeded"}}
	fixture, e := json.Marshal(map[string]any{"info": info, "messages": messages})
	if e != nil {
		t.Fatal(e)
	}
	canonical, e := interactive.QualifyNativeCheckpoint(fixture, expected, [][]byte{[]byte("synthetic-canary-1234567")})
	if e != nil {
		t.Fatal(e)
	}
	defer clear(canonical)
	sha := sha256.Sum256(canonical)
	payload := nativeRestorePayload{Binding: binding, RuntimeID: expected.RuntimeID, Anchor: expected.Anchor, ExportSHA256: hex.EncodeToString(sha[:]), Export: canonical}
	password := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	var gets, posts atomic.Int64
	var occupied atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "opencode" || p != password {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.URL.Path == "/api/session" && r.Method == "GET":
			gets.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if occupied.Load() {
				fmt.Fprint(w, `{"data":[{"id":"ses_preexisting"}]}`)
			} else {
				fmt.Fprint(w, `{"data":[]}`)
			}
		case r.URL.Path == "/api/experimental/session/import" && r.Method == "POST":
			posts.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			t.Error("unexpected request", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	client, e := newOpenCodeServerClient(server.URL, password, model)
	if e != nil {
		t.Fatal(e)
	}
	defer client.close()
	create := func() *privateNativeRestore {
		t.Helper()
		r, e := newPrivateNativeRestore(client, raw, d, root)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	fail := func(r *privateNativeRestore, p nativeRestorePayload) {
		t.Helper()
		if data, e := r.importOnce(t.Context(), p); e == nil || len(data) != 0 {
			t.Fatal("unqualified import succeeded")
		}
	}
	wrong := payload
	wrong.Binding.ExecutionID = uuid.New()
	r := create()
	fail(r, wrong)
	fail(r, payload)
	wrong = payload
	wrong.ExportSHA256 = strings.Repeat("0", 64)
	fail(create(), wrong)
	wrong = payload
	wrong.Anchor = "msg_other"
	fail(create(), wrong)
	if gets.Load() != 0 || posts.Load() != 0 {
		t.Fatal("bad identity or digest reached native server")
	}
	occupied.Store(true)
	r = create()
	fail(r, payload)
	fail(r, payload)
	if gets.Load() != 1 || posts.Load() != 0 {
		t.Fatal("occupied runtime import not blocked")
	}
	occupied.Store(false)
	r = create()
	fail(r, payload)
	fail(r, payload)
	if gets.Load() != 2 || posts.Load() != 1 {
		t.Fatal("failed import attempted again")
	}
}

func TestRestoredLauncherRejectsOrdinaryOrStaleInputBeforeWriting(t *testing.T) {
	in := agentInputFixture(t)
	legacy, legacyDigest, e := EncodeWorkspaceAgentInput(in)
	if e != nil {
		t.Fatal(e)
	}
	b := environment.WorkspaceResumeBinding{SessionID: uuid.New(), ExecutionID: uuid.New(), Fence: 1, PredecessorExecutionID: uuid.New(), PredecessorFence: 2, CheckpointID: uuid.New(), IntentTag: strings.Repeat("a", 64), StageID: uuid.New(), StageDigest: strings.Repeat("b", 64), BaseCommit: strings.Repeat("c", 40), BaseTree: strings.Repeat("d", 40), RestoredTree: strings.Repeat("e", 40), RestoredWireSHA256: strings.Repeat("f", 64)}
	raw, d, e := environment.EncodeWorkspaceResumeInput(environment.WorkspaceResumeInput{Kind: environment.WorkspaceResumeInputKind, Resolution: in.Resolution, Binding: b})
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	cap := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	password := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	for _, tc := range []struct {
		name                          string
		raw                           []byte
		digest, cap, password, origin string
		port                          int
		link                          bool
	}{
		{"ordinary", legacy, legacyDigest, cap, password, "http://127.0.0.1:8081", 0, false},
		{"bad digest", raw, strings.Repeat("0", 64), cap, password, "http://127.0.0.1:8081", 0, false},
		{"equal capabilities", raw, d, cap, cap, "http://127.0.0.1:8081", 0, false},
		{"bad port", raw, d, cap, password, "http://127.0.0.1:8081", -1, false},
		{"external origin", raw, d, cap, password, "https://outside.example.test", 0, false},
		{"source symlink", raw, d, cap, password, "http://127.0.0.1:8081", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, scratch := t.TempDir(), t.TempDir()
			source := filepath.Join(root, "source")
			if tc.link {
				e = os.Symlink(t.TempDir(), source)
			} else {
				e = os.Mkdir(source, 0700)
			}
			if e != nil {
				t.Fatal(e)
			}
			if r, e := startRestoredWorkspaceInteractive(t.Context(), tc.raw, tc.digest, root, scratch, "/does/not/exist", tc.origin, tc.cap, tc.password, tc.port); r != nil || e == nil {
				t.Fatal("unqualified restored launcher accepted")
			}
			entries, e := os.ReadDir(scratch)
			if e != nil || len(entries) != 0 {
				t.Fatal("rejected restored launcher wrote configuration")
			}
		})
	}
}

func TestFixedRestoredBridgeInputDoesNotRequireAgentVolume(t *testing.T) {
	in := agentInputFixture(t)
	binding := environment.WorkspaceResumeBinding{SessionID: uuid.New(), ExecutionID: uuid.New(), Fence: 1, PredecessorExecutionID: uuid.New(), PredecessorFence: 2, CheckpointID: uuid.New(), IntentTag: strings.Repeat("a", 64), StageID: uuid.New(), StageDigest: strings.Repeat("b", 64), BaseCommit: strings.Repeat("c", 40), BaseTree: strings.Repeat("d", 40), RestoredTree: strings.Repeat("e", 40), RestoredWireSHA256: strings.Repeat("f", 64)}
	raw, digest, e := environment.EncodeWorkspaceResumeInput(environment.WorkspaceResumeInput{Kind: environment.WorkspaceResumeInputKind, Resolution: in.Resolution, Binding: binding})
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	password := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	client, e := newOpenCodeServerClient("http://127.0.0.1:8082", password, in.Resolution.Manifest.ModelAlias)
	if e != nil {
		t.Fatal(e)
	}
	defer client.close()
	// The separate bridge's fixed agent-side path is usable without a
	// direct local volume mount. It cannot provide an arbitrary path at
	// the fixed process assembly entrypoint.
	r, e := newPrivateNativeRestoreForDirectory(client, raw, digest, "/workspace/source")
	if e != nil || r.binding != binding || r.directory != "/workspace/source" {
		t.Fatal("fixed agent directory rejected", e)
	}
	absent := filepath.Join(t.TempDir(), "absent")
	if _, e = newPrivateNativeRestore(client, raw, digest, absent); e == nil {
		t.Fatal("local fixture accepted missing root")
	}
	if _, e = newPrivateNativeRestoreForDirectory(client, raw, strings.Repeat("0", 64), "/workspace/source"); e == nil {
		t.Fatal("wrong digest accepted")
	}
	if _, e = newPrivateNativeRestoreForDirectory(client, raw, digest, "/workspace/other"); e == nil {
		t.Fatal("non-source directory accepted")
	}
	ordinary, ordinaryDigest, e := EncodeWorkspaceAgentInput(in)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(ordinary)
	if _, e = newPrivateNativeRestoreForDirectory(client, ordinary, ordinaryDigest, "/workspace/source"); e == nil {
		t.Fatal("ordinary input accepted by restore")
	}
}
