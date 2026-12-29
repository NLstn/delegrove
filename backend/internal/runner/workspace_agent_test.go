package runner

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nlstn/delegrove/backend/internal/environment"
)

func agentInputFixture(t *testing.T) WorkspaceAgentInput {
	t.Helper()
	alias := "small"
	p := environment.PlatformPolicy{ID: "platform", Version: 1, Image: "registry.example.test/runner@sha256:" + strings.Repeat("a", 64), CLI: environment.OpenCodeVersion, AllowedModels: []string{alias}, Defaults: environment.Preferences{Model: &alias}}
	team := environment.TeamPolicy{ID: "team", Version: 1, AllowedModels: []string{alias}}
	r, e := environment.Resolve(p, team, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	return WorkspaceAgentInput{Resolution: r, Prompt: "Read synthetic marker.txt using the read tool, then report it."}
}
func TestWorkspaceAgentInputStrict(t *testing.T) {
	in := agentInputFixture(t)
	raw, d, e := EncodeWorkspaceAgentInput(in)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := DecodeWorkspaceAgentInput(raw, d)
	if e != nil || parsed.Prompt != in.Prompt {
		t.Fatal("decode", e)
	}
	changed := append([]byte(nil), raw...)
	changed[len(changed)-2] ^= 1
	if _, e = DecodeWorkspaceAgentInput(changed, d); e == nil {
		t.Fatal("tampered input accepted")
	}
	if _, e = DecodeWorkspaceAgentInput(append(raw, ' '), agentInputDigest(append(raw, ' '))); e == nil {
		t.Fatal("noncanonical accepted")
	}
	in.Prompt = "\x00"
	if _, _, e = EncodeWorkspaceAgentInput(in); e == nil {
		t.Fatal("NUL accepted")
	}
	in = agentInputFixture(t)
	in.Resolution.Manifest.ModelAlias = "other"
	if _, _, e = EncodeWorkspaceAgentInput(in); e == nil {
		t.Fatal("mutated manifest accepted")
	}
	in = agentInputFixture(t)
	in.Resolution.ResolutionDigest = "sha256:" + strings.Repeat("0", 64)
	if _, _, e = EncodeWorkspaceAgentInput(in); e == nil {
		t.Fatal("mutated resolution accepted")
	}
	in = agentInputFixture(t)
	in.Resolution.Manifest.MCP = []environment.Approval{{Ref: environment.AssetRef{Kind: environment.MCP, Name: "jira", Digest: "sha256:" + strings.Repeat("b", 64)}}}
	if _, _, e = EncodeWorkspaceAgentInput(in); e == nil {
		t.Fatal("unmaterialized asset silently accepted")
	}
	in = agentInputFixture(t)
	config, e := RenderWorkspaceAgentConfig(in, "http://127.0.0.1:8081")
	if e != nil || !bytes.Contains(config, []byte(`"default_agent":"build"`)) || !bytes.Contains(config, []byte(`"share":"disabled"`)) || !bytes.Contains(config, []byte(`"integration.use"`)) {
		t.Fatal("missing approved settings", e, string(config))
	}
}
func TestWorkspaceAgentPinnedCLI(t *testing.T) {
	binary := os.Getenv("DELEGROVE_TEST_OPENCODE")
	if binary == "" {
		t.Skip("no checksum-verified pinned CLI")
	}
	in := agentInputFixture(t)
	root, scratch := t.TempDir(), t.TempDir()
	source := filepath.Join(root, "source")
	if e := os.Mkdir(source, 0700); e != nil {
		t.Fatal(e)
	}
	marker := "DELEGROVE_WORKSPACE_SYNTHETIC"
	if e := os.WriteFile(filepath.Join(source, "marker.txt"), []byte(marker), 0600); e != nil {
		t.Fatal(e)
	}
	// Untrusted project configuration must not override the pinned model.
	if e := os.WriteFile(filepath.Join(source, "opencode.json"), []byte(`{"model":"unapproved/synthetic","plugins":["unapproved-synthetic@1.2.3"]}`), 0600); e != nil {
		t.Fatal(e)
	}
	capability := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	var calls atomic.Int32
	var toolResult atomic.Bool
	var wrote atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+capability {
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":[{"id":"small"}]}`)
			return
		}
		if r.URL.Path != "/v1/chat/completions" || r.Method != "POST" {
			w.WriteHeader(404)
			return
		}
		var doc struct {
			Model    string `json:"model"`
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
		if json.NewDecoder(r.Body).Decode(&doc) != nil || doc.Model != "small" {
			w.WriteHeader(400)
			return
		}
		calls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		content := "Synthetic title"
		finish := "stop"
		delta := map[string]any{"role": "assistant", "content": content}
		result := false
		toolCount := 0
		for _, msg := range doc.Messages {
			if msg.Role == "tool" {
				toolCount++
				if strings.Contains(string(msg.Content), marker) {
					result = true
				}
			}
		}
		if result && toolCount >= 2 {
			toolResult.Store(true)
			delta["content"] = "Synthetic workspace edit verified"
		} else {
			for _, tool := range doc.Tools {
				name := "read"
				if result {
					name = "write"
				}
				if tool.Function.Name == name {
					field := "path"
					if _, ok := tool.Function.Parameters.Properties["filePath"]; ok {
						field = "filePath"
					}
					argsMap := map[string]string{field: filepath.Join(source, "marker.txt")}
					if result {
						argsMap["content"] = "DELEGROVE_WORKSPACE_UPDATED\n"
						wrote.Store(true)
					}
					args, _ := json.Marshal(argsMap)
					delta = map[string]any{"role": "assistant", "tool_calls": []map[string]any{{"index": 0, "id": "call_workspace_" + name, "type": "function", "function": map[string]string{"name": name, "arguments": string(args)}}}}
					finish = "tool_calls"
					break
				}
			}
		}
		for _, choice := range []map[string]any{{"index": 0, "delta": delta, "finish_reason": nil}, {"index": 0, "delta": map[string]any{}, "finish_reason": finish}} {
			raw, _ := json.Marshal(map[string]any{"id": "workspace-fixture", "object": "chat.completion.chunk", "created": 1, "model": "small", "choices": []map[string]any{choice}})
			fmt.Fprintf(w, "data: %s\n\n", raw)
			w.(http.Flusher).Flush()
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	var output bytes.Buffer
	e := runWorkspaceAgent(ctx, in, root, scratch, binary, capability, server.URL, &output)
	if e != nil || !toolResult.Load() || !wrote.Load() || calls.Load() < 3 || !strings.Contains(output.String(), "Synthetic workspace edit verified") || strings.Contains(output.String(), capability) {
		t.Fatalf("real pinned CLI did not perform staged edit (%v, %d): %s", e, calls.Load(), output.String())
	}
	if got, e := os.ReadFile(filepath.Join(source, "marker.txt")); e != nil || string(got) != "DELEGROVE_WORKSPACE_UPDATED\n" {
		t.Fatal("actual staged edit missing", e)
	}
	if _, e = os.Stat(filepath.Join(source, "home")); !os.IsNotExist(e) {
		t.Fatal("private runtime HOME placed in source")
	}
}

func TestWorkspaceAgentApprovedJiraConfig(t *testing.T) {
	alias := "small"
	mcp := environment.AssetRef{Kind: environment.MCP, Name: "test-jira", Digest: "sha256:" + strings.Repeat("b", 64)}
	p := environment.PlatformPolicy{ID: "platform", Version: 1, Image: "registry.example.test/runner@sha256:" + strings.Repeat("a", 64), CLI: environment.OpenCodeVersion, AllowedModels: []string{alias}, Assets: []environment.Approval{{Ref: mcp, Binding: "jira-broker", CredentialName: "jira-personal"}}, Defaults: environment.Preferences{Model: &alias, MCP: []environment.AssetRef{mcp}}}
	team := environment.TeamPolicy{ID: "team", Version: 1, AllowedModels: []string{alias}, AllowedAssets: []environment.AssetRef{mcp}}
	r, e := environment.Resolve(p, team, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	in := WorkspaceAgentInput{Resolution: r, Prompt: "Read synthetic Jira issue.", JiraEnabled: true}
	raw, d, e := EncodeWorkspaceAgentInput(in)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := DecodeWorkspaceAgentInput(raw, d)
	if e != nil || !parsed.JiraEnabled {
		t.Fatal("Jira input not pinned", e)
	}
	cfg, e := RenderWorkspaceAgentConfig(parsed, "http://127.0.0.1:8081")
	if e != nil {
		t.Fatal(e)
	}
	for _, expected := range []string{"http://127.0.0.1:8081/mcp", "delegrove_jira", "delegrove_jira_jira_get_issue", "mcp:delegrove_jira", "DELEGROVE_INFERENCE_TOKEN"} {
		if !bytes.Contains(cfg, []byte(expected)) {
			t.Fatal("missing fixed Jira config", expected)
		}
	}
	if bytes.Contains(cfg, []byte("jira-personal")) || bytes.Contains(cfg, []byte("jira-broker")) {
		t.Fatal("upstream routing leaked into CLI config")
	}
	in.JiraEnabled = false
	if _, _, e = EncodeWorkspaceAgentInput(in); e == nil {
		t.Fatal("selected MCP silently omitted")
	}
	in = agentInputFixture(t)
	in.JiraEnabled = true
	if _, _, e = EncodeWorkspaceAgentInput(in); e == nil {
		t.Fatal("unselected MCP enabled")
	}
}

func TestWorkspaceAgentModeCanonicalAndOneShotFence(t *testing.T) {
	in := agentInputFixture(t)
	legacy, d, e := EncodeWorkspaceAgentInput(in)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(legacy, []byte("runMode")) {
		t.Fatal("legacy canonical input changed")
	}
	in.RunMode = environment.WorkspaceInteractiveV1
	raw, pin, e := EncodeWorkspaceAgentInput(in)
	if e != nil || pin == d {
		t.Fatal("mode not bound to digest", e)
	}
	parsed, e := DecodeWorkspaceAgentInput(raw, pin)
	if e != nil || parsed.RunMode != environment.WorkspaceInteractiveV1 {
		t.Fatal("mode lost", e)
	}
	if _, e = DecodeWorkspaceAgentInput(raw, d); e == nil {
		t.Fatal("mode change accepted with old digest")
	}
	if _, e = RenderWorkspaceAgentConfig(in, "http://127.0.0.1:8081"); e == nil {
		t.Fatal("interactive used one-shot config")
	}
	root, scratch := t.TempDir(), t.TempDir()
	if e = os.Mkdir(filepath.Join(root, "source"), 0700); e != nil {
		t.Fatal(e)
	}
	var out bytes.Buffer
	if e = RunWorkspaceAgent(t.Context(), in, root, scratch, "/does/not/exist", base64.RawURLEncoding.EncodeToString(make([]byte, 32)), &out); e == nil {
		t.Fatal("interactive used one-shot runner")
	}
	entries, e := os.ReadDir(scratch)
	if e != nil || len(entries) != 0 {
		t.Fatal("one-shot fenced mode touched scratch")
	}
	in.RunMode = "interactive-v2"
	if _, _, e = EncodeWorkspaceAgentInput(in); e == nil {
		t.Fatal("unknown mode accepted")
	}
}
