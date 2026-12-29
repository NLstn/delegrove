package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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

	"github.com/nlstn/delegrove/backend/internal/environment"
)

const fixtureInstruction = "DG_SYNTHETIC_APPROVED_INSTRUCTION"
const fixtureSkillDescription = "DG_SYNTHETIC_APPROVED_SKILL_DESCRIPTION"
const fixtureSkillBody = "DG_SYNTHETIC_APPROVED_SKILL_BODY"

func workspaceTextInputFixture(t *testing.T) WorkspaceAgentInput {
	t.Helper()
	alias := "small"
	content1 := fixtureInstruction + "\n"
	content2 := "---\nname: Fixture Skill\ndescription: " + fixtureSkillDescription + "\n---\n\n" + fixtureSkillBody + "\n"
	ref := func(k environment.Kind, n, s string) environment.AssetRef {
		d := sha256.Sum256([]byte(s))
		return environment.AssetRef{Kind: k, Name: n, Digest: "sha256:" + hex.EncodeToString(d[:])}
	}
	a, b := ref(environment.Instruction, "approved", content1), ref(environment.Skill, "fixture-skill", content2)
	policy := environment.PlatformPolicy{ID: "platform", Version: 1, Image: "registry.example.test/runner@sha256:" + strings.Repeat("a", 64), CLI: environment.OpenCodeVersion, AllowedModels: []string{alias}, Assets: []environment.Approval{{Ref: a}, {Ref: b}}, Defaults: environment.Preferences{Model: &alias, Instructions: []environment.AssetRef{a}, Skills: []environment.AssetRef{b}}}
	team := environment.TeamPolicy{ID: "team", Version: 1, AllowedModels: []string{alias}, AllowedAssets: []environment.AssetRef{a, b}}
	r, e := environment.Resolve(policy, team, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	return WorkspaceAgentInput{Resolution: r, Prompt: "Use the approved fixture-skill in a synthetic task.", TextAssets: []environment.WorkspaceTextAsset{{Ref: a, Content: content1}, {Ref: b, Content: content2}}}
}

func TestWorkspaceTextInputAndMaterialization(t *testing.T) {
	in := workspaceTextInputFixture(t)
	raw, d, e := EncodeWorkspaceAgentInput(in)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = DecodeWorkspaceAgentInput(raw, d); e != nil {
		t.Fatal(e)
	}
	altered := bytes.Replace(raw, []byte(fixtureSkillBody), []byte("altered-text"), 1)
	if _, e = DecodeWorkspaceAgentInput(altered, agentInputDigest(altered)); e == nil {
		t.Fatal("modified text accepted after recomputing envelope digest")
	}
	if _, e = RenderWorkspaceAgentConfig(in, "http://127.0.0.1:8081"); e == nil {
		t.Fatal("text silently omitted from nonmaterialized config")
	}
	root, scratch := t.TempDir(), t.TempDir()
	managed, e := materializeWorkspaceText(in, root, scratch)
	if e != nil {
		t.Fatal(e)
	}
	for path, work := range map[string]string{"instructions/000.md": in.TextAssets[0].Content, "skills/fixture-skill.md": in.TextAssets[1].Content} {
		actual := filepath.Join(managed, path)
		b, e := os.ReadFile(actual)
		if e != nil || string(b) != work {
			t.Fatal("wrong text bytes", e)
		}
		st, e := os.Stat(actual)
		if e != nil || st.Mode().Perm() != 0400 {
			t.Fatal("wrong text file mode", e)
		}
	}
	if _, e = materializeWorkspaceText(in, root, scratch); e == nil {
		t.Fatal("existing directory reused")
	}
	nested := filepath.Join(root, "inside")
	if e = os.Mkdir(nested, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = materializeWorkspaceText(in, root, nested); e == nil {
		t.Fatal("assets materialized into checkout")
	}
	cfg, e := renderWorkspaceAgentConfig(in, "http://127.0.0.1:8081", managed)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(cfg), `"resource":"skill:fixture-skill","effect":"allow"`) || !strings.Contains(string(cfg), `"resource":"*","effect":"deny"`) {
		t.Fatal("managed allowlist missing")
	}
}

// Actual checksum-pinned OpenCode, with only a local synthetic inference
// server. Neither provider credentials nor an arbitrary source are used.
func TestWorkspaceTextAssetsPinnedCLI(t *testing.T) {
	binary := os.Getenv("DELEGROVE_TEST_OPENCODE")
	if binary == "" {
		t.Skip("no pinned CLI")
	}
	in := workspaceTextInputFixture(t)
	root, scratch := t.TempDir(), t.TempDir()
	source := filepath.Join(root, "source")
	if e := os.Mkdir(source, 0700); e != nil {
		t.Fatal(e)
	}
	for path, content := range map[string]string{
		"AGENTS.md": "DG_UNAPPROVED_REPO_INSTRUCTION",
		".opencode/skills/fixture-skill/SKILL.md": "---\nname: Fixture Skill\ndescription: DG_UNAPPROVED_SKILL_SHADOW\n---\nDG_UNAPPROVED_SKILL_SHADOW",
		".opencode/skills/other-skill/SKILL.md":   "---\nname: Other\ndescription: DG_UNAUTHORIZED_SKILL\n---\nDG_UNAUTHORIZED_SKILL",
	} {
		p := filepath.Join(source, path)
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, []byte(content), 0600); e != nil {
			t.Fatal(e)
		}
	}
	var instruction, description, body, denied atomic.Bool
	var calls, toolCalls atomic.Int32
	capability := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+capability {
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":[{"id":"small"}]}`)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/v1/chat/completions" {
			w.WriteHeader(404)
			return
		}
		raw, e := io.ReadAll(io.LimitReader(r.Body, 2<<20))
		if e != nil {
			w.WriteHeader(400)
			return
		}
		for _, bad := range []string{"DG_UNAPPROVED_REPO_INSTRUCTION", "DG_UNAPPROVED_SKILL_SHADOW", "DG_UNAUTHORIZED_SKILL"} {
			if bytes.Contains(raw, []byte(bad)) {
				t.Error("unapproved repository content reached model")
				w.WriteHeader(403)
				return
			}
		}
		var req struct {
			Model    string
			Messages []struct {
				Role    string
				Content json.RawMessage
			}
			Tools []struct{ Function struct{ Name string } }
		}
		if json.Unmarshal(raw, &req) != nil || req.Model != "small" {
			w.WriteHeader(400)
			return
		}
		if bytes.Contains(raw, []byte(fixtureInstruction)) {
			instruction.Store(true)
		}
		if bytes.Contains(raw, []byte(fixtureSkillDescription)) {
			description.Store(true)
		}
		for _, m := range req.Messages {
			if m.Role == "tool" {
				if strings.Contains(string(m.Content), fixtureSkillBody) {
					body.Store(true)
				}
				if strings.Contains(string(m.Content), "Unable to load skill other-skill") {
					denied.Store(true)
				}
			}
		}
		calls.Add(1)
		delta := map[string]any{"role": "assistant", "content": "Synthetic text complete"}
		finish := "stop"
		for _, tool := range req.Tools {
			if tool.Function.Name == "skill" && toolCalls.Load() < 2 {
				seq := toolCalls.Add(1)
				id := "fixture-skill"
				if seq == 2 {
					id = "other-skill"
				}
				args, _ := json.Marshal(map[string]string{"id": id})
				delta = map[string]any{"role": "assistant", "tool_calls": []map[string]any{{"index": 0, "id": fmt.Sprintf("skill_call_%d", seq), "type": "function", "function": map[string]string{"name": "skill", "arguments": string(args)}}}}
				finish = "tool_calls"
				break
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, choice := range []map[string]any{{"index": 0, "delta": delta, "finish_reason": nil}, {"index": 0, "delta": map[string]any{}, "finish_reason": finish}} {
			b, _ := json.Marshal(map[string]any{"id": "text-fixture", "object": "chat.completion.chunk", "created": 1, "model": "small", "choices": []map[string]any{choice}})
			fmt.Fprintf(w, "data: %s\n\n", b)
			w.(http.Flusher).Flush()
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	var out bytes.Buffer
	e := runWorkspaceAgent(ctx, in, root, scratch, binary, capability, srv.URL, &out)
	if e != nil || !instruction.Load() || !description.Load() || !body.Load() || !denied.Load() || toolCalls.Load() != 2 || calls.Load() < 3 || strings.Contains(out.String(), capability) {
		t.Fatalf("actual text delivery/denial failed: %v instructions=%t description=%t body=%t denied=%t calls=%d", e, instruction.Load(), description.Load(), body.Load(), denied.Load(), calls.Load())
	}
}
