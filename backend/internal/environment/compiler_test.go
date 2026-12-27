package environment

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func str(s string) *string { return &s }
func boolean(b bool) *bool { return &b }
func integer(n int) *int   { return &n }
func ref(k Kind, name string, ch string) AssetRef {
	return AssetRef{Kind: k, Name: name, Digest: "sha256:" + strings.Repeat(ch, 64)}
}
func fixture() (PlatformPolicy, TeamPolicy, *Revision, *Revision) {
	instructions := ref(Instruction, "team-rules", "a")
	skill := ref(Skill, "review", "b")
	plugin := ref(Plugin, "format", "c")
	mcp := ref(MCP, "jira", "d")
	p := PlatformPolicy{ID: "platform", Version: 1, Image: "registry.example.test/delegrove/runner@sha256:" + strings.Repeat("e", 64), CLI: OpenCodeVersion,
		AllowedModels: []string{"small", "large"}, Assets: []Approval{{Ref: instructions}, {Ref: skill}, {Ref: plugin, Package: "@team/format@1.2.3", Integrity: "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))},
			{Ref: mcp, Binding: "jira-broker", CredentialName: "jira-personal"}}, Defaults: Preferences{Model: str("small"), Instructions: []AssetRef{instructions}, MaxOutputLines: integer(1000)}}
	team := TeamPolicy{ID: "team-one", Version: 2, AllowedModels: []string{"small"}, Defaults: Preferences{Skills: []AssetRef{skill}, MaxOutputLines: integer(2000)}}
	user := &Revision{Scope: "user", ID: "user-one", Version: 3, Preferences: Preferences{DefaultAgent: str("plan"), Plugins: []AssetRef{plugin}, MCP: []AssetRef{mcp}}}
	repo := &Revision{Scope: "repository", ID: "repo-one", Version: 4, Commit: strings.Repeat("a", 40), Preferences: Preferences{Plugins: []AssetRef{}, MaxOutputLines: integer(3000)}}
	return p, team, user, repo
}

func TestResolvePrecedenceAndImmutableProvenance(t *testing.T) {
	p, team, user, repo := fixture()
	x, err := Resolve(p, team, user, repo)
	if err != nil {
		t.Fatal(err)
	}
	if x.Manifest.ModelAlias != "small" || x.Manifest.Settings.DefaultAgent != "plan" || x.Manifest.Settings.MaxOutputLines != 3000 ||
		len(x.Manifest.Instructions) != 1 || len(x.Manifest.Skills) != 1 || len(x.Manifest.Plugins) != 0 || len(x.Manifest.MCP) != 1 ||
		x.Manifest.MCP[0].CredentialName != "jira-personal" || len(x.Sources) != 4 {
		t.Fatalf("bad resolved manifest %+v", x)
	}
	y, err := Resolve(p, team, user, repo)
	if err != nil || !reflect.DeepEqual(x, y) {
		t.Fatal("non-reproducible resolution", err)
	}
	// Nil inherits, explicit empty removes. The frozen manifest never follows
	// later edits to the source preferences or catalog.
	repo.Preferences.Plugins = nil
	y, err = Resolve(p, team, user, repo)
	if err != nil || len(y.Manifest.Plugins) != 1 || y.ManifestDigest == x.ManifestDigest {
		t.Fatal("nil vs empty", err)
	}
	p.Assets[0].Ref.Name = "changed"
	if x.Manifest.Instructions[0].Ref.Name != "team-rules" {
		t.Fatal("manifest is mutable through source")
	}
	p, team, user, repo = fixture()
	team.Version++
	y, err = Resolve(p, team, user, repo)
	if err != nil || y.ManifestDigest != x.ManifestDigest || y.ResolutionDigest == x.ResolutionDigest {
		t.Fatal("identical content must still preserve changed source provenance", err)
	}
}

func TestPolicyCannotBeOverridden(t *testing.T) {
	for name, mutate := range map[string]func(*PlatformPolicy, *TeamPolicy, *Revision, *Revision){
		"user model":    func(_ *PlatformPolicy, _ *TeamPolicy, u, _ *Revision) { u.Preferences.Model = str("large") },
		"repo model":    func(_ *PlatformPolicy, _ *TeamPolicy, _, r *Revision) { r.Preferences.Model = str("external/openai") },
		"revoked asset": func(p *PlatformPolicy, _ *TeamPolicy, _, _ *Revision) { p.Assets[1].Revoked = true },
		"changed digest": func(p *PlatformPolicy, _ *TeamPolicy, _, _ *Revision) {
			p.Assets[1].Ref.Digest = "sha256:" + strings.Repeat("f", 64)
		},
		"team no assets": func(_ *PlatformPolicy, t *TeamPolicy, _, _ *Revision) { t.AllowedAssets = []AssetRef{} },
		"team widening":  func(_ *PlatformPolicy, t *TeamPolicy, _, _ *Revision) { t.AllowedModels = []string{"unknown"} },
		"mutable image": func(p *PlatformPolicy, _ *TeamPolicy, _, _ *Revision) {
			p.Image = "registry.example.test/runner:latest"
		},
		"unsupported CLI": func(p *PlatformPolicy, _ *TeamPolicy, _, _ *Revision) { p.CLI = "2.2.1" },
		"unpinned plugin": func(p *PlatformPolicy, _ *TeamPolicy, _, _ *Revision) { p.Assets[2].Package = "@team/format@latest" },
		"URL plugin": func(p *PlatformPolicy, _ *TeamPolicy, _, _ *Revision) {
			p.Assets[2].Package = "https://example.invalid/plugin"
		},
		"inline credential": func(p *PlatformPolicy, _ *TeamPolicy, _, _ *Revision) { p.Assets[3].CredentialName = "{env:API_KEY}" },
		"unsafe binding": func(p *PlatformPolicy, _ *TeamPolicy, _, _ *Revision) {
			p.Assets[3].Binding = "https://example.invalid"
		},
		"unapproved repository": func(_ *PlatformPolicy, _ *TeamPolicy, _, r *Revision) { r.Commit = "main" },
		"wrong scope":           func(_ *PlatformPolicy, _ *TeamPolicy, u, _ *Revision) { u.Scope = "team" },
		"asset type confusion": func(_ *PlatformPolicy, _ *TeamPolicy, u, _ *Revision) {
			u.Preferences.MCP = []AssetRef{ref(Plugin, "format", "c")}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, team, u, r := fixture()
			mutate(&p, &team, u, r)
			if _, err := Resolve(p, team, u, r); err == nil {
				t.Fatal("policy violation accepted")
			}
		})
	}
}

func TestStrictImportAndOfflinePreview(t *testing.T) {
	for _, raw := range []string{
		`null`, `[]`, `"model"`,
		`{"model":"small","MODEL":"large"}`,
		`{"snapshots":true,"ſnapshots":false}`,
		`{"model":"small","mo\u0064el":"large"}`,
		"{\"model\":\"small\xff\"}",
		`{"model":"small","provider":{"apiKey":"secret"}}`,
		`{"model":"small","model":"large"}`,
		`{"skills":[{"kind":"skill","name":"review","name":"other","digest":"x"}]}`,
		`{"mcp":[{"kind":"mcp","name":"jira","digest":"x","command":["sh"]}]}`,
		`{"model":"small"} {}`,
	} {
		if _, err := DecodeStrict[Preferences](strings.NewReader(raw)); err == nil {
			t.Fatalf("unsafe document accepted: %s", raw)
		}
	}
	if v, err := DecodeStrict[Preferences](strings.NewReader(`{"plugins":[],"model":"small"}`)); err != nil || v.Plugins == nil || v.Model == nil {
		t.Fatal("explicit empty lost", err)
	}
	p, team, user, repo := fixture()
	x, err := Resolve(p, team, user, repo)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Preview(x)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"jira-personal", "plugins", "mcp", "providerOptions", "https://"} {
		if bytes.Contains(cfg, []byte(forbidden)) {
			t.Fatalf("preview contains executable/connection input %s", forbidden)
		}
	}
	if !bytes.Contains(cfg, []byte(`"model":"delegrove/small"`)) || !bytes.Contains(cfg, []byte(`"share":"disabled"`)) {
		t.Fatal(string(cfg))
	}
	x.Manifest.ModelAlias = "large"
	if _, err := Preview(x); err == nil {
		t.Fatal("changed manifest digest accepted")
	}
}

// Optional real pinned CLI validation. Use only a checksum-verified 2.2.0
// binary path and a disposable HOME/config directory. No model or plugin runs.
func TestPinnedOpenCodePreview(t *testing.T) {
	binary := os.Getenv("DELEGROVE_TEST_OPENCODE")
	if binary == "" {
		t.Skip("no pinned OpenCode CLI fixture")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("explicit absolute CLI fixture path required")
	}
	root := t.TempDir()
	for _, name := range []string{"home", "config", "data", "cache", "state", "workspace"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	workspace := filepath.Join(root, "workspace")
	if err := os.WriteFile(filepath.Join(workspace, "opencode.json"), []byte(`{"model":"unapproved/synthetic","plugins":["unapproved-synthetic@1.2.3"],"instructions":["https://example.invalid/unapproved"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	p, team, user, repo := fixture()
	x, err := Resolve(p, team, user, repo)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Preview(x)
	if err != nil {
		t.Fatal(err)
	}
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + filepath.Join(root, "home"), "XDG_CONFIG_HOME=" + filepath.Join(root, "config"), "XDG_DATA_HOME=" + filepath.Join(root, "data"), "XDG_CACHE_HOME=" + filepath.Join(root, "cache"), "XDG_STATE_HOME=" + filepath.Join(root, "state"),
		"OPENCODE_CONFIG_DIR=" + filepath.Join(root, "config"), "OPENCODE_CONFIG_PROJECT_DISABLE=1", "OPENCODE_DISABLE_CLAUDE_CODE=1", "OPENCODE_DISABLE_MODELS_FETCH=1", "OPENCODE_DISABLE_FILEWATCHER=1", "OPENCODE_DISABLE_FFF=1", "OPENCODE_CONFIG_CONTENT=" + string(cfg)}
	version := exec.CommandContext(t.Context(), binary, "--version")
	version.Env = env
	version.Dir = workspace
	v, err := version.CombinedOutput()
	if err != nil || strings.TrimSpace(string(v)) != "opencode v2.2.0" {
		t.Fatalf("wrong pinned CLI: %s %v", v, err)
	}
	cmd := exec.CommandContext(t.Context(), binary, "debug", "config", "--standalone")
	cmd.Env = env
	cmd.Dir = workspace
	b, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var entries []struct {
		Type string
		Info map[string]any
	}
	if err = json.Unmarshal(b, &entries); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("unapproved")) || bytes.Contains(b, []byte("jira-personal")) {
		t.Fatal("unapproved project config or credential reference loaded")
	}
	found := false
	for _, entry := range entries {
		if entry.Type != "document" {
			continue
		}
		m, ok := entry.Info["model"].(map[string]any)
		if ok && m["providerID"] == "delegrove" && m["model"] == "small" && entry.Info["share"] == "disabled" && entry.Info["default_agent"] == "plan" {
			found = true
		}
	}
	if !found {
		t.Fatalf("pinned CLI did not resolve expected preview: %s", b)
	}
}
