package runner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nlstn/delegrove/backend/internal/environment"
)

const maxAgentInput = 1 << 20

var errWorkspaceAgent = errors.New("workspace agent could not complete its approved session")

// WorkspaceAgentInput is made by the trusted coordinator from the frozen
// resolution and exact session prompt, then mounted as an immutable private
// per-execution Secret. No provider credential or caller-selected command.
type WorkspaceAgentInput struct {
	RunMode     string                           `json:"runMode,omitempty"`
	Resolution  environment.Resolution           `json:"resolution"`
	Prompt      string                           `json:"prompt"`
	JiraEnabled bool                             `json:"jiraEnabled,omitempty"`
	TextAssets  []environment.WorkspaceTextAsset `json:"textAssets,omitempty"`
}

func agentInputDigest(raw []byte) string { d := sha256.Sum256(raw); return hex.EncodeToString(d[:]) }
func (in WorkspaceAgentInput) validate() error {
	if strings.TrimSpace(in.Prompt) == "" || len(in.Prompt) > 16000 || strings.ContainsRune(in.Prompt, 0) || !utf8.ValidString(in.Prompt) {
		return errWorkspaceAgent
	}
	return in.validateConfig()
}

// validateConfig checks only the frozen environment configuration, not
// authorization to admit a prompt. Ordinary input decoding and process
// entrypoints still require validate, while a distinct restored runtime
// may render only configuration after its separate resume input check.
func (in WorkspaceAgentInput) validateConfig() error {
	if !environment.ValidWorkspaceRunMode(in.RunMode) {
		return errWorkspaceAgent
	}
	m := in.Resolution.Manifest
	// Only the broker-validated, explicitly selected native Jira tool
	// can be enabled. Never silently omit executable or selected assets.
	if environment.ValidateWorkspaceTextAssets(m, in.TextAssets) != nil || len(m.MCP) > 1 || in.JiraEnabled != (len(m.MCP) == 1) {
		return errWorkspaceAgent
	}
	if in.JiraEnabled {
		a := m.MCP[0]
		if a.Ref.Kind != environment.MCP || a.Revoked || a.Binding == "" || a.CredentialName == "" {
			return errWorkspaceAgent
		}
	}
	if _, e := environment.Preview(in.Resolution); e != nil {
		return errWorkspaceAgent
	}
	raw, e := json.Marshal(struct {
		ManifestDigest string
		Sources        []environment.Source
	}{in.Resolution.ManifestDigest, in.Resolution.Sources})
	if e != nil || "sha256:"+agentInputDigest(raw) != in.Resolution.ResolutionDigest {
		return errWorkspaceAgent
	}
	return nil
}
func EncodeWorkspaceAgentInput(in WorkspaceAgentInput) ([]byte, string, error) {
	if e := in.validate(); e != nil {
		return nil, "", e
	}
	raw, e := json.Marshal(in)
	if e != nil || len(raw) > maxAgentInput || len(in.TextAssets) > 0 && len(raw) > 512<<10 {
		return nil, "", errWorkspaceAgent
	}
	return raw, agentInputDigest(raw), nil
}
func DecodeWorkspaceAgentInput(raw []byte, expected string) (WorkspaceAgentInput, error) {
	var out WorkspaceAgentInput
	if len(raw) == 0 || len(raw) > maxAgentInput || agentInputDigest(raw) != expected {
		return out, errWorkspaceAgent
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&out) != nil || dec.Decode(new(any)) != io.EOF {
		return WorkspaceAgentInput{}, errWorkspaceAgent
	}
	canonical, d, e := EncodeWorkspaceAgentInput(out)
	if e != nil || d != expected || !bytes.Equal(canonical, raw) {
		return WorkspaceAgentInput{}, errWorkspaceAgent
	}
	return out, nil
}

// RenderWorkspaceAgentConfig preserves approved frozen preferences while
// routing the one approved model through the private loopback bridge. These
// settings are defense in depth, NOT a sandbox security boundary.
func RenderWorkspaceAgentConfig(in WorkspaceAgentInput, origin string) ([]byte, error) {
	if in.RunMode != "" {
		return nil, errWorkspaceAgent
	}
	// An input containing approved text must never be rendered while silently
	// omitting it. Only the live runner supplies the exact materialized root.
	return renderWorkspaceAgentConfig(in, origin, "")
}

func renderWorkspaceAgentConfig(in WorkspaceAgentInput, origin, materialized string) ([]byte, error) {
	if e := in.validate(); e != nil {
		return nil, e
	}
	return renderWorkspaceAgentConfigFields(in, origin, materialized)
}
func renderWorkspaceAgentConfigFields(in WorkspaceAgentInput, origin, materialized string) ([]byte, error) {
	if e := in.validateConfig(); e != nil {
		return nil, e
	}
	if len(in.TextAssets) > 0 && (!filepath.IsAbs(materialized) || filepath.Clean(materialized) != materialized) {
		return nil, errWorkspaceAgent
	}
	if len(in.TextAssets) == 0 && materialized != "" {
		return nil, errWorkspaceAgent
	}
	preview, e := environment.Preview(in.Resolution)
	if e != nil {
		return nil, errWorkspaceAgent
	}
	inference, e := renderOpenCodeConfig(in.Resolution.Manifest.ModelAlias, origin, in.JiraEnabled)
	if e != nil {
		return nil, errWorkspaceAgent
	}
	var config, provider map[string]json.RawMessage
	if json.Unmarshal(preview, &config) != nil || json.Unmarshal(inference, &provider) != nil {
		return nil, errWorkspaceAgent
	}
	config["providers"] = provider["providers"]
	config["model"] = provider["model"]
	type rule struct {
		Action   string `json:"action"`
		Resource string `json:"resource"`
		Effect   string `json:"effect"`
	}
	policies := []rule{{"provider.use", "*", "deny"}, {"provider.use", "delegrove", "allow"}, {"integration.use", "*", "deny"}}
	var permissions []rule
	if in.JiraEnabled {
		config["mcp"] = provider["mcp"]
		if json.Unmarshal(provider["permissions"], &permissions) != nil {
			return nil, errWorkspaceAgent
		}
		policies = append(policies, rule{"integration.use", "mcp:delegrove_jira", "allow"})
	}
	instructions := []string{}
	for i, a := range in.TextAssets {
		if a.Ref.Kind == environment.Instruction {
			instructions = append(instructions, filepath.Join(materialized, workspaceInstructionFilename(i)))
		}
		if a.Ref.Kind == environment.Skill {
			// OpenCode 2.2.0 uses integration.use with the skill: prefix.
			// Preserve the integration wildcard deny and permit exact selected IDs.
			policies = append(policies, rule{"integration.use", "skill:" + a.Ref.Name, "allow"})
			permissions = append(permissions, rule{"skill", a.Ref.Name, "allow"})
		}
	}
	if len(instructions) > 0 {
		config["instructions"], e = json.Marshal(instructions)
		if e != nil {
			return nil, errWorkspaceAgent
		}
	}
	if len(in.Resolution.Manifest.Skills) > 0 {
		config["skills"], e = json.Marshal([]string{filepath.Join(materialized, "skills")})
		if e != nil {
			return nil, errWorkspaceAgent
		}
	}
	if in.RunMode == environment.WorkspaceInteractiveV1 {
		// Native approval is UX only. Actual provider/runner policy remains
		// independent. Initially only the exact relative read projection
		// has a qualified interactive decision path.
		if in.JiraEnabled {
			return nil, errWorkspaceAgent
		}
		permissions = append(permissions, rule{"read", "*", "ask"})
	}
	if len(permissions) > 0 {
		config["permissions"], e = json.Marshal(permissions)
		if e != nil {
			return nil, errWorkspaceAgent
		}
	}
	config["policies"], e = json.Marshal(policies)
	if e != nil {
		return nil, errWorkspaceAgent
	}
	return json.Marshal(config)
}

func workspaceInstructionFilename(i int) string { return fmt.Sprintf("instructions/%03d.md", i) }

// materializeWorkspaceText writes only verified bounded text into a new
// private scratch subtree. No checkout file is replaced, and no existing
// target/path is reused. Permissions are defense in depth, not isolation
// against the agent running under the same UID after launch.
func materializeWorkspaceText(in WorkspaceAgentInput, root, scratch string) (string, error) {
	if e := in.validate(); e != nil {
		return "", e
	}
	if len(in.TextAssets) == 0 {
		return "", nil
	}
	if !filepath.IsAbs(root) || !filepath.IsAbs(scratch) || filepath.Clean(root) != root || filepath.Clean(scratch) != scratch {
		return "", errWorkspaceAgent
	}
	outside := func(a, b string) bool {
		rel, e := filepath.Rel(a, b)
		return e == nil && (rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
	}
	if !outside(root, scratch) || !outside(scratch, root) {
		return "", errWorkspaceAgent
	}
	rootInfo, e := os.Lstat(root)
	if e != nil || !rootInfo.IsDir() {
		return "", errWorkspaceAgent
	}
	before, e := os.Lstat(scratch)
	if e != nil || !before.IsDir() || os.SameFile(rootInfo, before) {
		return "", errWorkspaceAgent
	}
	// Resolve trusted mount paths to reject a parent symlink aliasing source.
	actualRoot, e := filepath.EvalSymlinks(root)
	if e != nil {
		return "", errWorkspaceAgent
	}
	actualScratch, e := filepath.EvalSymlinks(scratch)
	if e != nil || !outside(actualRoot, actualScratch) || !outside(actualScratch, actualRoot) {
		return "", errWorkspaceAgent
	}
	handle, e := os.OpenRoot(scratch)
	if e != nil {
		return "", errWorkspaceAgent
	}
	defer handle.Close()
	info, e := handle.Stat(".")
	if e != nil || !os.SameFile(before, info) {
		return "", errWorkspaceAgent
	}
	const dir = "managed-text"
	if e = handle.Mkdir(dir, 0700); e != nil {
		return "", errWorkspaceAgent
	}
	assets, e := handle.OpenRoot(dir)
	if e != nil {
		return "", errWorkspaceAgent
	}
	defer assets.Close()
	for _, sub := range []string{"instructions", "skills"} {
		if e = assets.Mkdir(sub, 0700); e != nil {
			return "", errWorkspaceAgent
		}
	}
	for i, a := range in.TextAssets {
		name := workspaceInstructionFilename(i)
		if a.Ref.Kind == environment.Skill {
			name = "skills/" + a.Ref.Name + ".md"
		}
		f, e := assets.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return "", errWorkspaceAgent
		}
		n, e := f.WriteString(a.Content)
		closeErr := f.Close()
		if e != nil || closeErr != nil || n != len(a.Content) || assets.Chmod(name, 0400) != nil {
			return "", errWorkspaceAgent
		}
	}
	return filepath.Join(actualScratch, dir), nil
}

func fixedSource(root string) error {
	mount, e := os.OpenRoot(root)
	if e != nil {
		return errWorkspaceAgent
	}
	defer mount.Close()
	st, e := mount.Lstat("source")
	if e != nil || !st.IsDir() {
		return errWorkspaceAgent
	}
	child, e := mount.OpenRoot("source")
	if e != nil {
		return errWorkspaceAgent
	}
	defer child.Close()
	actual, e := child.Stat(".")
	if e != nil || !os.SameFile(st, actual) {
		return errWorkspaceAgent
	}
	return nil
}
func waitWorkspaceInference(ctx context.Context, origin, capability, model string) error {
	return waitWorkspaceInferenceWithBudget(ctx, origin, capability, model, 45*time.Second, 3*time.Second)
}

// Restored discovery has a 20s broker-side verification budget. The
// ordinary 3s local timeout can cancel a legitimate, more expensive fresh
// lineage check before it returns. Only restored startup uses the aligned
// bounded header budget; no model admission or grant expiry is extended.
func waitWorkspaceInferenceWithBudget(ctx context.Context, origin, capability, model string, overall, request time.Duration) error {
	if !validCapability(capability) {
		return errWorkspaceAgent
	}
	work, cancel := context.WithTimeout(ctx, overall)
	defer cancel()
	tr := &http.Transport{Proxy: nil, DisableCompression: true, ResponseHeaderTimeout: request}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: request, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		r, e := http.NewRequestWithContext(work, "GET", origin+"/v1/models", nil)
		if e != nil {
			return errWorkspaceAgent
		}
		r.Header.Set("Authorization", "Bearer "+capability)
		res, e := client.Do(r)
		if e == nil {
			b, readErr := io.ReadAll(io.LimitReader(res.Body, 32769))
			res.Body.Close()
			var doc struct {
				Data []struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			if readErr == nil && len(b) <= 32768 && res.StatusCode == 200 && json.Unmarshal(b, &doc) == nil && len(doc.Data) == 1 && doc.Data[0].ID == model {
				return nil
			}
		}
		select {
		case <-work.Done():
			return errWorkspaceAgent
		case <-time.After(time.Second):
		}
	}
}

// RunWorkspaceAgent executes the pinned engine in the isolated, staged
// source only. The caller must attest the container's runtime and network;
// the CLI cannot enforce those controls itself.
func RunWorkspaceAgent(ctx context.Context, in WorkspaceAgentInput, root, scratch, binary, capability string, output io.Writer) error {
	return runWorkspaceAgent(ctx, in, root, scratch, binary, capability, "http://127.0.0.1:8081", output)
}
func runWorkspaceAgent(ctx context.Context, in WorkspaceAgentInput, root, scratch, binary, capability, origin string, output io.Writer) error {
	if in.RunMode != "" || output == nil {
		return errWorkspaceAgent
	}
	env, e := prepareWorkspaceAgentProcess(ctx, in, root, scratch, binary, capability, origin)
	if e != nil {
		return e
	}
	command := func(args ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, binary, args...)
		c.Env = env
		c.Dir = filepath.Join(root, "source")
		return c
	}
	args := []string{"run", "--standalone"}
	redactions := []string{capability}
	if in.JiraEnabled {
		// Use the same private server whose catalog has been observed
		// connected, not another standalone process with a startup race.
		address, readyEnv, stop, e := StartReadyJiraFixture(ctx, binary, filepath.Join(root, "source"), env)
		if e != nil {
			return errWorkspaceAgent
		}
		defer stop()
		env = readyEnv
		for _, v := range readyEnv {
			if password, ok := strings.CutPrefix(v, "OPENCODE_SERVER_PASSWORD="); ok {
				redactions = append(redactions, password, base64.StdEncoding.EncodeToString([]byte("opencode:"+password)), base64.RawStdEncoding.EncodeToString([]byte("opencode:"+password)))
			}
		}
		args = []string{"run", "--server", address}
	}
	args = append(args, "--auto", "--model", "delegrove/"+in.Resolution.Manifest.ModelAlias, "--format", "json", "--", in.Prompt)
	cmd := command(args...)
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		return errWorkspaceAgent
	}
	cmd.Stderr = cmd.Stdout
	if e = cmd.Start(); e != nil {
		return errWorkspaceAgent
	}
	// Bound collected logs and redact the only capability visible to the
	// agent. Preserve the tool's JSON lines within this log limit.
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	var count, used int
	truncated := false
	const truncatedMarker = "[Delegrove: output truncated]\n"
	for scanner.Scan() {
		line := scanner.Text()
		for _, secret := range redactions {
			line = strings.ReplaceAll(line, secret, "[REDACTED]")
		}
		line += "\n"
		if count < 8192 && used+len(line) <= (1<<20)-len(truncatedMarker) {
			if _, e = io.WriteString(output, line); e != nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				return errWorkspaceAgent
			}
			count++
			used += len(line)
		} else {
			truncated = true
		}
	}
	scanErr := scanner.Err()
	if scanErr != nil {
		_ = cmd.Process.Kill()
	}
	if e = cmd.Wait(); e != nil || scanErr != nil || ctx.Err() != nil {
		return errWorkspaceAgent
	}
	if truncated {
		if _, e = io.WriteString(output, truncatedMarker); e != nil {
			return errWorkspaceAgent
		}
	}
	return nil
}

// prepareWorkspaceAgentProcess materializes the same verified environment,
// exact source, isolated HOME and pinned CLI for either launch path. It
// never starts a model turn or exposes a service.
func prepareWorkspaceAgentProcess(ctx context.Context, in WorkspaceAgentInput, root, scratch, binary, capability, origin string) ([]string, error) {
	if !filepath.IsAbs(root) || !filepath.IsAbs(scratch) || !filepath.IsAbs(binary) || !validCapability(capability) || fixedSource(root) != nil {
		return nil, errWorkspaceAgent
	}
	managed, e := materializeWorkspaceText(in, root, scratch)
	if e != nil {
		return nil, errWorkspaceAgent
	}
	config, e := renderWorkspaceAgentConfig(in, origin, managed)
	if e != nil {
		return nil, e
	}
	return prepareWorkspaceProcessEnvironment(ctx, config, in.Resolution.Manifest.ModelAlias, root, scratch, binary, capability, origin, false)
}

func prepareWorkspaceProcessEnvironment(ctx context.Context, config []byte, modelAlias, root, scratch, binary, capability, origin string, restored bool) ([]string, error) {
	if !filepath.IsAbs(root) || !filepath.IsAbs(scratch) || !filepath.IsAbs(binary) || !validCapability(capability) || fixedSource(root) != nil {
		return nil, errWorkspaceAgent
	}
	var e error
	home := filepath.Join(scratch, "home")
	for _, p := range []string{home, filepath.Join(home, "config"), filepath.Join(home, "data"), filepath.Join(home, "cache"), filepath.Join(home, "state"), filepath.Join(scratch, "tmp")} {
		if e = os.MkdirAll(p, 0700); e != nil {
			return nil, errWorkspaceAgent
		}
	}
	path := filepath.Join(scratch, "opencode.json")
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return nil, errWorkspaceAgent
	}
	n, e := f.Write(config)
	closeErr := f.Close()
	if e != nil || closeErr != nil || n != len(config) {
		return nil, errWorkspaceAgent
	}
	env := []string{"HOME=" + home, "PATH=/usr/local/bin:/usr/bin:/bin", "TMPDIR=" + filepath.Join(scratch, "tmp"), "XDG_CONFIG_HOME=" + filepath.Join(home, "config"), "XDG_DATA_HOME=" + filepath.Join(home, "data"), "XDG_CACHE_HOME=" + filepath.Join(home, "cache"), "XDG_STATE_HOME=" + filepath.Join(home, "state"), "OPENCODE_CONFIG_DIR=" + filepath.Join(home, "config"), "OPENCODE_CONFIG=" + path, "OPENCODE_DISABLE_AUTOUPDATE=true", "OPENCODE_DISABLE_MODELS_FETCH=true", "OPENCODE_DISABLE_DEFAULT_PLUGINS=true", "OPENCODE_DISABLE_PROJECT_CONFIG=true", "OPENCODE_CONFIG_PROJECT_DISABLE=1", "OPENCODE_DISABLE_CLAUDE_CODE=1", "OPENCODE_DISABLE_FILEWATCHER=1", "OPENCODE_DISABLE_FFF=1", "DELEGROVE_INFERENCE_TOKEN=" + capability, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "CI=true"}
	command := func(args ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, binary, args...)
		c.Env = env
		c.Dir = filepath.Join(root, "source")
		return c
	}
	ver, e := command("--version").Output()
	if e != nil || strings.TrimSpace(string(ver)) != "opencode v"+environment.OpenCodeVersion {
		return nil, errWorkspaceAgent
	}
	if restored {
		e = waitWorkspaceInferenceWithBudget(ctx, origin, capability, modelAlias, 90*time.Second, 22*time.Second)
	} else {
		e = waitWorkspaceInference(ctx, origin, capability, modelAlias)
	}
	if e != nil {
		if restored {
			return nil, restoredFailure("agent-model-readiness", e)
		}
		return nil, e
	}
	if e = fixedSource(root); e != nil {
		return nil, e
	}
	return env, nil
}
