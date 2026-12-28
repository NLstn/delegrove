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
	Resolution  environment.Resolution `json:"resolution"`
	Prompt      string                 `json:"prompt"`
	JiraEnabled bool                   `json:"jiraEnabled,omitempty"`
}

func agentInputDigest(raw []byte) string { d := sha256.Sum256(raw); return hex.EncodeToString(d[:]) }
func (in WorkspaceAgentInput) validate() error {
	if strings.TrimSpace(in.Prompt) == "" || len(in.Prompt) > 16000 || strings.ContainsRune(in.Prompt, 0) || !utf8.ValidString(in.Prompt) {
		return errWorkspaceAgent
	}
	m := in.Resolution.Manifest
	// Only the broker-validated, explicitly selected native Jira tool
	// can be enabled. Never silently omit executable or selected assets.
	if len(m.Instructions)+len(m.Skills)+len(m.Plugins) != 0 || len(m.MCP) > 1 || in.JiraEnabled != (len(m.MCP) == 1) {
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
	if e != nil || len(raw) > maxAgentInput {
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
	if e := in.validate(); e != nil {
		return nil, e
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
	config["policies"] = json.RawMessage(`[{"action":"provider.use","resource":"*","effect":"deny"},{"action":"provider.use","resource":"delegrove","effect":"allow"},{"action":"integration.use","resource":"*","effect":"deny"}]`)
	if in.JiraEnabled {
		config["mcp"] = provider["mcp"]
		config["permissions"] = provider["permissions"]
		config["policies"] = json.RawMessage(`[{"action":"provider.use","resource":"*","effect":"deny"},{"action":"provider.use","resource":"delegrove","effect":"allow"},{"action":"integration.use","resource":"*","effect":"deny"},{"action":"integration.use","resource":"mcp:delegrove_jira","effect":"allow"}]`)
	}
	return json.Marshal(config)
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
	if !validCapability(capability) {
		return errWorkspaceAgent
	}
	work, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	tr := &http.Transport{Proxy: nil, DisableCompression: true, ResponseHeaderTimeout: 3 * time.Second}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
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
	config, e := RenderWorkspaceAgentConfig(in, origin)
	if e != nil || output == nil || !filepath.IsAbs(root) || !filepath.IsAbs(scratch) || !filepath.IsAbs(binary) || !validCapability(capability) || fixedSource(root) != nil {
		return errWorkspaceAgent
	}
	home := filepath.Join(scratch, "home")
	for _, p := range []string{home, filepath.Join(home, "config"), filepath.Join(home, "data"), filepath.Join(home, "cache"), filepath.Join(home, "state"), filepath.Join(scratch, "tmp")} {
		if e = os.MkdirAll(p, 0700); e != nil {
			return errWorkspaceAgent
		}
	}
	path := filepath.Join(scratch, "opencode.json")
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return errWorkspaceAgent
	}
	n, e := f.Write(config)
	closeErr := f.Close()
	if e != nil || closeErr != nil || n != len(config) {
		return errWorkspaceAgent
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
		return errWorkspaceAgent
	}
	if e = waitWorkspaceInference(ctx, origin, capability, in.Resolution.Manifest.ModelAlias); e != nil {
		return e
	}
	if e = fixedSource(root); e != nil {
		return e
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
