package runner

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nlstn/delegrove/backend/internal/environment"
)

var errWorkspaceInteractive = errors.New("private interactive workspace runtime unavailable")

// privateWorkspaceInteractive owns the versioned local process, not its
// execution authorization. It is not a public listener or a terminal
// outcome. Successful startup/idle is not permission to collect a patch.
// A future authenticated bridge must explicitly control command admission,
// owner finish/cancel, quota deadline and cleanup.
type privateWorkspaceInteractive struct {
	client *openCodeServerClient
	done   <-chan struct{}
	stop   func()
}

// startWorkspaceInteractive is inactive launcher infrastructure. Only the
// trusted isolated lifecycle may invoke it with the independently pinned
// input, fixed local port and exact control-generated distinct capabilities.
// The caller (not this process) attests sandbox, egress and lifetime. Port 0
// is reserved for the disposable native contract fixture.
func startWorkspaceInteractive(ctx context.Context, in WorkspaceAgentInput, root, scratch, binary, origin, capability, password string, port int) (*privateWorkspaceInteractive, error) {
	if in.RunMode != environment.WorkspaceInteractiveV1 || in.JiraEnabled ||
		!validCapability(capability) || !validCapability(password) || capability == password ||
		port < 0 || port > 65535 || ctx.Err() != nil || !freshInteractivePaths(root, scratch) {
		return nil, errWorkspaceInteractive
	}
	env, err := prepareWorkspaceAgentProcess(ctx, in, root, scratch, binary, capability, origin)
	if err != nil {
		return nil, errWorkspaceInteractive
	}
	return launchInteractiveProcess(ctx, env, in.Resolution.Manifest.ModelAlias, root, binary, password, port)
}

// launchInteractiveProcess receives only locally verified process config.
// It always checks an empty native runtime before returning authority to a
// separate controller or import path. It does not admit a prompt.
func launchInteractiveProcess(ctx context.Context, env []string, modelAlias, root, binary, password string, port int) (*privateWorkspaceInteractive, error) {
	env = append(env, "OPENCODE_SERVER_USERNAME=opencode", "OPENCODE_SERVER_PASSWORD="+password)
	run, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(run, binary, "serve", "--hostname", "127.0.0.1", "--port", strconv.Itoa(port))
	cmd.Dir = filepath.Join(root, "source")
	cmd.Env = env
	// stdout carries the startup address only. All other lines and
	// stderr are untrusted and must never be published or logged raw.
	cmd.Stderr = io.Discard
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, errWorkspaceInteractive
	}
	if err = cmd.Start(); err != nil {
		_ = stdout.Close()
		cancel()
		return nil, errWorkspaceInteractive
	}
	ready := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 4096), 64<<10)
		first := true
		for scanner.Scan() {
			if !first {
				continue
			}
			address, ok := strings.CutPrefix(scanner.Text(), "server listening on ")
			if !ok {
				continue
			}
			first = false
			// Strict numeric-loopback parser also rejects path, query,
			// fragments, user info and noncanonical ports.
			checked, err := newOpenCodeServerClient(address, password, modelAlias)
			if err != nil || (port != 0 && address != "http://127.0.0.1:"+strconv.Itoa(port)) {
				if checked != nil {
					checked.close()
				}
				cancel()
				break
			}
			checked.close()
			ready <- address
		}
		// Oversized output cannot leave a blocked subprocess behind.
		if scanner.Err() != nil {
			cancel()
		}
		_ = cmd.Wait()
	}()
	var once sync.Once
	stop := func() { once.Do(func() { cancel(); _ = stdout.Close(); <-done }) }
	startup, stopStartup := context.WithTimeout(ctx, 20*time.Second)
	defer stopStartup()
	select {
	case <-done:
		stop()
		return nil, errWorkspaceInteractive
	case <-startup.Done():
		stop()
		return nil, errWorkspaceInteractive
	case address := <-ready:
		client, err := newOpenCodeServerClient(address, password, modelAlias)
		if err != nil {
			stop()
			return nil, errWorkspaceInteractive
		}
		// Confirm authenticated fresh state before allowing the trusted
		// caller to select a native session. No model request is sent.
		var state struct{ Data []json.RawMessage }
		if err = client.jsonCall(startup, "GET", "/api/session", nil, 200, &state); err != nil || state.Data == nil || len(state.Data) != 0 || run.Err() != nil {
			client.close()
			stop()
			return nil, errWorkspaceInteractive
		}
		select {
		case <-done:
			client.close()
			stop()
			return nil, errWorkspaceInteractive
		default:
		}
		return &privateWorkspaceInteractive{client: client, done: done, stop: func() { client.close(); stop() }}, nil
	}
}

// No reuse of an old HOME or source-aliasing scratch is permitted. A
// replacement runtime must be completely requalified, never silently
// recover local state from an untrusted previous process.
func freshInteractivePaths(root, scratch string) bool {
	var infos []os.FileInfo
	for _, p := range []string{root, scratch} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return false
		}
		info, err := os.Lstat(p)
		if err != nil || !info.IsDir() {
			return false
		}
		infos = append(infos, info)
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil || resolved != p {
			return false
		}
	}
	outside := func(a, b string) bool {
		rel, err := filepath.Rel(a, b)
		return err == nil && (rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
	}
	if os.SameFile(infos[0], infos[1]) || !outside(root, scratch) || !outside(scratch, root) {
		return false
	}
	f, err := os.Open(scratch)
	if err != nil {
		return false
	}
	defer f.Close()
	entries, err := f.ReadDir(1)
	return errors.Is(err, io.EOF) && len(entries) == 0
}

// StartReservedWorkspaceRuntime is the internal launcher entry for a
// future separately provisioned interactive agent executable. The
// caller must have verified the exact pin, isolated workload and
// control-generated capabilities. Port 0 is for disposable qualification;
// production must use the exact privately pinned numeric loopback port.
// This function does not admit a task or prove terminal success.
func StartReservedWorkspaceRuntime(ctx context.Context, in WorkspaceAgentInput, root, scratch, binary, origin, capability, password string, port int) (*privateWorkspaceInteractive, error) {
	return startWorkspaceInteractive(ctx, in, root, scratch, binary, origin, capability, password, port)
}

func (r *privateWorkspaceInteractive) Origin() string        { return r.client.origin }
func (r *privateWorkspaceInteractive) Stop()                 { r.stop() }
func (r *privateWorkspaceInteractive) Done() <-chan struct{} { return r.done }

// startRestoredWorkspaceInteractive starts an empty, fresh native runtime
// from the distinct prompt-free input, without signalling ordinary readiness.
// The caller must attest the isolated staged volume and current restore
// authorization; native import and proof are separate. No installed agent
// entrypoint invokes this yet.
func startRestoredWorkspaceInteractive(ctx context.Context, raw []byte, digest, root, scratch, binary, origin, capability, password string, port int) (*privateWorkspaceInteractive, error) {
	in, e := environment.DecodeWorkspaceResumeInput(raw, digest)
	if e != nil || !validCapability(capability) || !validCapability(password) || capability == password ||
		port < 0 || port > 65535 || ctx.Err() != nil || !freshInteractivePaths(root, scratch) || fixedSource(root) != nil {
		return nil, restoredFailure("agent-fresh-paths", errWorkspaceInteractive)
	}
	// No prompt, fake placeholder or implicit inherited local configuration.
	fields := WorkspaceAgentInput{RunMode: environment.WorkspaceInteractiveV1, Resolution: in.Resolution}
	config, e := renderWorkspaceAgentConfigFields(fields, origin, "")
	if e != nil {
		return nil, restoredFailure("agent-config", errWorkspaceInteractive)
	}
	processEnv, e := prepareWorkspaceProcessEnvironment(ctx, config, in.Resolution.Manifest.ModelAlias, root, scratch, binary, capability, origin, true)
	if e != nil {
		return nil, restoredFailure("agent-environment", e)
	}
	native, e := launchInteractiveProcess(ctx, processEnv, in.Resolution.Manifest.ModelAlias, root, binary, password, port)
	if e != nil {
		return nil, restoredFailure("agent-launch", e)
	}
	return native, nil
}
