package runner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// StartReadyJiraFixture starts one private pinned OpenCode process, then
// checks the actual CLI's MCP connection status before sending the synthetic
// task. Do not start a new --standalone process afterward: its MCP catalog
// could still be loading when the first model request is assembled.
// Used only for the fixed fixture and explicitly broker-approved disposable
// workspace Jira tool, never a public service or arbitrary integration.
func StartReadyJiraFixture(ctx context.Context, binary, work string, environment []string) (string, []string, func(), error) {
	var raw [32]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", nil, nil, errors.New("fixture authorization unavailable")
	}
	password := base64.RawURLEncoding.EncodeToString(raw[:])
	env := make([]string, 0, len(environment)+2)
	for _, v := range environment {
		if !strings.HasPrefix(v, "OPENCODE_SERVER_PASSWORD=") && !strings.HasPrefix(v, "OPENCODE_SERVER_USERNAME=") {
			env = append(env, v)
		}
	}
	env = append(env, "OPENCODE_SERVER_PASSWORD="+password, "OPENCODE_SERVER_USERNAME=opencode")
	workCtx, cancel := context.WithCancel(ctx)
	command := exec.CommandContext(workCtx, binary, "serve", "--hostname", "127.0.0.1", "--port", "0")
	command.Dir = work
	command.Env = env
	command.Stderr = io.Discard
	stdout, e := command.StdoutPipe()
	if e != nil {
		cancel()
		return "", nil, nil, errors.New("fixture server unavailable")
	}
	if e = command.Start(); e != nil {
		cancel()
		return "", nil, nil, errors.New("fixture server unavailable")
	}
	ready := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 4096), 64<<10)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "server listening on ") {
				address := strings.TrimSpace(strings.TrimPrefix(line, "server listening on "))
				u, e := url.Parse(address)
				if e == nil && u.Scheme == "http" && u.Hostname() == "127.0.0.1" && u.Port() != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == "" {
					select {
					case ready <- address:
					default:
					}
				}
			}
		}
		_ = command.Wait()
		close(done)
	}()
	var once sync.Once
	stop := func() { once.Do(func() { cancel(); <-done }) }
	startup, cancelStartup := context.WithTimeout(ctx, 20*time.Second)
	defer cancelStartup()
	var address string
	select {
	case address = <-ready:
	case <-done:
		stop()
		return "", nil, nil, errors.New("fixture server exited")
	case <-startup.Done():
		stop()
		return "", nil, nil, errors.New("fixture server startup timeout")
	}
	for {
		probe, stopProbe := context.WithTimeout(startup, 3*time.Second)
		check := exec.CommandContext(probe, binary, "mcp", "list", "--server", address)
		check.Dir = work
		check.Env = env
		output := &fixtureStatusOutput{}
		check.Stdout = output
		check.Stderr = output
		e = check.Run()
		stopProbe()
		if e == nil && !output.overflow && jiraConnected(output.String()) {
			return address, env, stop, nil
		}
		select {
		case <-done:
			stop()
			return "", nil, nil, errors.New("fixture MCP server exited")
		case <-startup.Done():
			stop()
			return "", nil, nil, errors.New("fixture MCP catalog not ready")
		case <-time.After(150 * time.Millisecond):
		}
	}
}

type fixtureStatusOutput struct {
	bytes.Buffer
	overflow bool
}

func (b *fixtureStatusOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 64<<10 {
		b.overflow = true
		return len(p), nil
	}
	return b.Buffer.Write(p)
}
func jiraConnected(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		for i, s := range fields {
			if s == "delegrove_jira" && i+1 < len(fields) && strings.EqualFold(fields[i+1], "connected") {
				return true
			}
		}
	}
	return false
}
