// Package runner isolates the agent engine from scheduling and the OData API.
package runner

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
)

type Runner interface {
	Mode() string
	Run(ctx context.Context, session model.Session, execution model.Execution, emit func(string)) error
}

var publicRepo = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]+(?:\.git)?$`)

func ValidateRepository(url string) bool {
	return len(url) <= 250 && publicRepo.MatchString(url) && !strings.HasSuffix(url, "/..") && !strings.HasSuffix(url, "/.")
}

type Demo struct{}

func (Demo) Mode() string { return "demo" }
func (Demo) Run(ctx context.Context, s model.Session, e model.Execution, emit func(string)) error {
	for _, line := range []string{"DEMO: preparing a simulated workspace", "DEMO: simulating repository analysis", "DEMO: simulating implementation and tests", "DEMO: complete; no repository or model was contacted"} {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(850 * time.Millisecond):
			emit(line)
		}
	}
	return nil
}

// Docker runs an explicitly enabled, single-tenant development adapter.
// The daemon is controlled only by this host process, never by the container.
type Docker struct{ Image string }

func (Docker) Mode() string { return "docker" }
func (d Docker) Run(ctx context.Context, s model.Session, e model.Execution, emit func(string)) error {
	if !ValidateRepository(s.Repository) {
		return errors.New("unsupported repository")
	}
	name := "agent-exec-" + e.ID.String()
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = exec.CommandContext(cleanup, "docker", "rm", "-f", name).Run()
	}()
	args := []string{"run", "--rm", "--name", name, "--label", "delegrove.execution=" + e.ID.String(), "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=256", "--memory=2g", "--cpus=2", "--env", "OPENAI_API_KEY", "--env", "AGENT_MODEL=" + s.Model, d.Image, s.Repository, s.Prompt}
	cmd := exec.CommandContext(ctx, "docker", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return err
	}
	// docker CLI termination is not sufficient to stop its container.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			cleanup, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_ = exec.CommandContext(cleanup, "docker", "rm", "-f", name).Run()
		case <-done:
		}
	}()
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	key := os.Getenv("OPENAI_API_KEY")
	for scanner.Scan() {
		line := scanner.Text()
		if key != "" {
			line = strings.ReplaceAll(line, key, "[REDACTED]")
		}
		if len(line) > 8192 {
			line = line[:8192] + " [truncated]"
		}
		emit(strings.ToValidUTF8(line, "�"))
	}
	scanErr := scanner.Err()
	if scanErr != nil {
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if scanErr != nil {
		return fmt.Errorf("runner output: %w", scanErr)
	}
	if waitErr != nil {
		return fmt.Errorf("runner exited: %w", waitErr)
	}
	return nil
}
