// interactive-agent is reserved for the private interactive Pod plan.
// It has no production dispatch entry point.
package main

import (
	"context"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/runner"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 600*time.Second)
	defer cancel()
	if run(ctx) != nil {
		log.Fatal("private interactive agent stopped without successful completion")
	}
}
func run(ctx context.Context) error {
	f, e := os.Open("/run/agent/input.json")
	if e != nil {
		return e
	}
	raw, e := io.ReadAll(io.LimitReader(f, 1<<20+1))
	f.Close()
	if e != nil {
		return e
	}
	defer clear(raw)
	digest := os.Getenv("DELEGROVE_AGENT_INPUT_DIGEST")
	input, e := runner.DecodeWorkspaceAgentInput(raw, digest)
	if e != nil {
		return e
	}
	local, e := runner.ReadInferenceCapabilityFile("/run/local/local-capability")
	if e != nil {
		return e
	}
	password, e := runner.ReadInferenceCapabilityFile("/run/local/native-password")
	if e != nil {
		return e
	}
	mode, e := runner.RunPrivateInteractiveAgentMode(ctx, input, digest, "/workspace", "/scratch", "/usr/local/bin/opencode", local, password)
	if e != nil {
		return e
	}
	// The journal retains encrypted complete assistant output. Collector
	// gets only a fixed task-completion marker, never raw native logs.
	root, e := os.OpenRoot("/workspace")
	if e != nil {
		return e
	}
	defer root.Close()
	output, e := artifact.CreateWorkspaceOutput(root)
	if e != nil {
		return e
	}
	defer output.Close()
	marker := "Interactive session completion was requested.\n"
	if mode == runner.InteractiveSuspended {
		marker = artifact.WorkspaceSuspendedOutput
	} else if mode != runner.InteractiveFinished {
		return io.ErrUnexpectedEOF
	}
	n, e := io.WriteString(output, marker)
	if e != nil {
		return e
	}
	if n != len(marker) {
		return io.ErrShortWrite
	}
	if e = output.Sync(); e != nil {
		return e
	}
	return output.Close()
}
