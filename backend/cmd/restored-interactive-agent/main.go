// restored-interactive-agent is reserved for the distinct restored Pod
// plan. It never accepts an ordinary input or chooses a mode from a flag.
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
	if e := run(ctx); e != nil {
		log.Fatal("private restored interactive agent failed code=" + runner.RestoredRuntimeFailureCode(e))
	}
}

func run(ctx context.Context) error {
	digest := os.Getenv("DELEGROVE_AGENT_INPUT_DIGEST")
	raw, e := runner.ReadPrivateRestoredInputProjection("/run/agent/input.json", digest)
	if e != nil {
		return e
	}
	defer clear(raw)
	local, e := runner.ReadInferenceCapabilityFile("/run/local/local-capability")
	if e != nil {
		return e
	}
	password, e := runner.ReadInferenceCapabilityFile("/run/local/native-password")
	if e != nil {
		return e
	}
	mode, e := runner.RunPrivateRestoredInteractiveAgent(ctx, raw, digest, "/workspace", "/scratch", "/usr/local/bin/opencode", local, password)
	if e != nil {
		return e
	}
	if mode != runner.InteractiveFinished {
		return io.ErrUnexpectedEOF
	}
	// The collector still requires independently authenticated Finish
	// evidence. Only the fixed marker is written, never native history.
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
	const marker = "Interactive session completion was requested.\n"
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
