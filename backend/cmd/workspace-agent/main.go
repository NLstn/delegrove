// workspace-agent runs the pinned OpenCode CLI only inside the staged,
// isolated workspace. No git clone, provider key or arbitrary command.
package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"os"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/runner"
)

func main() {
	if run() != nil {
		log.Fatal("workspace agent failed")
	}
}
func run() error {
	f, e := os.Open("/run/agent/input.json")
	if e != nil {
		return e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if e != nil {
		return e
	}
	defer clear(raw)
	in, e := runner.DecodeWorkspaceAgentInput(raw, os.Getenv("DELEGROVE_AGENT_INPUT_DIGEST"))
	if e != nil {
		return e
	}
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
	capability := os.Getenv("DELEGROVE_INFERENCE_TOKEN")
	var rawLog bytes.Buffer
	defer func() { clear(rawLog.Bytes()) }()
	runErr := runner.RunWorkspaceAgent(context.Background(), in, "/workspace", "/scratch", "/usr/local/bin/opencode", capability, &rawLog)
	sanitized, _, e := artifact.SanitizeWorkspaceOutput(rawLog.Bytes(), [][]byte{[]byte(capability)})
	if e != nil {
		return e
	}
	n, e := io.WriteString(output, sanitized)
	if e != nil {
		return e
	}
	if n != len(sanitized) {
		return io.ErrShortWrite
	}
	if e = output.Sync(); e != nil {
		return e
	}
	if e = output.Close(); e != nil {
		return e
	}
	return runErr
}
