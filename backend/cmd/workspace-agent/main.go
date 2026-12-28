// workspace-agent runs the pinned OpenCode CLI only inside the staged,
// isolated workspace. No git clone, provider key or arbitrary command.
package main

import (
	"context"
	"io"
	"log"
	"os"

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
	in, e := runner.DecodeWorkspaceAgentInput(raw, os.Getenv("DELEGROVE_AGENT_INPUT_DIGEST"))
	if e != nil {
		return e
	}
	return runner.RunWorkspaceAgent(context.Background(), in, "/workspace", "/scratch", "/usr/local/bin/opencode", os.Getenv("DELEGROVE_INFERENCE_TOKEN"), os.Stdout)
}
