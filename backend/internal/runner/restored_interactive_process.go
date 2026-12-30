package runner

import (
	"context"

	"github.com/nlstn/delegrove/backend/internal/environment"
)

// RunPrivateRestoredInteractiveAgent owns the fresh native process for a
// distinct restored execution. It does not import history itself, admit an
// original prompt, or report success for native idle. The separate bridge
// must positively accept Finish under current control. No installed agent
// entrypoint invokes this yet.
func RunPrivateRestoredInteractiveAgent(ctx context.Context, rawInput []byte, digest, root, scratch, binary, local, password string) (InteractiveTermination, error) {
	if _, e := environment.DecodeWorkspaceResumeInput(rawInput, digest); e != nil {
		return "", errWorkspaceInteractive
	}
	gate, e := startNativeReadyGate("127.0.0.1:8083", digest, local, true)
	if e != nil {
		return "", e
	}
	defer gate.Close()
	native, e := startRestoredWorkspaceInteractive(ctx, rawInput, digest, root, scratch, binary, InteractiveInferenceOrigin, local, password, 8082)
	if e != nil {
		return "", e
	}
	defer native.Stop()
	gate.MarkReady()
	select {
	case <-ctx.Done():
		return "", errWorkspaceInteractive
	case <-native.Done():
		return "", errWorkspaceInteractive
	case <-gate.FinishSignal():
		select {
		case <-native.Done():
			return "", errWorkspaceInteractive
		case <-ctx.Done():
			return "", errWorkspaceInteractive
		default:
		}
		native.Stop()
		return InteractiveFinished, nil
	}
}
