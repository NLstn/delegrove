package runner

import (
	"context"

	"github.com/nlstn/delegrove/backend/internal/environment"
)

// RunPrivateRestoredInteractiveAgent owns the fresh native process for a
// distinct restored execution. It does not import history itself, admit an
// original prompt, or report success for native idle. The separate bridge
// must positively accept Finish under current control. Only the distinct
// reserved restored Pod entrypoint invokes this.
func RunPrivateRestoredInteractiveAgent(ctx context.Context, rawInput []byte, digest, root, scratch, binary, local, password string) (InteractiveTermination, error) {
	if _, e := environment.DecodeWorkspaceResumeInput(rawInput, digest); e != nil {
		return "", restoredFailure("agent-input", errWorkspaceInteractive)
	}
	gate, e := startNativeReadyGate("127.0.0.1:8083", digest, local, true)
	if e != nil {
		return "", restoredFailure("agent-local-gate", e)
	}
	defer gate.Close()
	native, e := startRestoredWorkspaceInteractive(ctx, rawInput, digest, root, scratch, binary, InteractiveInferenceOrigin, local, password, 8082)
	if e != nil {
		return "", restoredFailure("agent-native-start", e)
	}
	defer native.Stop()
	gate.MarkReady()
	select {
	case <-ctx.Done():
		return "", restoredFailure("agent-context", ctx.Err())
	case <-native.Done():
		return "", restoredFailure("agent-native-exit", errWorkspaceInteractive)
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
