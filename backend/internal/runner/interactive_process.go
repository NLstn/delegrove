package runner

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
)

// RunPrivateInteractiveAgent owns the fresh native runtime and its local
// readiness barrier. A native idle or process exit never returns success.
// The local termination signal is only a stop mechanism; collection
// independently requires the immutable control-insert-only finish proof.
type InteractiveTermination string

const InteractiveFinished InteractiveTermination = "finished"
const InteractiveSuspended InteractiveTermination = "suspended"

func RunPrivateInteractiveAgent(ctx context.Context, in WorkspaceAgentInput, digest, root, scratch, binary, local, password string) error {
	_, e := RunPrivateInteractiveAgentMode(ctx, in, digest, root, scratch, binary, local, password)
	return e
}
func RunPrivateInteractiveAgentMode(ctx context.Context, in WorkspaceAgentInput, digest, root, scratch, binary, local, password string) (InteractiveTermination, error) {
	_, actual, e := EncodeWorkspaceAgentInput(in)
	if e != nil || actual != digest {
		return "", errWorkspaceInteractive
	}
	gate, e := StartNativeReadyGate("127.0.0.1:8083", digest, local)
	if e != nil {
		return "", e
	}
	defer gate.Close()
	native, e := StartReservedWorkspaceRuntime(ctx, in, root, scratch, binary, InteractiveInferenceOrigin, local, password, 8082)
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
	case signal := <-gate.SuspendSignal():
		if !signal.valid(time.Now()) {
			return "", errWorkspaceInteractive
		}
		select {
		case <-native.Done():
			return "", errWorkspaceInteractive
		case <-ctx.Done():
			return "", errWorkspaceInteractive
		default:
		}
		native.Stop()
		return InteractiveSuspended, nil
	}
}

// RunPrivateInteractiveBridge starts local inference before waiting for
// the launcher readiness barrier (init sidecar comes first). It admits
// only the exact durable native session and never actively repeats an
// ambiguous prompt or permission. Explicit control-accepted finish is the
// sole route to the local termination signal. The bridge stays alive
// until Kubernetes stops the sidecar after the native agent.
func RunPrivateInteractiveBridge(ctx context.Context, handler http.Handler, control *wire.Client, digest, local, password, model string) error {
	return runInteractiveBridge(ctx, handler, control, digest, local, password, false, func(ctx context.Context) (*PrivateInteractiveBridge, error) {
		return NewPrivateInteractiveBridge(ctx, control, InteractiveNativeOrigin, password, local, model)
	})
}

// RunPrivateRestoredInteractiveBridge is a reserved process assembly
// for the distinct authenticated restored input. No installed executable
// selects it yet. The raw input is hash-pinned, contains no initial
// prompt, and the bridge never mounts or reads the agent's workspace.
func RunPrivateRestoredInteractiveBridge(ctx context.Context, handler http.Handler, control *wire.Client, rawInput []byte, digest, local, password string) error {
	in, e := environment.DecodeWorkspaceResumeInput(rawInput, digest)
	if e != nil {
		return errWorkspaceInteractive
	}
	return runInteractiveBridge(ctx, handler, control, digest, local, password, true, func(ctx context.Context) (*PrivateInteractiveBridge, error) {
		return newFixedRestoredInteractiveBridge(ctx, control, InteractiveNativeOrigin, password, local, in.Resolution.Manifest.ModelAlias, rawInput, digest)
	})
}

func runInteractiveBridge(ctx context.Context, handler http.Handler, control *wire.Client, digest, local, password string, restored bool, start func(context.Context) (*PrivateInteractiveBridge, error)) error {
	if start == nil || control == nil || handler == nil || !validReadyDigest(digest) || !validCapability(local) || !validCapability(password) || local == password {
		return errWorkspaceInteractive
	}
	listener, e := net.Listen("tcp", "127.0.0.1:8081")
	if e != nil {
		return errWorkspaceInteractive
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 130 * time.Second, MaxHeaderBytes: 16 << 10}
	stopped := make(chan struct{})
	go func() { defer close(stopped); _ = server.Serve(listener) }()
	defer func() { _ = server.Close(); <-stopped }()
	if e = WaitNativeReady(ctx, InteractiveReadyOrigin, digest, local); e != nil {
		if restored {
			return restoredFailure("bridge-local-ready", e)
		}
		return e
	}
	bridge, e := start(ctx)
	if e != nil {
		if restored {
			return restoredFailure("bridge-start", e)
		}
		return e
	}
	if bridge == nil {
		return errWorkspaceInteractive
	}
	defer bridge.Close()
	if bridge.restored != restored {
		return errWorkspaceInteractive
	}
	// The initial prompt is already authorized by the owner at submission.
	// Its immutable ID and content are derived only by current control.
	// Never fall back to a locally supplied prompt or replay a native POST.
	if !restored {
		if _, e = bridge.control.AdmitInitialMessage(ctx); e != nil {
			return e
		}
	}
	// In this initial private path the bridge polls conservatively.
	// Combining the read/command/receipt operations is a performance
	// follow-on; no provider entitlement is cached across requests.
	failures := 0
	for ctx.Err() == nil {
		select {
		case <-stopped:
			return errWorkspaceInteractive
		default:
		}
		finished, e := bridge.ReviewFinish(ctx)
		if e == nil && finished != nil && finished.State == "accepted" {
			if finished.RequestID == nil {
				return errWorkspaceInteractive
			}
			// Kubernetes serializes container FinishedAt to whole seconds.
			// The committed control proof has millisecond precision. Do
			// not relax the coordinator's proof-before-exit predicate:
			// wait one full timestamp bucket AFTER receiving acceptance
			// before allowing the local agent to exit.
			if e = waitProviderFinishTimestamp(ctx); e != nil {
				return errWorkspaceInteractive
			}
			// Local stop is idempotent and never an external write. A
			// response may disappear as the native wrapper shuts down.
			for i := 0; i < 2 && ctx.Err() == nil; i++ {
				if SignalFinishedNative(ctx, InteractiveReadyOrigin, digest, local, *finished.RequestID) == nil {
					break
				}
			}
			// Do not restart the sidecar or resume native/inference
			// operations. The exact accepted proof and actual provider
			// stop decide the outcome in the coordinator.
			select {
			case <-ctx.Done():
				return nil
			case <-stopped:
				return errWorkspaceInteractive
			}
		}
		if e == nil && finished != nil && finished.State == "requested" {
			// A request may have raced with an idle observation. Read
			// a fresh challenge before any other claim.
			continue
		}
		if e == nil {
			_, e = bridge.PollCommand(ctx)
			if errors.Is(e, interactive.ErrAmbiguous) {
				// Lost native admission may acquire positive read-only
				// evidence later. Never repeat the original POST.
				e = nil
			}
		}
		if e == nil {
			_, e = bridge.PublishPending(ctx)
		}
		if e == nil {
			view, checkErr := bridge.control.EnsureAnchor(ctx)
			e = checkErr
			if e == nil && view.Anchor != "" {
				_, _, e = bridge.ReconcileCompleted(ctx)
			}
		}
		if errors.Is(e, interactive.ErrDenied) {
			// Owner finish can win between the readiness probe and
			// the ordinary command claim. Recheck the narrow finish
			// path; source/lease revocation still fails closed.
			v, reviewErr := bridge.ReviewFinish(ctx)
			if reviewErr == nil && v != nil && (v.State == "accepted" || v.State == "requested") {
				continue
			}
			if restored {
				return restoredFailure("bridge-loop-denied", e)
			}
			// A suspend reservation intentionally freezes ordinary
			// admission. Only the exact authenticated capture and a
			// fresh quiet post-capture stop authorization may lead to
			// the distinct local process-stop mechanism.
			receipt, suspendErr := bridge.ReviewSuspend(ctx)
			if suspendErr == nil && receipt != nil {
				authorization, stopErr := bridge.ReviewSuspendStop(ctx, *receipt)
				if stopErr == nil && authorization != nil {
					if e = waitProviderFinishTimestamp(ctx); e != nil {
						return errWorkspaceInteractive
					}
					if time.Now().UnixMilli() >= authorization.StopByMillis {
						return errWorkspaceInteractive
					}
					for i := 0; i < 2 && ctx.Err() == nil && time.Now().UnixMilli() < authorization.StopByMillis; i++ {
						if SignalSuspendedNative(ctx, InteractiveReadyOrigin, digest, local, authorization.CheckpointID, authorization.AuthorizedMillis, authorization.StopByMillis) == nil {
							break
						}
					}
					// Any ambiguous local signal is reconciled by
					// independent provider exit. Never resume command
					// processing once a stop authorization was used.
					select {
					case <-ctx.Done():
						return nil
					case <-stopped:
						return errWorkspaceInteractive
					}
				}
				if stopErr != nil {
					e = stopErr
				}
			} else if suspendErr != nil {
				e = suspendErr
			}

		}
		if e != nil {
			if errors.Is(e, interactive.ErrDenied) || errors.Is(e, errOpenCodeHistoryGap) || errors.Is(e, wire.ErrInvalid) {
				return e
			}
			failures++
			if failures >= 3 {
				if restored {
					return restoredFailure("bridge-loop", e)
				}
				return e
			}
		} else {
			failures = 0
		}
		select {
		case <-ctx.Done():
			return errWorkspaceInteractive
		case <-stopped:
			return errWorkspaceInteractive
		case <-time.After(4 * time.Second):
		}
	}
	return errWorkspaceInteractive
}

// waitProviderFinishTimestamp is cancellable and monotonic. The delay
// ensures a subsequently observed whole-second provider timestamp cannot
// round before the received acceptance on synchronized clocks. It never
// grants success or excuses a skewed/uncertain terminal observation.
func waitProviderFinishTimestamp(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}
