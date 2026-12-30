package runner

import (
	"context"

	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
)

// newPrivateRestoredInteractiveBridge is the distinct reserved bridge
// startup. It imports the exact committed predecessor once, acknowledges an
// independently re-exported native history, and positively activates it.
// It never calls ordinary native creation, binding or initial admission.
// A failed or ambiguous startup is terminal for this bridge.
func newPrivateRestoredInteractiveBridge(ctx context.Context, control *wire.Client, origin, password, localCapability, model string, rawInput []byte, digest, root string) (*PrivateInteractiveBridge, error) {
	return newRestoredInteractiveBridge(ctx, control, origin, password, localCapability, model, digest, func(client *openCodeServerClient) (*privateNativeRestore, error) {
		return newPrivateNativeRestore(client, rawInput, digest, root)
	})
}

// Separate installed-layout preparation intentionally has no workspace
// mount argument or filesystem lookup in the bridge container.
func newFixedRestoredInteractiveBridge(ctx context.Context, control *wire.Client, origin, password, localCapability, model string, rawInput []byte, digest string) (*PrivateInteractiveBridge, error) {
	return newRestoredInteractiveBridge(ctx, control, origin, password, localCapability, model, digest, func(client *openCodeServerClient) (*privateNativeRestore, error) {
		return newPrivateNativeRestoreForDirectory(client, rawInput, digest, "/workspace/source")
	})
}

func newRestoredInteractiveBridge(ctx context.Context, control *wire.Client, origin, password, localCapability, model, digest string, prepare func(*openCodeServerClient) (*privateNativeRestore, error)) (*PrivateInteractiveBridge, error) {
	if prepare == nil || control == nil || !validCapability(password) || !validCapability(localCapability) || password == localCapability {
		return nil, restoredFailure("bridge-input", errWorkspaceInteractive)
	}
	client, e := newOpenCodeServerClient(origin, password, model)
	if e != nil {
		return nil, restoredFailure("bridge-native-client", e)
	}
	success := false
	defer func() {
		if !success {
			client.close()
		}
	}()
	restore, e := prepare(client)
	if e != nil {
		return nil, restoredFailure("bridge-prepare", e)
	}
	receipt, e := runNativeResumeImport(ctx, control, restore, digest)
	if e != nil {
		return nil, restoredFailure("bridge-import", e)
	}
	activated, e := control.ActivateNativeResume(ctx, receipt)
	if e != nil {
		return nil, restoredFailure("bridge-activate", e)
	}
	view := activated.Native
	bound, e := control.ForNativeSession(view.SessionID)
	if e != nil {
		return nil, restoredFailure("bridge-bind", e)
	}
	native := &openCodeServerSession{client: client, id: view.SessionID}
	// The initial imported origin is still required to be independently
	// observed quiet after activation. Never use an old export as the
	// fresh idle witness or advance the durable anchor artificially.
	var listed struct{ Data []struct{ ID string } }
	if e = client.jsonCall(ctx, "GET", "/api/session", nil, 200, &listed); e != nil || len(listed.Data) != 1 || listed.Data[0].ID != view.SessionID {
		return nil, restoredFailure("bridge-list", interactive.ErrAmbiguous)
	}
	for i := 0; i < 2; i++ {
		snapshot, err := native.recentMessages(ctx)
		if err != nil || len(snapshot) == 0 || snapshot[0].id != view.Anchor || snapshot[0].kind != "idle" || snapshot[0].outcome != "succeeded" {
			return nil, restoredFailure("bridge-history", interactive.ErrAmbiguous)
		}
		pending, err := native.pending(ctx)
		if err != nil || len(pending) != 0 {
			return nil, restoredFailure("bridge-permissions", interactive.ErrAmbiguous)
		}
	}
	promoted, e := bound.ConfirmResumeOriginIdle(ctx, wire.OriginIdle{Revision: view.Revision, Anchor: view.Anchor, EventSequence: view.LastEventSequence, CommandSequence: activated.OriginCommandSequence})
	if e != nil || promoted.CreationID != receipt.DeliveryID || promoted.SessionID != view.SessionID || promoted.Anchor != view.Anchor || promoted.LastEventSequence != view.LastEventSequence || ctx.Err() != nil {
		return nil, restoredFailure("bridge-confirm-idle", interactive.ErrAmbiguous)
	}
	success = true
	return &PrivateInteractiveBridge{control: bound, native: native, restored: true,
		canaries: [][]byte{[]byte(password), []byte("opencode:" + password), []byte(localCapability)}}, nil
}
