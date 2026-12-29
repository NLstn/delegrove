package runner

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
)

// PrivateInteractiveBridge is trusted sidecar logic over a fixed selected
// OpenCode session and an independently authenticated outbound control
// client. It cannot create a new native session or authorize a different
// task. No production loop, session binding recovery or completion/finish
// path is enabled yet. The caller must establish the exact native session
// and initial known anchor through separately durable trusted state.
type PrivateInteractiveBridge struct {
	mu                        sync.Mutex
	control                   *wire.Client
	native                    *openCodeServerSession
	canaries                  [][]byte
	anchor                    string
	positivePermissionReceipt *wire.PermissionReceipt
}

func (*PrivateInteractiveBridge) String() string   { return "[private interactive bridge]" }
func (*PrivateInteractiveBridge) GoString() string { return "[private interactive bridge]" }

func NewPrivateInteractiveBridge(control *wire.Client, origin, password, localCapability, model, nativeSessionID, knownAnchor string) (*PrivateInteractiveBridge, error) {
	if control == nil || !validCapability(password) || !validCapability(localCapability) || password == localCapability ||
		!validOpenCodeID(nativeSessionID, "ses_") || (knownAnchor != "" && !validOpenCodeID(knownAnchor, "msg_")) {
		return nil, errWorkspaceInteractive
	}
	client, e := newOpenCodeServerClient(origin, password, model)
	if e != nil {
		return nil, e
	}
	return &PrivateInteractiveBridge{control: control, native: &openCodeServerSession{client: client, id: nativeSessionID},
		canaries: [][]byte{[]byte(password), []byte("opencode:" + password), []byte(localCapability)}, anchor: knownAnchor}, nil
}

func (b *PrivateInteractiveBridge) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.native != nil {
		b.native.client.close()
		b.native = nil
	}
	for _, c := range b.canaries {
		clear(c)
	}
	b.canaries = nil
	b.positivePermissionReceipt = nil
}

func (b *PrivateInteractiveBridge) setFirstAnchor(id string) {
	if b.anchor == "" {
		b.anchor = id
	}
}

// PollCommand handles at most one exact ordered durable action. A lost
// native response is NEVER permission to send again. It reconciles
// only an independently positive read-only message receipt (or an
// already positively observed native reply held by this same bridge).
// A permission with no retained positive evidence remains indeterminate.
func (b *PrivateInteractiveBridge) PollCommand(ctx context.Context) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.native == nil || ctx.Err() != nil {
		return false, errWorkspaceInteractive
	}
	if b.positivePermissionReceipt != nil {
		// Retry only a positively witnessed receipt, never the action.
		if _, e := b.control.ObservePermission(ctx, *b.positivePermissionReceipt); e != nil {
			return false, e
		}
		b.positivePermissionReceipt = nil
		return true, nil
	}
	claimed, e := b.control.ClaimedMessage(ctx)
	if e != nil {
		return false, e
	}
	if claimed != nil {
		b.setFirstAnchor(claimed.RuntimeMessageID)
		receipt, e := b.native.readAdmittedPrompt(ctx, claimed.RuntimeMessageID)
		if e != nil || receipt == nil {
			return false, interactive.ErrAmbiguous
		}
		if _, e = b.control.ObserveMessage(ctx, wire.MessageReceipt{ID: claimed.ID, RuntimeMessageID: receipt.id, Text: receipt.text}); e != nil {
			return false, e
		}
		return true, nil
	}
	d, e := b.control.Claim(ctx)
	if e != nil || d == nil {
		return false, e
	}
	if d.Message != nil {
		m := d.Message
		b.setFirstAnchor(m.RuntimeMessageID)
		if time.Now().UnixMilli() >= m.ExpiresMillis || b.control.CheckClaim(ctx, wire.ClaimCheck{ID: m.ID, Kind: "message"}) != nil ||
			ctx.Err() != nil || time.Now().UnixMilli() >= m.ExpiresMillis {
			return false, interactive.ErrAmbiguous
		}
		// prompt verifies exact response id/session/type/text. Never
		// retry POST on error, absence or uncertain source admission.
		if e = b.native.prompt(ctx, m.RuntimeMessageID, m.Text); e != nil {
			return false, interactive.ErrAmbiguous
		}
		if _, e = b.control.ObserveMessage(ctx, wire.MessageReceipt{ID: m.ID, RuntimeMessageID: m.RuntimeMessageID, Text: m.Text}); e != nil {
			return false, e
		}
		return true, nil
	}
	p := d.Permission
	if p == nil {
		return false, wire.ErrInvalid
	}
	native := interactive.PermissionDelivery{ID: p.ID, PermissionID: p.PermissionID, Sequence: p.Sequence, Request: interactive.ReadPermission{RuntimeID: p.Request.RuntimeID, Resources: p.Request.Resources}, Decision: p.Decision, ExpiresMillis: p.ExpiresMillis}
	e = b.native.replyQualifiedReadPermission(ctx, native, b.canaries, func(callCtx context.Context) error {
		return b.control.CheckClaim(callCtx, wire.ClaimCheck{ID: p.ID, Kind: "permission"})
	})
	if e != nil {
		return false, interactive.ErrAmbiguous
	}
	// The exact native 204 has been observed. Keep it only in this
	// trusted process until the control ACKs. If this witness is lost on
	// process death, no native retry is permitted.
	b.positivePermissionReceipt = &wire.PermissionReceipt{ID: p.ID, PermissionID: p.PermissionID, Request: p.Request, Decision: p.Decision}
	if _, e = b.control.ObservePermission(ctx, *b.positivePermissionReceipt); e != nil {
		return false, e
	}
	b.positivePermissionReceipt = nil
	return true, nil
}

// PublishPending reads actual native state; source events by themselves
// never establish permission identity. Reject an unqualified request
// rather than silently asking the owner to approve misleading data.
func (b *PrivateInteractiveBridge) PublishPending(ctx context.Context) ([]wire.Registered, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.native == nil {
		return nil, errWorkspaceInteractive
	}
	pending, e := b.native.pending(ctx)
	if e != nil {
		return nil, e
	}
	requests := make([]wire.ReadRequest, 0, len(pending))
	for _, p := range pending {
		projected, e := projectOpenCodeReadPermission(p, b.canaries)
		if e != nil {
			return nil, e
		}
		requests = append(requests, wire.ReadRequest{RuntimeID: projected.runtimeID, Action: "read", Resources: projected.resources})
	}
	out := make([]wire.Registered, 0, len(requests))
	for _, p := range requests {
		registered, e := b.control.RegisterPermission(ctx, p)
		if e != nil {
			return nil, e
		}
		out = append(out, registered)
	}
	return out, nil
}

// ReconcileCompleted publishes whole messages from an actual bounded
// snapshot and advances its VOLATILE known anchor only after each
// authenticated durable ACK. Stable message source IDs deduplicate on
// loss of response. A process restart requires the separately durable
// trusted anchor; this is not a full resumable session lifecycle.
func (b *PrivateInteractiveBridge) ReconcileCompleted(ctx context.Context) (int, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.native == nil || b.anchor == "" {
		return 0, false, errOpenCodeHistoryGap
	}
	snapshot, e := b.native.recentMessages(ctx)
	if e != nil {
		return 0, false, e
	}
	plan, e := planCompletedOpenCodeMessages(b.anchor, snapshot)
	if e != nil {
		return 0, false, e
	}
	for _, m := range plan.messages {
		id, ok := strings.CutPrefix(m.source, "assistant-message:")
		if !ok {
			return 0, false, errOpenCodeHistoryGap
		}
		if _, e = b.control.Append(ctx, wire.Completed{MessageID: id, Parts: m.parts}); e != nil {
			return 0, false, e
		}
	}
	advanced := plan.anchor != b.anchor
	b.anchor = plan.anchor
	return len(plan.messages), advanced, nil
}
