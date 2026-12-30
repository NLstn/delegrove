package runner

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
)

// PrivateInteractiveBridge manages exactly one durably bound native
// session under the independently authenticated outbound control client.
// Production dispatch and explicit finish remain disabled.
type PrivateInteractiveBridge struct {
	mu                        sync.Mutex
	control                   *wire.Client
	native                    *openCodeServerSession
	canaries                  [][]byte
	positivePermissionReceipt *wire.PermissionReceipt
	restored                  bool
}

func (*PrivateInteractiveBridge) String() string   { return "[private interactive bridge]" }
func (*PrivateInteractiveBridge) GoString() string { return "[private interactive bridge]" }

func NewPrivateInteractiveBridge(ctx context.Context, control *wire.Client, origin, password, localCapability, model string) (*PrivateInteractiveBridge, error) {
	if control == nil || !validCapability(password) || !validCapability(localCapability) || password == localCapability {
		return nil, errWorkspaceInteractive
	}
	client, e := newOpenCodeServerClient(origin, password, model)
	if e != nil {
		return nil, e
	}
	success := false
	defer func() {
		if !success {
			client.close()
		}
	}()
	view, e := control.ReadNative(ctx)
	if e != nil {
		return nil, e
	}
	// Authenticated source state must agree with the durable control
	// binding. This is a prerequisite, never a way to infer an ID.
	// Callers must also wait for the launcher's readiness barrier.
	var listed struct{ Data []struct{ ID string } }
	if e = client.jsonCall(ctx, "GET", "/api/session", nil, 200, &listed); e != nil || listed.Data == nil {
		return nil, ErrInteractiveNotReady
	}
	if view == nil {
		if len(listed.Data) != 0 {
			return nil, interactive.ErrAmbiguous
		}
		intent, e := control.BeginNative(ctx)
		if e != nil {
			return nil, e
		}
		// Once the intent is committed, no new create is permitted even
		// if the POST or receipt is lost. No inference from GET lists.
		created, e := client.create(ctx)
		if e != nil {
			return nil, interactive.ErrAmbiguous
		}
		bound, e := control.BindNative(ctx, wire.Binding{ID: intent, SessionID: created.id})
		if e != nil {
			return nil, e
		}
		view = &bound
	} else if len(listed.Data) != 1 || listed.Data[0].ID != view.SessionID {
		return nil, interactive.ErrAmbiguous
	}
	bound, e := control.ForNativeSession(view.SessionID)
	if e != nil {
		return nil, e
	}
	success = true
	return &PrivateInteractiveBridge{control: bound, native: &openCodeServerSession{client: client, id: view.SessionID},
		canaries: [][]byte{[]byte(password), []byte("opencode:" + password), []byte(localCapability)}}, nil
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
	if _, e := b.control.EnsureAnchor(ctx); e != nil {
		return false, e
	}
	claimed, e := b.control.ClaimedMessage(ctx)
	if e != nil {
		return false, e
	}
	if claimed != nil {
		receipt, e := b.native.readAdmittedPrompt(ctx, claimed.RuntimeMessageID)
		if e != nil || receipt == nil {
			return false, interactive.ErrAmbiguous
		}
		if _, e = b.control.ObserveMessage(ctx, wire.MessageReceipt{ID: claimed.ID, RuntimeMessageID: receipt.id, Text: receipt.text}); e != nil {
			return false, e
		}
		if _, e = b.control.EnsureAnchor(ctx); e != nil {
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
		if _, e = b.control.EnsureAnchor(ctx); e != nil {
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

// ReconcileCompleted uses the durable control checkpoint every time,
// including after process restart or a lost advance acknowledgement.
// Appends use stable source IDs; only the full ordered set of durable
// sequence receipts can move the anchor. No partial native deltas.
func (b *PrivateInteractiveBridge) ReconcileCompleted(ctx context.Context) (int, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.native == nil {
		return 0, false, errOpenCodeHistoryGap
	}
	view, e := b.control.EnsureAnchor(ctx)
	if e != nil {
		return 0, false, e
	}
	if view.Anchor == "" {
		return 0, false, errOpenCodeHistoryGap
	}
	snapshot, e := b.native.recentMessages(ctx)
	if e != nil {
		return 0, false, e
	}
	plan, e := planCompletedOpenCodeMessages(view.Anchor, snapshot)
	if e != nil {
		return 0, false, e
	}
	receipts := make([]wire.EventReceipt, 0, len(plan.messages))
	for _, m := range plan.messages {
		id, ok := strings.CutPrefix(m.source, "assistant-message:")
		if !ok {
			return 0, false, errOpenCodeHistoryGap
		}
		ack, e := b.control.Append(ctx, wire.Completed{MessageID: id, Parts: m.parts})
		if e != nil {
			return 0, false, e
		}
		receipts = append(receipts, wire.EventReceipt{MessageID: id, Sequence: ack.Sequence})
	}
	if plan.anchor == view.Anchor {
		return 0, false, nil
	}
	if _, e = b.control.AdvanceAnchor(ctx, wire.Advance{Revision: view.Revision, OldAnchor: view.Anchor, NewAnchor: plan.anchor, Receipts: receipts}); e != nil {
		return 0, false, e
	}
	return len(receipts), true, nil
}

// ReviewFinish proves the newest actual native state is settled idle
// after the trusted control supplies a command/event checkpoint challenge.
// Ready is only a UI affordance, not task success. A positively requested
// owner finish is accepted only from a new witness AFTER the explicit
// request was already visible to this bridge. No automatically successful
// exit for an idle/failed/interrupted native turn.
func (b *PrivateInteractiveBridge) ReviewFinish(ctx context.Context) (*wire.FinishStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.native == nil || ctx.Err() != nil {
		return nil, errWorkspaceInteractive
	}
	probe, e := b.control.ProbeFinish(ctx)
	if e != nil || probe == nil {
		return nil, e
	}
	snapshot, e := b.native.recentMessages(ctx)
	if e != nil {
		return nil, e
	}
	// The newest native entry must itself be the witnessed idle anchor.
	// An older idle in a snapshot with a newer still-active prompt does
	// not prove readiness. Any recognized settled outcome is safe for the
	// owner to explicitly finish; it does not assert task correctness.
	if len(snapshot) == 0 || snapshot[0].id != probe.Challenge.Anchor || snapshot[0].kind != "idle" ||
		(snapshot[0].outcome != "succeeded" && snapshot[0].outcome != "failed" && snapshot[0].outcome != "interrupted") {
		return nil, nil
	}
	pending, e := b.native.pending(ctx)
	if e != nil {
		return nil, e
	}
	if len(pending) != 0 {
		return nil, nil
	}
	if probe.Status != nil && probe.Status.State == "accepted" {
		return probe.Status, nil
	}
	if probe.Status != nil && probe.Status.State == "requested" {
		if probe.Status.RequestID == nil {
			return nil, interactive.ErrDenied
		}
		v, e := b.control.AcceptFinish(ctx, wire.FinishAcceptance{Challenge: probe.Challenge, ReadyID: probe.Status.ReadyID, RequestID: *probe.Status.RequestID})
		if e != nil {
			return nil, e
		}
		return &v, nil
	}
	v, e := b.control.ObserveIdle(ctx, probe.Challenge)
	if e != nil {
		return nil, e
	}
	return &v, nil
}

// ReviewSuspend is the private synthetic qualification entrypoint for
// reserving/capturing only. It never signals stop or changes execution
// outcome. The currently installed worker loop does not call it until
// the independent stop/reclaim path is qualified.
func (b *PrivateInteractiveBridge) ReviewSuspend(ctx context.Context) (*wire.SuspendCaptureReceipt, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.native == nil || b.restored || ctx.Err() != nil {
		return nil, errWorkspaceInteractive
	}
	p, e := b.control.ProbeSuspend(ctx)
	if e != nil || p == nil {
		return nil, e
	}
	// Observe the actual latest idle and no live pending requests before
	// and after the read-only export. The current authorized reservation
	// still independently gates candidate persistence in control.

	ok, e := b.suspendQuiet(ctx, p.Challenge)
	if e != nil || !ok {
		return nil, e
	}
	raw, e := b.native.exportCheckpoint(ctx)
	if e != nil {
		return nil, e
	}
	defer clear(raw)
	ok, e = b.suspendQuiet(ctx, p.Challenge)
	if e != nil || !ok {
		return nil, e
	}
	captured, e := b.control.CaptureSuspend(ctx, wire.SuspendCapture{RequestID: p.Reservation.RequestID, CheckpointID: p.Reservation.CheckpointID, Export: raw})
	if e != nil {
		return nil, e
	}
	if captured.CapturedMillis >= p.Reservation.CaptureByMillis || captured.ExpiresMillis > p.Reservation.RetainUntilMillis {
		return nil, interactive.ErrUnavailable
	}
	return &captured, nil
}

// suspendQuiet must inspect the latest actual successful idle message
// and pending queue, not merely an old encrypted journal challenge.
func (b *PrivateInteractiveBridge) suspendQuiet(ctx context.Context, ch wire.FinishChallenge) (bool, error) {
	snapshot, e := b.native.recentMessages(ctx)
	if e != nil {
		return false, e
	}
	if len(snapshot) == 0 || snapshot[0].id != ch.Anchor || snapshot[0].kind != "idle" || snapshot[0].outcome != "succeeded" {
		return false, nil
	}
	pending, e := b.native.pending(ctx)
	if e != nil {
		return false, e
	}
	return len(pending) == 0, nil
}

// ReviewSuspendStop is the second private qualification step. It
// accepts a capture receipt, obtains the current challenge again and
// positively checks the latest native idle AFTER that durable capture.
// Even a successful authorization is not a process-stop receipt. The
// installed run loop never calls this until settlement is implemented.
func (b *PrivateInteractiveBridge) ReviewSuspendStop(ctx context.Context, captured wire.SuspendCaptureReceipt) (*wire.SuspendStopAuthorization, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.native == nil || b.restored || ctx.Err() != nil || !captured.Valid() {
		return nil, errWorkspaceInteractive
	}
	p, e := b.control.ProbeSuspend(ctx)
	if e != nil || p == nil {
		return nil, e
	}
	if captured.CheckpointID != p.Reservation.CheckpointID || captured.CapturedMillis >= p.Reservation.CaptureByMillis ||
		captured.ExpiresMillis > p.Reservation.RetainUntilMillis || time.Now().UnixMilli() >= p.Reservation.CaptureByMillis {
		return nil, interactive.ErrConflict
	}
	ok, e := b.suspendQuiet(ctx, p.Challenge)
	if e != nil || !ok {
		return nil, e
	}
	authorized, e := b.control.AuthorizeSuspendStop(ctx, wire.SuspendStopRequest{RequestID: p.Reservation.RequestID, Capture: captured, Challenge: p.Challenge})
	if e != nil {
		return nil, e
	}
	if authorized.StopByMillis > p.Reservation.CaptureByMillis || time.Now().UnixMilli() >= authorized.StopByMillis {
		return nil, interactive.ErrConflict
	}
	return &authorized, nil
}
