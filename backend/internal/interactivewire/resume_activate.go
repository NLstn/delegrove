package interactivewire

import (
	"context"
	"strings"
	"time"

	"github.com/nlstn/delegrove/backend/internal/interactive"
)

const NativeResumeActivatePath = "/internal/interactive/v1/native-resume-activate"
const NativeResumeOriginIdlePath = "/internal/interactive/v1/native-resume-origin-idle"

// NativeResumeActivated contains only the exact current bound native
// projection and command origin for the authenticated private bridge.
type NativeResumeActivated struct {
	Native                NativeView `json:"native"`
	OriginCommandSequence int64      `json:"originCommandSequence"`
}

func (a NativeResumeActivated) Valid() bool {
	return a.Native.Valid() && a.Native.Revision == 2 && a.OriginCommandSequence > 0
}

func (a NativeResumeActivated) String() string   { return "[private native resume activation]" }
func (a NativeResumeActivated) GoString() string { return "[private native resume activation]" }

// ActivateNativeResume may follow only the exact acknowledged transfer
// of this client, once. No successful ACK or initialization may be
// inferred from a failed response; this state cannot be retried by a
// copied client or by falling back to ordinary native creation.
func (c *Client) ActivateNativeResume(ctx context.Context, receipt NativeResumeAckReceipt) (NativeResumeActivated, error) {
	var zero NativeResumeActivated
	if c == nil || c.http == nil || c.resumeAttempt == nil || c.sessionID != "" || !receipt.Valid() {
		return zero, ErrInvalid
	}
	attempt := c.resumeAttempt
	attempt.mu.Lock()
	exact := attempt.received && attempt.acknowledged && attempt.ackReceipt == receipt && time.Now().UnixMilli() < attempt.footer.ConfirmByMillis
	header := attempt.header
	attempt.mu.Unlock()
	if !exact || !attempt.activationUsed.CompareAndSwap(false, true) {
		return zero, ErrInvalid
	}
	var out NativeResumeActivated
	if e := c.call(ctx, NativeResumeActivatePath, receipt, &out); e != nil {
		return zero, e
	}
	if !out.Valid() || out.Native.CreationID != receipt.DeliveryID || out.Native.SessionID != header.RuntimeID || out.Native.Anchor != header.Anchor {
		return zero, interactive.ErrUnavailable
	}
	return out, nil
}

type OriginIdle struct {
	Revision        int64  `json:"revision"`
	EventSequence   int64  `json:"eventSequence"`
	CommandSequence int64  `json:"commandSequence"`
	Anchor          string `json:"anchor"`
}

func (p OriginIdle) Valid() bool {
	return p.Revision == 2 && p.EventSequence >= 0 && p.CommandSequence > 0 && nativeMessage.MatchString(p.Anchor) && !strings.HasPrefix(p.Anchor, "msg_dg_")
}
func (p OriginIdle) Journal() interactive.NativeOriginIdleWitness {
	return interactive.NativeOriginIdleWitness{Revision: p.Revision, EventSequence: p.EventSequence, CommandSequence: p.CommandSequence, Anchor: p.Anchor}
}
func (c *Client) ConfirmResumeOriginIdle(ctx context.Context, p OriginIdle) (NativeView, error) {
	var out NativeView
	if !p.Valid() {
		return out, ErrInvalid
	}
	e := c.call(ctx, NativeResumeOriginIdlePath, p, &out)
	if e != nil {
		return NativeView{}, e
	}
	if !out.Valid() || out.SessionID != c.sessionID || out.Revision != 3 || out.Anchor != p.Anchor || out.LastEventSequence != p.EventSequence {
		return NativeView{}, interactive.ErrUnavailable
	}
	return out, nil
}
