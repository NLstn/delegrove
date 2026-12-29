package interactivewire

import (
	"context"
	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"regexp"
)

const (
	InitialMessagePath = "/internal/interactive/v1/initial-message"
	NativeBeginPath    = "/internal/interactive/v1/native-begin"
	NativeBindPath     = "/internal/interactive/v1/native-bind"
	NativeReadPath     = "/internal/interactive/v1/native-read"
	NativeAnchorPath   = "/internal/interactive/v1/native-anchor"
	NativeAdvancePath  = "/internal/interactive/v1/native-advance"
)

var nativeSession = regexp.MustCompile("^ses_[a-zA-Z0-9_-]{1,124}$")

// Bound is a private runtime identity, not an owner/team selector.
// The handler independently compares it to its encrypted durable binding.
type Bound struct {
	SessionID string `json:"sessionId"`
	Request   any    `json:"request"`
}

func (b Bound) Valid() bool { return nativeSession.MatchString(b.SessionID) && b.Request != nil }

type Creation struct {
	ID uuid.UUID `json:"id"`
}
type Binding struct {
	ID        uuid.UUID `json:"id"`
	SessionID string    `json:"sessionId"`
}

func (b Binding) Valid() bool { return b.ID != uuid.Nil && nativeSession.MatchString(b.SessionID) }

type NativeView struct {
	CreationID        uuid.UUID `json:"creationId"`
	SessionID         string    `json:"sessionId"`
	Anchor            string    `json:"anchor"`
	Revision          int64     `json:"revision"`
	LastEventSequence int64     `json:"lastEventSequence"`
}

func (NativeView) String() string   { return "[private native checkpoint]" }
func (NativeView) GoString() string { return "[private native checkpoint]" }
func (v NativeView) Valid() bool {
	return v.CreationID != uuid.Nil && nativeSession.MatchString(v.SessionID) && v.LastEventSequence >= 0 && ((v.Revision == 1 && v.Anchor == "") || (v.Revision >= 2 && nativeMessage.MatchString(v.Anchor)))
}

type NativeState struct {
	Session *NativeView `json:"session"`
}
type EventReceipt struct {
	MessageID string `json:"messageId"`
	Sequence  int64  `json:"sequence"`
}
type Advance struct {
	Revision  int64          `json:"revision"`
	OldAnchor string         `json:"oldAnchor"`
	NewAnchor string         `json:"newAnchor"`
	Receipts  []EventReceipt `json:"receipts"`
}

func (a Advance) Journal() interactive.NativeAdvance {
	receipts := make([]interactive.NativeEventReceipt, len(a.Receipts))
	for i, r := range a.Receipts {
		receipts[i] = interactive.NativeEventReceipt{MessageID: r.MessageID, Sequence: r.Sequence}
	}
	return interactive.NativeAdvance{Revision: a.Revision, OldAnchor: a.OldAnchor, NewAnchor: a.NewAnchor, Receipts: receipts}
}
func ProjectNative(v interactive.NativeSessionView) NativeView {
	return NativeView{v.CreationID, v.RuntimeID, v.Anchor, v.Revision, v.LastEventSequence}
}
func (c *Client) ForNativeSession(id string) (*Client, error) {
	if c == nil || !nativeSession.MatchString(id) {
		return nil, ErrInvalid
	}
	out := *c
	out.sessionID = id
	return &out, nil
}
func (c *Client) BeginNative(ctx context.Context) (uuid.UUID, error) {
	var out Creation
	e := c.call(ctx, NativeBeginPath, Empty{}, &out)
	if e != nil {
		return uuid.Nil, e
	}
	if out.ID == uuid.Nil {
		return uuid.Nil, interactive.ErrUnavailable
	}
	return out.ID, nil
}
func (c *Client) BindNative(ctx context.Context, p Binding) (NativeView, error) {
	var out NativeView
	if !p.Valid() {
		return out, ErrInvalid
	}
	e := c.call(ctx, NativeBindPath, p, &out)
	if e != nil {
		return NativeView{}, e
	}
	if !out.Valid() || out.CreationID != p.ID || out.SessionID != p.SessionID {
		return NativeView{}, interactive.ErrUnavailable
	}
	return out, nil
}
func (c *Client) ReadNative(ctx context.Context) (*NativeView, error) {
	var out NativeState
	e := c.call(ctx, NativeReadPath, Empty{}, &out)
	if e != nil {
		return nil, e
	}
	if out.Session != nil && !out.Session.Valid() {
		return nil, interactive.ErrUnavailable
	}
	return out.Session, nil
}
func (c *Client) EnsureAnchor(ctx context.Context) (NativeView, error) {
	var out NativeView
	e := c.call(ctx, NativeAnchorPath, Empty{}, &out)
	if e != nil {
		return NativeView{}, e
	}
	if !out.Valid() || out.SessionID != c.sessionID {
		return NativeView{}, interactive.ErrUnavailable
	}
	return out, nil
}
func (c *Client) AdvanceAnchor(ctx context.Context, p Advance) (NativeView, error) {
	var out NativeView
	e := c.call(ctx, NativeAdvancePath, p, &out)
	if e != nil {
		return NativeView{}, e
	}
	if !out.Valid() || out.SessionID != c.sessionID || out.Revision != p.Revision+1 || out.Anchor != p.NewAnchor {
		return NativeView{}, interactive.ErrUnavailable
	}
	return out, nil
}

// AdmitInitialMessage has no input text or caller idempotency key. Only
// current private control may derive the originally approved prompt.
func (c *Client) AdmitInitialMessage(ctx context.Context) (Status, error) {
	var out Status
	e := c.call(ctx, InitialMessagePath, Empty{}, &out)
	if e != nil {
		return Status{}, e
	}
	if out.ID == uuid.Nil || out.Sequence != 1 || out.ExpiresMillis <= 0 {
		return Status{}, interactive.ErrUnavailable
	}
	switch out.State {
	case "queued", "claimed", "acknowledged", "indeterminate":
		return out, nil
	default:
		return Status{}, interactive.ErrDenied
	}
}
