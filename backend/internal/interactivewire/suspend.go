package interactivewire

import (
	"context"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
)

const (
	SuspendProbePath   = "/internal/interactive/v1/suspend-probe"
	SuspendCapturePath = "/internal/interactive/v1/suspend-capture"
	// A strict base64 representation of at most the native raw limit,
	// plus the fixed bounded request envelope (IDs and session ID).
	MaxCaptureBody = ((interactive.NativeCheckpointLimit+2)/3)*4 + 1024
)

type SuspendReservation struct {
	ReadyID           uuid.UUID `json:"readyId"`
	RequestID         uuid.UUID `json:"requestId"`
	CheckpointID      uuid.UUID `json:"checkpointId"`
	CaptureByMillis   int64     `json:"captureByMillis"`
	RetainUntilMillis int64     `json:"retainUntilMillis"`
}

func (r SuspendReservation) Valid() bool {
	return r.ReadyID != uuid.Nil && r.RequestID != uuid.Nil && r.CheckpointID != uuid.Nil && r.CaptureByMillis > 0 && r.RetainUntilMillis >= r.CaptureByMillis
}

type SuspendProbe struct {
	Reservation SuspendReservation `json:"reservation"`
	Challenge   FinishChallenge    `json:"challenge"`
}

func (p SuspendProbe) Valid() bool { return p.Reservation.Valid() && p.Challenge.Valid() }

type SuspendProbeResponse struct {
	Probe *SuspendProbe `json:"probe"`
}
type SuspendCapture struct {
	RequestID    uuid.UUID `json:"requestId"`
	CheckpointID uuid.UUID `json:"checkpointId"`
	Export       []byte    `json:"export"`
}

func (SuspendCapture) String() string   { return "[private native checkpoint export]" }
func (SuspendCapture) GoString() string { return "[private native checkpoint export]" }
func (s SuspendCapture) Valid() bool {
	return s.RequestID != uuid.Nil && s.CheckpointID != uuid.Nil && len(s.Export) > 0 && len(s.Export) <= interactive.NativeCheckpointLimit
}

type SuspendCaptureReceipt struct {
	CheckpointID   uuid.UUID `json:"checkpointId"`
	CapturedMillis int64     `json:"capturedMillis"`
	ExpiresMillis  int64     `json:"expiresMillis"`
}

func (r SuspendCaptureReceipt) Valid() bool {
	return r.CheckpointID != uuid.Nil && r.CapturedMillis > 0 && r.ExpiresMillis > r.CapturedMillis
}
func ProjectSuspendProbe(p *interactive.SuspendProbe) SuspendProbeResponse {
	if p == nil {
		return SuspendProbeResponse{}
	}
	r, ch := p.Reservation, p.Challenge
	return SuspendProbeResponse{&SuspendProbe{SuspendReservation{r.ReadyID, r.RequestID, r.CheckpointID, r.CaptureByMillis, r.RetainUntilMillis}, FinishChallenge{ch.NativeRevision, ch.EventSequence, ch.CommandSequence, ch.Anchor}}}
}
func ProjectSuspendCapture(r interactive.SuspendCaptureReceipt) SuspendCaptureReceipt {
	return SuspendCaptureReceipt{r.CheckpointID, r.CapturedMillis, r.ExpiresMillis}
}
func (c *Client) ProbeSuspend(ctx context.Context) (*SuspendProbe, error) {
	var out SuspendProbeResponse
	if e := c.call(ctx, SuspendProbePath, Empty{}, &out); e != nil {
		return nil, e
	}
	if out.Probe != nil && !out.Probe.Valid() {
		return nil, interactive.ErrUnavailable
	}
	return out.Probe, nil
}
func (c *Client) CaptureSuspend(ctx context.Context, p SuspendCapture) (SuspendCaptureReceipt, error) {
	var out SuspendCaptureReceipt
	if !p.Valid() {
		return out, ErrInvalid
	}
	if e := c.call(ctx, SuspendCapturePath, p, &out); e != nil {
		return SuspendCaptureReceipt{}, e
	}
	if !out.Valid() || out.CheckpointID != p.CheckpointID {
		return SuspendCaptureReceipt{}, interactive.ErrUnavailable
	}
	return out, nil
}

// SuspendStopPath only returns short-lived authorization to ask the bound,
// still-quiet native process to exit. Nothing on this endpoint stops a
// process, reclaims storage, settles usage, or claims successful suspension.
const SuspendStopPath = "/internal/interactive/v1/suspend-stop"

type SuspendStopRequest struct {
	RequestID uuid.UUID             `json:"requestId"`
	Capture   SuspendCaptureReceipt `json:"capture"`
	Challenge FinishChallenge       `json:"challenge"`
}

func (s SuspendStopRequest) Valid() bool {
	return s.RequestID != uuid.Nil && s.Capture.Valid() && s.Challenge.Valid()
}

type SuspendStopAuthorization struct {
	CheckpointID     uuid.UUID `json:"checkpointId"`
	AuthorizedMillis int64     `json:"authorizedMillis"`
	StopByMillis     int64     `json:"stopByMillis"`
}

func (s SuspendStopAuthorization) Valid() bool {
	return s.CheckpointID != uuid.Nil && s.AuthorizedMillis > 0 && s.StopByMillis > s.AuthorizedMillis && s.StopByMillis-s.AuthorizedMillis <= 15000
}
func ProjectSuspendStop(r interactive.SuspendStopAuthorization) SuspendStopAuthorization {
	return SuspendStopAuthorization{r.CheckpointID, r.AuthorizedMillis, r.StopByMillis}
}
func (r SuspendCaptureReceipt) Journal() interactive.SuspendCaptureReceipt {
	return interactive.SuspendCaptureReceipt{CheckpointID: r.CheckpointID, CapturedMillis: r.CapturedMillis, ExpiresMillis: r.ExpiresMillis}
}
func (c *Client) AuthorizeSuspendStop(ctx context.Context, p SuspendStopRequest) (SuspendStopAuthorization, error) {
	var out SuspendStopAuthorization
	if !p.Valid() {
		return out, ErrInvalid
	}
	if e := c.call(ctx, SuspendStopPath, p, &out); e != nil {
		return SuspendStopAuthorization{}, e
	}
	if !out.Valid() || out.CheckpointID != p.Capture.CheckpointID || out.AuthorizedMillis < p.Capture.CapturedMillis || out.StopByMillis > p.Capture.ExpiresMillis {
		return SuspendStopAuthorization{}, interactive.ErrUnavailable
	}
	return out, nil
}
