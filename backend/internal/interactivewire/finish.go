package interactivewire

import (
	"context"
	"strings"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
)

const (
	FinishProbePath  = "/internal/interactive/v1/finish-probe"
	FinishIdlePath   = "/internal/interactive/v1/finish-idle"
	FinishAcceptPath = "/internal/interactive/v1/finish-accept"
)

type FinishChallenge struct {
	NativeRevision  int64  `json:"nativeRevision"`
	EventSequence   int64  `json:"eventSequence"`
	CommandSequence int64  `json:"commandSequence"`
	Anchor          string `json:"anchor"`
}

func (FinishChallenge) String() string   { return "[private finish challenge]" }
func (FinishChallenge) GoString() string { return "[private finish challenge]" }
func (c FinishChallenge) Valid() bool {
	return c.NativeRevision >= 3 && c.EventSequence >= 0 && c.CommandSequence > 0 && nativeMessage.MatchString(c.Anchor) && !strings.HasPrefix(c.Anchor, "msg_dg_")
}
func (c FinishChallenge) Journal() interactive.FinishChallenge {
	return interactive.FinishChallenge{NativeRevision: c.NativeRevision, EventSequence: c.EventSequence, CommandSequence: c.CommandSequence, Anchor: c.Anchor}
}

type FinishStatus struct {
	ReadyID       uuid.UUID  `json:"readyId"`
	RequestID     *uuid.UUID `json:"requestId"`
	State         string     `json:"state"`
	ExpiresMillis int64      `json:"expiresMillis"`
}

func (s FinishStatus) Valid() bool {
	if s.ReadyID == uuid.Nil || s.ExpiresMillis <= 0 {
		return false
	}
	switch s.State {
	case "ready":
		return s.RequestID == nil
	case "requested", "accepted":
		return s.RequestID != nil && *s.RequestID != uuid.Nil
	default:
		return false
	}
}

type FinishProbe struct {
	Challenge FinishChallenge `json:"challenge"`
	Status    *FinishStatus   `json:"status"`
}
type FinishProbeResponse struct {
	Probe *FinishProbe `json:"probe"`
}
type FinishAcceptance struct {
	Challenge FinishChallenge `json:"challenge"`
	ReadyID   uuid.UUID       `json:"readyId"`
	RequestID uuid.UUID       `json:"requestId"`
}

func (a FinishAcceptance) Valid() bool {
	return a.Challenge.Valid() && a.ReadyID != uuid.Nil && a.RequestID != uuid.Nil
}
func ProjectFinishStatus(s interactive.FinishStatus) FinishStatus {
	return FinishStatus{s.ReadyID, s.RequestID, s.State, s.ExpiresMillis}
}
func ProjectFinishProbe(p *interactive.FinishProbe) FinishProbeResponse {
	if p == nil {
		return FinishProbeResponse{}
	}
	out := FinishProbe{Challenge: FinishChallenge{p.Challenge.NativeRevision, p.Challenge.EventSequence, p.Challenge.CommandSequence, p.Challenge.Anchor}}
	if p.Status != nil {
		s := ProjectFinishStatus(*p.Status)
		out.Status = &s
	}
	return FinishProbeResponse{&out}
}
func (c *Client) ProbeFinish(ctx context.Context) (*FinishProbe, error) {
	var out FinishProbeResponse
	e := c.call(ctx, FinishProbePath, Empty{}, &out)
	if e != nil {
		return nil, e
	}
	if out.Probe != nil && (!out.Probe.Challenge.Valid() || (out.Probe.Status != nil && !out.Probe.Status.Valid())) {
		return nil, interactive.ErrUnavailable
	}
	return out.Probe, nil
}
func (c *Client) ObserveIdle(ctx context.Context, ch FinishChallenge) (FinishStatus, error) {
	var out FinishStatus
	if !ch.Valid() {
		return out, ErrInvalid
	}
	e := c.call(ctx, FinishIdlePath, ch, &out)
	if e != nil {
		return FinishStatus{}, e
	}
	if !out.Valid() {
		return FinishStatus{}, interactive.ErrUnavailable
	}
	return out, nil
}
func (c *Client) AcceptFinish(ctx context.Context, p FinishAcceptance) (FinishStatus, error) {
	var out FinishStatus
	if !p.Valid() {
		return out, ErrInvalid
	}
	e := c.call(ctx, FinishAcceptPath, p, &out)
	if e != nil {
		return FinishStatus{}, e
	}
	if !out.Valid() || out.State != "accepted" || out.ReadyID != p.ReadyID || out.RequestID == nil || *out.RequestID != p.RequestID {
		return FinishStatus{}, interactive.ErrUnavailable
	}
	return out, nil
}
