package managementwire

import (
	"encoding/json"
	"math"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
)

type Failure struct {
	Code string `json:"code"`
}
type MessageStatus struct {
	ID            uuid.UUID `json:"id"`
	Sequence      int64     `json:"sequence"`
	State         string    `json:"state"`
	ExpiresMillis int64     `json:"expiresMillis"`
}

func commandState(s string) bool {
	switch s {
	case "queued", "claimed", "acknowledged", "expired", "indeterminate":
		return true
	}
	return false
}
func (s MessageStatus) Valid(id uuid.UUID) bool {
	return s.ID == id && id != uuid.Nil && s.Sequence > 0 && commandState(s.State) && s.ExpiresMillis > 0
}
func ProjectMessage(s interactive.MessageStatus) MessageStatus {
	return MessageStatus{s.ID, s.Sequence, s.State, s.ExpiresMillis}
}

type Permission struct {
	ID            uuid.UUID  `json:"id"`
	Action        string     `json:"action"`
	Resources     []string   `json:"resources"`
	ExpiresMillis int64      `json:"expiresMillis"`
	State         string     `json:"state"`
	DecisionID    *uuid.UUID `json:"decisionId"`
}

func (p Permission) Valid(id uuid.UUID) bool {
	if p.ID != id || id == uuid.Nil || p.Action != "read" || p.ExpiresMillis <= 0 {
		return false
	}
	if p.State == "pending" {
		return p.DecisionID == nil && interactive.ValidReadResources(p.Resources)
	}
	if len(p.Resources) != 0 {
		return false
	}
	if p.DecisionID == nil {
		return p.State == "expired"
	}
	return *p.DecisionID != uuid.Nil && commandState(p.State)
}
func ProjectPermission(p interactive.PermissionView) Permission {
	return Permission{p.ID, p.Action, append([]string(nil), p.Resources...), p.ExpiresMillis, p.State, p.DecisionID}
}

type PendingPermissions struct {
	Items []Permission `json:"items"`
}

func (p PendingPermissions) Valid() bool {
	if len(p.Items) > 64 {
		return false
	}
	seen := map[uuid.UUID]bool{}
	for _, i := range p.Items {
		if seen[i.ID] || i.State != "pending" || !i.Valid(i.ID) {
			return false
		}
		seen[i.ID] = true
	}
	return true
}
func ProjectPending(items []interactive.PermissionView) PendingPermissions {
	p := PendingPermissions{Items: make([]Permission, 0, len(items))}
	for _, item := range items {
		p.Items = append(p.Items, ProjectPermission(item))
	}
	return p
}

type FinishStatus struct {
	ReadyID       uuid.UUID  `json:"readyId"`
	RequestID     *uuid.UUID `json:"requestId"`
	State         string     `json:"state"`
	ExpiresMillis int64      `json:"expiresMillis"`
}

func (f FinishStatus) Valid() bool {
	if f.ReadyID == uuid.Nil || f.ExpiresMillis <= 0 {
		return false
	}
	if f.State == "ready" {
		return f.RequestID == nil
	}
	return (f.State == "requested" || f.State == "accepted") && f.RequestID != nil && *f.RequestID != uuid.Nil
}
func ProjectFinish(f interactive.FinishStatus) FinishStatus {
	return FinishStatus{f.ReadyID, f.RequestID, f.State, f.ExpiresMillis}
}

type FinishResponse struct {
	Status *FinishStatus `json:"status"`
}

type ReplayItem struct {
	Sequence int64  `json:"sequence"`
	Kind     string `json:"kind"`
	Text     string `json:"text"`
	Redacted bool   `json:"redacted"`
}
type ReplayResponse struct {
	ReplayFloor  int64        `json:"replayFloor"`
	LastSequence int64        `json:"lastSequence"`
	Gap          bool         `json:"gap"`
	Items        []ReplayItem `json:"items"`
}

func (r ReplayResponse) Valid(after int64) bool {
	if after < 0 || r.ReplayFloor < 0 || r.LastSequence < r.ReplayFloor || r.LastSequence < after || len(r.Items) > 32 {
		return false
	}
	if r.Gap {
		return len(r.Items) == 0
	}
	if after < r.ReplayFloor {
		return false
	}
	next := after
	for _, i := range r.Items {
		if next == math.MaxInt64 || i.Sequence != next+1 || i.Sequence > r.LastSequence || i.Kind != "assistant.completed" || !utf8.ValidString(i.Text) || len(i.Text) == 0 || len(i.Text) > interactive.TextLimit {
			return false
		}
		next = i.Sequence
	}
	return len(r.Items) > 0 || after == r.LastSequence
}

// Trim at a bounded byte budget, not an invented cursor; the last returned
// item remains the continuation cursor. A single legal escaped text item
// fits within the budget. The immutable journal floor/last sequence remain
// unchanged, and the next page must independently reauthorize.
func ProjectReplay(page interactive.ReplayPage, after int64) (ReplayResponse, error) {
	out := ReplayResponse{ReplayFloor: page.ReplayFloor, LastSequence: page.LastSequence, Gap: page.Gap, Items: make([]ReplayItem, 0, len(page.Items))}
	budget := MaxBody - 2048
	for _, item := range page.Items {
		i := ReplayItem{item.Sequence, item.Event.Kind, item.Event.Text, item.Event.Redacted}
		raw, e := json.Marshal(i)
		if e != nil {
			return ReplayResponse{}, ErrInvalid
		}
		n := len(raw) + 1
		clear(raw)
		if n > budget {
			break
		}
		budget -= n
		out.Items = append(out.Items, i)
	}
	if !out.Valid(after) {
		return ReplayResponse{}, ErrInvalid
	}
	return out, nil
}

// SuspendAccepted is only acknowledgement of the frozen quiet capture request,
// not evidence that the workspace has stopped or that capacity is released.
type SuspendAccepted struct {
	ID    uuid.UUID `json:"id"`
	State string    `json:"state"`
}

func (v SuspendAccepted) Valid(id uuid.UUID) bool {
	return id != uuid.Nil && v.ID == id && v.State == "requested"
}

// ResumeAccepted is the committed queued successor, never a live launch grant.
type ResumeAccepted struct {
	ID          uuid.UUID `json:"id"`
	ExecutionID uuid.UUID `json:"executionId"`
	State       string    `json:"state"`
}

func (v ResumeAccepted) Valid(id uuid.UUID, old uuid.UUID) bool {
	return id != uuid.Nil && v.ID == id && v.ExecutionID != uuid.Nil && v.ExecutionID != old && v.State == "queued"
}
