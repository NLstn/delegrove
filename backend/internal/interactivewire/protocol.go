// Package interactivewire is the versioned PRIVATE workload/control
// protocol. It is not a browser API or a generic relay to OpenCode.
package interactivewire

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
)

const (
	CompletedPath         = "/internal/interactive/v1/completed"
	ClaimPath             = "/internal/interactive/v1/claim"
	ClaimedMessagePath    = "/internal/interactive/v1/claimed-message"
	CheckClaimPath        = "/internal/interactive/v1/check-claim"
	MessageReceiptPath    = "/internal/interactive/v1/message-admission"
	PermissionPath        = "/internal/interactive/v1/permission"
	PermissionReceiptPath = "/internal/interactive/v1/permission-admission"
	MaxBody               = 512 << 10
)

var ErrInvalid = errors.New("invalid private interactive protocol")
var nativeMessage = regexp.MustCompile("^msg_[a-zA-Z0-9_-]{1,124}$")

// All requests have a fixed typed canonical representation. The same
// versioned Go encoder is used on either side. Duplicate/unknown fields,
// alternate number spellings, trailing values and ambiguous encodings are
// rejected, not silently interpreted. Never log the body.
func DecodeCanonical(r io.Reader, dst any) error { return decodeCanonical(r, dst, MaxBody) }

// DecodeCaptureCanonical is restricted to the dedicated checkpoint
// capture request; it does not broaden other protocol endpoints.
func DecodeCaptureCanonical(r io.Reader, dst *Bound) error {
	if dst == nil {
		return ErrInvalid
	}
	if _, ok := dst.Request.(*SuspendCapture); !ok {
		return ErrInvalid
	}
	return decodeCanonical(r, dst, MaxCaptureBody)
}

func decodeCanonical(r io.Reader, dst any, limit int) error {
	raw, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	defer clear(raw)
	if err != nil || len(raw) > limit || len(raw) == 0 {
		return ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	canonical, err := json.Marshal(dst)
	if err != nil || !bytes.Equal(canonical, raw) {
		clear(canonical)
		return ErrInvalid
	}
	clear(canonical)
	return nil
}

type Empty struct{}
type Completed struct {
	MessageID string   `json:"messageId"`
	Parts     []string `json:"parts"`
}

func (c Completed) Valid() bool {
	if !nativeMessage.MatchString(c.MessageID) || strings.HasPrefix(c.MessageID, "msg_dg_") || len(c.Parts) == 0 || len(c.Parts) > 128 {
		return false
	}
	total := 0
	for _, p := range c.Parts {
		if !utf8.ValidString(p) || len(p) > interactive.TextLimit-total {
			return false
		}
		total += len(p)
	}
	return total > 0
}

type Appended struct {
	Sequence  int64 `json:"sequence"`
	Duplicate bool  `json:"duplicate"`
}
type ClaimCheck struct {
	ID   uuid.UUID `json:"id"`
	Kind string    `json:"kind"` // message or permission; no generic action
}

func (c ClaimCheck) Valid() bool {
	return c.ID != uuid.Nil && (c.Kind == "message" || c.Kind == "permission")
}

type MessageReceipt struct {
	ID               uuid.UUID `json:"id"`
	RuntimeMessageID string    `json:"runtimeMessageId"`
	Text             string    `json:"text"`
}
type ReadRequest struct {
	RuntimeID string   `json:"runtimeId"`
	Action    string   `json:"action"`
	Resources []string `json:"resources"`
}
type PermissionReceipt struct {
	ID           uuid.UUID   `json:"id"`
	PermissionID uuid.UUID   `json:"permissionId"`
	Request      ReadRequest `json:"request"`
	Decision     string      `json:"decision"`
}
type Message struct {
	ID               uuid.UUID `json:"id"`
	Sequence         int64     `json:"sequence"`
	RuntimeMessageID string    `json:"runtimeMessageId"`
	Text             string    `json:"text"`
	ExpiresMillis    int64     `json:"expiresMillis"`
}
type Permission struct {
	ID            uuid.UUID   `json:"id"`
	PermissionID  uuid.UUID   `json:"permissionId"`
	Sequence      int64       `json:"sequence"`
	Request       ReadRequest `json:"request"`
	Decision      string      `json:"decision"`
	ExpiresMillis int64       `json:"expiresMillis"`
}
type Delivery struct {
	Message    *Message    `json:"message,omitempty"`
	Permission *Permission `json:"permission,omitempty"`
}
type ClaimResponse struct {
	Command *Delivery `json:"command"`
}
type ClaimedRef struct {
	ID               uuid.UUID `json:"id"`
	RuntimeMessageID string    `json:"runtimeMessageId"`
	State            string    `json:"state"`
	ExpiresMillis    int64     `json:"expiresMillis"`
}
type ClaimedResponse struct {
	Message *ClaimedRef `json:"message"`
}
type Status struct {
	ID            uuid.UUID `json:"id"`
	Sequence      int64     `json:"sequence"`
	State         string    `json:"state"`
	ExpiresMillis int64     `json:"expiresMillis"`
}
type Registered struct {
	ID            uuid.UUID `json:"id"`
	State         string    `json:"state"`
	ExpiresMillis int64     `json:"expiresMillis"`
}
type Failure struct {
	Code string `json:"code"`
}

func ProjectDelivery(d *interactive.CommandDelivery) (ClaimResponse, error) {
	if d == nil {
		return ClaimResponse{}, nil
	}
	if (d.Message == nil) == (d.Permission == nil) {
		return ClaimResponse{}, ErrInvalid
	}
	if m := d.Message; m != nil {
		return ClaimResponse{&Delivery{Message: &Message{m.ID, m.Sequence, m.RuntimeMessageID, m.Text, m.ExpiresMillis}}}, nil
	}
	p := d.Permission
	return ClaimResponse{&Delivery{Permission: &Permission{p.ID, p.PermissionID, p.Sequence, ReadRequest{p.Request.RuntimeID, "read", p.Request.Resources}, p.Decision, p.ExpiresMillis}}}, nil
}
func ProjectClaimed(m *interactive.ClaimedMessageRef) ClaimedResponse {
	if m == nil {
		return ClaimedResponse{}
	}
	return ClaimedResponse{&ClaimedRef{m.ID, m.RuntimeMessageID, m.State, m.ExpiresMillis}}
}
func ProjectStatus(s interactive.MessageStatus) Status {
	return Status{s.ID, s.Sequence, s.State, s.ExpiresMillis}
}
