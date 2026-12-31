// Package desktopwire defines a bounded, read-only experimental native
// conversation protocol. It does not authenticate a connection, mint a
// grant, register an HTTP route, or provide access to any runtime.
package desktopwire

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
)

const (
	Version         = 1
	MaxPairFrame    = 256
	MaxLiveSeconds  = 15 * 60
	MaxFrame        = mw.MaxBody
	MaxSafeSequence = int64(1<<53 - 1) // Exact integer in the Desktop JS host.
)

var ErrInvalid = errors.New("invalid desktop conversation frame")

// PairRequest is the only preapproval application message. SessionID and
// After are untrusted navigation hints, not authority or an existence check.
type PairRequest struct {
	Version   int       `json:"version"`
	Type      string    `json:"type"`
	SessionID uuid.UUID `json:"sessionId"`
	After     int64     `json:"after"`
}

func DecodePairRequest(raw []byte) (PairRequest, error) {
	var v PairRequest
	if mw.DecodeCanonical(bytes.NewReader(raw), &v, MaxPairFrame) != nil ||
		v.Version != Version || v.Type != "pair" || v.SessionID == uuid.Nil ||
		v.After < 0 || v.After > MaxSafeSequence {
		return PairRequest{}, ErrInvalid
	}
	return v, nil
}

// Challenge contains only opaque pairing information and a human comparison
// code. This structure is not an approval, bearer token or browser URL.
type Challenge struct {
	Version     int       `json:"version"`
	Type        string    `json:"type"`
	ChallengeID uuid.UUID `json:"challengeId"`
	Code        string    `json:"code"`
	ExpiresIn   int       `json:"expiresIn"`
}

func EncodeChallenge(id uuid.UUID, code string, expiresIn int) ([]byte, error) {
	if id == uuid.Nil || len(code) != 8 || expiresIn < 1 || expiresIn > 300 {
		return nil, ErrInvalid
	}
	for i := range code {
		if code[i] < '0' || code[i] > '9' {
			return nil, ErrInvalid
		}
	}
	return marshal(Challenge{Version, "challenge", id, code, expiresIn}, MaxPairFrame)
}

// Approval and Replay must be built only from an already authorized,
// positively resolved owner execution, never from a caller's hints.
type Approval struct {
	Version     int       `json:"version"`
	Type        string    `json:"type"`
	SessionID   uuid.UUID `json:"sessionId"`
	ExecutionID uuid.UUID `json:"executionId"`
	ExpiresIn   int       `json:"expiresIn"`
}

func EncodeApproval(session, execution uuid.UUID, expiresIn int) ([]byte, error) {
	if session == uuid.Nil || execution == uuid.Nil || expiresIn < 1 || expiresIn > MaxLiveSeconds {
		return nil, ErrInvalid
	}
	return marshal(Approval{Version, "approved", session, execution, expiresIn}, MaxPairFrame)
}

type Replay struct {
	Version     int               `json:"version"`
	Type        string            `json:"type"`
	SessionID   uuid.UUID         `json:"sessionId"`
	ExecutionID uuid.UUID         `json:"executionId"`
	After       int64             `json:"after"`
	Page        mw.ReplayResponse `json:"page"`
}

// EncodeReplay uses the existing owner-safe projection. No transport
// caller can inject provider message IDs, raw tool data or a new operation.
func EncodeReplay(session, execution uuid.UUID, after int64, page mw.ReplayResponse) ([]byte, error) {
	if session == uuid.Nil || execution == uuid.Nil || after < 0 || after > MaxSafeSequence ||
		page.LastSequence > MaxSafeSequence || !page.Valid(after) || page.Items == nil {
		return nil, ErrInvalid
	}
	return marshal(Replay{Version, "replay", session, execution, after, page}, MaxFrame)
}

// Terminal control messages are fixed, non-sensitive labels. Do not send
// arbitrary provider error text, access details, or raw exception messages.
type Control struct {
	Version int    `json:"version"`
	Type    string `json:"type"`
}

func EncodeControl(kind string) ([]byte, error) {
	switch kind {
	case "heartbeat", "reauthorize", "end", "unavailable":
		return marshal(Control{Version, kind}, MaxPairFrame)
	default:
		return nil, ErrInvalid
	}
}

func marshal(v any, limit int) ([]byte, error) {
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > limit {
		clear(raw)
		return nil, ErrInvalid
	}
	return raw, nil
}
