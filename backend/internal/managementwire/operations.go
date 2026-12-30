package managementwire

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
)

type Empty struct{}
type ReplayRequest struct {
	After int64 `json:"after"`
}
type IDRequest struct {
	ID uuid.UUID `json:"id"`
}
type MessageRequest struct {
	ID   uuid.UUID `json:"id"`
	Text string    `json:"text"`
}
type DecisionRequest struct {
	PermissionID uuid.UUID `json:"permissionId"`
	ID           uuid.UUID `json:"id"`
	Decision     string    `json:"decision"`
}
type FinishRequest struct {
	ReadyID uuid.UUID `json:"readyId"`
	ID      uuid.UUID `json:"id"`
}

func DecodeOperation(path string, raw []byte) (any, error) {
	decode := func(dst any) error { return DecodeCanonical(bytes.NewReader(raw), dst, MaxBody) }
	switch path {
	case ReplayPath:
		var v ReplayRequest
		if decode(&v) == nil && v.After >= 0 {
			return v, nil
		}
	case MessagePath:
		var v MessageRequest
		if decode(&v) == nil && v.ID != uuid.Nil && len(v.Text) > 0 && len(v.Text) <= interactive.TextLimit && utf8.ValidString(v.Text) && strings.TrimSpace(v.Text) != "" {
			return v, nil
		}
	case MessageStatusPath, ReadPermissionPath, ResumePath:
		var v IDRequest
		if decode(&v) == nil && v.ID != uuid.Nil {
			return v, nil
		}
	case PendingPermissionsPath, FinishStatusPath:
		var v Empty
		if decode(&v) == nil {
			return v, nil
		}
	case DecidePermissionPath:
		var v DecisionRequest
		if decode(&v) == nil && v.PermissionID != uuid.Nil && v.ID != uuid.Nil && (v.Decision == "once" || v.Decision == "reject") {
			return v, nil
		}
	case FinishPath, SuspendPath:
		var v FinishRequest
		if decode(&v) == nil && v.ReadyID != uuid.Nil && v.ID != uuid.Nil {
			return v, nil
		}
	}
	return nil, ErrInvalid
}
