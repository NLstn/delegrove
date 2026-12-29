package interactive

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

// The command binds exact pending identity and immutable keyed tags. This
// is not a request to allow a category, path pattern, or future permissions.
type permissionDecision struct {
	PermissionID uuid.UUID
	Source       Tag
	ContentTag   string
	Decision     string
}

func (d permissionDecision) kind() string {
	switch d.Decision {
	case "once":
		return permissionOnceKind
	case "reject":
		return permissionRejectKind
	default:
		return ""
	}
}

func (d permissionDecision) valid() bool {
	return d.PermissionID != uuid.Nil && d.Source.KeyID != "" && len(d.Source.KeyID) <= 64 && validTag(d.Source.Value) &&
		validTag(d.ContentTag) && d.kind() != ""
}

func (d permissionDecision) binds(p permissionRecord) bool {
	return d.valid() && p.valid() && d.PermissionID == p.ID && d.Source == p.Source && d.ContentTag == p.ContentTag
}

func (k *Keyring) sealPermissionDecision(scope Scope, id uuid.UUID, seq int64, created, expires time.Time, p permissionRecord, decision string) (model.InteractiveCommand, error) {
	d := permissionDecision{p.ID, p.Source, p.ContentTag, decision}
	if !d.binds(p) || p.Scope != scope || created.UnixMilli() < p.CreatedMillis || expires.UnixMilli() > p.ExpiresMillis {
		return model.InteractiveCommand{}, ErrUnavailable
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return model.InteractiveCommand{}, ErrUnavailable
	}
	defer clear(raw)
	return k.sealCommand(scope, id, seq, created, expires, d.kind(), raw)
}

func (k *Keyring) matchesPermissionDecision(r model.InteractiveCommand, scope Scope, p permissionRecord, decision string) bool {
	d := permissionDecision{p.ID, p.Source, p.ContentTag, decision}
	if !d.binds(p) || d.kind() != r.Kind || p.Scope != scope || r.ExpiresMillis > p.ExpiresMillis || r.CreatedMillis < p.CreatedMillis {
		return false
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return false
	}
	defer clear(raw)
	return k.matchesCommand(r, scope, raw)
}

func (k *Keyring) openPermissionDecision(r model.InteractiveCommand, scope Scope, now time.Time, p permissionRecord) (permissionDecision, error) {
	if r.Kind != permissionOnceKind && r.Kind != permissionRejectKind {
		return permissionDecision{}, ErrUnavailable
	}
	raw, err := k.openCommand(r, scope, now)
	if err != nil {
		return permissionDecision{}, err
	}
	defer clear(raw)
	var d permissionDecision
	if json.Unmarshal(raw, &d) != nil || !d.valid() || d.kind() != r.Kind || !k.matchesPermissionDecision(r, scope, p, d.Decision) {
		return permissionDecision{}, ErrUnavailable
	}
	canonical, err := json.Marshal(d)
	if err != nil || !bytes.Equal(canonical, raw) {
		return permissionDecision{}, ErrUnavailable
	}
	defer clear(canonical)
	return d, nil
}
