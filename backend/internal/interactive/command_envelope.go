package interactive

import (
	"bytes"
	"crypto/hmac"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

const messageKind = "SendMessage"
const messageLife = 60 * time.Second

func commandScope(r model.InteractiveCommand) Scope {
	return Scope{r.SessionID, r.ExecutionID, r.OwnerID, r.TeamID, r.Fence}
}

func validCommand(r model.InteractiveCommand) bool {
	if !commandScope(r).valid() || r.ID == uuid.Nil || r.Kind != messageKind || r.Sequence <= 0 || !validTag(r.PayloadTag) ||
		r.CreatedMillis <= 0 || r.ExpiresMillis <= r.CreatedMillis || r.ExpiresMillis-r.CreatedMillis > int64(messageLife/time.Millisecond) ||
		r.RetainUntilMillis <= r.CreatedMillis || r.RetainUntilMillis-r.CreatedMillis != maxRetention ||
		r.CipherBytes <= 0 || r.CipherBytes > maxCiphertext || r.CipherBytes != int64(len(r.Ciphertext)) {
		return false
	}
	switch r.State {
	case "queued":
		return r.ClaimedMillis == 0 && r.AcknowledgedMillis == 0
	case "claimed":
		return r.ClaimedMillis >= r.CreatedMillis && r.ClaimedMillis < r.ExpiresMillis && r.AcknowledgedMillis == 0
	case "acknowledged":
		return r.ClaimedMillis >= r.CreatedMillis && r.ClaimedMillis < r.ExpiresMillis && r.AcknowledgedMillis >= r.ClaimedMillis
	default:
		return false
	}
}

func commandAAD(r model.InteractiveCommand) []byte {
	// Authenticate all immutable metadata. State is separately protected
	// by the trusted control DB role and transactional CAS transitions.
	raw, _ := json.Marshal(struct {
		Format                                          string
		Scope                                           Scope
		ID                                              uuid.UUID
		Sequence                                        int64
		Kind, KeyID, PayloadTag                         string
		CreatedMillis, ExpiresMillis, RetainUntilMillis int64
	}{"delegrove:interactive-command:v1", commandScope(r), r.ID, r.Sequence, r.Kind, r.KeyID, r.PayloadTag, r.CreatedMillis, r.ExpiresMillis, r.RetainUntilMillis})
	return raw
}

func validMessage(text string) bool {
	return len(text) > 0 && len(text) <= TextLimit && utf8.ValidString(text) && strings.TrimSpace(text) != ""
}

func (k *Keyring) sealMessage(scope Scope, id uuid.UUID, seq int64, created, expires time.Time, text string) (model.InteractiveCommand, error) {
	var r model.InteractiveCommand
	if k == nil || !scope.valid() || id == uuid.Nil || seq <= 0 || !validMessage(text) {
		return r, ErrUnavailable
	}
	createdMillis, expiresMillis := created.UnixMilli(), expires.UnixMilli()
	if createdMillis <= 0 || expiresMillis <= createdMillis || expiresMillis-createdMillis > int64(messageLife/time.Millisecond) {
		return r, ErrUnavailable
	}
	raw := []byte(text)
	defer clear(raw)
	tag, err := k.CommandTag("", scope, id, messageKind, expires, raw)
	if err != nil {
		return r, err
	}
	r = model.InteractiveCommand{SessionID: scope.SessionID, ID: id, Sequence: seq, ExecutionID: scope.ExecutionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: scope.Fence,
		Kind: messageKind, KeyID: tag.KeyID, PayloadTag: tag.Value, CreatedMillis: createdMillis, ExpiresMillis: expiresMillis, RetainUntilMillis: createdMillis + maxRetention, State: "queued"}
	keys := k.keys[tag.KeyID]
	// Do not redact the user's exact submitted prompt; it is private
	// encrypted data and must be delivered unchanged to their authorized
	// runtime. It is not retained assistant output or an SSE event.
	r.Ciphertext = keys.commandCipher.Seal(nil, nil, raw, commandAAD(r))
	r.CipherBytes = int64(len(r.Ciphertext))
	if !validCommand(r) {
		return model.InteractiveCommand{}, ErrUnavailable
	}
	return r, nil
}

func (k *Keyring) matchesMessage(r model.InteractiveCommand, scope Scope, text string) bool {
	if k == nil || scope != commandScope(r) || !validCommand(r) || !validMessage(text) {
		return false
	}
	raw := []byte(text)
	defer clear(raw)
	tag, err := k.CommandTag(r.KeyID, scope, r.ID, r.Kind, time.UnixMilli(r.ExpiresMillis), raw)
	return err == nil && hmac.Equal([]byte(tag.Value), []byte(r.PayloadTag))
}

func (k *Keyring) openMessage(r model.InteractiveCommand, scope Scope, now time.Time) (string, error) {
	if k == nil || scope != commandScope(r) || !validCommand(r) || now.UnixMilli() < r.CreatedMillis || now.UnixMilli() >= r.ExpiresMillis {
		return "", ErrUnavailable
	}
	keys, ok := k.keys[r.KeyID]
	if !ok || len(r.Ciphertext) < keys.commandCipher.Overhead() {
		return "", ErrUnavailable
	}
	raw, err := keys.commandCipher.Open(nil, nil, r.Ciphertext, commandAAD(r))
	if err != nil {
		return "", ErrUnavailable
	}
	defer clear(raw)
	text := string(raw)
	if !k.matchesMessage(r, scope, text) || !bytes.Equal(raw, []byte(text)) {
		return "", ErrUnavailable
	}
	return text, nil
}
