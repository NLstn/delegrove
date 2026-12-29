package interactive

import (
	"crypto/hmac"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

var nativeSessionID = regexp.MustCompile("^ses_[a-zA-Z0-9_-]{1,124}$")
var nativeMessageID = regexp.MustCompile("^msg_[a-zA-Z0-9_-]{1,124}$")

type nativePayload struct {
	RuntimeID string
	Anchor    string
}

func (p nativePayload) valid() bool {
	return nativeSessionID.MatchString(p.RuntimeID) && (p.Anchor == "" || nativeMessageID.MatchString(p.Anchor))
}

func nativeScope(r model.InteractiveNativeSession) NativeScope {
	return NativeScope{Scope{r.SessionID, r.ExecutionID, r.OwnerID, r.TeamID, r.Fence}, r.GrantGeneration}
}
func validNativeRecord(r model.InteractiveNativeSession) bool {
	if !nativeScope(r).valid() || r.CreationID == uuid.Nil || r.CreatedMillis <= 0 ||
		r.RetainUntilMillis-r.CreatedMillis != maxRetention || r.LastEventSequence < 0 || r.CipherBytes != int64(len(r.Ciphertext)) {
		return false
	}
	switch r.State {
	case "creating":
		return r.Revision == 0 && r.KeyID == "" && r.PayloadTag == "" && r.AdvanceTag == "" && r.CipherBytes == 0
	case "bound":
		return r.Revision > 0 && r.KeyID != "" && validTag(r.PayloadTag) && (r.AdvanceTag == "" || validTag(r.AdvanceTag)) && r.CipherBytes > 0 && r.CipherBytes <= 2048
	default:
		return false
	}
}

func nativeAAD(r model.InteractiveNativeSession) []byte {
	raw, _ := json.Marshal(struct {
		Format                                                        string
		Scope                                                         NativeScope
		CreationID                                                    uuid.UUID
		State, KeyID, PayloadTag, AdvanceTag                          string
		Revision, LastEventSequence, CreatedMillis, RetainUntilMillis int64
	}{"delegrove:interactive-native:v1", nativeScope(r), r.CreationID, r.State, r.KeyID, r.PayloadTag, r.AdvanceTag, r.Revision, r.LastEventSequence, r.CreatedMillis, r.RetainUntilMillis})
	return raw
}
func nativePayloadTag(keys eventKeys, r model.InteractiveNativeSession, p nativePayload) string {
	return keyedTag(keys.nativeContent, struct {
		Scope                       NativeScope
		CreationID                  uuid.UUID
		Revision, LastEventSequence int64
		Payload                     nativePayload
	}{nativeScope(r), r.CreationID, r.Revision, r.LastEventSequence, p})
}
func (k *Keyring) sealNative(r model.InteractiveNativeSession, p nativePayload) (model.InteractiveNativeSession, error) {
	if k == nil || !p.valid() || r.State != "bound" || r.Revision <= 0 {
		return model.InteractiveNativeSession{}, ErrUnavailable
	}
	if r.KeyID == "" {
		r.KeyID = k.active
	}
	keys, ok := k.keys[r.KeyID]
	if !ok {
		return model.InteractiveNativeSession{}, ErrUnavailable
	}
	r.PayloadTag = nativePayloadTag(keys, r, p)
	raw, err := json.Marshal(p)
	if err != nil {
		return model.InteractiveNativeSession{}, ErrUnavailable
	}
	defer clear(raw)
	r.Ciphertext = keys.nativeCipher.Seal(nil, nil, raw, nativeAAD(r))
	r.CipherBytes = int64(len(r.Ciphertext))
	if !validNativeRecord(r) {
		return model.InteractiveNativeSession{}, ErrUnavailable
	}
	return r, nil
}

func (k *Keyring) openNative(r model.InteractiveNativeSession, scope NativeScope) (nativePayload, error) {
	var p nativePayload
	if k == nil || r.State != "bound" || nativeScope(r) != scope || !validNativeRecord(r) {
		return p, ErrUnavailable
	}
	keys, ok := k.keys[r.KeyID]
	if !ok || len(r.Ciphertext) < keys.nativeCipher.Overhead() {
		return p, ErrUnavailable
	}
	raw, err := keys.nativeCipher.Open(nil, nil, r.Ciphertext, nativeAAD(r))
	if err != nil {
		return p, ErrUnavailable
	}
	defer clear(raw)
	if json.Unmarshal(raw, &p) != nil || !p.valid() || !hmac.Equal([]byte(nativePayloadTag(keys, r, p)), []byte(r.PayloadTag)) {
		return nativePayload{}, ErrUnavailable
	}
	return p, nil
}

type NativeEventReceipt struct {
	MessageID string
	Sequence  int64
}
type NativeAdvance struct {
	Revision             int64
	OldAnchor, NewAnchor string
	Receipts             []NativeEventReceipt
}

func (a NativeAdvance) valid() bool {
	if a.Revision < 2 || !nativeMessageID.MatchString(a.OldAnchor) || !nativeMessageID.MatchString(a.NewAnchor) ||
		a.OldAnchor == a.NewAnchor || strings.HasPrefix(a.NewAnchor, "msg_dg_") || len(a.Receipts) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, r := range a.Receipts {
		if !nativeMessageID.MatchString(r.MessageID) || strings.HasPrefix(r.MessageID, "msg_dg_") || seen[r.MessageID] || r.Sequence <= 0 {
			return false
		}
		seen[r.MessageID] = true
	}
	return true
}
func (k *Keyring) nativeAdvanceTag(r model.InteractiveNativeSession, a NativeAdvance) (string, error) {
	if k == nil || !a.valid() {
		return "", ErrUnavailable
	}
	keys, ok := k.keys[r.KeyID]
	if !ok {
		return "", ErrUnavailable
	}
	return keyedTag(keys.nativeContent, struct {
		Format     string
		Scope      NativeScope
		CreationID uuid.UUID
		Advance    NativeAdvance
	}{"delegrove:native-advance:v1", nativeScope(r), r.CreationID, a}), nil
}
