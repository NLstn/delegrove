package interactive

import (
	"bytes"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestPrivateNativeSessionEnvelope(t *testing.T) {
	k, root, scope, now := fixture(t)
	s := NativeScope{Scope: scope, Generation: uuid.New()}
	r := model.InteractiveNativeSession{ExecutionID: scope.ExecutionID, SessionID: scope.SessionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: scope.Fence, GrantGeneration: s.Generation, CreationID: uuid.New(), State: "bound", Revision: 2, LastEventSequence: 7, CreatedMillis: now.UnixMilli(), RetainUntilMillis: now.UnixMilli() + maxRetention}
	payload := nativePayload{"ses_fixture", "msg_fixture_anchor"}
	row, e := k.sealNative(r, payload)
	if e != nil {
		t.Fatal(e)
	}
	got, e := k.openNative(row, s)
	if e != nil || got != payload {
		t.Fatal("native identity lost", e)
	}
	for _, v := range []string{payload.RuntimeID, payload.Anchor} {
		if bytes.Contains(row.Ciphertext, []byte(v)) || strings.Contains(row.PayloadTag, v) {
			t.Fatal("raw native ID indexed")
		}
	}
	second, e := k.sealNative(r, payload)
	if e != nil || bytes.Equal(second.Ciphertext, row.Ciphertext) {
		t.Fatal("nonce reused", e)
	}
	for name, mutate := range map[string]func(*model.InteractiveNativeSession){
		"id":         func(x *model.InteractiveNativeSession) { x.CreationID = uuid.New() },
		"generation": func(x *model.InteractiveNativeSession) { x.GrantGeneration = uuid.New() },
		"scope":      func(x *model.InteractiveNativeSession) { x.OwnerID = uuid.New() },
		"execution":  func(x *model.InteractiveNativeSession) { x.ExecutionID = uuid.New() },
		"fence":      func(x *model.InteractiveNativeSession) { x.Fence++ },
		"revision":   func(x *model.InteractiveNativeSession) { x.Revision++ },
		"sequence":   func(x *model.InteractiveNativeSession) { x.LastEventSequence++ },
		"key":        func(x *model.InteractiveNativeSession) { x.KeyID = "bad" },
		"tag":        func(x *model.InteractiveNativeSession) { x.PayloadTag = strings.Repeat("a", 64) },
		"advance":    func(x *model.InteractiveNativeSession) { x.AdvanceTag = strings.Repeat("a", 64) },
		"created":    func(x *model.InteractiveNativeSession) { x.CreatedMillis++; x.RetainUntilMillis++ },
		"cipher": func(x *model.InteractiveNativeSession) {
			x.Ciphertext = bytes.Clone(x.Ciphertext)
			x.Ciphertext[len(x.Ciphertext)-1] ^= 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := row
			mutate(&changed)
			if _, e := k.openNative(changed, nativeScope(changed)); e == nil {
				t.Fatal("tampered native binding accepted")
			}
		})
	}
	foreign := s
	foreign.Generation = uuid.New()
	if _, e := k.openNative(row, foreign); e == nil {
		t.Fatal("foreign generation opened binding")
	}
	if _, e := k.keys[row.KeyID].cipher.Open(nil, nil, row.Ciphertext, nativeAAD(row)); e == nil {
		t.Fatal("event AEAD decrypted native binding")
	}
	root.Active = "next"
	root.Keys["next"] = bytes.Repeat([]byte{77}, 32)
	rotated, e := NewKeyring(root)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = rotated.openNative(row, s); e != nil {
		t.Fatal("retained key failed", e)
	}
	delete(root.Keys, row.KeyID)
	retired, e := NewKeyring(root)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = retired.openNative(row, s); e == nil {
		t.Fatal("retired key accepted")
	}
}
