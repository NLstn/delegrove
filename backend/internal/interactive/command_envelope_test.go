package interactive

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestPrivateMessageEnvelope(t *testing.T) {
	k, root, scope, now := fixture(t)
	id := uuid.New()
	text := "  exact owner prompt with synthetic-secret\n"
	r, e := k.sealMessage(scope, id, 1, now, now.Add(time.Minute), text)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(r.Ciphertext, []byte(text)) || strings.Contains(r.PayloadTag, text) {
		t.Fatal("raw prompt in row")
	}
	opened, e := k.openMessage(r, scope, now)
	if e != nil || opened != text || !k.matchesMessage(r, scope, text) {
		t.Fatal("exact message not preserved", e)
	}
	if k.matchesMessage(r, scope, strings.TrimSpace(text)) {
		t.Fatal("conflicting body accepted")
	}
	again, e := k.sealMessage(scope, id, 1, now, now.Add(time.Minute), text)
	if e != nil || bytes.Equal(r.Ciphertext, again.Ciphertext) {
		t.Fatal("nonce reused")
	}
	if _, e := k.keys[r.KeyID].cipher.Open(nil, nil, r.Ciphertext, commandAAD(r)); e == nil {
		t.Fatal("event AEAD decrypted command")
	}
	for name, mutate := range map[string]func(*model.InteractiveCommand){
		"id":        func(x *model.InteractiveCommand) { x.ID = uuid.New() },
		"session":   func(x *model.InteractiveCommand) { x.SessionID = uuid.New() },
		"execution": func(x *model.InteractiveCommand) { x.ExecutionID = uuid.New() },
		"owner":     func(x *model.InteractiveCommand) { x.OwnerID = uuid.New() },
		"team":      func(x *model.InteractiveCommand) { x.TeamID = uuid.New() },
		"fence":     func(x *model.InteractiveCommand) { x.Fence++ },
		"kind":      func(x *model.InteractiveCommand) { x.Kind = "PermissionOnce" },
		"key":       func(x *model.InteractiveCommand) { x.KeyID = "bad" },
		"tag":       func(x *model.InteractiveCommand) { x.PayloadTag = strings.Repeat("a", 64) },
		"sequence":  func(x *model.InteractiveCommand) { x.Sequence++ },
		"creation":  func(x *model.InteractiveCommand) { x.CreatedMillis++; x.RetainUntilMillis++ },
		"expiry":    func(x *model.InteractiveCommand) { x.ExpiresMillis-- },
		"retention": func(x *model.InteractiveCommand) { x.RetainUntilMillis++ },
		"size":      func(x *model.InteractiveCommand) { x.CipherBytes++ },
		"ciphertext": func(x *model.InteractiveCommand) {
			x.Ciphertext = bytes.Clone(x.Ciphertext)
			x.Ciphertext[len(x.Ciphertext)-1] ^= 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := r
			mutate(&x)
			if _, e := k.openMessage(x, commandScope(x), now); e == nil {
				t.Fatal("tampered command opened")
			}
		})
	}
	if _, e := k.openMessage(r, scope, now.Add(time.Minute)); !errors.Is(e, ErrUnavailable) {
		t.Fatal("expired prompt opened")
	}
	// Retained keyed evidence supports exact response reconciliation without
	// opening stored prompt ciphertext after the dispatch deadline.
	if !k.matchesMessage(r, scope, text) {
		t.Fatal("expired command tag unavailable")
	}
	root.Active = "next"
	root.Keys["next"] = bytes.Repeat([]byte{77}, 32)
	rotated, e := NewKeyring(root)
	if e != nil || !rotated.matchesMessage(r, scope, text) {
		t.Fatal("old command key not retained")
	}
	if _, e := rotated.openMessage(r, scope, now); e != nil {
		t.Fatal(e)
	}
	delete(root.Keys, "original")
	retired, e := NewKeyring(root)
	if e != nil || retired.matchesMessage(r, scope, text) {
		t.Fatal("retired key accepted")
	}
	for _, bad := range []string{"", "  ", strings.Repeat("x", TextLimit+1), string([]byte{0xff})} {
		if _, e := k.sealMessage(scope, id, 1, now, now.Add(time.Minute), bad); e == nil {
			t.Fatal("invalid body admitted")
		}
	}
	if _, e := k.sealMessage(scope, id, 1, now, now.Add(time.Minute+time.Millisecond), text); e == nil {
		t.Fatal("unbounded command lifetime")
	}
}
