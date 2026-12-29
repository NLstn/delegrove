package interactive

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPrivateReadPermissionEnvelope(t *testing.T) {
	k, root, scope, now := fixture(t)
	id := uuid.New()
	raw := ReadPermission{"per_fixture", []string{"marker.txt", "docs/Übersicht.md"}}
	canaries := [][]byte{[]byte("synthetic-control-canary-1234567")}
	r, err := k.sealReadPermission(scope, id, now, now.Add(permissionLife), raw, canaries)
	if err != nil {
		t.Fatal(err)
	}
	got, err := k.openReadPermission(r, scope, now, canaries)
	if err != nil || !reflect.DeepEqual(got, raw) || !k.matchesReadPermission(r, scope, raw) {
		t.Fatal("qualified request lost", err)
	}
	for _, plain := range append([]string{raw.RuntimeID}, raw.Resources...) {
		if bytes.Contains(r.Ciphertext, []byte(plain)) || strings.Contains(r.Source.Value, plain) || strings.Contains(r.ContentTag, plain) {
			t.Fatal("raw source exposed")
		}
	}
	repeated, err := k.sealReadPermission(scope, id, now, now.Add(permissionLife), raw, canaries)
	if err != nil || bytes.Equal(repeated.Ciphertext, r.Ciphertext) || repeated.Source != r.Source || repeated.ContentTag != r.ContentTag {
		t.Fatal("bad nonce or idempotency tags", err)
	}
	for name, mutate := range map[string]func(*permissionRecord){
		"id":        func(x *permissionRecord) { x.ID = uuid.New() },
		"session":   func(x *permissionRecord) { x.Scope.SessionID = uuid.New() },
		"owner":     func(x *permissionRecord) { x.Scope.OwnerID = uuid.New() },
		"execution": func(x *permissionRecord) { x.Scope.ExecutionID = uuid.New() },
		"team":      func(x *permissionRecord) { x.Scope.TeamID = uuid.New() },
		"fence":     func(x *permissionRecord) { x.Scope.Fence++ },
		"source":    func(x *permissionRecord) { x.Source.Value = strings.Repeat("a", 64) },
		"content":   func(x *permissionRecord) { x.ContentTag = strings.Repeat("a", 64) },
		"created":   func(x *permissionRecord) { x.CreatedMillis++; x.RetainUntilMillis++ },
		"expiry":    func(x *permissionRecord) { x.ExpiresMillis-- },
		"retention": func(x *permissionRecord) { x.RetainUntilMillis++ },
		"key":       func(x *permissionRecord) { x.Source.KeyID = "bad" },
		"ciphertext": func(x *permissionRecord) {
			x.Ciphertext = bytes.Clone(x.Ciphertext)
			x.Ciphertext[len(x.Ciphertext)-1] ^= 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := r
			mutate(&changed)
			if _, err := k.openReadPermission(changed, changed.Scope, now, canaries); err == nil {
				t.Fatal("tampered record opened")
			}
		})
	}
	for _, bad := range []ReadPermission{
		{"per_other", raw.Resources}, {"per_fixture", []string{"docs/Übersicht.md", "marker.txt"}}, {"per_fixture", []string{"marker.txt"}},
	} {
		if k.matchesReadPermission(r, scope, bad) {
			t.Fatal("different request matched")
		}
	}
	foreign := scope
	foreign.Fence++
	if k.matchesReadPermission(r, foreign, raw) {
		t.Fatal("foreign fence matched")
	}
	if _, err := k.openReadPermission(r, scope, now.Add(permissionLife), canaries); err == nil {
		t.Fatal("expired request opened")
	}
	if _, err := k.openReadPermission(r, scope, now, nil); err == nil {
		t.Fatal("missing canaries")
	}
	if _, err := k.sealReadPermission(scope, id, now, now.Add(permissionLife), ReadPermission{raw.RuntimeID, []string{string(canaries[0])}}, canaries); err == nil {
		t.Fatal("unsafe resource accepted")
	}
	if _, err := k.sealReadPermission(scope, id, now, now.Add(permissionLife+time.Millisecond), raw, canaries); err == nil {
		t.Fatal("unbounded pending lifetime")
	}
	if !k.matchesReadPermission(r, scope, raw) {
		t.Fatal("exact retained witness lost")
	}
	for _, aead := range []interface {
		Open([]byte, []byte, []byte, []byte) ([]byte, error)
	}{k.keys[r.Source.KeyID].cipher, k.keys[r.Source.KeyID].commandCipher} {
		if _, err := aead.Open(nil, nil, r.Ciphertext, permissionAAD(r)); err == nil {
			t.Fatal("cross-domain AEAD decrypted request")
		}
	}
	eventSource, err := k.sourceTag(r.Source.KeyID, scope, raw.RuntimeID)
	if err != nil || eventSource.Value == r.Source.Value {
		t.Fatal("permission and source event domains collide", err)
	}
	root.Active = "next"
	root.Keys["next"] = bytes.Repeat([]byte{77}, 32)
	rotated, err := NewKeyring(root)
	if err != nil {
		t.Fatal(err)
	}
	tags, err := rotated.permissionSourceTags(scope, raw.RuntimeID)
	if err != nil || len(tags) != 2 || (tags[0] != r.Source && tags[1] != r.Source) || tags[0] == tags[1] {
		t.Fatal("retained source absent", err)
	}
	if _, err := rotated.openReadPermission(r, scope, now, canaries); err != nil {
		t.Fatal(err)
	}
	delete(root.Keys, r.Source.KeyID)
	retired, err := NewKeyring(root)
	if err != nil || retired.matchesReadPermission(r, scope, raw) {
		t.Fatal("retired key accepted", err)
	}
}

func TestPrivatePermissionDecisionEnvelope(t *testing.T) {
	k, _, scope, now := fixture(t)
	canaries := [][]byte{[]byte("synthetic-control-canary-1234567")}
	p, err := k.sealReadPermission(scope, uuid.New(), now, now.Add(permissionLife), ReadPermission{"per_fixture", []string{"marker.txt"}}, canaries)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	r, err := k.sealPermissionDecision(scope, id, 1, now, now.Add(messageLife), p, "once")
	if err != nil {
		t.Fatal(err)
	}
	d, err := k.openPermissionDecision(r, scope, now, p)
	if err != nil || d.Decision != "once" || !d.binds(p) {
		t.Fatal("exact decision lost", err)
	}
	if k.matchesPermissionDecision(r, scope, p, "reject") || k.matchesMessage(r, scope, "once") {
		t.Fatal("different command kind matched")
	}
	if _, err := k.openMessage(r, scope, now); err == nil {
		t.Fatal("permission treated as message")
	}
	msg, err := k.sealMessage(scope, id, 1, now, now.Add(messageLife), "once")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.openPermissionDecision(msg, scope, now, p); err == nil {
		t.Fatal("message treated as permission")
	}
	other, err := k.sealReadPermission(scope, uuid.New(), now, now.Add(permissionLife), ReadPermission{"per_fixture", []string{"marker.txt"}}, canaries)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.openPermissionDecision(r, scope, now, other); err == nil {
		t.Fatal("different pending id opened")
	}
	other = p
	other.ContentTag = strings.Repeat("b", 64)
	if _, err := k.openPermissionDecision(r, scope, now, other); err == nil {
		t.Fatal("different pending resource opened")
	}
	for _, bad := range []string{"always", "allow", "", "reject all"} {
		if _, err := k.sealPermissionDecision(scope, id, 1, now, now.Add(messageLife), p, bad); err == nil {
			t.Fatal("unsupported persistent grant")
		}
	}
	if _, err := k.sealPermissionDecision(scope, id, 1, now, now.Add(messageLife+time.Millisecond), p, "once"); err == nil {
		t.Fatal("decision outlived pending request")
	}
	if _, err := k.openPermissionDecision(r, scope, now.Add(messageLife), p); err == nil {
		t.Fatal("expired decision opened")
	}
}
