package interactive

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
)

func fixture(t *testing.T) (*Keyring, artifact.ResultKeyring, Scope, time.Time) {
	t.Helper()
	root := artifact.ResultKeyring{Active: "original", Keys: map[string][]byte{"original": bytes.Repeat([]byte{27}, 32)}}
	k, err := NewKeyring(root)
	if err != nil {
		t.Fatal(err)
	}
	return k, root, Scope{uuid.New(), uuid.New(), uuid.New(), uuid.New(), 1}, time.Unix(1800000000, 0)
}

func TestCompletedTextRedactionAndAuthentication(t *testing.T) {
	k, root, scope, now := fixture(t)
	secret := "synthetic-ephemeral-capability-1234567"
	encoding := base64.StdEncoding.EncodeToString([]byte(secret))
	basic := base64.StdEncoding.EncodeToString([]byte("opencode:" + secret))
	parts := []string{"before ", secret[:12], secret[12:], " / ", encoding[:18], encoding[18:], " / ", basic[:13], basic[13:], " / ", secret[:10], "\u200b", secret[10:], " after"}
	canaries := [][]byte{[]byte(secret), []byte("opencode:" + secret)}
	source := "raw-opaque-resource-local-event"
	r, err := k.SealCompletedText(scope, 1, source, now, now.Add(time.Hour), parts, canaries)
	if err != nil {
		t.Fatal(err)
	}
	event, err := k.Open(scope, r, now)
	if err != nil || event.Kind != "assistant.completed" || !event.Redacted || event.Text != "before [REDACTED] / [REDACTED] / [REDACTED] / [REDACTED] after" {
		t.Fatalf("unexpected normalized event: %#v %v", event, err)
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{secret, encoding, basic, source, "before", event.Text} {
		if bytes.Contains(encoded, []byte(value)) {
			t.Fatal("private raw content in stored envelope")
		}
	}
	if !k.MatchesCompletedText(r, scope, source, parts, now) {
		t.Fatal("exact duplicate denied")
	}
	joined := strings.Join(parts, "")
	if !k.MatchesCompletedText(r, scope, source, []string{joined}, now) {
		t.Fatal("same completed message with different chunk boundaries denied")
	}
	if k.MatchesCompletedText(r, scope, source, []string{joined + "!"}, now) || k.MatchesCompletedText(r, scope, "different", parts, now) {
		t.Fatal("conflicting duplicate admitted")
	}
	// Exact raw data matters, even when a differently encoded canary redacts
	// to the same human-visible text.
	first, err := k.SealCompletedText(scope, 2, source, now, now.Add(time.Hour), []string{secret}, canaries)
	if err != nil {
		t.Fatal(err)
	}
	if k.MatchesCompletedText(first, scope, source, []string{encoding}, now) {
		t.Fatal("different raw message matched after redaction")
	}
	variants := map[string]func(*Record){
		"session":    func(x *Record) { x.Scope.SessionID = uuid.New() },
		"execution":  func(x *Record) { x.Scope.ExecutionID = uuid.New() },
		"owner":      func(x *Record) { x.Scope.OwnerID = uuid.New() },
		"team":       func(x *Record) { x.Scope.TeamID = uuid.New() },
		"fence":      func(x *Record) { x.Scope.Fence++ },
		"sequence":   func(x *Record) { x.Sequence++ },
		"source":     func(x *Record) { x.Source.Value = strings.Repeat("a", 64) },
		"key ID":     func(x *Record) { x.Source.KeyID = "other" },
		"content":    func(x *Record) { x.ContentTag = strings.Repeat("a", 64) },
		"created":    func(x *Record) { x.CreatedMillis-- },
		"expiry":     func(x *Record) { x.ExpiresMillis++ },
		"ciphertext": func(x *Record) { x.Ciphertext = bytes.Clone(x.Ciphertext); x.Ciphertext[len(x.Ciphertext)-1] ^= 1 },
	}
	for name, mutate := range variants {
		t.Run(name, func(t *testing.T) {
			x := r
			mutate(&x)
			// Even if the caller selects the altered scope, AAD fails.
			if _, err := k.Open(x.Scope, x, now); !errors.Is(err, ErrUnavailable) {
				t.Fatal("tampered record accepted")
			}
			if k.MatchesCompletedText(x, x.Scope, source, parts, now) {
				t.Fatal("tampered record treated as duplicate")
			}
		})
	}
	foreign := scope
	foreign.OwnerID = uuid.New()
	if _, err := k.Open(foreign, r, now); !errors.Is(err, ErrUnavailable) {
		t.Fatal("foreign owner accepted")
	}
	for _, when := range []time.Time{now.Add(-time.Millisecond), now.Add(time.Hour), now.Add(24 * time.Hour)} {
		if _, err := k.Open(scope, r, when); !errors.Is(err, ErrUnavailable) {
			t.Fatal("out-of-window record accepted")
		}
	}
	again, err := k.SealCompletedText(scope, 1, source, now, now.Add(time.Hour), parts, canaries)
	if err != nil || bytes.Equal(again.Ciphertext, r.Ciphertext) {
		t.Fatal("nonce reuse or seal failure")
	}
	// The root result AEAD key cannot decrypt an event even with its own AAD.
	block, err := aes.NewCipher(root.Keys[root.Active])
	if err != nil {
		t.Fatal(err)
	}
	rawCipher, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = rawCipher.Open(nil, nil, r.Ciphertext, aad(r)); err == nil {
		t.Fatal("root encryption domain reused")
	}
	// Mutation of the input keyring after construction does not affect the
	// already derived private keyring.
	clear(root.Keys[root.Active])
	if _, err := k.Open(scope, r, now); err != nil {
		t.Fatal("derived keyring aliasing")
	}
}

func TestKeyRotationAndCommandIdempotency(t *testing.T) {
	k, root, scope, now := fixture(t)
	c := [][]byte{[]byte("synthetic-canary")}
	source := "synthetic-event"
	parts := []string{"safe completed text"}
	r, err := k.SealCompletedText(scope, 1, source, now, now.Add(time.Hour), parts, c)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	body := []byte("owner prompt")
	deadline := now.Add(time.Minute)
	tag, err := k.CommandTag("", scope, id, "SendMessage", deadline, body)
	if err != nil || tag.KeyID != "original" {
		t.Fatal("original command tag failed")
	}
	root.Active = "next"
	root.Keys["next"] = bytes.Repeat([]byte{77}, 32)
	rotated, err := NewKeyring(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = rotated.Open(scope, r, now); err != nil || !rotated.MatchesCompletedText(r, scope, source, parts, now) {
		t.Fatal("retained key no longer usable")
	}
	tags, err := rotated.SourceTags(scope, source)
	if err != nil || len(tags) != 2 || tags[1] != r.Source || tags[0].KeyID != "next" || tags[0].Value == tags[1].Value {
		t.Fatal("cross-rotation lookup failure")
	}
	next, err := rotated.SealCompletedText(scope, 2, source, now, now.Add(time.Hour), parts, c)
	if err != nil || next.Source != tags[0] {
		t.Fatal("active key selection failed")
	}
	old, err := rotated.CommandTag(tag.KeyID, scope, id, "SendMessage", deadline, body)
	if err != nil || old != tag {
		t.Fatal("retry under original key failed")
	}
	fresh, err := rotated.CommandTag("", scope, id, "SendMessage", deadline, body)
	if err != nil || fresh == tag || fresh.KeyID != "next" {
		t.Fatal("new active key not used")
	}
	for _, change := range []struct {
		scope  Scope
		id     uuid.UUID
		kind   string
		expiry time.Time
		body   []byte
	}{
		{scope, uuid.New(), "SendMessage", deadline, body},
		{scope, id, "PermissionOnce", deadline, body},
		{scope, id, "SendMessage", deadline.Add(time.Millisecond), body},
		{scope, id, "SendMessage", deadline, []byte("owner prompt changed")},
		{Scope{scope.SessionID, scope.ExecutionID, uuid.New(), scope.TeamID, scope.Fence}, id, "SendMessage", deadline, body},
		{Scope{scope.SessionID, scope.ExecutionID, scope.OwnerID, scope.TeamID, scope.Fence + 1}, id, "SendMessage", deadline, body},
	} {
		diff, err := rotated.CommandTag(tag.KeyID, change.scope, change.id, change.kind, change.expiry, change.body)
		if err != nil || diff == tag {
			t.Fatal("command identity not bound")
		}
	}
	if _, err = rotated.CommandTag("", scope, id, "PermissionAlways", deadline, body); err == nil {
		t.Fatal("wildcard decision admitted")
	}
	otherScope := scope
	otherScope.TeamID = uuid.New()
	foreignTags, err := rotated.SourceTags(otherScope, source)
	if err != nil || foreignTags[0] == tags[0] || foreignTags[1] == tags[1] {
		t.Fatal("source tag not scoped")
	}
	delete(root.Keys, "original")
	retired, err := NewKeyring(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = retired.Open(scope, r, now); err == nil || retired.MatchesCompletedText(r, scope, source, parts, now) {
		t.Fatal("retired key accepted")
	}
	if _, err = retired.CommandTag(tag.KeyID, scope, id, "SendMessage", deadline, body); err == nil {
		t.Fatal("retired command key accepted")
	}
}

func TestEnvelopeBoundsFailClosed(t *testing.T) {
	k, _, scope, now := fixture(t)
	if _, err := NewKeyring(artifact.ResultKeyring{}); err == nil {
		t.Fatal("empty root accepted")
	}
	if _, err := (&Keyring{}).SourceTags(scope, "id"); err == nil {
		t.Fatal("zero keyring accepted")
	}
	for _, parts := range [][]string{nil, {""}, {strings.Repeat("x", TextLimit+1)}, {string([]byte{0xff})}, make([]string, 129)} {
		if _, err := k.SealCompletedText(scope, 1, "id", now, now.Add(time.Hour), parts, [][]byte{[]byte("synthetic-canary")}); err == nil {
			t.Fatal("invalid text accepted")
		}
	}
	for _, c := range [][][]byte{nil, {[]byte("short")}} {
		if _, err := k.SealCompletedText(scope, 1, "id", now, now.Add(time.Hour), []string{"safe"}, c); err == nil {
			t.Fatal("missing or invalid canary accepted")
		}
	}
	if _, err := k.SealCompletedText(scope, 1, "id", now, now.Add(8*24*time.Hour), []string{"safe"}, [][]byte{[]byte("synthetic-canary")}); err == nil {
		t.Fatal("excessive retention accepted")
	}
	if _, err := k.SealCompletedText(scope, 0, "id", now, now.Add(time.Hour), []string{"safe"}, [][]byte{[]byte("synthetic-canary")}); err == nil {
		t.Fatal("invalid sequence accepted")
	}
	if _, err := k.CommandTag("", scope, uuid.New(), "SendMessage", now, bytes.Repeat([]byte("x"), TextLimit+1)); err == nil {
		t.Fatal("oversized command accepted")
	}
}
