package interactive

import (
	"bytes"
	"crypto/hmac"
	"encoding/json"
	"reflect"
	"time"

	"github.com/google/uuid"
)

// NativeCheckpointRecord is an inactive private encrypted native-state
// envelope. No native session ID, message ID, prompt, source path or raw
// (guessable) payload digest is indexed. The eventual lifecycle must bind
// this record to stopped/reclaimed evidence and the exact workspace snapshot.
// This type must never be exposed as an OData entity or runner response.
type NativeCheckpointRecord struct {
	Scope                        NativeScope
	CheckpointID                 uuid.UUID
	KeyID, ContentTag            string
	CreatedMillis, ExpiresMillis int64
	Ciphertext                   []byte
}

func (NativeCheckpointRecord) String() string   { return "[private encrypted native checkpoint]" }
func (NativeCheckpointRecord) GoString() string { return "[private encrypted native checkpoint]" }
func (r NativeCheckpointRecord) valid() bool {
	return r.Scope.valid() && r.CheckpointID != uuid.Nil && r.KeyID != "" && validTag(r.ContentTag) && r.CreatedMillis > 0 && r.ExpiresMillis > r.CreatedMillis && r.ExpiresMillis-r.CreatedMillis <= maxRetention && len(r.Ciphertext) > 0 && len(r.Ciphertext) <= NativeCheckpointLimit+64
}
func checkpointAAD(r NativeCheckpointRecord) []byte {
	raw, _ := json.Marshal(struct {
		Format                       string
		Scope                        NativeScope
		CheckpointID                 uuid.UUID
		KeyID, ContentTag            string
		CreatedMillis, ExpiresMillis int64
	}{"delegrove:interactive-native-checkpoint:v1", r.Scope, r.CheckpointID, r.KeyID, r.ContentTag, r.CreatedMillis, r.ExpiresMillis})
	return raw
}
func checkpointContentTag(keys eventKeys, x NativeCheckpointExpectation, raw []byte) string {
	return keyedTag(keys.checkpointContent, struct {
		Expectation     NativeCheckpointExpectation
		CanonicalExport []byte
	}{x, raw})
}

// SealNativeCheckpoint qualifies the exact quiet native subset, rejects
// known credential material, then encrypts with independent versioned AEAD
// and keyed content domains. The supplied scope, idle anchor, admitted
// prompts and canaries MUST have been independently established by control.
// It does not record an admission, prove quiescence, or release allocation.
func (k *Keyring) SealNativeCheckpoint(raw []byte, x NativeCheckpointExpectation, created, expires time.Time, canaries [][]byte) (NativeCheckpointRecord, error) {
	if k == nil || !x.valid() {
		return NativeCheckpointRecord{}, ErrUnavailable
	}
	r := NativeCheckpointRecord{Scope: x.Scope, CheckpointID: x.CheckpointID, KeyID: k.active, CreatedMillis: created.UnixMilli(), ExpiresMillis: expires.UnixMilli()}
	if r.CreatedMillis <= 0 || r.ExpiresMillis <= r.CreatedMillis || r.ExpiresMillis-r.CreatedMillis > maxRetention {
		return NativeCheckpointRecord{}, ErrUnavailable
	}
	keys, ok := k.keys[r.KeyID]
	if !ok || keys.checkpointCipher == nil {
		return NativeCheckpointRecord{}, ErrUnavailable
	}
	qualified, e := QualifyNativeCheckpoint(raw, x, canaries)
	if e != nil {
		return NativeCheckpointRecord{}, e
	}
	defer clear(qualified)
	r.ContentTag = checkpointContentTag(keys, x, qualified)
	r.Ciphertext = keys.checkpointCipher.Seal(nil, nil, qualified, checkpointAAD(r))
	if !r.valid() {
		clear(r.Ciphertext)
		return NativeCheckpointRecord{}, ErrUnavailable
	}
	return r, nil
}

// OpenNativeCheckpoint is a private cryptographic/schema operation, not a
// permission or resume API. Only a trusted caller with fresh owner/team,
// source, policy, quota and exact checkpoint lineage authorization may call
// it. Revalidate the exact old expectation and retained canaries; never
// accept a caller-supplied runtime ID, a stale grant, or an expired record.
// Caller owns and must clear the returned canonical plaintext.
func (k *Keyring) OpenNativeCheckpoint(r NativeCheckpointRecord, x NativeCheckpointExpectation, now time.Time, canaries [][]byte) ([]byte, error) {
	if k == nil || !x.valid() || !r.valid() || r.Scope != x.Scope || r.CheckpointID != x.CheckpointID || now.UnixMilli() < r.CreatedMillis || now.UnixMilli() >= r.ExpiresMillis {
		return nil, ErrUnavailable
	}
	keys, ok := k.keys[r.KeyID]
	if !ok || keys.checkpointCipher == nil || len(r.Ciphertext) < keys.checkpointCipher.Overhead() {
		return nil, ErrUnavailable
	}
	raw, e := keys.checkpointCipher.Open(nil, nil, r.Ciphertext, checkpointAAD(r))
	if e != nil {
		return nil, ErrUnavailable
	}
	defer clear(raw)
	if !hmac.Equal([]byte(r.ContentTag), []byte(checkpointContentTag(keys, x, raw))) {
		return nil, ErrUnavailable
	}
	qualified, e := QualifyNativeCheckpoint(raw, x, canaries)
	if e != nil || !bytes.Equal(qualified, raw) {
		clear(qualified)
		return nil, ErrUnavailable
	}
	return qualified, nil
}

// MatchesNativeCheckpoint authenticates the existing encrypted record and
// compares canonical content after full validation. A tag match alone is
// never a durable idempotency proof or a reason to renew the expiry.
func (k *Keyring) MatchesNativeCheckpoint(r NativeCheckpointRecord, raw []byte, x NativeCheckpointExpectation, now time.Time, canaries [][]byte) bool {
	stored, e := k.OpenNativeCheckpoint(r, x, now, canaries)
	if e != nil {
		return false
	}
	defer clear(stored)
	candidate, e := QualifyNativeCheckpoint(raw, x, canaries)
	if e != nil {
		return false
	}
	defer clear(candidate)
	return hmac.Equal(stored, candidate)
}

// VerifyRestoredNativeCheckpoint compares the independently re-exported
// history after a pinned import into the same fixed mount. OpenCode 2.2.0
// rewrites info.time.updated on import, even with identical native session,
// project and messages. That single monotonic metadata change is allowed;
// every other qualified field and all message/tool content must be exact.
// This does not change the stored ciphertext, idempotency tag or expiry,
// and cannot establish fresh execution authorization.
func (k *Keyring) VerifyRestoredNativeCheckpoint(r NativeCheckpointRecord, reExport []byte, x NativeCheckpointExpectation, now time.Time, canaries [][]byte) bool {
	stored, e := k.OpenNativeCheckpoint(r, x, now, canaries)
	if e != nil {
		return false
	}
	defer clear(stored)
	return compareRestoredNativeCheckpoint(stored, reExport, x, canaries)
}

// compareRestoredNativeCheckpoint assumes stored was opened and qualified
// against the same trusted expectation in the current transaction.
func compareRestoredNativeCheckpoint(stored, reExport []byte, x NativeCheckpointExpectation, canaries [][]byte) bool {
	candidate, e := QualifyNativeCheckpoint(reExport, x, canaries)

	if e != nil {
		return false
	}
	defer clear(candidate)
	before, e := checkpointJSON(stored)
	if e != nil {
		return false
	}
	after, e := checkpointJSON(candidate)
	if e != nil {
		return false
	}
	// Both values have already passed the exact qualified shape. Still keep
	// the metadata access fail-closed rather than relying on a type assertion.
	times := func(v any) (map[string]any, bool) {
		m, ok := checkpointObject(v, "info", "messages")
		if !ok {
			return nil, false
		}
		info, ok := checkpointObject(m["info"], "id", "projectID", "model", "cost", "tokens", "outcome", "time", "title", "location")
		if !ok {
			return nil, false
		}
		return checkpointObject(info["time"], "created", "updated", "idle")
	}
	old, ok := times(before)
	if !ok {
		return false
	}
	fresh, ok := times(after)
	if !ok {
		return false
	}
	oldUpdate, ok := checkpointInt(old["updated"], 1, 1<<63-1)
	if !ok {
		return false
	}
	newUpdate, ok := checkpointInt(fresh["updated"], 1, 1<<63-1)
	if !ok || newUpdate < oldUpdate {
		return false
	}
	fresh["updated"] = old["updated"]
	return reflect.DeepEqual(before, after)
}
