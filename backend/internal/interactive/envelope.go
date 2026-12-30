package interactive

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
)

// This is an inactive, trusted-control-plane primitive. Neither successful
// encryption nor a valid tag establishes workload or tenant authorization.
// The future journal must independently authorize and serialize each operation.
const (
	TextLimit     = 64 << 10
	maxCiphertext = 8 * TextLimit // JSON escaping plus authenticated envelope.
	maxRetention  = int64(7 * 24 * time.Hour / time.Millisecond)
)

var ErrUnavailable = errors.New("interactive event unavailable")

type Scope struct {
	SessionID, ExecutionID, OwnerID, TeamID uuid.UUID
	Fence                                   int64
}

func (s Scope) valid() bool {
	return s.SessionID != uuid.Nil && s.ExecutionID != uuid.Nil && s.OwnerID != uuid.Nil && s.TeamID != uuid.Nil && s.Fence > 0
}

type eventKeys struct {
	cipher, commandCipher, permissionCipher, nativeCipher, checkpointCipher                         cipher.AEAD
	source, content, command, permissionSource, permissionContent, nativeContent, checkpointContent []byte
}

// Derive independent, versioned domains from the operator's result keyring.
// Never reuse the artifact AEAD key for event encryption or use an unkeyed
// hash of a prompt, event body, or runtime-local identifier.
type Keyring struct {
	active string
	keys   map[string]eventKeys
}

func NewKeyring(root artifact.ResultKeyring) (*Keyring, error) {
	if artifact.ValidateResultKeyring(root) != nil {
		return nil, ErrUnavailable
	}
	out := &Keyring{active: root.Active, keys: make(map[string]eventKeys, len(root.Keys))}
	for id, secret := range root.Keys {
		derive := func(domain string) ([]byte, error) {
			return hkdf.Key(sha256.New, secret, nil, "delegrove:interactive:v1:"+domain+":"+id, 32)
		}
		raw, err := derive("event-encryption")
		if err != nil {
			return nil, ErrUnavailable
		}
		block, err := aes.NewCipher(raw)
		clear(raw)
		if err != nil {
			return nil, ErrUnavailable
		}
		aead, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, ErrUnavailable
		}
		src, err := derive("source-identity")
		if err != nil {
			return nil, ErrUnavailable
		}
		content, err := derive("source-content")
		if err != nil {
			return nil, ErrUnavailable
		}
		command, err := derive("command-idempotency")
		if err != nil {
			return nil, ErrUnavailable
		}
		commandRaw, err := derive("command-encryption")
		if err != nil {
			return nil, ErrUnavailable
		}
		commandBlock, err := aes.NewCipher(commandRaw)
		clear(commandRaw)
		if err != nil {
			return nil, ErrUnavailable
		}
		commandAEAD, err := cipher.NewGCMWithRandomNonce(commandBlock)
		if err != nil {
			return nil, ErrUnavailable
		}
		permissionRaw, err := derive("permission-encryption")
		if err != nil {
			return nil, ErrUnavailable
		}
		permissionBlock, err := aes.NewCipher(permissionRaw)
		clear(permissionRaw)
		if err != nil {
			return nil, ErrUnavailable
		}
		permissionAEAD, err := cipher.NewGCMWithRandomNonce(permissionBlock)
		if err != nil {
			return nil, ErrUnavailable
		}
		permissionSource, err := derive("permission-source")
		if err != nil {
			return nil, ErrUnavailable
		}
		permissionContent, err := derive("permission-content")
		if err != nil {
			return nil, ErrUnavailable
		}
		nativeRaw, err := derive("native-session-encryption")
		if err != nil {
			return nil, ErrUnavailable
		}
		nativeBlock, err := aes.NewCipher(nativeRaw)
		clear(nativeRaw)
		if err != nil {
			return nil, ErrUnavailable
		}
		nativeAEAD, err := cipher.NewGCMWithRandomNonce(nativeBlock)
		if err != nil {
			return nil, ErrUnavailable
		}
		nativeContent, err := derive("native-session-content")
		if err != nil {
			return nil, ErrUnavailable
		}
		checkpointRaw, err := derive("native-checkpoint-encryption")
		if err != nil {
			return nil, ErrUnavailable
		}
		checkpointBlock, err := aes.NewCipher(checkpointRaw)
		clear(checkpointRaw)
		if err != nil {
			return nil, ErrUnavailable
		}
		checkpointAEAD, err := cipher.NewGCMWithRandomNonce(checkpointBlock)
		if err != nil {
			return nil, ErrUnavailable
		}
		checkpointContent, err := derive("native-checkpoint-content")
		if err != nil {
			return nil, ErrUnavailable
		}
		out.keys[id] = eventKeys{cipher: aead, commandCipher: commandAEAD, permissionCipher: permissionAEAD, source: src, content: content, command: command, permissionSource: permissionSource, permissionContent: permissionContent, nativeCipher: nativeAEAD, nativeContent: nativeContent, checkpointCipher: checkpointAEAD, checkpointContent: checkpointContent}
	}
	return out, nil
}

type Tag struct {
	KeyID, Value string
}

func keyedTag(key []byte, value any) string {
	raw, _ := json.Marshal(value) // All call sites use fixed, JSON-safe structs.
	defer clear(raw)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil))
}

func validOpaqueID(s string) bool {
	return len(s) > 0 && len(s) <= 256 && utf8.ValidString(s)
}

func (k *Keyring) sourceTag(keyID string, scope Scope, source string) (Tag, error) {
	keys, ok := k.keys[keyID]
	if !ok || !scope.valid() || !validOpaqueID(source) {
		return Tag{}, ErrUnavailable
	}
	return Tag{keyID, keyedTag(keys.source, struct {
		Scope  Scope
		Source string
	}{scope, source})}, nil
}

// SourceTags supports deduplication across retained key rotations without
// exposing source IDs in plaintext indexes. The journal must fail closed if
// a still-retained row references a retired/unavailable key.
func (k *Keyring) SourceTags(scope Scope, source string) ([]Tag, error) {
	if k == nil || len(k.keys) == 0 || !scope.valid() || !validOpaqueID(source) {
		return nil, ErrUnavailable
	}
	ids := make([]string, 0, len(k.keys))
	for id := range k.keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]Tag, 0, len(ids))
	for _, id := range ids {
		tag, err := k.sourceTag(id, scope, source)
		if err != nil {
			return nil, err
		}
		out = append(out, tag)
	}
	return out, nil
}

// Record's fields are intended for private indexed persistence only. Raw
// runtime IDs, tool calls, prompts and text never appear in the index.
type Record struct {
	Scope                        Scope
	Sequence                     int64
	Source                       Tag
	ContentTag                   string
	CreatedMillis, ExpiresMillis int64
	Ciphertext                   []byte
}

type Event struct {
	Kind     string
	Text     string
	Redacted bool
}

func (r Record) valid() bool {
	return r.Scope.valid() && r.Sequence > 0 && validTag(r.Source.Value) && validTag(r.ContentTag) &&
		r.CreatedMillis > 0 && r.ExpiresMillis > r.CreatedMillis && r.ExpiresMillis-r.CreatedMillis <= maxRetention
}

func validTag(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == s
}

func aad(r Record) []byte {
	// Ciphertext is excluded; every other field and the format are bound.
	raw, _ := json.Marshal(struct {
		Format                       string
		Scope                        Scope
		Sequence                     int64
		Source                       Tag
		ContentTag                   string
		CreatedMillis, ExpiresMillis int64
	}{"delegrove:interactive-event:v1", r.Scope, r.Sequence, r.Source, r.ContentTag, r.CreatedMillis, r.ExpiresMillis})
	return raw
}

func joinText(parts []string) ([]byte, error) {
	if len(parts) == 0 || len(parts) > 128 {
		return nil, ErrUnavailable
	}
	total := 0
	for _, part := range parts {
		if len(part) > TextLimit-total || !utf8.ValidString(part) {
			return nil, ErrUnavailable
		}
		total += len(part)
	}
	if total == 0 {
		return nil, ErrUnavailable
	}
	raw := make([]byte, 0, total)
	for _, part := range parts {
		raw = append(raw, part...)
	}
	return raw, nil
}

// SealCompletedText accepts a WHOLE completed assistant message, not chunks
// or independently redacted blocks. The trusted caller supplies the current
// workload's credential canaries (including local Basic auth representations).
// Unknown secret encodings cannot be reliably detected; runner isolation and
// encrypted retention remain mandatory. No tool/reasoning data is accepted.
func (k *Keyring) SealCompletedText(scope Scope, sequence int64, source string, created, expires time.Time, parts []string, canaries [][]byte) (Record, error) {
	if k == nil || len(canaries) == 0 {
		return Record{}, ErrUnavailable
	}
	raw, err := joinText(parts)
	if err != nil {
		return Record{}, err
	}
	defer clear(raw)
	text, redacted, err := artifact.SanitizeWorkspaceOutput(raw, canaries)
	if err != nil || len(text) > TextLimit {
		return Record{}, ErrUnavailable
	}
	tag, err := k.sourceTag(k.active, scope, source)
	if err != nil {
		return Record{}, err
	}
	keys := k.keys[k.active]
	r := Record{Scope: scope, Sequence: sequence, Source: tag, ContentTag: contentTag(keys, scope, source, raw), CreatedMillis: created.UnixMilli(), ExpiresMillis: expires.UnixMilli()}
	if !r.valid() {
		return Record{}, ErrUnavailable
	}
	plain, err := json.Marshal(Event{Kind: "assistant.completed", Text: text, Redacted: redacted})
	if err != nil {
		return Record{}, ErrUnavailable
	}
	defer clear(plain)
	if len(plain) > maxCiphertext-keys.cipher.Overhead() {
		return Record{}, ErrUnavailable
	}
	r.Ciphertext = keys.cipher.Seal(nil, nil, plain, aad(r))
	return r, nil
}

func contentTag(keys eventKeys, scope Scope, source string, text []byte) string {
	return keyedTag(keys.content, struct {
		Scope        Scope
		Source, Kind string
		Text         []byte
	}{scope, source, "assistant.completed", text})
}

// Compare the immutable source identity AND exact unredacted completed
// content of a duplicate under the original key, even if normalization would
// produce the same redaction marker. This does not authorize or open the row.
func (k *Keyring) MatchesCompletedText(r Record, scope Scope, source string, parts []string, now time.Time) bool {
	if k == nil || scope != r.Scope || !validOpaqueID(source) {
		return false
	}
	// Authenticate the indexed scope and tags before accepting a duplicate.
	if _, err := k.Open(scope, r, now); err != nil {
		return false
	}
	raw, err := joinText(parts)
	if err != nil {
		return false
	}
	defer clear(raw)
	tag, err := k.sourceTag(r.Source.KeyID, scope, source)
	if err != nil || !hmac.Equal([]byte(tag.Value), []byte(r.Source.Value)) {
		return false
	}
	want := contentTag(k.keys[r.Source.KeyID], scope, source, raw)
	return hmac.Equal([]byte(want), []byte(r.ContentTag))
}

// Open checks the expected exact scope, all authenticated metadata, expiry
// and content shape. The caller must enforce current access and execution
// policy before EVERY read or stream delivery; this is not an access check.
func (k *Keyring) Open(scope Scope, r Record, now time.Time) (Event, error) {
	if k == nil || !r.valid() || scope != r.Scope || now.UnixMilli() < r.CreatedMillis || now.UnixMilli() >= r.ExpiresMillis {
		return Event{}, ErrUnavailable
	}
	keys, ok := k.keys[r.Source.KeyID]
	if !ok || len(r.Ciphertext) < keys.cipher.Overhead() || len(r.Ciphertext) > maxCiphertext {
		return Event{}, ErrUnavailable
	}
	plain, err := keys.cipher.Open(nil, nil, r.Ciphertext, aad(r))
	if err != nil {
		return Event{}, ErrUnavailable
	}
	defer clear(plain)
	var event Event
	d := json.NewDecoder(bytes.NewReader(plain))
	d.DisallowUnknownFields()
	if d.Decode(&event) != nil || event.Kind != "assistant.completed" || len(event.Text) > TextLimit || !utf8.ValidString(event.Text) {
		return Event{}, ErrUnavailable
	}
	// The encoding is canonical; reject trailing or ambiguous plaintext.
	canonical, err := json.Marshal(event)
	defer clear(canonical)
	if err != nil || !bytes.Equal(plain, canonical) {
		return Event{}, ErrUnavailable
	}
	return event, nil
}

// CommandTag binds an idempotency key and exact input to the authorized scope
// and immutable admission deadline. The caller stores the original key ID and
// deadline, not a raw prompt or unkeyed digest. A successful comparison does
// not waive a fresh policy/expiry/fence check or permit redispatch.
func (k *Keyring) CommandTag(keyID string, scope Scope, id uuid.UUID, kind string, expires time.Time, body []byte) (Tag, error) {
	if k == nil || !scope.valid() || id == uuid.Nil || expires.UnixMilli() <= 0 || len(body) == 0 || len(body) > TextLimit || !utf8.Valid(body) {
		return Tag{}, ErrUnavailable
	}
	if kind != "SendMessage" && kind != "PermissionOnce" && kind != "PermissionReject" {
		return Tag{}, ErrUnavailable
	}
	if keyID == "" {
		keyID = k.active
	}
	keys, ok := k.keys[keyID]
	if !ok {
		return Tag{}, ErrUnavailable
	}
	return Tag{keyID, keyedTag(keys.command, struct {
		Scope         Scope
		ID            uuid.UUID
		Kind          string
		ExpiresMillis int64
		Body          []byte
	}{scope, id, kind, expires.UnixMilli(), body})}, nil
}
