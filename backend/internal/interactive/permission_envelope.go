package interactive

import (
	"crypto/hmac"
	"encoding/json"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
)

const permissionLife = 5 * time.Minute

var permissionIDChars = regexp.MustCompile("^per_[a-zA-Z0-9_-]{1,124}$")

// ReadPermission is a qualified presentation of the exact native read
// request. It is not authorization or a path-confinement guarantee. The
// runtime identifier is private; only the safe resource names may be shown.
type ReadPermission struct {
	RuntimeID string
	Resources []string
}

// QualifyReadPermission is shared by the native projection and trusted
// control. Neither a source-supplied action nor source-supplied canaries
// establish authorization. Canaries must come from the trusted control.
func QualifyReadPermission(id, action string, resources []string, canaries [][]byte) (ReadPermission, error) {
	out := ReadPermission{id, append([]string(nil), resources...)}
	if action != "read" || !out.valid() || len(canaries) == 0 {
		return ReadPermission{}, ErrDenied
	}
	for _, resource := range out.Resources {
		sanitized, changed, err := artifact.SanitizeWorkspaceOutput([]byte(resource), canaries)
		if err != nil || changed || sanitized != resource {
			return ReadPermission{}, ErrDenied
		}
	}
	return out, nil
}

func (p ReadPermission) valid() bool {
	return permissionIDChars.MatchString(p.RuntimeID) && ValidReadResources(p.Resources)
}

// ValidReadResources validates only the safe resource-name projection, not
// a native identity, a permission grant or path confinement.
func ValidReadResources(resources []string) bool {
	if len(resources) == 0 || len(resources) > 16 {
		return false
	}
	seen := map[string]bool{}
	total := 0
	for _, resource := range resources {
		if !safeReadResource(resource) || seen[resource] {
			return false
		}
		total += len(resource)
		if total > 4096 {
			return false
		}
		seen[resource] = true
	}
	return true
}

func safeReadResource(resource string) bool {
	if len(resource) == 0 || len(resource) > 512 || !utf8.ValidString(resource) || !fs.ValidPath(resource) || resource == "." {
		return false
	}
	parts := strings.Split(resource, "/")
	if len(parts) > 32 {
		return false
	}
	for _, part := range parts {
		if strings.TrimSpace(part) != part {
			return false
		}
		for _, r := range part {
			if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) || strings.ContainsRune(" -_.@+,", r) {
				continue
			}
			return false
		}
	}
	return true
}

// permissionRecord deliberately indexes no raw native ID or resource names.
// Metadata binds an immutable server-owned ID, complete scope, exact
// source, exact resource order and deadline. It is not a decision record.
type permissionRecord struct {
	Scope                                           Scope
	ID                                              uuid.UUID
	Source                                          Tag
	ContentTag                                      string
	CreatedMillis, ExpiresMillis, RetainUntilMillis int64
	Ciphertext                                      []byte
}

func (r permissionRecord) valid() bool {
	return r.Scope.valid() && r.ID != uuid.Nil && validTag(r.Source.Value) && validTag(r.ContentTag) &&
		r.CreatedMillis > 0 && r.ExpiresMillis > r.CreatedMillis &&
		r.ExpiresMillis-r.CreatedMillis <= permissionLife.Milliseconds() &&
		r.RetainUntilMillis-r.CreatedMillis == maxRetention &&
		len(r.Ciphertext) > 0 && len(r.Ciphertext) <= maxCiphertext
}

func permissionAAD(r permissionRecord) []byte {
	// All immutable metadata, including the independent source tags.
	raw, _ := json.Marshal(struct {
		Format                                          string
		Scope                                           Scope
		ID                                              uuid.UUID
		Source                                          Tag
		ContentTag                                      string
		CreatedMillis, ExpiresMillis, RetainUntilMillis int64
	}{"delegrove:interactive-permission:v1", r.Scope, r.ID, r.Source, r.ContentTag, r.CreatedMillis, r.ExpiresMillis, r.RetainUntilMillis})
	return raw
}

func (k *Keyring) permissionSourceTag(keyID string, scope Scope, source string) (Tag, error) {
	if k == nil || !scope.valid() || !permissionIDChars.MatchString(source) {
		return Tag{}, ErrUnavailable
	}
	keys, ok := k.keys[keyID]
	if !ok {
		return Tag{}, ErrUnavailable
	}
	return Tag{keyID, keyedTag(keys.permissionSource, struct {
		Scope  Scope
		Source string
	}{scope, source})}, nil
}

// Search all retained key generations to detect duplicates across rotation.
// Any retained row whose key has been retired must fail closed in storage.
func (k *Keyring) permissionSourceTags(scope Scope, source string) ([]Tag, error) {
	if k == nil || len(k.keys) == 0 {
		return nil, ErrUnavailable
	}
	ids := make([]string, 0, len(k.keys))
	for id := range k.keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]Tag, 0, len(ids))
	for _, id := range ids {
		tag, err := k.permissionSourceTag(id, scope, source)
		if err != nil {
			return nil, err
		}
		out = append(out, tag)
	}
	return out, nil
}

func permissionPayloadTag(keys eventKeys, r permissionRecord, p ReadPermission) string {
	return keyedTag(keys.permissionContent, struct {
		Scope         Scope
		ID            uuid.UUID
		ExpiresMillis int64
		Permission    ReadPermission
	}{r.Scope, r.ID, r.ExpiresMillis, p})
}

// sealReadPermission requalifies the projection against trusted canaries:
// merely constructing a ReadPermission is not evidence that it is safe.
func (k *Keyring) sealReadPermission(scope Scope, id uuid.UUID, created, expires time.Time, p ReadPermission, canaries [][]byte) (permissionRecord, error) {
	var r permissionRecord
	if k == nil || id == uuid.Nil || !scope.valid() {
		return r, ErrUnavailable
	}
	p, err := QualifyReadPermission(p.RuntimeID, "read", p.Resources, canaries)
	if err != nil {
		return r, err
	}
	source, err := k.permissionSourceTag(k.active, scope, p.RuntimeID)
	if err != nil {
		return r, err
	}
	keys := k.keys[source.KeyID]
	r = permissionRecord{Scope: scope, ID: id, Source: source, CreatedMillis: created.UnixMilli(), ExpiresMillis: expires.UnixMilli(), RetainUntilMillis: created.UnixMilli() + maxRetention}
	r.ContentTag = permissionPayloadTag(keys, r, p)
	raw, err := json.Marshal(p)
	if err != nil {
		return permissionRecord{}, ErrUnavailable
	}
	defer clear(raw)
	r.Ciphertext = keys.permissionCipher.Seal(nil, nil, raw, permissionAAD(r))
	if !r.valid() {
		return permissionRecord{}, ErrUnavailable
	}
	return r, nil
}

func (k *Keyring) matchesReadPermission(r permissionRecord, scope Scope, p ReadPermission) bool {
	if k == nil || !r.valid() || r.Scope != scope || !p.valid() {
		return false
	}
	keys, ok := k.keys[r.Source.KeyID]
	if !ok {
		return false
	}
	source, err := k.permissionSourceTag(r.Source.KeyID, scope, p.RuntimeID)
	return err == nil && hmac.Equal([]byte(source.Value), []byte(r.Source.Value)) &&
		hmac.Equal([]byte(permissionPayloadTag(keys, r, p)), []byte(r.ContentTag))
}

// Opening is limited to the exact still-live pending request. A later source
// witness can be compared using the keyed tags without disclosing resources.
func (k *Keyring) openReadPermission(r permissionRecord, scope Scope, now time.Time, canaries [][]byte) (ReadPermission, error) {
	if k == nil || !r.valid() || r.Scope != scope || now.UnixMilli() < r.CreatedMillis || now.UnixMilli() >= r.ExpiresMillis {
		return ReadPermission{}, ErrUnavailable
	}
	keys, ok := k.keys[r.Source.KeyID]
	if !ok || len(r.Ciphertext) < keys.permissionCipher.Overhead() {
		return ReadPermission{}, ErrUnavailable
	}
	raw, err := keys.permissionCipher.Open(nil, nil, r.Ciphertext, permissionAAD(r))
	if err != nil {
		return ReadPermission{}, ErrUnavailable
	}
	defer clear(raw)
	var p ReadPermission
	if json.Unmarshal(raw, &p) != nil || !k.matchesReadPermission(r, scope, p) {
		return ReadPermission{}, ErrUnavailable
	}
	return QualifyReadPermission(p.RuntimeID, "read", p.Resources, canaries)
}
