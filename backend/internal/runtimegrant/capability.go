package runtimegrant

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
)

const MaxLife = 10 * time.Minute

var (
	ErrDenied      = errors.New("private runtime grant denied")
	ErrUnavailable = errors.New("private runtime grant unavailable")
)

// Scope avoids making private capability derivation depend on event
// persistence or its result-key domain.
type Scope struct {
	SessionID, ExecutionID, OwnerID, TeamID uuid.UUID
	Fence                                   int64
}

func (s Scope) valid() bool {
	return s.SessionID != uuid.Nil && s.ExecutionID != uuid.Nil && s.OwnerID != uuid.Nil && s.TeamID != uuid.Nil && s.Fence > 0
}

var runtimeKeyID = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")

// RuntimeBinding consists solely of nonsecret immutable evidence that must
// be independently reconstructed by the trusted control from a current
// activated workload, reserved interactive mode, exact durable plan and
// current authorization. Never construct this from agent-supplied scope.
type RuntimeBinding struct {
	Scope                                                         Scope
	HolderID, PodID                                               uuid.UUID
	Installation, InputDigest, PhasePlanDigest, CertificateDigest string
	AccessEpoch                                                   uint64
	Mode                                                          string
}

// Epoch zero is a legitimate initial global access epoch; the journal
// independently requires that the exact current durable epoch row exists.
func (b RuntimeBinding) Valid() bool {
	return b.Scope.valid() && b.HolderID != uuid.Nil && b.PodID != uuid.Nil &&
		model.ValidExecutionBinding(b.Installation) && validRuntimeDigest(b.InputDigest) &&
		validRuntimeDigest(b.PhasePlanDigest) && validRuntimeDigest(b.CertificateDigest) &&
		b.Mode == environment.WorkspaceInteractiveV1
}
func validRuntimeDigest(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == s
}

// RuntimeGrantPin is a persistence format, not a credential.
// The trusted provisioner must persist one immutable random
// generation before delivering any secrets. An ambiguous issuance is not
// permission to create another credential or expose a new runtime.
type RuntimeGrantPin struct {
	Binding                     RuntimeBinding
	Generation                  uuid.UUID
	KeyID                       string
	IssuedMillis, ExpiresMillis int64
}

func (p RuntimeGrantPin) Valid() bool {
	return p.Binding.Valid() && p.Generation != uuid.Nil && runtimeKeyID.MatchString(p.KeyID) &&
		p.IssuedMillis > 0 && p.ExpiresMillis > p.IssuedMillis &&
		p.ExpiresMillis-p.IssuedMillis <= MaxLife.Milliseconds()
}
func (p RuntimeGrantPin) Live(now time.Time) bool {
	return p.Valid() && now.UnixMilli() >= p.IssuedMillis && now.UnixMilli() < p.ExpiresMillis
}

// RuntimeCapabilityKeyring holds independent CONTROL-ONLY key material.
// Do not derive it from the artifact/event keys (which the management API
// may possess), nor mount it in a worker or runtime. No public configuration,
// routing, issuance or live authority is enabled by this primitive.
type RuntimeCapabilityKeyring struct {
	active string
	keys   map[string][]byte
}

func (*RuntimeCapabilityKeyring) String() string   { return "[private runtime keyring]" }
func (*RuntimeCapabilityKeyring) GoString() string { return "[private runtime keyring]" }

func NewRuntimeCapabilityKeyring(active string, roots map[string][]byte) (*RuntimeCapabilityKeyring, error) {
	if !runtimeKeyID.MatchString(active) || len(roots) == 0 || len(roots) > 8 {
		return nil, ErrUnavailable
	}
	if _, ok := roots[active]; !ok {
		return nil, ErrUnavailable
	}
	out := &RuntimeCapabilityKeyring{active: active, keys: make(map[string][]byte, len(roots))}
	for id, root := range roots {
		if !runtimeKeyID.MatchString(id) || len(root) != 32 || hmac.Equal(root, make([]byte, 32)) {
			return nil, ErrUnavailable
		}
		// Reject duplicate root bytes under different key IDs.
		for _, prior := range out.keys {
			if hmac.Equal(prior, root) {
				return nil, ErrUnavailable
			}
		}
		out.keys[id] = append([]byte(nil), root...)
	}
	return out, nil
}

// CheckDistinctRoots is for trusted installation-time validation. The
// runtime root must never equal any artifact/result root (even under a
// different identifier). No root material is returned or logged.
func (k *RuntimeCapabilityKeyring) CheckDistinctRoots(other map[string][]byte) error {
	if k == nil || len(other) == 0 {
		return ErrUnavailable
	}
	for _, root := range k.keys {
		for _, candidate := range other {
			if len(candidate) != 32 || hmac.Equal(root, candidate) {
				return ErrUnavailable
			}
		}
	}
	return nil
}

// The keys are explicitly excluded from JSON and generic formatting. A
// dedicated private provisioning protocol must project individual values
// onto separate container Secret keys. Neither app nor task receives root.
type RuntimeGrantSecrets struct {
	LocalCapability   string `json:"-"`
	ServerPassword    string `json:"-"`
	InteractiveBearer string `json:"-"`
}

func (RuntimeGrantSecrets) String() string   { return "[private runtime credentials]" }
func (RuntimeGrantSecrets) GoString() string { return "[private runtime credentials]" }

// Canary material originates from the trusted control, never a caller's
// claimed runtime output. The artifact sanitizer handles encoded variants;
// the Basic preimage must also be included, not just its password.
func (s RuntimeGrantSecrets) Canaries() [][]byte {
	return [][]byte{[]byte(s.LocalCapability), []byte(s.ServerPassword), []byte("opencode:" + s.ServerPassword), []byte(s.InteractiveBearer)}
}

func (k *RuntimeCapabilityKeyring) NewPin(b RuntimeBinding, now, expires time.Time) (RuntimeGrantPin, error) {
	if k == nil || !b.Valid() {
		return RuntimeGrantPin{}, ErrUnavailable
	}
	generation, err := uuid.NewRandom()
	if err != nil {
		return RuntimeGrantPin{}, ErrUnavailable
	}
	p := RuntimeGrantPin{Binding: b, Generation: generation, KeyID: k.active, IssuedMillis: now.UnixMilli(), ExpiresMillis: expires.UnixMilli()}
	if !p.Valid() {
		return RuntimeGrantPin{}, ErrUnavailable
	}
	return p, nil
}

func (k *RuntimeCapabilityKeyring) derive(p RuntimeGrantPin, purpose string) (string, error) {
	if k == nil || !p.Valid() {
		return "", ErrUnavailable
	}
	root, ok := k.keys[p.KeyID]
	if !ok {
		return "", ErrUnavailable
	}
	// A fixed typed encoding, version and distinct purpose are bound to
	// all evidence, including the exact certificate, attempt and expiry.
	switch purpose {
	case "local-inference", "native-basic", "interactive-command":
	default:
		return "", ErrUnavailable
	}
	info, err := json.Marshal(struct {
		Format, Purpose string
		Pin             RuntimeGrantPin
	}{"delegrove:private-interactive-capability:v1", purpose, p})
	if err != nil {
		return "", ErrUnavailable
	}
	raw, err := hkdf.Key(sha256.New, root, nil, string(info), 32)
	if err != nil {
		return "", ErrUnavailable
	}
	defer clear(raw)
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// SecretsForPin deterministically reconstructs the exact secrets from a
// previously persisted and independently checked pin. It does NOT mint,
// rotate, authorize or renew a grant; callers must recheck the actual
// live scoped DB evidence before use. Expired and retired keys fail closed.
func (k *RuntimeCapabilityKeyring) SecretsForPin(p RuntimeGrantPin, current RuntimeBinding, now time.Time) (RuntimeGrantSecrets, error) {
	var out RuntimeGrantSecrets
	if !p.Live(now) || current != p.Binding {
		return out, ErrDenied
	}
	local, err := k.derive(p, "local-inference")
	if err != nil {
		return out, err
	}
	basic, err := k.derive(p, "native-basic")
	if err != nil {
		return out, err
	}
	bearer, err := k.derive(p, "interactive-command")
	if err != nil {
		return out, err
	}
	if local == basic || basic == bearer || local == bearer {
		return out, ErrUnavailable
	}
	return RuntimeGrantSecrets{local, basic, bearer}, nil
}

// CheckInteractiveBearer verifies only this purpose-bound secret against
// the exact live pin. A valid bearer is not authority on its own: a caller
// must additionally prove mTLS, current tenant/repo/lease/pod/pin access at
// each boundary. No one-shot inference, local token or Basic credential
// can be used in place of this secret.
func (k *RuntimeCapabilityKeyring) CheckInteractiveBearer(p RuntimeGrantPin, current RuntimeBinding, now time.Time, presented string) error {
	if len(presented) != 43 || !p.Live(now) || current != p.Binding {
		return ErrDenied
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(presented)
	if e != nil || len(raw) != 32 {
		return ErrDenied
	}
	defer clear(raw)
	expected, e := k.derive(p, "interactive-command")
	if e != nil || !hmac.Equal([]byte(expected), []byte(presented)) {
		return ErrDenied
	}
	return nil
}

// StoppedArtifactCanaries is a control-only redaction operation for an
// independently verified stopped artifact grant. It is intentionally not
// a bearer authorizer, renewal or lease extension: the immutable historical
// key must remain available until collection has been qualified. Never
// expose the returned bytes to the worker, collector, browser or logs.
func (k *RuntimeCapabilityKeyring) StoppedArtifactCanaries(p RuntimeGrantPin) ([][]byte, error) {
	if k == nil || !p.Valid() {
		return nil, ErrDenied
	}
	local, e := k.derive(p, "local-inference")
	if e != nil {
		return nil, e
	}
	basic, e := k.derive(p, "native-basic")
	if e != nil {
		return nil, e
	}
	bearer, e := k.derive(p, "interactive-command")
	if e != nil {
		return nil, e
	}
	if local == basic || basic == bearer || local == bearer {
		return nil, ErrUnavailable
	}
	return (RuntimeGrantSecrets{local, basic, bearer}).Canaries(), nil
}
