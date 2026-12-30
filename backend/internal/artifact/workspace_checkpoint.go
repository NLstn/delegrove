package artifact

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Workspace checkpoint snapshots are initially bounded independently of
// the larger ordinary artifact collection limit. A pilot that needs a
// larger repository should explicitly configure a proven streaming store;
// do not allocate unbounded memory or silently save a partial tree.
const MaxWorkspaceCheckpointFrame = 32 << 20
const maxWorkspaceCheckpointRetention = int64(7 * 24 * time.Hour / time.Millisecond)

type WorkspaceCheckpointScope struct {
	SessionID, ExecutionID, OwnerID, TeamID, GrantGeneration, CheckpointID uuid.UUID
	Fence                                                                  int64
}

func (s WorkspaceCheckpointScope) valid() bool {
	return s.SessionID != uuid.Nil && s.ExecutionID != uuid.Nil && s.OwnerID != uuid.Nil && s.TeamID != uuid.Nil && s.GrantGeneration != uuid.Nil && s.CheckpointID != uuid.Nil && s.Fence > 0
}

// WorkspaceCheckpointExpectation comes from current trusted source
// authorization and independently persisted native capture/positive stop/
// collector evidence. None is authority just because a caller presents
// it. The eventual lifecycle must authorize these exact facts before
// sealing, and independently reauthorize old lineage and fresh execution
// before opening.
type WorkspaceCheckpointExpectation struct {
	Scope                                                             WorkspaceCheckpointScope
	Installation                                                      string
	Source                                                            GitHubBinding
	BaseCommit                                                        string
	Base, Result                                                      TransferProof
	StageID                                                           uuid.UUID
	TerminalDigest, CollectorDigest, ReservationTag, NativeContentTag string
}

func (WorkspaceCheckpointExpectation) String() string {
	return "[private workspace checkpoint expectation]"
}
func (WorkspaceCheckpointExpectation) GoString() string {
	return "[private workspace checkpoint expectation]"
}
func (x WorkspaceCheckpointExpectation) valid(l Limits) bool {
	return x.Scope.valid() && strings.HasPrefix(x.Installation, "sha256:") && validSHA256Digest(strings.TrimPrefix(x.Installation, "sha256:")) && x.Source.valid() && hashPattern.MatchString(x.BaseCommit) &&
		validTransferProof(x.Base, l) && validTransferProof(x.Result, l) && x.StageID != uuid.Nil && validSHA256Digest(x.TerminalDigest) && validSHA256Digest(x.CollectorDigest) && validSHA256Digest(x.ReservationTag) && validSHA256Digest(x.NativeContentTag) && x.Result.ContentBytes <= MaxWorkspaceCheckpointFrame
}

// No raw commit/tree, repo path, proof digest or file data is indexed.
// It is separately authenticated with the expected private provenance.
type WorkspaceCheckpointRecord struct {
	Scope                        WorkspaceCheckpointScope
	KeyID                        string
	CreatedMillis, ExpiresMillis int64
	Ciphertext                   []byte
	ManifestCiphertext           []byte
}

func (WorkspaceCheckpointRecord) String() string   { return "[private encrypted workspace checkpoint]" }
func (WorkspaceCheckpointRecord) GoString() string { return "[private encrypted workspace checkpoint]" }
func (r WorkspaceCheckpointRecord) valid() bool {
	return r.Scope.valid() && keyIDPattern.MatchString(r.KeyID) && r.CreatedMillis > 0 && r.ExpiresMillis > r.CreatedMillis && r.ExpiresMillis-r.CreatedMillis <= maxWorkspaceCheckpointRetention && len(r.Ciphertext) > 0 && len(r.Ciphertext) <= MaxWorkspaceCheckpointFrame+64 && len(r.ManifestCiphertext) > 0 && len(r.ManifestCiphertext) <= 512
}

type WorkspaceCheckpointCipher struct {
	active       string
	keys         map[string]cipher.AEAD
	receiptKeys  map[string][]byte
	manifestKeys map[string]cipher.AEAD
}

// Derive a separate AEAD domain from the existing operator result keyring.
// Never reuse raw result or native checkpoint AES keys.
func NewWorkspaceCheckpointCipher(root ResultKeyring) (*WorkspaceCheckpointCipher, error) {
	if ValidateResultKeyring(root) != nil {
		return nil, ErrArtifactUnavailable
	}
	out := &WorkspaceCheckpointCipher{active: root.Active, keys: make(map[string]cipher.AEAD, len(root.Keys)), receiptKeys: make(map[string][]byte, len(root.Keys)), manifestKeys: make(map[string]cipher.AEAD, len(root.Keys))}
	for id, secret := range root.Keys {
		raw, e := hkdf.Key(sha256.New, secret, nil, "delegrove:workspace-checkpoint:v1:encryption:"+id, 32)
		if e != nil {
			return nil, ErrArtifactUnavailable
		}
		block, e := aes.NewCipher(raw)
		clear(raw)
		if e != nil {
			return nil, ErrArtifactUnavailable
		}
		aead, e := cipher.NewGCMWithRandomNonce(block)
		if e != nil {
			return nil, ErrArtifactUnavailable
		}
		receiptKey, e := hkdf.Key(sha256.New, secret, nil, "delegrove:workspace-checkpoint:v1:receipt:"+id, 32)
		if e != nil {
			return nil, ErrArtifactUnavailable
		}
		manifestKey, e := hkdf.Key(sha256.New, secret, nil, "delegrove:workspace-checkpoint:v1:manifest:"+id, 32)
		if e != nil {
			return nil, ErrArtifactUnavailable
		}
		manifestBlock, e := aes.NewCipher(manifestKey)
		clear(manifestKey)
		if e != nil {
			return nil, ErrArtifactUnavailable
		}
		manifestAEAD, e := cipher.NewGCMWithRandomNonce(manifestBlock)
		if e != nil {
			return nil, ErrArtifactUnavailable
		}
		out.manifestKeys[id] = manifestAEAD
		out.receiptKeys[id] = receiptKey
		out.keys[id] = aead
	}
	return out, nil
}
func workspaceCheckpointAAD(r WorkspaceCheckpointRecord, x WorkspaceCheckpointExpectation) []byte {
	raw, _ := json.Marshal(struct {
		Format                       string
		Scope                        WorkspaceCheckpointScope
		KeyID                        string
		CreatedMillis, ExpiresMillis int64
		Expectation                  WorkspaceCheckpointExpectation
	}{"delegrove:workspace-checkpoint:v1", r.Scope, r.KeyID, r.CreatedMillis, r.ExpiresMillis, x})
	return raw
}

type boundedCheckpointFrame struct{ bytes.Buffer }

func (b *boundedCheckpointFrame) Write(p []byte) (int, error) {
	if len(p) > MaxWorkspaceCheckpointFrame-b.Len() {
		return 0, ErrLimit
	}
	return b.Buffer.Write(p)
}
func checkpointBaseAuthorized(ctx context.Context, source *GitHubSource, x WorkspaceCheckpointExpectation, l Limits, canaries [][]byte) error {
	if source == nil || !x.valid(l) || len(canaries) == 0 {
		return ErrArtifactDenied
	}
	a := source.Authorization()
	if a.binding != x.Source || a.commit != x.BaseCommit || a.tree != x.Base.GitTree {
		return ErrArtifactDenied
	}
	p, e := EncodeSnapshotTransfer(ctx, io.Discard, source.Base(), x.Base.GitTree, l, canaries)
	if e != nil || p != x.Base {
		return ErrArtifactDenied
	}
	return nil
}

// Match the existing artifact generic-credential behavior on changed paths
// without constructing a patch. Known credentials are rejected anywhere by
// the framed snapshot encoder/decoder; generic patterns are checked in both
// versions of added/modified/deleted paths. Unchanged repository fixtures
// may contain generic credential-shaped data, but known canaries never pass.
func checkpointChangedSecrets(ctx context.Context, base, result Snapshot) error {
	for i, view := range []Snapshot{base, result} {
		other := result
		if i == 1 {
			other = base
		}
		for path, obj := range view.files {
			if e := ctx.Err(); e != nil {
				return e
			}
			previous, ok := other.files[path]
			changed := !ok || obj.mode != previous.mode || !bytes.Equal(obj.data, previous.data)
			if changed && (looksLikeCredential([]byte(path)) || looksLikeCredential(obj.data)) {
				return ErrSecret
			}
		}
	}
	return nil
}

// SealWorkspaceCheckpoint retains the complete canonical workspace tree,
// not merely a patch. The source and stopped snapshot are supplied only
// by the trusted collector after positive no-writer evidence; this
// primitive does not infer that evidence or grant a resume.
func (c *WorkspaceCheckpointCipher) SealWorkspaceCheckpoint(ctx context.Context, source *GitHubSource, stopped Snapshot, x WorkspaceCheckpointExpectation, created, expires time.Time, l Limits, canaries [][]byte) (WorkspaceCheckpointRecord, error) {
	if c == nil || checkpointBaseAuthorized(ctx, source, x, l, canaries) != nil {
		return WorkspaceCheckpointRecord{}, ErrArtifactDenied
	}
	r := WorkspaceCheckpointRecord{Scope: x.Scope, KeyID: c.active, CreatedMillis: created.UnixMilli(), ExpiresMillis: expires.UnixMilli()}
	if r.CreatedMillis <= 0 || r.ExpiresMillis <= r.CreatedMillis || r.ExpiresMillis-r.CreatedMillis > maxWorkspaceCheckpointRetention {
		return WorkspaceCheckpointRecord{}, ErrArtifactDenied
	}
	if e := checkpointChangedSecrets(ctx, source.Base(), stopped); e != nil {
		return WorkspaceCheckpointRecord{}, e
	}
	var frame boundedCheckpointFrame
	defer func() { clear(frame.Bytes()) }()
	actual, e := EncodeSnapshotTransfer(ctx, &frame, stopped, x.Result.GitTree, l, canaries)
	if e != nil {
		return WorkspaceCheckpointRecord{}, e
	}
	if actual != x.Result {
		return WorkspaceCheckpointRecord{}, ErrArtifactDenied
	}
	key := c.keys[r.KeyID]
	if key == nil {
		return WorkspaceCheckpointRecord{}, ErrArtifactUnavailable
	}
	r.Ciphertext = key.Seal(nil, nil, frame.Bytes(), workspaceCheckpointAAD(r, x))
	if e = c.sealWorkspaceManifest(&r, x); e != nil {
		clear(r.Ciphertext)
		return WorkspaceCheckpointRecord{}, e
	}

	if !r.valid() {
		clear(r.Ciphertext)
		return WorkspaceCheckpointRecord{}, ErrArtifactUnavailable
	}
	return r, nil
}

// OpenWorkspaceCheckpoint returns an authenticated exact bounded canonical
// framed snapshot after fresh authorized base and expected lineage
// matching and current credential-canary revalidation. Caller owns the
// returned short-lived bytes and must clear them. No file writes or
// runtime authorization are performed here.
func (c *WorkspaceCheckpointCipher) OpenWorkspaceCheckpoint(ctx context.Context, source *GitHubSource, r WorkspaceCheckpointRecord, x WorkspaceCheckpointExpectation, now time.Time, l Limits, canaries [][]byte) ([]byte, error) {
	if c == nil || !r.valid() || r.Scope != x.Scope || now.UnixMilli() < r.CreatedMillis || now.UnixMilli() >= r.ExpiresMillis || checkpointBaseAuthorized(ctx, source, x, l, canaries) != nil {
		return nil, ErrArtifactDenied
	}
	partial := x
	partial.Result = TransferProof{}
	recovered, e := c.openWorkspaceManifest(r, partial, now, l)
	if e != nil || recovered != x {
		return nil, ErrArtifactDenied
	}
	key := c.keys[r.KeyID]
	if key == nil || len(r.Ciphertext) < key.Overhead() {
		return nil, ErrArtifactUnavailable
	}
	raw, e := key.Open(nil, nil, r.Ciphertext, workspaceCheckpointAAD(r, x))
	if e != nil {
		return nil, ErrArtifactDenied
	}
	if len(raw) == 0 || len(raw) > MaxWorkspaceCheckpointFrame {
		clear(raw)
		return nil, ErrLimit
	}
	snapshot, e := DecodeSnapshotTransfer(ctx, bytes.NewReader(raw), x.Result, l, canaries)
	if e != nil {
		clear(raw)
		return nil, e
	}
	defer func() {
		for _, f := range snapshot.files {
			clear(f.data)
		}
	}()
	if e = checkpointChangedSecrets(ctx, source.Base(), snapshot); e != nil {
		clear(raw)
		return nil, e
	}
	if ctx.Err() != nil {
		clear(raw)
		return nil, ctx.Err()
	}
	return raw, nil
}
