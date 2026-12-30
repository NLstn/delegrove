package artifact

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// The encrypted result manifest is separate from the full-tree AEAD.
// Its AAD binds the independently established old lineage (except the
// result proof itself) and the exact randomized workspace ciphertext.
// Consequently fresh settlement can recover the result proof without
// a collector or user supplying it, and without indexing tree hashes.
func workspaceManifestAAD(r WorkspaceCheckpointRecord, partial WorkspaceCheckpointExpectation) []byte {
	partial.Result = TransferProof{}
	raw, _ := json.Marshal(struct {
		Format                       string
		Scope                        WorkspaceCheckpointScope
		KeyID                        string
		CreatedMillis, ExpiresMillis int64
		CipherSHA256                 [32]byte
		Expectation                  WorkspaceCheckpointExpectation
	}{"delegrove:workspace-checkpoint-manifest:v1", r.Scope, r.KeyID, r.CreatedMillis, r.ExpiresMillis, sha256.Sum256(r.Ciphertext), partial})
	return raw
}
func (c *WorkspaceCheckpointCipher) sealWorkspaceManifest(r *WorkspaceCheckpointRecord, x WorkspaceCheckpointExpectation) error {
	if c == nil || r == nil || r.Scope != x.Scope || len(r.Ciphertext) == 0 {
		return ErrArtifactDenied
	}
	key := c.manifestKeys[r.KeyID]
	if key == nil {
		return ErrArtifactUnavailable
	}
	raw, e := json.Marshal(x.Result)
	if e != nil {
		return ErrArtifactUnavailable
	}
	defer clear(raw)
	r.ManifestCiphertext = key.Seal(nil, nil, raw, workspaceManifestAAD(*r, x))
	if len(r.ManifestCiphertext) > 512 {
		return ErrArtifactUnavailable
	}
	return nil
}
func (c *WorkspaceCheckpointCipher) openWorkspaceManifest(r WorkspaceCheckpointRecord, partial WorkspaceCheckpointExpectation, now time.Time, l Limits) (WorkspaceCheckpointExpectation, error) {
	if c == nil || !r.valid() || partial.Result != (TransferProof{}) || r.Scope != partial.Scope || now.UnixMilli() < r.CreatedMillis || now.UnixMilli() >= r.ExpiresMillis {
		return WorkspaceCheckpointExpectation{}, ErrArtifactDenied
	}
	key := c.manifestKeys[r.KeyID]
	if key == nil || len(r.ManifestCiphertext) < key.Overhead() {
		return WorkspaceCheckpointExpectation{}, ErrArtifactUnavailable
	}
	raw, e := key.Open(nil, nil, r.ManifestCiphertext, workspaceManifestAAD(r, partial))
	if e != nil {
		return WorkspaceCheckpointExpectation{}, ErrArtifactDenied
	}
	defer clear(raw)
	var proof TransferProof
	if json.Unmarshal(raw, &proof) != nil {
		return WorkspaceCheckpointExpectation{}, ErrArtifactDenied
	}
	canon, e := json.Marshal(proof)
	if e != nil || !bytes.Equal(canon, raw) {
		return WorkspaceCheckpointExpectation{}, ErrArtifactDenied
	}
	partial.Result = proof
	if !partial.valid(l) {
		return WorkspaceCheckpointExpectation{}, ErrArtifactDenied
	}
	return partial, nil
}

// RecoverProvenWorkspaceExpectation obtains the exact old transfer
// metadata only after the caller has independently authorized the
// current source, exact old scope and stop/collector/retention lineage.
// It authenticates the small manifest, immutable receipt AND full
// candidate against the fresh base. Neither plaintext nor authority
// to restore a workspace crosses this private boundary.
func (c *WorkspaceCheckpointCipher) RecoverProvenWorkspaceExpectation(ctx context.Context, tx *gorm.DB, source *GitHubSource, partial WorkspaceCheckpointExpectation, now time.Time, l Limits, canaries [][]byte) (WorkspaceCheckpointExpectation, error) {
	x, opened, e := c.recoverProvenWorkspaceTransfer(ctx, tx, source, partial, now, l, canaries)
	clear(opened)
	return x, e
}

// Internal common path returns plaintext only after authenticating the
// manifest, receipt, full frame and unchanged independently supplied base.
func (c *WorkspaceCheckpointCipher) recoverProvenWorkspaceTransfer(ctx context.Context, tx *gorm.DB, source *GitHubSource, partial WorkspaceCheckpointExpectation, now time.Time, l Limits, canaries [][]byte) (WorkspaceCheckpointExpectation, []byte, error) {
	if c == nil || tx == nil || partial.Result != (TransferProof{}) {
		return WorkspaceCheckpointExpectation{}, nil, ErrArtifactDenied
	}
	tx = tx.WithContext(ctx).Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)})
	row, e := lookupWorkspaceCheckpoint(tx, partial)
	if e != nil {
		return WorkspaceCheckpointExpectation{}, nil, ErrArtifactDenied
	}
	defer clear(row.Ciphertext)
	defer clear(row.ManifestCiphertext)
	record, ok := workspaceCheckpointRecord(row)
	defer clear(record.Ciphertext)
	defer clear(record.ManifestCiphertext)
	if !ok {
		return WorkspaceCheckpointExpectation{}, nil, ErrArtifactDenied
	}
	x, e := c.openWorkspaceManifest(record, partial, now, l)
	if e != nil {
		return WorkspaceCheckpointExpectation{}, nil, e
	}
	opened, e := c.OpenProvenWorkspaceCheckpoint(ctx, tx, source, x, now, l, canaries)
	if e != nil {
		clear(opened)
		return WorkspaceCheckpointExpectation{}, nil, e
	}
	return x, opened, nil
}
