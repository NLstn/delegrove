package artifact

import (
	"context"
	"io"
	"sync"
	"time"

	"gorm.io/gorm"
)

// ResumeStageProof keeps the original authorized Git base proof separate
// from the actual full restored tree/frame. Using the latter as the Git
// base would lose pre-suspension edits from a later reviewable patch.
// This type is private control provenance, not a credential.
type ResumeStageProof struct{ Base, Restored TransferProof }

// RestoredWorkspaceFrame owns bounded decrypted snapshot bytes in memory.
// The only release is a single guarded transfer, which clears bytes on
// success, cancellation or partial failure. Close must be called when a
// transfer is not attempted. It never writes plaintext to control scratch.
// The caller must independently verify current destination execution and
// phase authorization before, throughout and after the transfer.
type RestoredWorkspaceFrame struct {
	mu    sync.Mutex
	proof ResumeStageProof
	raw   []byte
}

func (*RestoredWorkspaceFrame) String() string   { return "[private restored workspace frame]" }
func (*RestoredWorkspaceFrame) GoString() string { return "[private restored workspace frame]" }
func (f *RestoredWorkspaceFrame) Proof() ResumeStageProof {
	if f == nil {
		return ResumeStageProof{}
	}
	return f.proof
}
func (f *RestoredWorkspaceFrame) Close() {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.raw)
	f.raw = nil
}

// OpenRestoredWorkspaceFrame authenticates the exact old immutable receipt,
// current independently staged base and full frame in one operation. It is
// deliberately not an installed route and confers no destination authority.
// Supplying a caller-chosen result proof is rejected; it is recovered solely
// from the authenticated manifest. No bytes are returned on failure.
func (c *WorkspaceCheckpointCipher) OpenRestoredWorkspaceFrame(ctx context.Context, tx *gorm.DB, source *GitHubSource, partial WorkspaceCheckpointExpectation, now time.Time, l Limits, canaries [][]byte) (*RestoredWorkspaceFrame, error) {
	x, raw, e := c.recoverProvenWorkspaceTransfer(ctx, tx, source, partial, now, l, canaries)
	if e != nil || len(raw) == 0 {
		clear(raw)
		if e != nil {
			return nil, e
		}
		return nil, ErrArtifactDenied
	}
	return &RestoredWorkspaceFrame{proof: ResumeStageProof{Base: x.Base, Restored: x.Result}, raw: raw}, nil
}

// WriteOnce emits the already authenticated canonical snapshot frame to an
// independently authorized destination. A guard is mandatory for each
// bounded chunk and a final check: a lost/partial response is never
// replayed using this plaintext object. The receiver must independently
// verify the Restored proof and durable positive source handoff. A new
// attempt requires re-opening the original ciphertext under fresh checks.
func (f *RestoredWorkspaceFrame) WriteOnce(ctx context.Context, w io.Writer, guard func(context.Context) error) (TransferProof, error) {
	if f == nil {
		return TransferProof{}, ErrArtifactDenied
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	defer func() { clear(f.raw); f.raw = nil }()
	if len(f.raw) == 0 || w == nil || guard == nil {
		return TransferProof{}, ErrArtifactDenied
	}
	for remaining := f.raw; len(remaining) > 0; {
		if ctx.Err() != nil || guard(ctx) != nil {
			return TransferProof{}, ErrArtifactDenied
		}
		nmax := min(len(remaining), 256<<10)
		n, e := w.Write(remaining[:nmax])
		if e != nil {
			return TransferProof{}, e
		}
		if n != nmax {
			return TransferProof{}, io.ErrShortWrite
		}
		remaining = remaining[nmax:]
	}
	if ctx.Err() != nil || guard(ctx) != nil {
		return TransferProof{}, ErrArtifactDenied
	}
	return f.proof.Restored, nil
}
