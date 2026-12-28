//go:build linux

package artifact

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
)

// ReceiveWorkspace accepts only a completely decoded and verified snapshot.
// The caller must attest exclusive staging authority: a fresh RWOP claim,
// one fixed trusted stage helper and no agent until the durable matching
// sender/receiver receipts and positive stage stop/absence. Filesystem
// visibility is not the publication boundary. A failed transfer cannot
// grant that authority and must not be retried on the same allocation.
func ReceiveWorkspace(ctx context.Context, mount *os.Root, r io.Reader, proof TransferProof, limits Limits, canaries [][]byte) error {
	if mount == nil {
		return ErrUnsafe
	}
	if _, e := mount.Lstat("source"); !errors.Is(e, os.ErrNotExist) {
		return ErrUnsafe
	}
	snapshot, e := DecodeSnapshotTransfer(ctx, r, proof, limits, canaries)
	if e != nil {
		return e
	}
	return materializeReceivedWorkspace(ctx, mount, snapshot, proof, limits, canaries)
}

// The exact fixed child is reserved by an atomic exclusive mkdir, rather
// than renameat2(RENAME_NOREPLACE), which some isolated runtimes and CSI
// filesystems do not support. No preflight-check-and-replace fallback is
// used. All files are created exclusively, directory entries are synced,
// and the final rooted bytes are independently recaptured before ACK.
// Once reserved, a failed/partial directory is intentionally left in place:
// it is a poisoned allocation to reclaim, never a source to reuse.
func materializeReceivedWorkspace(ctx context.Context, mount *os.Root, snapshot Snapshot, proof TransferProof, limits Limits, canaries [][]byte) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	parent, e := mount.Open(".")
	if e != nil {
		return ErrUnsafe
	}
	defer parent.Close()
	if e = mount.Mkdir("source", 0700); e != nil {
		return fmt.Errorf("%w: exclusive source directory reservation", ErrUnsafe)
	}
	if e = parent.Sync(); e != nil {
		return fmt.Errorf("%w: source reservation sync", ErrUnsafe)
	}
	before, e := mount.Lstat("source")
	if e != nil || !before.IsDir() {
		return ErrUnsafe
	}
	child, e := mount.OpenRoot("source")
	if e != nil {
		return ErrUnsafe
	}
	defer child.Close()
	actual, e := child.Stat(".")
	if e != nil || !actual.IsDir() || !os.SameFile(before, actual) {
		return ErrUnsafe
	}
	if e = writeSnapshotRoot(ctx, child, snapshot, true); e != nil {
		return e
	}
	after, e := mount.Lstat("source")
	if e != nil || !after.IsDir() || !os.SameFile(before, after) {
		return ErrUnsafe
	}
	// Read through the final fixed child, not an earlier temporary path.
	final, e := CaptureWorkspace(ctx, mount, limits, canaries)
	if e != nil {
		return e
	}
	got, e := EncodeSnapshotTransfer(ctx, io.Discard, final, proof.GitTree, limits, canaries)
	if e != nil || got != proof {
		return ErrBase
	}
	after, e = mount.Lstat("source")
	if e != nil || !after.IsDir() || !os.SameFile(before, after) {
		return ErrUnsafe
	}
	if e = parent.Sync(); e != nil {
		return fmt.Errorf("%w: source directory sync", ErrUnsafe)
	}
	return ctx.Err()
}
