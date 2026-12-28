//go:build linux

package artifact

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

// ReceiveWorkspace publishes only the exact, completely verified snapshot at
// the fixed source child of the trusted mounted PVC. The caller must attest
// exclusive staging authority; this method does not authorize pod scheduling.
// A retry cannot replace a prior source (including a symlink); failed or lost
// acknowledgments require coordinator reconciliation, not restaging.
func ReceiveWorkspace(ctx context.Context, mount *os.Root, r io.Reader, proof TransferProof, limits Limits, canaries [][]byte) (err error) {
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
	tmp := ".stage-" + uuid.NewString()
	if e := mount.Mkdir(tmp, 0700); e != nil {
		return fmt.Errorf("%w: stage directory creation", ErrUnsafe)
	}
	published := false
	defer func() {
		if !published && mount.RemoveAll(tmp) != nil {
			err = ErrUnsafe
		}
	}()
	child, e := mount.OpenRoot(tmp)
	if e != nil {
		return ErrUnsafe
	}
	defer child.Close()
	if e = writeSnapshotRoot(ctx, child, snapshot, true); e != nil {
		return e
	}
	actual, e := captureRoot(ctx, child, limits, canaries)
	if e != nil {
		return e
	}
	got, e := EncodeSnapshotTransfer(ctx, io.Discard, actual, proof.GitTree, limits, canaries)
	if e != nil || got != proof {
		return ErrBase
	}
	before, e := child.Stat(".")
	if e != nil {
		return ErrUnsafe
	}
	named, e := mount.Lstat(tmp)
	if e != nil || !named.IsDir() || !os.SameFile(before, named) {
		return ErrUnsafe
	}
	parent, e := mount.Open(".")
	if e != nil {
		return ErrUnsafe
	}
	defer parent.Close()
	if e = ctx.Err(); e != nil {
		return e
	}
	// Atomic and no replacement, relative to the already confined directory
	// descriptor. An unsupported CSI filesystem fails closed.
	fd := int(parent.Fd())
	if e = unix.Renameat2(fd, tmp, fd, "source", unix.RENAME_NOREPLACE); e != nil {
		return fmt.Errorf("%w: no-replace source publication: %v", ErrUnsafe, e)
	}
	published = true
	if e = parent.Sync(); e != nil {
		return fmt.Errorf("%w: source directory sync", ErrUnsafe)
	}
	after, e := mount.Lstat("source")
	if e != nil || !after.IsDir() || !os.SameFile(before, after) {
		return ErrUnsafe
	}
	// Recapture from the final fixed child before acknowledging receipt.
	final, e := CaptureWorkspace(ctx, mount, limits, canaries)
	if e != nil {
		return e
	}
	got, e = EncodeSnapshotTransfer(ctx, io.Discard, final, proof.GitTree, limits, canaries)
	if e != nil || got != proof {
		return ErrBase
	}
	return nil
}
