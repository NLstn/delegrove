package artifact

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
)

// Fixed private PVC sibling, never part of the source tree or Git patch.
// The stopped agent can influence it; it is untrusted output, not proof
// of command execution. Only independent provider receipts prove outcome.
const WorkspaceOutputName = ".delegrove-output"
const WorkspaceOutputLimit = maximumTestOutput

// The suspended collector accepts only this fixed private marker; it is
// not evidence of a stop, which requires the independent provider proof.
const WorkspaceSuspendedOutput = "Interactive session suspension was requested.\n"
const collectorMagic = "DG-COLLECTOR-V1\n"

type WorkspaceOutputProof struct {
	SHA256 string
	Bytes  int
}

func ProveWorkspaceOutput(raw []byte) (WorkspaceOutputProof, error) {
	if len(raw) > WorkspaceOutputLimit {
		return WorkspaceOutputProof{}, ErrLimit
	}
	d := sha256.Sum256(raw)
	return WorkspaceOutputProof{SHA256: hex.EncodeToString(d[:]), Bytes: len(raw)}, nil
}

// SanitizeWorkspaceOutput is defense in depth before temporary storage.
// The trusted artifact service independently re-sanitizes the bounded
// bytes against its own credential canaries before encrypted retention.
func SanitizeWorkspaceOutput(raw []byte, canaries [][]byte) (string, bool, error) {
	return redactTestOutput(raw, canaries)
}

// Open the fixed output file once, before running an untrusted process.
// O_EXCL rejects preexisting entries, including links. The caller must
// already hold the exact isolated workspace mount; no arbitrary path.
func CreateWorkspaceOutput(root *os.Root) (*os.File, error) {
	if root == nil {
		return nil, ErrUnsafe
	}
	f, e := root.OpenFile(WorkspaceOutputName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return nil, ErrUnsafe
	}
	return f, nil
}

// After all writers stop and the PVC is mounted read-only, collect only
// the exact regular single-link output file. Reject links, substitution,
// oversize files and missing output; do not follow agent-supplied paths.
func CaptureWorkspaceOutput(ctx context.Context, root *os.Root) ([]byte, error) {
	if root == nil {
		return nil, ErrUnsafe
	}
	before, e := root.Lstat(WorkspaceOutputName)
	if e != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 || !singleLink(before) || before.Size() < 0 || before.Size() > WorkspaceOutputLimit {
		return nil, ErrUnsafe
	}
	f, e := root.Open(WorkspaceOutputName)
	if e != nil {
		return nil, ErrUnsafe
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !opened.Mode().IsRegular() || opened.Mode().Perm()&0077 != 0 || !singleLink(opened) || !os.SameFile(before, opened) || opened.Size() != before.Size() {
		return nil, ErrUnsafe
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	raw, e := io.ReadAll(io.LimitReader(f, WorkspaceOutputLimit+1))
	if e != nil || int64(len(raw)) != before.Size() {
		return nil, ErrUnsafe
	}
	after, e := root.Lstat(WorkspaceOutputName)
	if e != nil || !after.Mode().IsRegular() || after.Mode().Perm()&0077 != 0 || !singleLink(after) || !os.SameFile(before, after) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return nil, ErrUnsafe
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	return raw, nil
}

// The separate collector envelope carries one bounded length+digest framed
// output, then the existing deterministic snapshot transfer. The stage
// wire format is unchanged. The receiver independently verifies both.
func EncodeWorkspaceCollectorTransfer(ctx context.Context, w io.Writer, s Snapshot, tree string, output []byte, limits Limits, canaries [][]byte) (TransferProof, error) {
	var zero TransferProof
	if w == nil || len(output) > WorkspaceOutputLimit {
		return zero, ErrLimit
	}
	var header [36]byte
	binary.BigEndian.PutUint32(header[:4], uint32(len(output)))
	hash := sha256.Sum256(output)
	copy(header[4:], hash[:])
	for _, part := range [][]byte{[]byte(collectorMagic), header[:], output} {
		if e := ctx.Err(); e != nil {
			return zero, e
		}
		n, e := w.Write(part)
		if e != nil {
			return zero, e
		}
		if n != len(part) {
			return zero, io.ErrShortWrite
		}
	}
	return EncodeSnapshotTransfer(ctx, w, s, tree, limits, canaries)
}
func DecodeWorkspaceCollectorTransfer(ctx context.Context, r io.Reader, proof TransferProof, limits Limits, canaries [][]byte) (Snapshot, []byte, error) {
	var zero Snapshot
	if r == nil {
		return zero, nil, ErrUnsafe
	}
	if e := ctx.Err(); e != nil {
		return zero, nil, e
	}
	magic := make([]byte, len(collectorMagic))
	if _, e := io.ReadFull(r, magic); e != nil || string(magic) != collectorMagic {
		return zero, nil, ErrUnsafe
	}
	var header [36]byte
	if _, e := io.ReadFull(r, header[:]); e != nil {
		return zero, nil, ErrUnsafe
	}
	size := binary.BigEndian.Uint32(header[:4])
	if size > WorkspaceOutputLimit {
		return zero, nil, ErrLimit
	}
	output := make([]byte, int(size))
	if _, e := io.ReadFull(r, output); e != nil {
		return zero, nil, ErrUnsafe
	}
	hash := sha256.Sum256(output)
	if [32]byte(header[4:]) != hash {
		return zero, nil, ErrUnsafe
	}
	snapshot, e := DecodeSnapshotTransfer(ctx, r, proof, limits, canaries)
	if e != nil {
		return zero, nil, e
	}
	return snapshot, output, nil
}
