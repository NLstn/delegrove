package artifact

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"regexp"
	"runtime"
	"sort"
)

const transferMagic = "DG-SNAPSHOT-V1\n"
const maximumTransferPathBytes = 4 << 20

var transferDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// TransferProof is non-secret integrity metadata for the exact snapshot.
// The coordinator must authenticate it independently of the payload and bind
// it to the correct task, owner, lease and workspace. A digest supplied by an
// untrusted workload is not an authorization or stopped-workspace proof.
type TransferProof struct {
	GitTree      string `json:"gitTree"`
	WireSHA256   string `json:"wireSha256"`
	Files        int    `json:"files"`
	ContentBytes int64  `json:"contentBytes"`
}

func validTransferProof(p TransferProof, l Limits) bool {
	return l.valid() && hashPattern.MatchString(p.GitTree) && transferDigestPattern.MatchString(p.WireSHA256) && p.Files >= 0 && p.Files <= l.Files && p.ContentBytes >= 0 && p.ContentBytes <= l.TotalBytes
}
func validateTransferSnapshot(ctx context.Context, s Snapshot, tree string, l Limits, canaries [][]byte) error {
	if !l.valid() || !canariesValid(canaries) {
		return ErrLimit
	}
	if !hashPattern.MatchString(tree) {
		return ErrBase
	}
	if e := validateSnapshot(s, l, canaries); e != nil {
		return e
	}
	reps := representations(canaries)
	var pathBytes int
	for path, f := range s.files {
		if e := ctx.Err(); e != nil {
			return e
		}
		pathBytes += len(path)
		if pathBytes > maximumTransferPathBytes {
			return ErrLimit
		}
		if containsCanary([]byte(path), reps) || containsCanary(f.data, reps) {
			return ErrSecret
		}
	}
	ids, e := snapshotTreeIDs(s)
	if e != nil || ids[""] != tree {
		return ErrBase
	}
	return nil
}

// EncodeSnapshotTransfer writes a deterministic, uncompressed framed stream.
// There are no archive options, link entries, file ownership, timestamps,
// commands, Git config or arbitrary headers. A caller can first write to
// io.Discard for an independently authenticated proof, or spool once in
// trusted bounded storage. Do not expose the proof/stream until complete.
func EncodeSnapshotTransfer(ctx context.Context, w io.Writer, s Snapshot, expectedTree string, l Limits, canaries [][]byte) (TransferProof, error) {
	var empty TransferProof
	if w == nil {
		return empty, ErrUnsafe
	}
	if e := validateTransferSnapshot(ctx, s, expectedTree, l, canaries); e != nil {
		return empty, e
	}
	h := sha256.New()
	out := io.MultiWriter(w, h)
	write := func(data []byte) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		n, e := out.Write(data)
		if e != nil {
			return e
		}
		if n != len(data) {
			return io.ErrShortWrite
		}
		return nil
	}
	if e := write([]byte(transferMagic)); e != nil {
		return empty, e
	}
	var fixed [13]byte
	binary.BigEndian.PutUint32(fixed[:4], uint32(len(s.files)))
	if e := write(fixed[:4]); e != nil {
		return empty, e
	}
	paths := make([]string, 0, len(s.files))
	for path := range s.files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	var total int64
	for _, path := range paths {
		f := s.files[path]
		binary.BigEndian.PutUint32(fixed[:4], uint32(len(path)))
		fixed[4] = 0
		if f.mode == "100755" {
			fixed[4] = 1
		}
		binary.BigEndian.PutUint64(fixed[5:], uint64(len(f.data)))
		if e := write(fixed[:]); e != nil {
			return empty, e
		}
		if e := write([]byte(path)); e != nil {
			return empty, e
		}
		if e := write(f.data); e != nil {
			return empty, e
		}
		total += int64(len(f.data))
	}
	return TransferProof{GitTree: expectedTree, WireSHA256: hex.EncodeToString(h.Sum(nil)), Files: len(paths), ContentBytes: total}, nil
}

// DecodeSnapshotTransfer validates every frame before allocation and before
// filesystem writes. The reader must be a deadline/context-bound transport
// reader; cancellation is checked between frames and reads. EOF is mandatory:
// concatenated/trailing streams are rejected. Only the exact authenticated
// proof (including full SHA-256 bytes and exact Git tree) is accepted.
func DecodeSnapshotTransfer(ctx context.Context, r io.Reader, proof TransferProof, l Limits, canaries [][]byte) (Snapshot, error) {
	var empty Snapshot
	if r == nil || !l.valid() || !canariesValid(canaries) {
		return empty, ErrLimit
	}
	if !validTransferProof(proof, l) {
		return empty, ErrBase
	}
	h := sha256.New()
	in := io.TeeReader(r, h)
	read := func(data []byte) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if _, e := io.ReadFull(in, data); e != nil {
			return ErrUnsafe
		}
		return ctx.Err()
	}
	magic := make([]byte, len(transferMagic))
	if e := read(magic); e != nil {
		return empty, e
	}
	if string(magic) != transferMagic {
		return empty, ErrUnsafe
	}
	var fixed [13]byte
	if e := read(fixed[:4]); e != nil {
		return empty, e
	}
	count := binary.BigEndian.Uint32(fixed[:4])
	if count > uint32(l.Files) || count != uint32(proof.Files) {
		return empty, ErrLimit
	}
	s := Snapshot{files: make(map[string]file, int(count))}
	var total int64
	pathBytes := 0
	previous := ""
	reps := representations(canaries)
	for i := uint32(0); i < count; i++ {
		if e := read(fixed[:]); e != nil {
			return empty, e
		}
		pathLen := binary.BigEndian.Uint32(fixed[:4])
		size := binary.BigEndian.Uint64(fixed[5:])
		if pathLen == 0 || pathLen > 4096 || int(pathLen) > maximumTransferPathBytes-pathBytes ||
			size > uint64(l.FileBytes) || size > uint64(l.TotalBytes-total) || size > uint64(proof.ContentBytes-total) {
			return empty, ErrLimit
		}
		mode := "100644"
		switch fixed[4] {
		case 0:
		case 1:
			mode = "100755"
		default:
			return empty, ErrUnsafe
		}
		pathData := make([]byte, int(pathLen))
		if e := read(pathData); e != nil {
			return empty, e
		}
		path := string(pathData)
		if !validPath(path) || (previous != "" && path <= previous) {
			return empty, ErrUnsafe
		}
		if containsCanary(pathData, reps) {
			return empty, ErrSecret
		}
		previous = path
		pathBytes += int(pathLen)
		data := make([]byte, int(size))
		if e := read(data); e != nil {
			return empty, e
		}
		if containsCanary(data, reps) {
			return empty, ErrSecret
		}
		s.files[path] = file{mode: mode, data: data}
		total += int64(size)
	}
	var extra [1]byte
	if n, e := io.ReadFull(in, extra[:]); n != 0 || e != io.EOF {
		return empty, ErrUnsafe
	}
	if e := ctx.Err(); e != nil {
		return empty, e
	}
	if total != proof.ContentBytes || hex.EncodeToString(h.Sum(nil)) != proof.WireSHA256 {
		return empty, ErrBase
	}
	if e := validateTransferSnapshot(ctx, s, proof.GitTree, l, canaries); e != nil {
		return empty, e
	}
	return s, nil
}

// MaterializeSnapshotTransfer creates a private, fresh directory only after
// the complete authenticated snapshot has been validated. Re-capture what was
// actually written and reproduce the same proof before returning any path.
// The caller owns cleanup; on any error this function removes the directory.
// It does not mount, schedule, execute, or authorize a workload.
func MaterializeSnapshotTransfer(ctx context.Context, parent string, r io.Reader, proof TransferProof, l Limits, canaries [][]byte) (path string, err error) {
	if runtime.GOOS != "linux" {
		return "", ErrUnsafe
	}
	s, e := DecodeSnapshotTransfer(ctx, r, proof, l, canaries)
	if e != nil {
		return "", e
	}
	dir, e := os.MkdirTemp(parent, "delegrove-transfer-")
	if e != nil {
		return "", ErrUnsafe
	}
	success := false
	defer func() {
		if !success {
			if e := os.RemoveAll(dir); e != nil {
				err = ErrUnsafe
			}
		}
	}()
	if e = writeSnapshot(ctx, dir, s); e != nil {
		return "", e
	}
	actual, e := Capture(ctx, dir, l, canaries)
	if e != nil {
		return "", e
	}
	got, e := EncodeSnapshotTransfer(ctx, io.Discard, actual, proof.GitTree, l, canaries)
	if e != nil || got != proof {
		return "", ErrBase
	}
	success = true
	return dir, nil
}

// CaptureWorkspaceTransfer captures a stopped, read-only workspace once and
// computes its exact deterministic transfer proof. Subsequent streaming uses
// the captured immutable snapshot, not another filesystem traversal.
func CaptureWorkspaceTransfer(ctx context.Context, mount *os.Root, limits Limits, canaries [][]byte) (Snapshot, TransferProof, error) {
	s, e := CaptureWorkspace(ctx, mount, limits, canaries)
	if e != nil {
		return Snapshot{}, TransferProof{}, e
	}
	ids, e := snapshotTreeIDs(s)
	if e != nil {
		return Snapshot{}, TransferProof{}, e
	}
	proof, e := EncodeSnapshotTransfer(ctx, io.Discard, s, ids[""], limits, canaries)
	if e != nil {
		return Snapshot{}, TransferProof{}, e
	}
	return s, proof, nil
}
