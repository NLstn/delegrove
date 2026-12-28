//go:build linux

package artifact

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSnapshotTransferExactPinnedTreeAndModes(t *testing.T) {
	repo := syntheticRepository(t, "", nil)
	git(t, repo.root, "checkout", "--detach", repo.commit)
	base, e := Capture(t.Context(), repo.root, DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	expected, e := EncodeSnapshotTransfer(t.Context(), io.Discard, base, repo.tree, DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	var payload bytes.Buffer
	proof, e := EncodeSnapshotTransfer(t.Context(), &payload, base, repo.tree, DefaultLimits(), nil)
	if e != nil || proof != expected {
		t.Fatal("transfer proof is not deterministic", e)
	}
	parent := t.TempDir()
	// Exercise a real bounded byte-stream transfer over disposable loopback;
	// proof is supplied separately by the trusted fixture, not the response.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/snapshot" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		got, e := EncodeSnapshotTransfer(r.Context(), w, base, repo.tree, DefaultLimits(), nil)
		if e != nil || got != proof {
			t.Error("loopback transfer proof mismatch", e)
		}
	}))
	t.Cleanup(server.Close)
	req, e := http.NewRequestWithContext(t.Context(), "GET", server.URL+"/snapshot", nil)
	if e != nil {
		t.Fatal(e)
	}
	res, e := server.Client().Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal("synthetic transfer failed")
	}
	dest, e := MaterializeSnapshotTransfer(t.Context(), parent, res.Body, proof, DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dest)
	if _, e = os.Stat(filepath.Join(dest, ".git")); !os.IsNotExist(e) {
		t.Fatal("Git metadata transferred")
	}
	mode, e := os.Stat(filepath.Join(dest, "exec.sh"))
	if e != nil || mode.Mode().Perm() != 0700 {
		t.Fatal("executable mode lost", e)
	}
	binaryFile, e := os.ReadFile(filepath.Join(dest, "binary.bin"))
	if e != nil || !bytes.Equal(binaryFile, []byte{0, 1, 2, 255}) {
		t.Fatal("binary contents changed", e)
	}
	write(t, dest, "alpha/x.txt", []byte("synthetic transfer edit\n"), 0600)
	changed, e := Capture(t.Context(), dest, DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	trees, e := snapshotTreeIDs(changed)
	if e != nil {
		t.Fatal(e)
	}
	var resultWire bytes.Buffer
	resultProof, e := EncodeSnapshotTransfer(t.Context(), &resultWire, changed, trees[""], DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	decoded, e := DecodeSnapshotTransfer(t.Context(), bytes.NewReader(resultWire.Bytes()), resultProof, DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	patch, e := BuildPatch(t.Context(), repo.commit, repo.tree, base, decoded, DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	patchPath := filepath.Join(t.TempDir(), "received.patch")
	if e = os.WriteFile(patchPath, patch.Data, 0600); e != nil {
		t.Fatal(e)
	}
	git(t, repo.root, "apply", "--check", "--index", patchPath)
	git(t, repo.root, "apply", "--index", patchPath)
	if got := git(t, repo.root, "write-tree"); got != resultProof.GitTree {
		t.Fatal("returned exact transfer did not apply")
	}
}
func transferFixtureFrame(path string, mode byte, data []byte) []byte {
	var header [13]byte
	binary.BigEndian.PutUint32(header[:4], uint32(len(path)))
	header[4] = mode
	binary.BigEndian.PutUint64(header[5:], uint64(len(data)))
	out := append(append([]byte(nil), header[:]...), []byte(path)...)
	return append(out, data...)
}
func transferFixtureWire(frames ...[]byte) []byte {
	data := []byte(transferMagic)
	data = binary.BigEndian.AppendUint32(data, uint32(len(frames)))
	for _, frame := range frames {
		data = append(data, frame...)
	}
	return data
}
func transferFixtureProof(wire []byte, files int, content int64) TransferProof {
	sum := sha256.Sum256(wire)
	return TransferProof{GitTree: strings.Repeat("a", 40), WireSHA256: hex.EncodeToString(sum[:]), Files: files, ContentBytes: content}
}
func TestSnapshotTransferRejectsUntrustedFramesBeforeWrites(t *testing.T) {
	parent := t.TempDir()
	l := DefaultLimits()
	for _, item := range []struct {
		name  string
		wire  []byte
		files int
		size  int64
		want  error
	}{
		{"escape", transferFixtureWire(transferFixtureFrame("../outside", 0, []byte("x"))), 1, 1, ErrUnsafe},
		{"git", transferFixtureWire(transferFixtureFrame("nested/.git/config", 0, []byte("x"))), 1, 1, ErrUnsafe},
		{"absolute", transferFixtureWire(transferFixtureFrame("/root/x", 0, []byte("x"))), 1, 1, ErrUnsafe},
		{"backslash", transferFixtureWire(transferFixtureFrame("a\\b", 0, []byte("x"))), 1, 1, ErrUnsafe},
		{"symlink-mode", transferFixtureWire(transferFixtureFrame("a", 2, []byte("x"))), 1, 1, ErrUnsafe},
		{"unordered", transferFixtureWire(transferFixtureFrame("z", 0, nil), transferFixtureFrame("a", 0, nil)), 2, 0, ErrUnsafe},
		{"duplicate", transferFixtureWire(transferFixtureFrame("a", 0, nil), transferFixtureFrame("a", 0, nil)), 2, 0, ErrUnsafe},
		{"truncated", transferFixtureWire(transferFixtureFrame("a", 0, []byte("x")))[:len(transferMagic)+4+13], 1, 1, ErrUnsafe},
		{"trailing", append(transferFixtureWire(transferFixtureFrame("a", 0, nil)), 0), 1, 0, ErrUnsafe},
		{"wrong proof", transferFixtureWire(transferFixtureFrame("a", 0, nil)), 1, 0, ErrBase},
	} {
		t.Run(item.name, func(t *testing.T) {
			proof := transferFixtureProof(item.wire, item.files, item.size)
			if path, e := MaterializeSnapshotTransfer(t.Context(), parent, bytes.NewReader(item.wire), proof, l, nil); !errors.Is(e, item.want) || path != "" {
				t.Fatalf("invalid frame accepted: %v", e)
			}
			noWorkspace(t, parent)
		})
	}
	// A huge advertised file body must fail before attempting to allocate/read.
	frame := transferFixtureFrame("a", 0, nil)
	binary.BigEndian.PutUint64(frame[5:13], ^uint64(0))
	wire := transferFixtureWire(frame)
	if _, e := DecodeSnapshotTransfer(t.Context(), bytes.NewReader(wire), transferFixtureProof(wire, 1, 0), l, nil); !errors.Is(e, ErrLimit) {
		t.Fatal("unbounded body accepted", e)
	}
}
func TestSnapshotTransferIntegrityCanariesAndCancellation(t *testing.T) {
	secret := []byte("synthetic-transfer-credential-canary")
	s := Snapshot{files: map[string]file{"a.txt": {mode: "100644", data: []byte("alpha\n")}}}
	trees, e := snapshotTreeIDs(s)
	if e != nil {
		t.Fatal(e)
	}
	var buf bytes.Buffer
	proof, e := EncodeSnapshotTransfer(t.Context(), &buf, s, trees[""], DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	tampered := append([]byte(nil), buf.Bytes()...)
	tampered[len(tampered)-2] ^= 1
	if _, e = DecodeSnapshotTransfer(t.Context(), bytes.NewReader(tampered), proof, DefaultLimits(), nil); !errors.Is(e, ErrBase) {
		t.Fatal("wire tamper accepted", e)
	}
	wrong := proof
	wrong.GitTree = strings.Repeat("0", 40)
	if _, e = DecodeSnapshotTransfer(t.Context(), bytes.NewReader(buf.Bytes()), wrong, DefaultLimits(), nil); !errors.Is(e, ErrBase) {
		t.Fatal("wrong tree accepted", e)
	}
	s.files["a.txt"] = file{mode: "100644", data: []byte(base64.StdEncoding.EncodeToString(secret))}
	ids, e := snapshotTreeIDs(s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = EncodeSnapshotTransfer(t.Context(), io.Discard, s, ids[""], DefaultLimits(), [][]byte{secret}); !errors.Is(e, ErrSecret) {
		t.Fatal("encoded credential accepted", e)
	}
	buf.Reset()
	proof, e = EncodeSnapshotTransfer(t.Context(), &buf, s, ids[""], DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = DecodeSnapshotTransfer(t.Context(), bytes.NewReader(buf.Bytes()), proof, DefaultLimits(), [][]byte{secret}); !errors.Is(e, ErrSecret) {
		t.Fatal("received encoded credential accepted", e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e = DecodeSnapshotTransfer(ctx, bytes.NewReader(buf.Bytes()), proof, DefaultLimits(), nil); !errors.Is(e, context.Canceled) {
		t.Fatal("cancelled transfer accepted", e)
	}
}
