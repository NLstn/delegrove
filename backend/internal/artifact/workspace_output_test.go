//go:build linux

package artifact

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspaceOutputConfinedAndFramed(t *testing.T) {
	dir := t.TempDir()
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	if e = root.Mkdir("source", 0700); e != nil {
		t.Fatal(e)
	}
	if e = root.WriteFile("source/x.txt", []byte("synthetic source"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = CaptureWorkspaceOutput(t.Context(), root); e == nil {
		t.Fatal("missing output accepted")
	}
	f, e := CreateWorkspaceOutput(root)
	if e != nil {
		t.Fatal(e)
	}
	output := []byte("synthetic test output\n")
	if _, e = f.Write(output); e != nil {
		t.Fatal(e)
	}
	f.Close()
	if _, e = CreateWorkspaceOutput(root); e == nil {
		t.Fatal("overwrote output")
	}
	got, e := CaptureWorkspaceOutput(t.Context(), root)
	if e != nil || !bytes.Equal(got, output) {
		t.Fatal("capture", e)
	}
	snap, proof, e := CaptureWorkspaceTransfer(t.Context(), root, DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	if proof.Files != 1 {
		t.Fatal("output entered source snapshot")
	}
	var body bytes.Buffer
	p, e := EncodeWorkspaceCollectorTransfer(t.Context(), &body, snap, proof.GitTree, got, DefaultLimits(), nil)
	if e != nil || p != proof {
		t.Fatal("encode", e)
	}
	_, decoded, e := DecodeWorkspaceCollectorTransfer(t.Context(), bytes.NewReader(body.Bytes()), proof, DefaultLimits(), nil)
	if e != nil || !bytes.Equal(decoded, output) {
		t.Fatal("decode", e)
	}
	for _, bad := range [][]byte{body.Bytes()[:len(body.Bytes())-1], append(append([]byte(nil), body.Bytes()...), 0)} {
		if _, _, e = DecodeWorkspaceCollectorTransfer(t.Context(), bytes.NewReader(bad), proof, DefaultLimits(), nil); e == nil {
			t.Fatal("bad frame accepted")
		}
	}
	bad := append([]byte(nil), body.Bytes()...)
	bad[len(collectorMagic)+36] ^= 1
	if _, _, e = DecodeWorkspaceCollectorTransfer(t.Context(), bytes.NewReader(bad), proof, DefaultLimits(), nil); e == nil {
		t.Fatal("modified output accepted")
	}
	if _, e = EncodeWorkspaceCollectorTransfer(t.Context(), &body, snap, proof.GitTree, make([]byte, WorkspaceOutputLimit+1), DefaultLimits(), nil); e == nil {
		t.Fatal("oversize output accepted")
	}
	path := filepath.Join(dir, WorkspaceOutputName)
	if e = os.Link(path, filepath.Join(dir, "hardlink")); e != nil {
		t.Fatal(e)
	}
	if _, e = CaptureWorkspaceOutput(t.Context(), root); e == nil {
		t.Fatal("hardlink accepted")
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink("source/x.txt", path); e != nil {
		t.Fatal(e)
	}
	if _, e = CaptureWorkspaceOutput(t.Context(), root); e == nil {
		t.Fatal("symlink accepted")
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, make([]byte, WorkspaceOutputLimit+1), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = CaptureWorkspaceOutput(t.Context(), root); e == nil {
		t.Fatal("oversize file accepted")
	}
}
