//go:build linux

package artifact

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestReceiveWorkspaceNeverOverwritesOrPublishesBadTransfer(t *testing.T) {
	repo := syntheticRepository(t, "", nil)
	git(t, repo.root, "checkout", "--detach", repo.commit)
	limits := DefaultLimits()
	s, e := Capture(t.Context(), repo.root, limits, nil)
	if e != nil {
		t.Fatal(e)
	}
	var wire bytes.Buffer
	proof, e := EncodeSnapshotTransfer(t.Context(), &wire, s, repo.tree, limits, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, which := range []string{"valid", "trailing", "truncated", "symlink", "existing", "cancelled"} {
		t.Run(which, func(t *testing.T) {
			dir := t.TempDir()
			root, e := os.OpenRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			payload := wire.Bytes()
			ctx := t.Context()
			switch which {
			case "trailing":
				payload = append(append([]byte(nil), payload...), byte(0))
			case "truncated":
				payload = payload[:len(payload)-1]
			case "symlink":
				if e := root.Symlink(repo.root, "source"); e != nil {
					t.Fatal(e)
				}
			case "existing":
				if e := root.Mkdir("source", 0700); e != nil {
					t.Fatal(e)
				}
				if e := root.WriteFile("source/sentinel", []byte("preserve"), 0600); e != nil {
					t.Fatal(e)
				}
			case "cancelled":
				var cancel func()
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			e = ReceiveWorkspace(ctx, root, bytes.NewReader(payload), proof, limits, nil)
			if which == "valid" {
				if e != nil {
					t.Fatal(e)
				}
				actual, got, e := CaptureWorkspaceTransfer(ctx, root, limits, nil)
				if e != nil || got != proof {
					t.Fatal("exact source not materialized", e)
				}
				if got, e = EncodeSnapshotTransfer(ctx, io.Discard, actual, repo.tree, limits, nil); e != nil || got != proof {
					t.Fatal(e)
				}
			} else if e == nil {
				t.Fatal("unsafe transfer published")
			}
			entries, e := os.ReadDir(dir)
			if e != nil {
				t.Fatal(e)
			}
			want := 0
			if which == "valid" || which == "existing" || which == "symlink" {
				want = 1
			}
			if len(entries) != want || (want == 1 && entries[0].Name() != "source") {
				t.Fatal("unexpected stage directory left")
			}
			if which == "existing" {
				if data, e := os.ReadFile(filepath.Join(dir, "source", "sentinel")); e != nil || string(data) != "preserve" {
					t.Fatal("prior workspace modified")
				}
			}
			if which == "symlink" {
				if _, _, e := CaptureWorkspaceTransfer(t.Context(), root, limits, nil); e == nil {
					t.Fatal("collector followed source symlink")
				}
			}
		})
	}
}

type barrierReader struct {
	io.Reader
	arrived chan<- struct{}
	release <-chan struct{}
	once    sync.Once
}

func (r *barrierReader) Read(p []byte) (int, error) {
	r.once.Do(func() { r.arrived <- struct{}{}; <-r.release })
	return r.Reader.Read(p)
}

// Defense in depth: even if two requests arrive before the first publish,
// the exclusive source reservation admits only one exact source. The actual
// coordinator must still enforce one isolated stage writer at a time.
func TestReceiveWorkspaceConcurrentNoReplacement(t *testing.T) {
	limits := DefaultLimits()
	s1 := Snapshot{files: map[string]file{"marker": {mode: "100644", data: []byte("first")}}}
	s2 := Snapshot{files: map[string]file{"marker": {mode: "100644", data: []byte("second")}}}
	root, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	done := make(chan error, 2)
	for _, s := range []Snapshot{s1, s2} {
		tree, e := snapshotTreeIDs(s)
		if e != nil {
			t.Fatal(e)
		}
		var wire bytes.Buffer
		proof, e := EncodeSnapshotTransfer(t.Context(), &wire, s, tree[""], limits, nil)
		if e != nil {
			t.Fatal(e)
		}
		go func() {
			r := &barrierReader{Reader: bytes.NewReader(wire.Bytes()), arrived: arrived, release: release}
			done <- ReceiveWorkspace(t.Context(), root, r, proof, limits, nil)
		}()
	}
	<-arrived
	<-arrived
	close(release)
	e1, e2 := <-done, <-done
	if (e1 == nil) == (e2 == nil) {
		t.Fatalf("expected exactly one publish: %v / %v", e1, e2)
	}
	data, e := root.ReadFile("source/marker")
	if e != nil || (string(data) != "first" && string(data) != "second") {
		t.Fatal("published source corrupt", e)
	}
	entries, e := os.ReadDir(root.Name())
	if e != nil || len(entries) != 1 || entries[0].Name() != "source" {
		t.Fatal("losing stage remained", e)
	}
}

// Simulate a cancellation after exclusive reservation but before the first
// file write. A subsequent valid transfer must not adopt a partial source.
type stageCancellation struct {
	context.Context
	checks int
}

func (c *stageCancellation) Err() error {
	c.checks++
	if c.checks > 1 {
		return context.Canceled
	}
	return nil
}
func TestReceiveWorkspacePartialReservationIsNotReusable(t *testing.T) {
	limits := DefaultLimits()
	s := Snapshot{files: map[string]file{"marker": {mode: "100644", data: []byte("synthetic")}}}
	tree, e := snapshotTreeIDs(s)
	if e != nil {
		t.Fatal(e)
	}
	var wire bytes.Buffer
	proof, e := EncodeSnapshotTransfer(t.Context(), &wire, s, tree[""], limits, nil)
	if e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	ctx := &stageCancellation{Context: t.Context()}
	if e = materializeReceivedWorkspace(ctx, root, s, proof, limits, nil); e == nil {
		t.Fatal("cancelled stage acknowledged")
	}
	info, e := root.Lstat("source")
	if e != nil || !info.IsDir() {
		t.Fatal("failed reservation lost its poison marker", e)
	}
	if e = ReceiveWorkspace(t.Context(), root, bytes.NewReader(wire.Bytes()), proof, limits, nil); e == nil {
		t.Fatal("partial workspace reused")
	}
	if _, e = root.Lstat("source/marker"); !os.IsNotExist(e) {
		t.Fatal("retry wrote into poisoned source", e)
	}
}
