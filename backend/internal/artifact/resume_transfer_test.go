package artifact

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
)

type shortResumeWriter struct{}

func (shortResumeWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestRestoredWorkspaceFrameExactSingleTransfer(t *testing.T) {
	admin := resultTestDB(t)
	db := admin
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db = workspaceCheckpointFixtureWriter(t, admin)
	}
	ctx := t.Context()
	source, stopped, x, root, canaries := workspaceCheckpointFixture(t)
	cipher, e := NewWorkspaceCheckpointCipher(root)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	if _, e = cipher.PersistProvenWorkspaceCheckpoint(ctx, db, source, stopped, x, now, now.Add(time.Hour), DefaultLimits(), canaries); e != nil {
		t.Fatal(e)
	}
	partial := x
	partial.Result = TransferProof{}
	open := func() *RestoredWorkspaceFrame {
		t.Helper()
		f, e := cipher.OpenRestoredWorkspaceFrame(ctx, db, source, partial, now, DefaultLimits(), canaries)
		if e != nil {
			t.Fatal(e)
		}
		return f
	}
	check := func(context.Context) error { return nil }
	f := open()
	defer f.Close()
	proof := f.Proof()
	if proof.Base != x.Base || proof.Restored != x.Result || proof.Base == proof.Restored {
		t.Fatal("base and restored proofs were confused")
	}
	var wire bytes.Buffer
	got, e := f.WriteOnce(ctx, &wire, check)
	if e != nil || got != x.Result || wire.Len() == 0 {
		t.Fatal("restore transfer", e)
	}
	if again, e := f.WriteOnce(ctx, io.Discard, check); e == nil || again != (TransferProof{}) {
		t.Fatal("plaintext object replayed")
	}
	// The genuine bounded stage receiver restores the changed tree into a
	// fresh directory. The old Git base remains the patch's starting point.
	dir, e := MaterializeSnapshotTransfer(ctx, t.TempDir(), bytes.NewReader(wire.Bytes()), got, DefaultLimits(), canaries)
	if e != nil {
		t.Fatal(e)
	}
	for name, want := range stopped.files {
		raw, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil || !bytes.Equal(raw, want.data) {
			t.Fatalf("restored file %q changed: %v", name, e)
		}
		st, e := os.Stat(filepath.Join(dir, name))
		if e != nil || (st.Mode().Perm()&0111 != 0) != (want.mode == "100755") {
			t.Fatalf("restored mode %q changed: %v", name, e)
		}
	}
	if _, e := os.Stat(filepath.Join(dir, "deleted.txt")); !os.IsNotExist(e) {
		t.Fatal("deleted file was replayed")
	}
	if _, e := MaterializeSnapshotTransfer(ctx, t.TempDir(), bytes.NewReader(wire.Bytes()), proof.Base, DefaultLimits(), canaries); e == nil {
		t.Fatal("restored frame accepted as original Git base")
	}
	clear(wire.Bytes())
	revoked := open()
	var leaked bytes.Buffer
	denied := errors.New("synthetic revoked destination")
	if p, e := revoked.WriteOnce(ctx, &leaked, func(context.Context) error { return denied }); e == nil || p != (TransferProof{}) || leaked.Len() != 0 {
		t.Fatal("revoked destination received data")
	}
	if _, e := revoked.WriteOnce(ctx, io.Discard, check); e == nil {
		t.Fatal("revoked object replayed")
	}
	failFinal := open()
	checks := 0
	if p, e := failFinal.WriteOnce(ctx, io.Discard, func(context.Context) error {
		checks++
		if checks > 1 {
			return denied
		}
		return nil
	}); e == nil || p != (TransferProof{}) {
		t.Fatal("post-check revocation returned transfer proof")
	}
	closed := open()
	closed.Close()
	closed.Close()
	if _, e := closed.WriteOnce(ctx, io.Discard, check); e == nil {
		t.Fatal("closed frame replayed")
	}
	short := open()
	if p, e := short.WriteOnce(ctx, shortResumeWriter{}, check); !errors.Is(e, io.ErrShortWrite) || p != (TransferProof{}) {
		t.Fatal("partial write acknowledged", e)
	}
	if _, e := short.WriteOnce(ctx, io.Discard, check); e == nil {
		t.Fatal("partially written frame replayed")
	}
	cancelled := open()
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	var cancelledBytes bytes.Buffer
	if p, e := cancelled.WriteOnce(cancelCtx, &cancelledBytes, check); e == nil || p != (TransferProof{}) || cancelledBytes.Len() != 0 {
		t.Fatal("cancelled restore delivered payload")
	}
	if f, e := cipher.OpenRestoredWorkspaceFrame(ctx, db, source, partial, now, DefaultLimits(), append(canaries, []byte("after\n"))); e == nil || f != nil {
		t.Fatal("newly prohibited credential-like content restored")
	}
	bad := partial
	bad.Scope.OwnerID = uuid.New()
	if f, e := cipher.OpenRestoredWorkspaceFrame(ctx, db, source, bad, now, DefaultLimits(), canaries); e == nil || f != nil {
		t.Fatal("foreign owner opened frame")
	}
	if f, e := cipher.OpenRestoredWorkspaceFrame(ctx, db, source, x, now, DefaultLimits(), canaries); e == nil || f != nil {
		t.Fatal("caller-supplied result proof accepted")
	}
	if f, e := cipher.OpenRestoredWorkspaceFrame(ctx, db, source, partial, now.Add(time.Hour), DefaultLimits(), canaries); e == nil || f != nil {
		t.Fatal("expired frame opened")
	}
}
