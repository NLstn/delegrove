package artifact

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func workspaceCheckpointFixture(t *testing.T) (*GitHubSource, Snapshot, WorkspaceCheckpointExpectation, ResultKeyring, [][]byte) {
	t.Helper()
	base := Snapshot{files: map[string]file{
		"keep.txt":    {mode: "100644", data: []byte("synthetic unchanged\n")},
		"changed.txt": {mode: "100644", data: []byte("before\n")},
		"deleted.txt": {mode: "100644", data: []byte("old file\n")},
		"script.sh":   {mode: "100644", data: []byte("#!/bin/sh\necho fixture\n")},
	}}
	stopped := Snapshot{files: map[string]file{
		"keep.txt":        base.files["keep.txt"],
		"changed.txt":     {mode: "100644", data: []byte("after\n")},
		"script.sh":       {mode: "100755", data: base.files["script.sh"].data},
		"nested/blob.bin": {mode: "100644", data: []byte{0, 1, 2, 255, 42}},
	}}
	source := GitHubBinding{UserID: 1, AppID: 2, InstallationID: 3, OwnerID: 4, RepositoryID: 5, Owner: "synthetic", Repository: "fixture", Branch: "main"}
	canaries := [][]byte{[]byte("synthetic-control-canary")}
	prove := func(s Snapshot) TransferProof {
		t.Helper()
		tree, e := snapshotTreeIDs(s)
		if e != nil {
			t.Fatal(e)
		}
		proof, e := EncodeSnapshotTransfer(t.Context(), io.Discard, s, tree[""], DefaultLimits(), canaries)
		if e != nil {
			t.Fatal(e)
		}
		return proof
	}
	bp, rp := prove(base), prove(stopped)
	auth := GitHubAuthorization{binding: source, commit: strings.Repeat("a", 40), tree: bp.GitTree}
	x := WorkspaceCheckpointExpectation{Scope: WorkspaceCheckpointScope{uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), 2}, Installation: "sha256:" + strings.Repeat("b", 64), Source: source, BaseCommit: auth.commit, Base: bp, Result: rp, StageID: uuid.New(), TerminalDigest: strings.Repeat("c", 64), CollectorDigest: strings.Repeat("d", 64), ReservationTag: strings.Repeat("e", 64), NativeContentTag: strings.Repeat("f", 64)}
	root := ResultKeyring{Active: "checkpoint", Keys: map[string][]byte{"checkpoint": bytes.Repeat([]byte{22}, 32)}}
	return &GitHubSource{authorization: auth, base: base}, stopped, x, root, canaries
}

func TestWorkspaceCheckpointAuthenticatedFullTree(t *testing.T) {
	source, stopped, x, root, canaries := workspaceCheckpointFixture(t)
	ctx := t.Context()
	cipher, e := NewWorkspaceCheckpointCipher(root)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	sealed, e := cipher.SealWorkspaceCheckpoint(ctx, source, stopped, x, now, now.Add(time.Hour), DefaultLimits(), canaries)
	if e != nil {
		t.Fatal(e)
	}
	if sealed.Scope != x.Scope || bytes.Contains(sealed.Ciphertext, []byte("synthetic unchanged")) || bytes.Contains(sealed.Ciphertext, []byte("changed.txt")) {
		t.Fatal("plaintext or wrong scope")
	}
	again, e := cipher.SealWorkspaceCheckpoint(ctx, source, stopped, x, now, now.Add(time.Hour), DefaultLimits(), canaries)
	if e != nil || bytes.Equal(sealed.Ciphertext, again.Ciphertext) {
		t.Fatal("workspace checkpoint reused nonce", e)
	}
	opened, e := cipher.OpenWorkspaceCheckpoint(ctx, source, sealed, x, now, DefaultLimits(), canaries)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(opened)
	actual, e := DecodeSnapshotTransfer(ctx, bytes.NewReader(opened), x.Result, DefaultLimits(), canaries)
	if e != nil || len(actual.files) != len(stopped.files) {
		t.Fatal("exact tree missing", e)
	}
	for path, want := range stopped.files {
		got, exists := actual.files[path]
		if !exists || got.mode != want.mode || !bytes.Equal(got.data, want.data) {
			t.Fatal("tree data/mode changed")
		}
	}
	if runtime.GOOS == "linux" {
		root, e := os.OpenRoot(t.TempDir())
		if e != nil {
			t.Fatal(e)
		}
		defer root.Close()
		if e = ReceiveWorkspace(ctx, root, bytes.NewReader(opened), x.Result, DefaultLimits(), canaries); e != nil {
			t.Fatal("fresh stage receiver rejected checkpoint", e)
		}
		recovered, e := CaptureWorkspace(ctx, root, DefaultLimits(), canaries)
		if e != nil {
			t.Fatal(e)
		}
		proof, e := EncodeSnapshotTransfer(ctx, io.Discard, recovered, x.Result.GitTree, DefaultLimits(), canaries)
		if e != nil || proof != x.Result {
			t.Fatal("fresh fixed source tree not exact", e)
		}
		if e = ReceiveWorkspace(ctx, root, bytes.NewReader(opened), x.Result, DefaultLimits(), canaries); e == nil {
			t.Fatal("existing workspace replaced")
		}
	}
	// Old keys stay valid until retention; result-artifact domain differs.
	resultKey, e := newResultCipher(root)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = resultKey.keys[root.Active].Open(nil, nil, sealed.Ciphertext, workspaceCheckpointAAD(sealed, x)); e == nil {
		t.Fatal("result key reused for workspace checkpoint")
	}
	root.Active = "rotated"
	root.Keys["rotated"] = bytes.Repeat([]byte{44}, 32)
	rotated, e := NewWorkspaceCheckpointCipher(root)
	if e != nil {
		t.Fatal(e)
	}
	if got, e := rotated.OpenWorkspaceCheckpoint(ctx, source, sealed, x, now, DefaultLimits(), canaries); e != nil || !bytes.Equal(got, opened) {
		t.Fatal("retained old key lost", e)
	} else {
		clear(got)
	}
	delete(root.Keys, sealed.KeyID)
	retired, e := NewWorkspaceCheckpointCipher(root)
	if e != nil {
		t.Fatal(e)
	}
	if got, e := retired.OpenWorkspaceCheckpoint(ctx, source, sealed, x, now, DefaultLimits(), canaries); e == nil || len(got) != 0 {
		t.Fatal("retired key opened")
	}
}

func TestWorkspaceCheckpointRejectsWrongScopeProofAndSecrets(t *testing.T) {
	source, stopped, x, root, canaries := workspaceCheckpointFixture(t)
	ctx := t.Context()
	cipher, e := NewWorkspaceCheckpointCipher(root)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	sealed, e := cipher.SealWorkspaceCheckpoint(ctx, source, stopped, x, now, now.Add(time.Hour), DefaultLimits(), canaries)
	if e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*WorkspaceCheckpointExpectation){
		func(q *WorkspaceCheckpointExpectation) { q.Scope.OwnerID = uuid.New() },
		func(q *WorkspaceCheckpointExpectation) { q.Scope.TeamID = uuid.New() },
		func(q *WorkspaceCheckpointExpectation) { q.Scope.ExecutionID = uuid.New() },
		func(q *WorkspaceCheckpointExpectation) { q.Scope.SessionID = uuid.New() },
		func(q *WorkspaceCheckpointExpectation) { q.Scope.Fence++ },
		func(q *WorkspaceCheckpointExpectation) { q.Scope.GrantGeneration = uuid.New() },
		func(q *WorkspaceCheckpointExpectation) { q.Scope.CheckpointID = uuid.New() },
		func(q *WorkspaceCheckpointExpectation) { q.Installation = "sha256:" + strings.Repeat("1", 64) },
		func(q *WorkspaceCheckpointExpectation) { q.Source.RepositoryID++ },
		func(q *WorkspaceCheckpointExpectation) { q.BaseCommit = strings.Repeat("1", 40) },
		func(q *WorkspaceCheckpointExpectation) { q.Base.WireSHA256 = strings.Repeat("1", 64) },
		func(q *WorkspaceCheckpointExpectation) { q.Result.GitTree = strings.Repeat("1", 40) },
		func(q *WorkspaceCheckpointExpectation) { q.Result.WireSHA256 = strings.Repeat("1", 64) },
		func(q *WorkspaceCheckpointExpectation) { q.Result.ContentBytes++ },
		func(q *WorkspaceCheckpointExpectation) { q.StageID = uuid.New() },
		func(q *WorkspaceCheckpointExpectation) { q.TerminalDigest = strings.Repeat("1", 64) },
		func(q *WorkspaceCheckpointExpectation) { q.CollectorDigest = strings.Repeat("1", 64) },
		func(q *WorkspaceCheckpointExpectation) { q.ReservationTag = strings.Repeat("1", 64) },
		func(q *WorkspaceCheckpointExpectation) { q.NativeContentTag = strings.Repeat("1", 64) },
	} {
		changed := x
		change(&changed)
		if raw, e := cipher.OpenWorkspaceCheckpoint(ctx, source, sealed, changed, now, DefaultLimits(), canaries); e == nil || len(raw) != 0 {
			t.Fatal("wrong expectation opened")
		}
	}
	for _, change := range []func(*WorkspaceCheckpointRecord){
		func(r *WorkspaceCheckpointRecord) { r.CreatedMillis-- },
		func(r *WorkspaceCheckpointRecord) { r.ExpiresMillis++ },
		func(r *WorkspaceCheckpointRecord) { r.Scope.TeamID = uuid.New() },
		func(r *WorkspaceCheckpointRecord) {
			r.Ciphertext = bytes.Clone(r.Ciphertext)
			r.Ciphertext[len(r.Ciphertext)-1] ^= 1
		},
	} {
		changed := sealed
		change(&changed)
		if raw, e := cipher.OpenWorkspaceCheckpoint(ctx, source, changed, x, now, DefaultLimits(), canaries); e == nil || len(raw) != 0 {
			t.Fatal("tampered record opened")
		}
	}
	if raw, e := cipher.OpenWorkspaceCheckpoint(ctx, source, sealed, x, now.Add(time.Hour), DefaultLimits(), canaries); e == nil || len(raw) != 0 {
		t.Fatal("expired snapshot opened")
	}
	if _, e = cipher.SealWorkspaceCheckpoint(ctx, source, stopped, x, now, now.Add(8*24*time.Hour), DefaultLimits(), canaries); e == nil {
		t.Fatal("excessive retention admitted")
	}
	// Exact fresh source canary checking is mandatory even on re-open.
	if raw, e := cipher.OpenWorkspaceCheckpoint(ctx, source, sealed, x, now, DefaultLimits(), [][]byte{[]byte("synthetic unchanged")}); e == nil || len(raw) != 0 {
		t.Fatal("newly detected known credential opened")
	}
	// Valid but different proof does not authorize an arbitrary stopped tree.
	bad := x
	bad.Result.WireSHA256 = strings.Repeat("1", 64)
	if _, e = cipher.SealWorkspaceCheckpoint(ctx, source, stopped, bad, now, now.Add(time.Hour), DefaultLimits(), canaries); e == nil {
		t.Fatal("false collector proof accepted")
	}
	// Generic credential-shaped content on new/changed paths is refused
	// even if the exact tree and transfer hash are valid.
	stopped.files["new.txt"] = file{mode: "100644", data: []byte("ghu_" + strings.Repeat("a", 36))}
	tree, e := snapshotTreeIDs(stopped)
	if e != nil {
		t.Fatal(e)
	}
	valid, e := EncodeSnapshotTransfer(ctx, io.Discard, stopped, tree[""], DefaultLimits(), canaries)
	if e != nil {
		t.Fatal(e)
	}
	bad = x
	bad.Result = valid
	if _, e = cipher.SealWorkspaceCheckpoint(ctx, source, stopped, bad, now, now.Add(time.Hour), DefaultLimits(), canaries); !errors.Is(e, ErrSecret) {
		t.Fatal("changed credential-shaped content not rejected", e)
	}
	// The full framed size, including path overhead, is independently capped.
	var frame boundedCheckpointFrame
	if _, e = frame.Write(make([]byte, MaxWorkspaceCheckpointFrame)); e != nil {
		t.Fatal(e)
	}
	defer clear(frame.Bytes())
	if _, e = frame.Write([]byte("x")); !errors.Is(e, ErrLimit) {
		t.Fatal("frame limit ignored")
	}
	if _, e = cipher.SealWorkspaceCheckpoint(context.Background(), source, stopped, bad, now, now.Add(time.Hour), DefaultLimits(), nil); e == nil {
		t.Fatal("no independently supplied canaries accepted")
	}
}
