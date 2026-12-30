package artifact

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func publicationArtifactFor(t *testing.T, base, result Snapshot) (PublicationReview, ExecutionResult) {
	t.Helper()
	ids, e := snapshotTreeIDs(base)
	if e != nil {
		t.Fatal(e)
	}
	patch, e := BuildPatch(t.Context(), strings.Repeat("a", 40), ids[""], base, result, DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	out := ExecutionResult{ResultReceipt: ResultReceipt{ExecutionID: uuid.New(), SessionID: uuid.New(), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}, BaseCommit: patch.BaseCommit, BaseTree: patch.BaseTree, ResultTree: patch.ResultTree, Patch: patch.Data, Changes: patch.Changes}
	review, e := reviewPublication(model.Scope{Owner: uuid.New(), Team: uuid.New()}, out, bindingAlice())
	if e != nil {
		t.Fatal(e)
	}
	return review, out
}

func TestPublicationPlanRebuildsExactGitObjects(t *testing.T) {
	base := Snapshot{files: map[string]file{"file-to-dir": {"100644", []byte("old\n")}, "dir-to-file/old": {"100644", []byte("old\n")}, "same/keep": {"100644", []byte("unchanged\n")}, "bin": {"100644", []byte{0, 1, 2, 255}}, "script": {"100644", []byte("#!/bin/sh\nexit 0\n")}, "deleted": {"100644", []byte("deleted")}}}
	result := Snapshot{files: map[string]file{"file-to-dir/new": {"100644", []byte("new\n")}, "dir-to-file": {"100644", []byte("new\n")}, "same/keep": {"100644", []byte("unchanged\n")}, "bin": {"100644", []byte{0, 255, 1, 2, 3}}, "script": {"100755", []byte("#!/bin/sh\nexit 0\n")}, "nested/Grüße.txt": {"100644", []byte("new\n")}}}
	review, artifact := publicationArtifactFor(t, base, result)
	plan, e := preparePublicationPlan(t.Context(), review, artifact, base, DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	if plan.Review != review || len(plan.Blobs) != 2 || len(plan.Trees) == 0 || plan.Trees[len(plan.Trees)-1].SHA != review.ResultTree {
		t.Fatal("wrong plan dimensions", len(plan.Blobs), len(plan.Trees))
	}
	// Independently materialize actual Git objects, not a fake response. Base
	// blobs and trees already exist. Every tree entry's child must be present
	// before it is sent, and Git hashes the exact binary canonical object.
	gitdir := t.TempDir()
	git(t, gitdir, "init", "--bare", "--object-format=sha1", "--template=")
	executable, e := exec.LookPath("git")
	if e != nil {
		t.Fatal(e)
	}
	g := isolatedGit{exec: executable, dir: gitdir, index: gitdir + "/index"}
	if id, e := g.tree(t.Context(), base); e != nil || id != review.BaseTree {
		t.Fatal("base object creation", e)
	}
	for _, blob := range plan.Blobs {
		raw, e := g.run(t.Context(), blob.Data, 128, "hash-object", "-w", "--stdin", "--no-filters")
		if e != nil || strings.TrimSpace(string(raw)) != blob.SHA {
			t.Fatal("wrong blob object", e)
		}
	}
	for _, tree := range plan.Trees {
		var binary bytes.Buffer
		for _, entry := range tree.Entries {
			if strings.Contains(entry.Path, "/") {
				t.Fatal("flattened tree path")
			}
			if _, e := g.run(t.Context(), nil, 1024, "cat-file", "-e", entry.SHA); e != nil {
				t.Fatal("tree child not present", e)
			}
			mode := entry.Mode
			if mode == "040000" {
				mode = "40000"
			}
			raw, _ := hex.DecodeString(entry.SHA)
			fmt.Fprintf(&binary, "%s %s\x00", mode, entry.Path)
			binary.Write(raw)
		}
		raw, e := g.run(t.Context(), binary.Bytes(), 128, "hash-object", "-t", "tree", "-w", "--stdin")
		if e != nil || strings.TrimSpace(string(raw)) != tree.SHA {
			t.Fatal("wrong tree object", e)
		}
	}
	if _, e := g.run(t.Context(), nil, 1024, "cat-file", "-e", review.ResultTree); e != nil {
		t.Fatal("missing result tree", e)
	}
	rebuilt, e := restoreReviewedResult(t.Context(), base, review.BaseTree, review.ResultTree, artifact.Patch, DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	for path, expected := range result.files {
		actual, ok := rebuilt.files[path]
		if !ok || actual.mode != expected.mode || !bytes.Equal(actual.data, expected.data) {
			t.Fatal("wrong restored content", path)
		}
	}
	if len(rebuilt.files) != len(result.files) {
		t.Fatal("extra restored files")
	}
	changed := artifact
	changed.Patch = append(append([]byte(nil), artifact.Patch...), '\n')
	if _, e = preparePublicationPlan(t.Context(), review, changed, base, DefaultLimits(), nil); e == nil {
		t.Fatal("changed patch accepted")
	}
	changed = artifact
	changed.Changes = append([]Change(nil), artifact.Changes...)
	changed.Changes[0].Kind = "deleted"
	if _, e = preparePublicationPlan(t.Context(), review, changed, base, DefaultLimits(), nil); e == nil {
		t.Fatal("changed change-list accepted")
	}
	changed = artifact
	changed.ResultTree = artifact.BaseTree
	changedReview := review
	changedReview.ResultTree = artifact.BaseTree
	if _, e = preparePublicationPlan(t.Context(), changedReview, changed, base, DefaultLimits(), nil); e == nil {
		t.Fatal("wrong result tree accepted")
	}
	wrongBase := Snapshot{files: map[string]file{"other": {"100644", []byte("different")}}}
	if _, e = preparePublicationPlan(t.Context(), review, artifact, wrongBase, DefaultLimits(), nil); e == nil {
		t.Fatal("wrong base accepted")
	}
	if _, e = preparePublicationPlan(t.Context(), review, artifact, base, DefaultLimits(), [][]byte{[]byte("unchanged\n")}); e == nil {
		t.Fatal("known secret in unchanged source accepted")
	}
}

func TestPublicationPlanEmptyResultAndUnsafeShape(t *testing.T) {
	base := Snapshot{files: map[string]file{"gone": {"100644", []byte("gone\n")}}}
	empty := Snapshot{files: map[string]file{}}
	review, artifact := publicationArtifactFor(t, base, empty)
	plan, e := preparePublicationPlan(t.Context(), review, artifact, base, DefaultLimits(), nil)
	if e != nil || len(plan.Blobs) != 0 || len(plan.Trees) != 1 || plan.Trees[0].SHA != "4b825dc642cb6eb9a060e54bf8d69288fbee4904" || len(plan.Trees[0].Entries) != 0 {
		t.Fatal("empty tree not explicit", e)
	}
	deep := Snapshot{files: map[string]file{strings.Repeat("a/", 65) + "leaf": {"100644", []byte("x")}}}
	if publicationSnapshotShape(deep) {
		t.Fatal("unbounded tree depth accepted")
	}
	// A syntactically valid Git patch cannot bypass the non-file policy.
	blob := gitObjectID("blob", []byte("target\n"))
	rawPatch := []byte("diff --git a/link b/link\nnew file mode 120000\nindex " + strings.Repeat("0", 40) + ".." + blob + "\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+target\n")
	decoded, _ := hex.DecodeString(blob)
	treeBytes := append([]byte("120000 link\x00"), decoded...)
	target := gitObjectID("tree", treeBytes)
	if _, e := restoreReviewedResult(t.Context(), empty, "4b825dc642cb6eb9a060e54bf8d69288fbee4904", target, rawPatch, DefaultLimits(), nil); !errors.Is(e, ErrUnsafe) {
		t.Fatal("symbolic link was not rejected by file-mode guard", e)
	}
}
