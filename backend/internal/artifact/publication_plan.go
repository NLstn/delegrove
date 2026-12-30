package artifact

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// The plan contains only verified content-addressed Git objects and is never
// serialized to the browser or a runner. Keep it bounded and ephemeral.
type publicationBlob struct {
	SHA  string
	Data []byte
}
type publicationTreeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
}
type publicationTree struct {
	SHA     string
	Entries []publicationTreeEntry
}
type publicationPlan struct {
	Review PublicationReview
	Blobs  []publicationBlob
	Trees  []publicationTree
}

const maxPublicationNewBlobs = 512
const maxPublicationNewTrees = 1024

// Bound directory expansion and provider request count before any provider
// write can occur, even for an artifact with many very deep filenames.
func publicationSnapshotShape(snapshot Snapshot) bool {
	dirs := map[string]bool{"": true}
	for path := range snapshot.files {
		if !validPath(path) || strings.Count(path, "/") > 64 {
			return false
		}
		for i := strings.LastIndexByte(path, '/'); i >= 0; i = strings.LastIndexByte(path, '/') {
			path = path[:i]
			dirs[path] = true
			if len(dirs) > 2048 {
				return false
			}
		}
	}
	return true
}

// restoreReviewedResult applies the already reviewed, hash-bound artifact to
// the independently fetched base in a new bare object store and private
// index. No worktree, remote, repository config, hooks, external diff, or
// supplied Git directory is consulted. Reject non-file objects and any
// resulting paths/modes/bytes outside the existing artifact limits.
func restoreReviewedResult(ctx context.Context, base Snapshot, expectedBase, expectedResult string, patch []byte, limits Limits, canaries [][]byte) (Snapshot, error) {
	empty := Snapshot{}
	if !limits.valid() || !canariesValid(canaries) || len(patch) == 0 || int64(len(patch)) > limits.PatchBytes || !hashPattern.MatchString(expectedBase) || !hashPattern.MatchString(expectedResult) || containsCanary(patch, canaries) {
		return empty, ErrUnsafe
	}
	if e := validateSnapshot(base, limits, canaries); e != nil {
		return empty, e
	}
	if !publicationSnapshotShape(base) {
		return empty, ErrLimit
	}
	executable, e := exec.LookPath("git")
	if e != nil {
		return empty, ErrGit
	}
	executable, e = filepath.Abs(executable)
	if e != nil {
		return empty, ErrGit
	}
	work, e := os.MkdirTemp("", "delegrove-publication-")
	if e != nil {
		return empty, ErrGit
	}
	defer os.RemoveAll(work)
	g := isolatedGit{exec: executable, dir: filepath.Join(work, "objects.git"), index: filepath.Join(work, "index")}
	if _, e = g.run(ctx, nil, 4096, "init", "--bare", "--object-format=sha1", "--template="); e != nil {
		return empty, e
	}
	baseTree, e := g.tree(ctx, base)
	if e != nil || baseTree != expectedBase {
		return empty, ErrBase
	}
	if _, e = g.run(ctx, patch, 4096, "apply", "--cached", "--binary", "--whitespace=nowarn", "-"); e != nil {
		return empty, e
	}
	raw, e := g.run(ctx, nil, 128, "write-tree")
	if e != nil || strings.TrimSpace(string(raw)) != expectedResult {
		return empty, ErrBase
	}
	rows, e := g.run(ctx, nil, int64(limits.Files)*4224+1, "ls-files", "--stage", "-z")
	if e != nil {
		return empty, e
	}
	result := Snapshot{files: map[string]file{}}
	var total int64
	for len(rows) > 0 {
		row, rest, ok := bytes.Cut(rows, []byte{0})
		if !ok {
			return empty, ErrGit
		}
		rows = rest
		meta, path, ok := bytes.Cut(row, []byte{'\t'})
		fields := strings.Fields(string(meta))
		if !ok || len(fields) != 3 || fields[2] != "0" || !validPath(string(path)) || (fields[0] != "100644" && fields[0] != "100755") || !hashPattern.MatchString(fields[1]) {
			return empty, ErrUnsafe
		}
		if _, duplicate := result.files[string(path)]; duplicate || len(result.files) >= limits.Files {
			return empty, ErrLimit
		}
		data, e := g.run(ctx, nil, min(limits.FileBytes, limits.TotalBytes-total), "cat-file", "blob", fields[1])
		if e != nil {
			return empty, e
		}
		if gitObjectID("blob", data) != fields[1] {
			return empty, ErrGit
		}
		total += int64(len(data))
		if total > limits.TotalBytes {
			return empty, ErrLimit
		}
		result.files[string(path)] = file{mode: fields[0], data: data}
	}
	if e = validateSnapshot(result, limits, canaries); e != nil {
		return empty, e
	}
	if !publicationSnapshotShape(result) {
		return empty, ErrLimit
	}
	ids, e := snapshotTreeIDs(result)
	if e != nil || ids[""] != expectedResult {
		return empty, ErrBase
	}
	return result, nil
}

// planPublicationObjects uses only content-addressed objects. Existing base
// blobs/subtrees need not be uploaded again. Each new tree uses immediate
// child entries (not a flattened path overlay), so file/directory changes,
// deletions and mode changes cannot be interpreted as a different tree by a
// provider. Verify each tree's exact Git hash before returning the plan.
func planPublicationObjects(review PublicationReview, base, result Snapshot) (publicationPlan, error) {
	var empty publicationPlan
	if !publicationSnapshotShape(base) || !publicationSnapshotShape(result) {
		return empty, ErrLimit
	}
	baseIDs, e := snapshotTreeIDs(base)
	if e != nil || baseIDs[""] != review.BaseTree {
		return empty, ErrBase
	}
	resultIDs, e := snapshotTreeIDs(result)
	if e != nil || resultIDs[""] != review.ResultTree {
		return empty, ErrBase
	}
	oldBlobs := map[string]bool{}
	for _, f := range base.files {
		oldBlobs[gitObjectID("blob", f.data)] = true
	}
	oldTrees := map[string]bool{}
	for _, id := range baseIDs {
		oldTrees[id] = true
	}
	p := publicationPlan{Review: review}
	entries := map[string][]publicationTreeEntry{}
	split := func(p string) (string, string) {
		i := strings.LastIndexByte(p, '/')
		if i < 0 {
			return "", p
		}
		return p[:i], p[i+1:]
	}
	for path, f := range result.files {
		sha := gitObjectID("blob", f.data)
		if !oldBlobs[sha] {
			if len(p.Blobs) >= maxPublicationNewBlobs {
				return empty, ErrLimit
			}
			p.Blobs = append(p.Blobs, publicationBlob{sha, append([]byte(nil), f.data...)})
			oldBlobs[sha] = true
		}
		dir, name := split(path)
		entries[dir] = append(entries[dir], publicationTreeEntry{name, f.mode, "blob", sha})
	}
	dirs := make([]string, 0, len(resultIDs))
	for path, id := range resultIDs {
		dirs = append(dirs, path)
		if path != "" {
			dir, name := split(path)
			entries[dir] = append(entries[dir], publicationTreeEntry{name, "040000", "tree", id})
		}
	}
	// Descendants always precede ancestors. Deduplicate identical subtrees
	// and preserve deterministic ordering within the same depth.
	depth := func(path string) int {
		if path == "" {
			return 0
		}
		return strings.Count(path, "/") + 1
	}
	sort.Slice(dirs, func(i, j int) bool {
		a, b := depth(dirs[i]), depth(dirs[j])
		if a != b {
			return a > b
		}
		return dirs[i] < dirs[j]
	})
	sort.Slice(p.Blobs, func(i, j int) bool { return p.Blobs[i].SHA < p.Blobs[j].SHA })
	for _, path := range dirs {
		id := resultIDs[path]
		if oldTrees[id] {
			continue
		}
		children := entries[path]
		if children == nil {
			children = []publicationTreeEntry{}
		}
		key := func(v publicationTreeEntry) string {
			if v.Type == "tree" {
				return v.Path + "/"
			}
			return v.Path
		}
		sort.Slice(children, func(i, j int) bool { return key(children[i]) < key(children[j]) })
		var binary bytes.Buffer
		for _, child := range children {
			mode := child.Mode
			if mode == "040000" {
				mode = "40000"
			}
			decoded, e := hex.DecodeString(child.SHA)
			if e != nil || len(decoded) != 20 {
				return empty, ErrBase
			}
			fmt.Fprintf(&binary, "%s %s\x00", mode, child.Path)
			binary.Write(decoded)
		}
		if gitObjectID("tree", binary.Bytes()) != id {
			return empty, ErrBase
		}
		if len(p.Trees) >= maxPublicationNewTrees {
			return empty, ErrLimit
		}
		p.Trees = append(p.Trees, publicationTree{SHA: id, Entries: children})
		oldTrees[id] = true
	}
	return p, nil
}

// preparePublicationPlan performs no provider access and grants no authority.
// A trusted future caller must obtain a fresh verified base via the read App
// and the exact authenticated artifact after exclusive claim, then recheck
// the current write grant before each side effect.
func preparePublicationPlan(ctx context.Context, review PublicationReview, artifact ExecutionResult, base Snapshot, limits Limits, canaries [][]byte) (publicationPlan, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	actual, e := reviewPublication(review.Scope, artifact, review.Source)
	if e != nil || actual != review {
		return publicationPlan{}, ErrArtifactDenied
	}
	if !validChanges(artifact.Changes) {
		return publicationPlan{}, ErrArtifactDenied
	}
	result, e := restoreReviewedResult(ctx, base, review.BaseTree, review.ResultTree, artifact.Patch, limits, canaries)
	if e != nil {
		return publicationPlan{}, e
	}
	canonical, e := BuildPatch(ctx, review.BaseCommit, review.BaseTree, base, result, limits, canaries)
	if e != nil || canonical.ResultTree != review.ResultTree || !slices.Equal(canonical.Changes, artifact.Changes) {
		return publicationPlan{}, ErrArtifactDenied
	}
	// Scan the exact reviewed patch and all known secret representations again
	// in the trusted publishing context; never redact bytes and publish a tree
	// different from the one the owner reviewed.
	canonical.Data = artifact.Patch
	if e = checkArtifactSecretMaterial(ctx, base, result, canonical, canaries); e != nil {
		return publicationPlan{}, e
	}
	return planPublicationObjects(review, base, result)
}
