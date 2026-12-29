// Package artifact contains bounded repository staging and reviewable patch
// construction. Patch construction never trusts the agent's Git repository,
// config or index and never communicates with a remote. The GitHub staging
// primitive is separate and read-only; the encrypted result service is also
// separate. Production vault/dispatch and public API wiring remain deferred.
package artifact

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrUnsafe = errors.New("unsafe workspace content")
	ErrLimit  = errors.New("workspace or patch exceeds approved limit")
	ErrSecret = errors.New("artifact contains a known credential; export denied")
	ErrBase   = errors.New("base snapshot does not match verified Git tree")
	ErrGit    = errors.New("isolated patch construction failed")
)

type Limits struct {
	Files                             int
	FileBytes, TotalBytes, PatchBytes int64
}

func DefaultLimits() Limits {
	return Limits{Files: 4096, FileBytes: 8 << 20, TotalBytes: 64 << 20, PatchBytes: 8 << 20}
}
func (l Limits) Valid() bool { return l.valid() }
func (l Limits) valid() bool {
	return l.Files > 0 && l.Files <= 16384 && l.FileBytes > 0 && l.FileBytes <= 64<<20 && l.TotalBytes >= l.FileBytes && l.TotalBytes <= 256<<20 && l.PatchBytes > 0 && l.PatchBytes <= 32<<20
}

type file struct {
	mode string
	data []byte
}
type Snapshot struct{ files map[string]file }

func validPath(path string) bool {
	if !fs.ValidPath(path) || path == "." || len(path) > 4096 || !utf8.ValidString(path) || strings.Contains(path, "\\") {
		return false
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return false
		}
	}
	for _, part := range strings.Split(path, "/") {
		if strings.EqualFold(part, ".git") || len(part) > 255 || strings.TrimSpace(part) != part {
			return false
		}
	}
	return true
}
func canariesValid(canaries [][]byte) bool {
	if len(canaries) > 32 {
		return false
	}
	for _, s := range canaries {
		if len(s) < 8 || len(s) > 8192 {
			return false
		}
	}
	return true
}
func containsCanary(data []byte, canaries [][]byte) bool {
	for _, s := range canaries {
		if bytes.Contains(data, s) {
			return true
		}
	}
	return false
}

// Capture reads an immutable workspace after the trusted runtime has proved
// termination and fenced all writers. Root confines file opens; symlinks,
// nested Git metadata/submodules, devices and special paths are refused.
// A root .git directory or file is skipped without reading it. Empty dirs do
// not appear in Git trees. This function must not be used on a live sandbox.
func Capture(ctx context.Context, dir string, limits Limits, canaries [][]byte) (Snapshot, error) {
	if !limits.valid() || !canariesValid(canaries) {
		return Snapshot{}, ErrLimit
	}
	// dir is a control-plane-owned path. OpenRoot confines later file
	// operations, but opening the initial path would otherwise follow a
	// symlink out of the expected workspace.
	if dir == "" {
		return Snapshot{}, ErrUnsafe
	}
	dir = filepath.Clean(dir)
	before, e := os.Lstat(dir)
	if e != nil || !before.IsDir() {
		return Snapshot{}, ErrUnsafe
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return Snapshot{}, ErrUnsafe
	}
	defer root.Close()
	actual, e := root.Stat(".")
	if e != nil || !os.SameFile(before, actual) {
		return Snapshot{}, ErrUnsafe
	}
	snap, e := captureRoot(ctx, root, limits, canaries)
	if e != nil {
		return Snapshot{}, e
	}
	after, e := os.Lstat(dir)
	if e != nil || !after.IsDir() || !os.SameFile(before, after) {
		return Snapshot{}, ErrUnsafe
	}
	return snap, nil
}

// CaptureWorkspace is the stopped-workspace collector entry point. The
// trusted caller must open the explicitly mounted PVC root (not an agent
// path), prove all writers stopped and mount read-only. The fixed source
// directory is potentially controlled by the stopped agent. Never open it
// as an unconfined absolute path: a replaced root symlink could otherwise
// refer to another mount or a collector's private credential files.
// Root.OpenRoot anchors all child operations to the mounted descriptor.
// No symlink, including one to a sibling inside the PVC, is accepted.
// This is path confinement, not writer/volume/authorization attestation.
func CaptureWorkspace(ctx context.Context, mount *os.Root, limits Limits, canaries [][]byte) (Snapshot, error) {
	if !limits.valid() || !canariesValid(canaries) {
		return Snapshot{}, ErrLimit
	}
	if mount == nil {
		return Snapshot{}, ErrUnsafe
	}
	const source = "source"
	before, e := mount.Lstat(source)
	if e != nil || !before.IsDir() {
		return Snapshot{}, ErrUnsafe
	}
	root, e := mount.OpenRoot(source)
	if e != nil {
		return Snapshot{}, ErrUnsafe
	}
	defer root.Close()
	actual, e := root.Stat(".")
	if e != nil || !os.SameFile(before, actual) {
		return Snapshot{}, ErrUnsafe
	}
	snap, e := captureRoot(ctx, root, limits, canaries)
	if e != nil {
		return Snapshot{}, e
	}
	after, e := mount.Lstat(source)
	if e != nil || !after.IsDir() || !os.SameFile(before, after) {
		return Snapshot{}, ErrUnsafe
	}
	return snap, nil
}

func captureRoot(ctx context.Context, root *os.Root, limits Limits, canaries [][]byte) (Snapshot, error) {
	snap := Snapshot{files: map[string]file{}}
	var total int64
	entries := 0
	pending := []string{"."}
	visit := func(path string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if strings.EqualFold(path, ".git") {
			return nil
		}
		entries++
		if entries > limits.Files*4 {
			return ErrLimit
		}
		if !validPath(path) {
			return ErrUnsafe
		}
		if containsCanary([]byte(path), canaries) {
			return ErrSecret
		}
		info, e := root.Lstat(path)
		if e != nil {
			return ErrUnsafe
		}
		if info.IsDir() {
			pending = append(pending, path)
			return nil
		}
		if !info.Mode().IsRegular() || !singleLink(info) {
			return ErrUnsafe
		}
		if len(snap.files) >= limits.Files || info.Size() < 0 || info.Size() > limits.FileBytes || total+info.Size() > limits.TotalBytes {
			return ErrLimit
		}
		f, e := root.Open(path)
		if e != nil {
			return ErrUnsafe
		}
		after, e := f.Stat()
		if e != nil || !after.Mode().IsRegular() || !singleLink(after) || !os.SameFile(info, after) || after.Size() != info.Size() {
			f.Close()
			return ErrUnsafe
		}
		data, e := io.ReadAll(io.LimitReader(f, limits.FileBytes+1))
		closeErr := f.Close()
		if e != nil || closeErr != nil {
			return ErrUnsafe
		}
		if int64(len(data)) != info.Size() || int64(len(data)) > limits.FileBytes {
			return ErrUnsafe
		}
		// Detect accidental concurrent replacements; the coordinator must already
		// have stopped the producer. Do not rely on this check as live fencing.
		current, e := root.Lstat(path)
		if e != nil || !os.SameFile(info, current) || current.Size() != info.Size() || !current.ModTime().Equal(info.ModTime()) {
			return ErrUnsafe
		}
		if containsCanary(data, canaries) {
			return ErrSecret
		}
		total += int64(len(data))
		if total > limits.TotalBytes {
			return ErrLimit
		}
		mode := "100644"
		if info.Mode().Perm()&0100 != 0 {
			mode = "100755"
		}
		snap.files[path] = file{mode: mode, data: data}
		return nil
	}
	// Stream directory entries in bounded batches. fs.WalkDir would read and
	// sort an entire attacker-controlled directory before the visit limit.
	for len(pending) > 0 {
		dir := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if ctx.Err() != nil {
			return Snapshot{}, ctx.Err()
		}
		f, e := root.Open(dir)
		if e != nil {
			return Snapshot{}, ErrUnsafe
		}
		for {
			items, readErr := f.ReadDir(128)
			for _, item := range items {
				path := item.Name()
				if dir != "." {
					path = dir + "/" + path
				}
				if e = visit(path); e != nil {
					f.Close()
					return Snapshot{}, e
				}
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil {
				f.Close()
				return Snapshot{}, ErrUnsafe
			}
		}
		if f.Close() != nil {
			return Snapshot{}, ErrUnsafe
		}
	}

	return snap, nil
}

var hashPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

type Change struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
}
type Patch struct {
	BaseCommit string   `json:"baseCommit"`
	BaseTree   string   `json:"baseTree"`
	ResultTree string   `json:"resultTree"`
	Changes    []Change `json:"changes"`
	Data       []byte   `json:"-"`
}

type checkedOutput struct {
	buf      bytes.Buffer
	limit    int64
	overflow bool
}

func (o *checkedOutput) Write(b []byte) (int, error) {
	if int64(o.buf.Len())+int64(len(b)) > o.limit {
		o.overflow = true
		return 0, ErrLimit
	}
	return o.buf.Write(b)
}

type isolatedGit struct{ exec, dir, index string }

func (g isolatedGit) run(ctx context.Context, input []byte, limit int64, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, g.exec, append([]string{"--git-dir=" + g.dir}, args...)...)
	cmd.Dir = filepath.Dir(g.dir)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + filepath.Dir(g.dir), "XDG_CONFIG_HOME=" + filepath.Dir(g.dir), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ATTR_NOSYSTEM=1", "GIT_CONFIG_COUNT=0", "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0", "GIT_INDEX_FILE=" + g.index, "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(input)
	out := &checkedOutput{limit: limit}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	e := cmd.Run()
	if out.overflow {
		return nil, ErrLimit
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if e != nil {
		return nil, ErrGit
	}
	return out.buf.Bytes(), nil
}
func (g isolatedGit) tree(ctx context.Context, s Snapshot) (string, error) {
	if _, e := g.run(ctx, nil, 1024, "read-tree", "--empty"); e != nil {
		return "", e
	}
	paths := make([]string, 0, len(s.files))
	for path := range s.files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	var index bytes.Buffer
	for _, path := range paths {
		f := s.files[path]
		raw, e := g.run(ctx, f.data, 128, "hash-object", "-w", "--stdin", "--no-filters")
		if e != nil {
			return "", e
		}
		id := strings.TrimSpace(string(raw))
		if !hashPattern.MatchString(id) {
			return "", ErrGit
		}
		fmt.Fprintf(&index, "%s %s\t%s\x00", f.mode, id, path)
	}
	if _, e := g.run(ctx, index.Bytes(), 1024, "update-index", "-z", "--index-info"); e != nil {
		return "", e
	}
	raw, e := g.run(ctx, nil, 128, "write-tree")
	if e != nil {
		return "", e
	}
	id := strings.TrimSpace(string(raw))
	if !hashPattern.MatchString(id) {
		return "", ErrGit
	}
	return id, nil
}
func validateSnapshot(s Snapshot, l Limits, canaries [][]byte) error {
	if s.files == nil {
		return ErrUnsafe
	}
	if len(s.files) > l.Files {
		return ErrLimit
	}
	var total int64
	for path, f := range s.files {
		if !validPath(path) || (f.mode != "100644" && f.mode != "100755") {
			return ErrUnsafe
		}
		if int64(len(f.data)) > l.FileBytes {
			return ErrLimit
		}
		total += int64(len(f.data))
		if total > l.TotalBytes {
			return ErrLimit
		}
		if containsCanary(f.data, canaries) || containsCanary([]byte(path), canaries) {
			return ErrSecret
		}
	}
	return nil
}

// BuildPatch constructs Git trees exclusively from bounded snapshots rather
// than reading the sandbox's .git. baseCommit and expectedBaseTree must have
// been resolved together by the trusted, authorized materializer. The
// computed base tree must match exactly, so no patch is silently based on a
// different snapshot. Known credential material anywhere in either snapshot
// or patch causes export to fail rather than producing an unapplyable redaction.
func BuildPatch(ctx context.Context, baseCommit, expectedBaseTree string, base, result Snapshot, limits Limits, canaries [][]byte) (Patch, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if !hashPattern.MatchString(baseCommit) || !hashPattern.MatchString(expectedBaseTree) {
		return Patch{}, ErrBase
	}
	if !limits.valid() || !canariesValid(canaries) {
		return Patch{}, ErrLimit
	}
	for _, s := range []Snapshot{base, result} {
		if e := validateSnapshot(s, limits, canaries); e != nil {
			return Patch{}, e
		}
	}
	executable, e := exec.LookPath("git")
	if e != nil {
		return Patch{}, ErrGit
	}
	executable, e = filepath.Abs(executable)
	if e != nil {
		return Patch{}, ErrGit
	}
	work, e := os.MkdirTemp("", "delegrove-patch-")
	if e != nil {
		return Patch{}, ErrGit
	}
	defer os.RemoveAll(work)
	g := isolatedGit{exec: executable, dir: filepath.Join(work, "objects.git"), index: filepath.Join(work, "index")}
	if _, e = g.run(ctx, nil, 4096, "init", "--bare", "--object-format=sha1", "--template="); e != nil {
		return Patch{}, e
	}
	baseTree, e := g.tree(ctx, base)
	if e != nil {
		return Patch{}, e
	}
	if baseTree != expectedBaseTree {
		return Patch{}, ErrBase
	}
	resultTree, e := g.tree(ctx, result)
	if e != nil {
		return Patch{}, e
	}
	changes := make([]Change, 0)
	for path, old := range base.files {
		next, ok := result.files[path]
		if !ok {
			changes = append(changes, Change{path, "deleted"})
		} else if old.mode != next.mode || !bytes.Equal(old.data, next.data) {
			changes = append(changes, Change{path, "modified"})
		}
	}
	for path := range result.files {
		if _, ok := base.files[path]; !ok {
			changes = append(changes, Change{path, "added"})
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
	data, e := g.run(ctx, nil, limits.PatchBytes, "-c", "core.quotePath=true", "diff-tree", "-r", "--no-commit-id", "--binary", "--full-index", "--no-ext-diff", "--no-textconv", "--no-renames", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", "-p", baseTree, resultTree, "--")
	if e != nil {
		return Patch{}, e
	}
	if containsCanary(data, canaries) {
		return Patch{}, ErrSecret
	}
	if (len(changes) == 0) != (len(data) == 0) {
		return Patch{}, ErrGit
	}
	return Patch{BaseCommit: baseCommit, BaseTree: baseTree, ResultTree: resultTree, Changes: changes, Data: data}, nil
}

// CheckPatchRuntime proves the exact offline patch path is usable before a
// packaged control starts accepting work. Only a fixed synthetic empty tree
// and one small file are used; no repository, provider or credential access.
func CheckPatchRuntime(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	base := Snapshot{files: map[string]file{}}
	result := Snapshot{files: map[string]file{"probe.txt": {mode: "100644", data: []byte("synthetic patch runtime probe\n")}}}
	patch, e := BuildPatch(ctx, strings.Repeat("0", 40), "4b825dc642cb6eb9a060e54bf8d69288fbee4904", base, result, DefaultLimits(), nil)
	if e != nil || len(patch.Changes) != 1 || patch.Changes[0] != (Change{Path: "probe.txt", Kind: "added"}) || !bytes.Contains(patch.Data, []byte("+synthetic patch runtime probe")) {
		return ErrGit
	}
	return nil
}

// String exposes only non-sensitive metadata, never the patch or credentials.
func (p Patch) String() string {
	return "Patch(" + strconv.Itoa(len(p.Changes)) + " files, " + strconv.Itoa(len(p.Data)) + " bytes)"
}
