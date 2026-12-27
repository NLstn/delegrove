package environment

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const maxInstructions = 256 * 1024

type ApprovedInstruction struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

// These are the pinned V2 discovery paths (including its compatibility roots).
// Arbitrary repository-provided configuration, plugins, scripts and skill
// directories are NOT imported by the compiler. An explicitly approved
// instruction is text-only and content-addressed.
func unsafeConfigName(name string) bool {
	switch strings.ToLower(name) {
	case "opencode.json", "opencode.jsonc", ".opencode", ".agents", ".claude":
		return true
	}
	return false
}
func instructionName(name string) bool {
	name = strings.ToLower(name)
	return name == "agents.md" || name == "claude.md"
}
func within(base, path string) bool {
	rel, err := filepath.Rel(base, path)
	return err == nil && (rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
func verifyInstruction(path, expected string) error {
	if !sha256Ref.MatchString(expected) {
		return fmt.Errorf("invalid approved instruction digest")
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() > maxInstructions {
		return fmt.Errorf("approved instruction is not a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(st, actual) || !actual.Mode().IsRegular() {
		return fmt.Errorf("instruction changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxInstructions+1))
	if err != nil || len(b) > maxInstructions {
		return fmt.Errorf("instruction exceeded size limit")
	}
	sum := sha256.Sum256(b)
	if "sha256:"+hex.EncodeToString(sum[:]) != expected {
		return fmt.Errorf("instruction content differs from approved digest")
	}
	return nil
}

// ScanProject inspects only discovery paths in an isolated, trusted checkout
// before execution. The caller must additionally disable project discovery
// in the pinned CLI and materialize immutable approved assets outside the
// writable repository. This is not a general source-code security scanner,
// and is not sufficient if another writer can change the checkout during
// scan/start. trustedBase bounds the ancestor search; the runner controls
// all directories outside it through a fresh HOME and managed config.
func ScanProject(trustedBase, checkout string, approved []ApprovedInstruction) ([]ApprovedInstruction, error) {
	base, err := filepath.Abs(trustedBase)
	if err != nil {
		return nil, err
	}
	root, err := filepath.Abs(checkout)
	if err != nil {
		return nil, err
	}
	base, err = filepath.EvalSymlinks(base)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("checkout must be a regular directory")
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil || root == base || !within(base, root) {
		return nil, fmt.Errorf("checkout outside trusted workspace")
	}
	allow := map[string]string{}
	for _, a := range approved {
		if a.Path == "" || strings.Contains(a.Path, "\\") || strings.Contains(a.Path, "\x00") || filepath.IsAbs(a.Path) ||
			filepath.ToSlash(filepath.Clean(a.Path)) != a.Path || !instructionName(filepath.Base(a.Path)) ||
			!within(root, filepath.Join(root, a.Path)) || !sha256Ref.MatchString(a.Digest) || allow[a.Path] != "" {
			return nil, fmt.Errorf("invalid or duplicate approved instruction path")
		}
		allow[a.Path] = a.Digest
	}
	// Project discovery may walk ancestors outside the checkout; even though
	// production disables it, refuse unexpected loaders in the trusted parent.
	for dir := filepath.Dir(root); within(base, dir); dir = filepath.Dir(dir) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if unsafeConfigName(e.Name()) || instructionName(e.Name()) {
				return nil, fmt.Errorf("unexpected ancestor discovery path: %s", e.Name())
			}
		}
		if dir == base {
			break
		}
	}
	found := []ApprovedInstruction{}
	count := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		count++
		if count > 200000 {
			return fmt.Errorf("checkout preflight scope too large")
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.Name() == ".git" && rel == ".git" {
			if !d.IsDir() {
				return fmt.Errorf("checkout .git path must be a directory")
			}
			return filepath.SkipDir
		}
		if unsafeConfigName(d.Name()) {
			return fmt.Errorf("unapproved executable/config discovery path: %s", rel)
		}
		if instructionName(d.Name()) {
			digest, ok := allow[rel]
			if !ok {
				return fmt.Errorf("unapproved repository instruction: %s", rel)
			}
			if err = verifyInstruction(path, digest); err != nil {
				return fmt.Errorf("%s: %w", rel, err)
			}
			found = append(found, ApprovedInstruction{Path: rel, Digest: digest})
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			// A symlink directory could hide discovery roots from WalkDir.
			// Internal regular-file links are allowed only if their targets
			// remain inside the checkout and are not discovery paths.
			target, err := filepath.EvalSymlinks(path)
			if err != nil || !within(root, target) {
				return fmt.Errorf("outside or unresolved checkout symlink: %s", rel)
			}
			t, err := os.Stat(target)
			if err != nil || !t.Mode().IsRegular() || unsafeConfigName(filepath.Base(target)) || instructionName(filepath.Base(target)) {
				return fmt.Errorf("symlinked discovery or directory path: %s", rel)
			}
			targetRel, _ := filepath.Rel(root, target)
			for _, part := range strings.Split(filepath.ToSlash(targetRel), "/") {
				if unsafeConfigName(part) || part == ".git" {
					return fmt.Errorf("symlink targets an unsafe discovery path: %s", rel)
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(found) != len(allow) {
		return nil, fmt.Errorf("approved instruction missing from checkout")
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Path < found[j].Path })
	return found, nil
}
