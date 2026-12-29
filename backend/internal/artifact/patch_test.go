//go:build linux

package artifact

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, path string, data []byte, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, path)
	if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, data, mode); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(p, mode); e != nil {
		t.Fatal(e)
	}
}
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ATTR_NOSYSTEM=1", "GIT_AUTHOR_NAME=fixture", "GIT_AUTHOR_EMAIL=fixture@example.invalid", "GIT_COMMITTER_NAME=fixture", "GIT_COMMITTER_EMAIL=fixture@example.invalid"}
	out, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("synthetic git operation failed: %v", e)
	}
	return strings.TrimSpace(string(out))
}
func TestCheckPatchRuntime(t *testing.T) {
	scratch := t.TempDir()
	t.Setenv("TMPDIR", scratch)
	if e := CheckPatchRuntime(t.Context()); e != nil {
		t.Fatal(e)
	}
	entries, e := os.ReadDir(scratch)
	if e != nil || len(entries) != 0 {
		t.Fatal("synthetic patch runtime left scratch files")
	}
	t.Run("missing scratch", func(t *testing.T) {
		t.Setenv("TMPDIR", filepath.Join(scratch, "absent"))
		if e := CheckPatchRuntime(t.Context()); !errors.Is(e, ErrGit) {
			t.Fatal("missing writable scratch accepted", e)
		}
	})
	t.Run("missing git", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if e := CheckPatchRuntime(t.Context()); !errors.Is(e, ErrGit) {
			t.Fatal("missing git accepted", e)
		}
	})
}

func TestPatchAppliesToExactTrustedBase(t *testing.T) {
	root, result := t.TempDir(), t.TempDir()
	git(t, root, "init", "--template=", "--object-format=sha1")
	files := []struct {
		path string
		data []byte
		mode os.FileMode
	}{{"nested/hello.txt", []byte("old\n"), 0600}, {"script.sh", []byte("#!/bin/sh\nexit 0\n"), 0600}, {"old.txt", []byte("delete me\n"), 0600}, {"image.bin", []byte{0, 1, 2, 3, 4}, 0600}, {"same.txt", []byte("unchanged\n"), 0600}}
	for _, f := range files {
		write(t, root, f.path, f.data, f.mode)
		write(t, result, f.path, f.data, f.mode)
	}
	git(t, root, "add", "-A")
	git(t, root, "commit", "-m", "disposable base")
	commit, tree := git(t, root, "rev-parse", "HEAD"), git(t, root, "rev-parse", "HEAD^{tree}")
	l := DefaultLimits()
	canaries := [][]byte{[]byte("synthetic-secret-canary")}
	base, e := Capture(t.Context(), root, l, canaries)
	if e != nil {
		t.Fatal(e)
	}
	write(t, result, "nested/hello.txt", []byte("new\n"), 0600)
	write(t, result, "script.sh", files[1].data, 0700)
	write(t, result, "image.bin", []byte{0, 9, 8, 7}, 0600)
	write(t, result, "new file.txt", []byte("new\n"), 0600)
	if e = os.Remove(filepath.Join(result, "old.txt")); e != nil {
		t.Fatal(e)
	}
	// The agent's arbitrary Git configuration is never read, even if it
	// includes credentials or an executable external-diff directive.
	write(t, result, ".git/config", []byte("[diff]\n external = /never-run\n# synthetic-secret-canary\n"), 0600)
	updated, e := Capture(t.Context(), result, l, canaries)
	if e != nil {
		t.Fatal(e)
	}
	patch, e := BuildPatch(t.Context(), commit, tree, base, updated, l, canaries)
	if e != nil {
		t.Fatal(e)
	}
	if len(patch.Changes) != 5 || patch.BaseCommit != commit || patch.BaseTree != tree || patch.ResultTree == tree || !bytes.Contains(patch.Data, []byte("GIT binary patch")) || bytes.Contains(patch.Data, []byte("synthetic-secret-canary")) || bytes.Contains(patch.Data, []byte(".git/config")) {
		t.Fatal("wrong patch metadata")
	}
	patchFile := filepath.Join(t.TempDir(), "patch.diff")
	if e = os.WriteFile(patchFile, patch.Data, 0600); e != nil {
		t.Fatal(e)
	}
	git(t, root, "apply", "--check", "--index", patchFile)
	git(t, root, "apply", "--index", patchFile)
	if actual := git(t, root, "write-tree"); actual != patch.ResultTree {
		t.Fatal("apply did not reproduce exact result tree")
	}
	if _, e = BuildPatch(t.Context(), commit, strings.Repeat("a", 40), base, updated, l, canaries); !errors.Is(e, ErrBase) {
		t.Fatal("wrong base accepted", e)
	}
	nochange, e := BuildPatch(t.Context(), commit, tree, base, base, l, canaries)
	if e != nil || len(nochange.Data) != 0 || len(nochange.Changes) != 0 {
		t.Fatal("empty patch not represented", e)
	}
	tiny := l
	tiny.PatchBytes = 20
	if _, e = BuildPatch(t.Context(), commit, tree, base, updated, tiny, canaries); !errors.Is(e, ErrLimit) {
		t.Fatal("unbounded patch", e)
	}
}
func TestCaptureRefusesUnsafeFilesAndKnownCredentials(t *testing.T) {
	cases := map[string]struct {
		make func(*testing.T, string)
		want error
	}{
		"symlink": {func(t *testing.T, d string) {
			other := filepath.Join(t.TempDir(), "outside")
			if e := os.WriteFile(other, []byte("synthetic"), 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Symlink(other, filepath.Join(d, "outside")); e != nil {
				t.Fatal(e)
			}
		}, ErrUnsafe},
		"hardlink": {func(t *testing.T, d string) {
			other := filepath.Join(t.TempDir(), "outside")
			if e := os.WriteFile(other, []byte("synthetic"), 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Link(other, filepath.Join(d, "outside")); e != nil {
				t.Fatal(e)
			}
		}, ErrUnsafe},
		"nested git":       {func(t *testing.T, d string) { write(t, d, "nested/.git/config", []byte("ignored?"), 0600) }, ErrUnsafe},
		"control filename": {func(t *testing.T, d string) { write(t, d, "bad\nname", []byte("x"), 0600) }, ErrUnsafe},
		"canary data":      {func(t *testing.T, d string) { write(t, d, "leak", []byte("data synthetic-secret-canary end"), 0600) }, ErrSecret},
		"canary name":      {func(t *testing.T, d string) { write(t, d, "synthetic-secret-canary", []byte("x"), 0600) }, ErrSecret},
		"byte limit":       {func(t *testing.T, d string) { write(t, d, "large", bytes.Repeat([]byte("x"), 9), 0600) }, ErrLimit},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			d := t.TempDir()
			c.make(t, d)
			l := Limits{Files: 8, FileBytes: 8, TotalBytes: 64, PatchBytes: 128}
			if name == "canary data" {
				l.FileBytes = 64
			}
			_, e := Capture(t.Context(), d, l, [][]byte{[]byte("synthetic-secret-canary")})
			if !errors.Is(e, c.want) {
				t.Fatalf("got %v want %v", e, c.want)
			}
		})
	}
	d := t.TempDir()
	for i := 0; i < 9; i++ {
		write(t, d, string(rune('a'+i)), []byte("x"), 0600)
	}
	if _, e := Capture(t.Context(), d, Limits{Files: 8, FileBytes: 8, TotalBytes: 64, PatchBytes: 128}, nil); !errors.Is(e, ErrLimit) {
		t.Fatal("file limit not enforced", e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e := Capture(ctx, d, DefaultLimits(), nil); !errors.Is(e, context.Canceled) {
		t.Fatal("context ignored", e)
	}
}

func TestCaptureRejectsReplacedWorkspaceRoot(t *testing.T) {
	mount, other := t.TempDir(), t.TempDir()
	write(t, other, "outside.txt", []byte("synthetic outside workspace"), 0600)
	if err := os.Symlink(other, filepath.Join(mount, "source")); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "/", "/."} {
		snap, err := Capture(t.Context(), filepath.Join(mount, "source")+suffix, DefaultLimits(), nil)
		if !errors.Is(err, ErrUnsafe) || len(snap.files) != 0 {
			t.Fatal("collector accepted symlink as initial workspace root", suffix, err)
		}
	}
}

func TestCaptureWorkspaceConfinesFixedSourceToMountedDescriptor(t *testing.T) {
	mount, foreign := t.TempDir(), t.TempDir()
	write(t, foreign, "foreign.txt", []byte("synthetic outside content"), 0600)
	write(t, mount, "unrelated.txt", []byte("synthetic sibling content"), 0600)
	root, err := os.OpenRoot(mount)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	source := filepath.Join(mount, "source")
	for _, target := range []string{foreign, "."} {
		if err = os.Symlink(target, source); err != nil {
			t.Fatal(err)
		}
		s, err := CaptureWorkspace(t.Context(), root, DefaultLimits(), nil)
		if !errors.Is(err, ErrUnsafe) || len(s.files) != 0 {
			t.Fatal("collector accepted replaced source symlink", err)
		}
		if err = os.Remove(source); err != nil {
			t.Fatal(err)
		}
	}
	write(t, source, "file.txt", []byte("verified source"), 0600)
	write(t, source, ".git/config", []byte("synthetic credential should not be read"), 0600)
	snap, err := CaptureWorkspace(t.Context(), root, DefaultLimits(), [][]byte{[]byte("synthetic credential")})
	if err != nil || len(snap.files) != 1 || string(snap.files["file.txt"].data) != "verified source" {
		t.Fatal("collector did not capture only fixed source", err)
	}
	if err = os.Symlink(foreign, filepath.Join(source, "bad")); err != nil {
		t.Fatal(err)
	}
	if snap, err = CaptureWorkspace(t.Context(), root, DefaultLimits(), nil); !errors.Is(err, ErrUnsafe) || len(snap.files) != 0 {
		t.Fatal("collector accepted nested symlink", err)
	}
	if _, err = CaptureWorkspace(t.Context(), nil, DefaultLimits(), nil); !errors.Is(err, ErrUnsafe) {
		t.Fatal("nil mount accepted", err)
	}
}
