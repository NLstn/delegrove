package runner

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/nlstn/delegrove/backend/internal/environment"
)

func TestPrivateWorkspaceInteractiveLauncherFences(t *testing.T) {
	capability := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	password := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	for _, tc := range []struct {
		name, mode, cap, password, origin string
		port                              int
	}{
		{"legacy", "", capability, password, "http://127.0.0.1:8081", 0},
		{"unknown", "interactive-v2", capability, password, "http://127.0.0.1:8081", 0},
		{"equal-capabilities", environment.WorkspaceInteractiveV1, capability, capability, "http://127.0.0.1:8081", 0},
		{"bad-capability", environment.WorkspaceInteractiveV1, "bad", password, "http://127.0.0.1:8081", 0},
		{"bad-password", environment.WorkspaceInteractiveV1, capability, "bad", "http://127.0.0.1:8081", 0},
		{"invalid-port", environment.WorkspaceInteractiveV1, capability, password, "http://127.0.0.1:8081", -1},
		{"external-origin", environment.WorkspaceInteractiveV1, capability, password, "https://outside.example.test", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := agentInputFixture(t)
			in.RunMode = tc.mode
			root, scratch := t.TempDir(), t.TempDir()
			if e := os.Mkdir(filepath.Join(root, "source"), 0700); e != nil {
				t.Fatal(e)
			}
			if out, e := startWorkspaceInteractive(t.Context(), in, root, scratch, "/does/not/exist", tc.origin, tc.cap, tc.password, tc.port); out != nil || e == nil {
				t.Fatal("unqualified launcher accepted", e)
			}
			entries, e := os.ReadDir(scratch)
			if e != nil || len(entries) != 0 {
				t.Fatal("rejected launcher wrote configuration")
			}
		})
	}
	in := agentInputFixture(t)
	in.RunMode = environment.WorkspaceInteractiveV1
	root, scratch := t.TempDir(), t.TempDir()
	if e := os.WriteFile(filepath.Join(scratch, "previous"), []byte("synthetic stale state"), 0600); e != nil {
		t.Fatal(e)
	}
	if freshInteractivePaths(root, scratch) || freshInteractivePaths(root, root) {
		t.Fatal("stale or source-aliased scratch accepted")
	}
	if e := os.Remove(filepath.Join(scratch, "previous")); e != nil {
		t.Fatal(e)
	}
	if !freshInteractivePaths(root, scratch) {
		t.Fatal("fresh isolated paths denied")
	}
	if e := os.Symlink(t.TempDir(), filepath.Join(root, "source")); e != nil {
		t.Fatal(e)
	}
	if r, e := startWorkspaceInteractive(t.Context(), in, root, scratch, "/does/not/exist", "http://127.0.0.1:8081", capability, password, 0); r != nil || e == nil {
		t.Fatal("workspace source symlink accepted")
	}
}
