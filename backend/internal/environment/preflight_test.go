package environment

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func instructionDigest(s string) string {
	b := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(b[:])
}
func writeFixture(t *testing.T, root, path, contents string) {
	t.Helper()
	p := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}
func TestScanProjectApprovesExactTextOnly(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "repository")
	writeFixture(t, root, "AGENTS.md", "synthetic approved guidance")
	writeFixture(t, root, "nested/AGENTS.md", "synthetic nested guidance")
	writeFixture(t, root, "normal.go", "package example")
	approved := []ApprovedInstruction{{"nested/AGENTS.md", instructionDigest("synthetic nested guidance")}, {"AGENTS.md", instructionDigest("synthetic approved guidance")}}
	got, err := ScanProject(base, root, approved)
	if err != nil || len(got) != 2 || got[0].Path != "AGENTS.md" {
		t.Fatal(got, err)
	}
	writeFixture(t, root, "AGENTS.md", "changed")
	if _, err = ScanProject(base, root, approved); err == nil {
		t.Fatal("changed approval accepted")
	}
	writeFixture(t, root, "AGENTS.md", "synthetic approved guidance")
	writeFixture(t, root, "nested/.opencode/plugins/evil.js", "synthetic")
	if _, err = ScanProject(base, root, approved); err == nil {
		t.Fatal("nested project loader accepted")
	}
}
func TestScanRejectsDiscoveryAndSymlinkEscape(t *testing.T) {
	for _, bad := range []string{"opencode.json", "nested/opencode.jsonc", ".agents/skills/SKILL.md", ".claude/settings.json", "unapproved/AGENTS.md"} {
		t.Run(bad, func(t *testing.T) {
			base := t.TempDir()
			root := filepath.Join(base, "repo")
			writeFixture(t, root, bad, "synthetic")
			if _, err := ScanProject(base, root, nil); err == nil {
				t.Fatal("discovery path accepted")
			}
		})
	}
	base := t.TempDir()
	root := filepath.Join(base, "repo")
	writeFixture(t, root, "file", "synthetic")
	writeFixture(t, base, "opencode.json", "synthetic ancestor")
	if _, err := ScanProject(base, root, nil); err == nil {
		t.Fatal("ancestor configuration accepted")
	}
	if err := os.Remove(filepath.Join(base, "opencode.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "file"), filepath.Join(root, "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanProject(base, root, []ApprovedInstruction{{"AGENTS.md", instructionDigest("synthetic")}}); err == nil {
		t.Fatal("approved symlink accepted")
	}
	if err := os.Remove(filepath.Join(root, "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside")
	writeFixture(t, base, "outside", "synthetic")
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanProject(base, root, nil); err == nil {
		t.Fatal("external symlink accepted")
	}
}
