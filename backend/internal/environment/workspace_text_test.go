package environment

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func textApproval(kind Kind, name, content string) Approval {
	d := sha256.Sum256([]byte(content))
	return Approval{Ref: AssetRef{Kind: kind, Name: name, Digest: "sha256:" + hex.EncodeToString(d[:])}}
}
func writeText(t *testing.T, dir string, a Approval, content string) {
	t.Helper()
	if e := os.WriteFile(filepath.Join(dir, workspaceTextFilename(a.Ref)), []byte(content), 0600); e != nil {
		t.Fatal(e)
	}
}
func TestWorkspaceTextCatalogSelectedImmutableContent(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	first, second, other := "# Private alpha instruction\n", "---\nname: Fixture Skill\ndescription: Private alpha skill\n---\n\nOnly synthetic alpha.\n", "# Private beta instruction\n"
	a, b, c := textApproval(Instruction, "alpha", first), textApproval(Skill, "fixture-skill", second), textApproval(Instruction, "beta", other)
	for _, x := range []struct {
		a Approval
		s string
	}{{a, first}, {b, second}, {c, other}} {
		writeText(t, dir, x.a, x.s)
	}
	cat, e := OpenWorkspaceTextCatalog(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer cat.Close()
	manifest := Manifest{Instructions: []Approval{a}, Skills: []Approval{b}}
	texts, e := cat.Load(manifest)
	if e != nil || len(texts) != 2 || texts[0].Ref != a.Ref || texts[0].Content != first || texts[1].Ref != b.Ref || texts[1].Content != second {
		t.Fatal("wrong selected text", e)
	}
	beta, e := cat.Load(Manifest{Instructions: []Approval{c}})
	if e != nil || len(beta) != 1 || beta[0].Content != other {
		t.Fatal("different selection not isolated", e)
	}
	if ValidateWorkspaceTextAssets(manifest, beta) == nil || ValidateWorkspaceTextAssets(manifest, append(texts, beta...)) == nil {
		t.Fatal("unselected text accepted")
	}
	reversed := []WorkspaceTextAsset{texts[1], texts[0]}
	if ValidateWorkspaceTextAssets(manifest, reversed) == nil {
		t.Fatal("reordered text accepted")
	}
	var nilCatalog *WorkspaceTextCatalog
	if _, e = nilCatalog.Load(manifest); e == nil {
		t.Fatal("selected text without catalog accepted")
	}
	if zero, e := nilCatalog.Load(Manifest{}); e != nil || len(zero) != 0 {
		t.Fatal("no-assets compatibility failed")
	}
	revoked := a
	revoked.Revoked = true
	for _, m := range []Manifest{{Instructions: []Approval{revoked}}, {Instructions: []Approval{a, a}}, {Skills: []Approval{textApproval(Skill, "../escape", first)}}, {Skills: []Approval{textApproval(Skill, "Upper.Case", first)}}, {Plugins: []Approval{a}}} {
		if _, e = cat.Load(m); e == nil {
			t.Fatal("unsupported or revoked asset accepted")
		}
	}
	// Every read checks its exact digest and current path. It must not
	// transparently return content from a changed or linked object.
	writeText(t, dir, a, "changed")
	if got, e := cat.Load(manifest); e == nil || got != nil {
		t.Fatal("changed content accepted")
	}
	writeText(t, dir, a, first)
	path := filepath.Join(dir, workspaceTextFilename(a.Ref))
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = cat.Load(manifest); e == nil {
		t.Fatal("public catalog file accepted")
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	actual := filepath.Join(t.TempDir(), "outside")
	if e = os.WriteFile(actual, []byte(first), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(actual, path); e != nil {
		t.Fatal(e)
	}
	if _, e = cat.Load(manifest); e == nil {
		t.Fatal("linked catalog file accepted")
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if _, e = cat.Load(manifest); e == nil {
		t.Fatal("missing content accepted")
	}
}
func TestWorkspaceTextCatalogBoundsAndOwnerModes(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if c, e := OpenWorkspaceTextCatalog(dir); e == nil {
		c.Close()
		t.Fatal("nonprivate root accepted")
	}
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(t.TempDir(), "linked")
	if e := os.Symlink(dir, link); e != nil {
		t.Fatal(e)
	}
	if c, e := OpenWorkspaceTextCatalog(link); e == nil {
		c.Close()
		t.Fatal("linked root accepted")
	}
	cat, e := OpenWorkspaceTextCatalog(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer cat.Close()
	for _, content := range []string{"", "   ", "\x00bad", "\xff", strings.Repeat("x", WorkspaceTextFileLimit+1), "-----BEGIN PRIVATE KEY-----\nfixture"} {
		a := textApproval(Instruction, "bad", content)
		writeText(t, dir, a, content)
		if _, e = cat.Load(Manifest{Instructions: []Approval{a}}); e == nil {
			t.Fatal("invalid text accepted")
		}
	}
	m := Manifest{}
	for i := 0; i < 5; i++ {
		content := strings.Repeat(string(rune('a'+i)), WorkspaceTextFileLimit)
		a := textApproval(Instruction, string(rune('a'+i)), content)
		writeText(t, dir, a, content)
		m.Instructions = append(m.Instructions, a)
	}
	if _, e = cat.Load(m); e == nil {
		t.Fatal("combined content bound exceeded")
	}
}
