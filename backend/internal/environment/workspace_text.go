package environment

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	WorkspaceTextAssetLimit = 16
	WorkspaceTextFileLimit  = 16 << 10
	WorkspaceTextTotalLimit = 64 << 10
)

var errWorkspaceText = errors.New("approved workspace text content unavailable or invalid")
var workspaceSkillID = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// WorkspaceTextAsset contains exact approved Markdown bytes, never a path,
// mutable URL, executable archive, credential or caller-selected loader.
// Only the private controller may construct these from its trusted catalog.
type WorkspaceTextAsset struct {
	Ref     AssetRef `json:"ref"`
	Content string   `json:"content"`
}

// WorkspaceTextRefs validates the narrowly supported private-runtime subset.
// The full compiler still permits other approved asset types for preview.
// The order is exact: instruction order first, then skill order.
func WorkspaceTextRefs(m Manifest) ([]AssetRef, error) {
	if len(m.Plugins) != 0 || len(m.Instructions)+len(m.Skills) > WorkspaceTextAssetLimit {
		return nil, errWorkspaceText
	}
	refs := make([]AssetRef, 0, len(m.Instructions)+len(m.Skills))
	for _, group := range []struct {
		kind      Kind
		approvals []Approval
	}{{Instruction, m.Instructions}, {Skill, m.Skills}} {
		seen := map[string]bool{}
		for _, a := range group.approvals {
			if a.Revoked || a.Ref.Kind != group.kind || !validApproval(a) || seen[a.Ref.Name] {
				return nil, errWorkspaceText
			}
			if group.kind == Skill && !workspaceSkillID.MatchString(a.Ref.Name) {
				return nil, errWorkspaceText
			}
			seen[a.Ref.Name] = true
			refs = append(refs, a.Ref)
		}
	}
	return refs, nil
}

func validTextContent(ref AssetRef, content string) bool {
	if len(content) == 0 || len(content) > WorkspaceTextFileLimit || !utf8.ValidString(content) || strings.TrimSpace(content) == "" {
		return false
	}
	// Reject control characters other than normal text whitespace and obvious
	// PEM private-key material. This is not a general secret detector: approval
	// and catalog provisioning remain a trusted operator responsibility.
	for _, r := range content {
		if r < 32 && r != '\t' && r != '\r' && r != '\n' || r == 127 {
			return false
		}
	}
	if strings.Contains(content, "-----BEGIN ") && strings.Contains(content, "PRIVATE KEY-----") {
		return false
	}
	sum := sha256.Sum256([]byte(content))
	return ref.Digest == "sha256:"+hex.EncodeToString(sum[:])
}

// ValidateWorkspaceTextAssets independently verifies every selected reference
// and digest, exact ordering, total byte limit and absence of unselected
// content. This runs both before transport and in the agent.
func ValidateWorkspaceTextAssets(m Manifest, texts []WorkspaceTextAsset) error {
	refs, e := WorkspaceTextRefs(m)
	if e != nil || len(refs) != len(texts) {
		return errWorkspaceText
	}
	total := 0
	for i, a := range texts {
		total += len(a.Content)
		if a.Ref != refs[i] || total > WorkspaceTextTotalLimit || !validTextContent(a.Ref, a.Content) {
			return errWorkspaceText
		}
	}
	return nil
}

// WorkspaceTextCatalog reads an operator-mounted, owner-only directory of
// content-addressed regular Markdown files. The catalog is opened once and
// pinned to its directory descriptor; there is no network fetch or raw
// name/path lookup. It is not exposed through the public API.
type WorkspaceTextCatalog struct{ root *os.Root }

func OpenWorkspaceTextCatalog(path string) (*WorkspaceTextCatalog, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errWorkspaceText
	}
	before, e := os.Lstat(path)
	if e != nil || !before.IsDir() || before.Mode().Perm()&0077 != 0 {
		return nil, errWorkspaceText
	}
	root, e := os.OpenRoot(path)
	if e != nil {
		return nil, errWorkspaceText
	}
	actual, e := root.Stat(".")
	if e != nil || !os.SameFile(before, actual) || actual.Mode().Perm()&0077 != 0 {
		root.Close()
		return nil, errWorkspaceText
	}
	return &WorkspaceTextCatalog{root: root}, nil
}

func (c *WorkspaceTextCatalog) Close() error {
	if c == nil || c.root == nil {
		return nil
	}
	return c.root.Close()
}

func workspaceTextFilename(ref AssetRef) string {
	// Only called after WorkspaceTextRefs has validated the kind and SHA.
	return fmt.Sprintf("%s-%s.md", ref.Kind, strings.TrimPrefix(ref.Digest, "sha256:"))
}

func (c *WorkspaceTextCatalog) read(ref AssetRef) (string, error) {
	if c == nil || c.root == nil {
		return "", errWorkspaceText
	}
	name := workspaceTextFilename(ref)
	before, e := c.root.Lstat(name)
	if e != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > WorkspaceTextFileLimit || before.Mode().Perm()&0077 != 0 {
		return "", errWorkspaceText
	}
	f, e := openWorkspaceTextFile(c.root, name)
	if e != nil {
		return "", errWorkspaceText
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) || opened.Mode().Perm()&0077 != 0 {
		return "", errWorkspaceText
	}
	raw, e := io.ReadAll(io.LimitReader(f, WorkspaceTextFileLimit+1))
	if e != nil {
		return "", errWorkspaceText
	}
	defer clear(raw)
	after, e := c.root.Lstat(name)
	if e != nil || !after.Mode().IsRegular() || !os.SameFile(opened, after) || after.Mode().Perm()&0077 != 0 {
		return "", errWorkspaceText
	}
	content := string(raw)
	if !validTextContent(ref, content) {
		return "", errWorkspaceText
	}
	return content, nil
}

// Load reads only selected immutable digests from the already policy-checked
// manifest. Missing catalog or content fails closed if any selection exists.
// No content is returned on partial failure.
func (c *WorkspaceTextCatalog) Load(m Manifest) ([]WorkspaceTextAsset, error) {
	refs, e := WorkspaceTextRefs(m)
	if e != nil {
		return nil, e
	}
	if len(refs) == 0 {
		return nil, nil
	}
	texts := make([]WorkspaceTextAsset, 0, len(refs))
	total := 0
	for _, ref := range refs {
		content, e := c.read(ref)
		total += len(content)
		if e != nil || total > WorkspaceTextTotalLimit {
			return nil, errWorkspaceText
		}
		texts = append(texts, WorkspaceTextAsset{Ref: ref, Content: content})
	}
	if e = ValidateWorkspaceTextAssets(m, texts); e != nil {
		return nil, e
	}
	return texts, nil
}
