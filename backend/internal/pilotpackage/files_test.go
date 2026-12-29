package pilotpackage

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func stageForTest(source, parent, catalog string, raw []byte, paths []string) error {
	b, e := OpenBundle(source)
	if e != nil {
		return e
	}
	defer b.Close()
	return b.Stage(parent, catalog, raw, paths)
}
func TestStageProjectedBundle(t *testing.T) {
	source, parent, catalog := t.TempDir(), t.TempDir(), t.TempDir()
	data := filepath.Join(source, "..2027")
	if e := os.Mkdir(data, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(data, "private.key"), []byte("synthetic key"), 0444); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("..2027", filepath.Join(source, "..data")); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("..data/private.key", filepath.Join(source, "private.key")); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(source, "not-selected"), []byte("never copied"), 0444); e != nil {
		t.Fatal(e)
	}
	body := []byte("approved synthetic text")
	name := fmt.Sprintf("instruction-%x.md", sha256.Sum256(body))
	if e := os.WriteFile(filepath.Join(catalog, name), body, 0444); e != nil {
		t.Fatal(e)
	}
	final := filepath.Join(parent, "files")
	if e := stageForTest(source, parent, catalog, []byte(`{"fixture":true}`), []string{filepath.Join(final, "private.key")}); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{"private.key", "config.json", "catalog/" + name} {
		st, e := os.Lstat(filepath.Join(final, path))
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0400 {
			t.Fatalf("not private regular file: %s %v", path, e)
		}
	}
	for _, path := range []string{"", "catalog"} {
		st, e := os.Stat(filepath.Join(final, path))
		if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
			t.Fatal("directory not protected", path, e)
		}
	}
	if _, e := os.Stat(filepath.Join(final, "not-selected")); !os.IsNotExist(e) {
		t.Fatal("unknown key copied")
	}
	if e := stageForTest(source, parent, "", []byte(`{}`), []string{filepath.Join(final, "private.key")}); e == nil {
		t.Fatal("existing immutable package overwritten")
	}
}

func TestStageRejectsWrongPathsAndCatalog(t *testing.T) {
	source := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if e := os.WriteFile(outside, []byte("outside"), 0400); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(outside, filepath.Join(source, "escape")); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(source, "config.json"), []byte(`{}`), 0444); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(source, "valid"), []byte("valid"), 0444); e != nil {
		t.Fatal(e)
	}
	for _, tt := range []struct {
		name, catalog string
		paths         func(string) []string
	}{
		{"escape", "", func(p string) []string { return []string{filepath.Join(p, "escape")} }},
		{"foreign", "", func(p string) []string { return []string{outside} }},
		{"duplicate", "", func(p string) []string { return []string{filepath.Join(p, "valid"), filepath.Join(p, "valid")} }},
		{"config collision", "", func(p string) []string { return []string{filepath.Join(p, "config.json")} }},
		{"missing", "", func(p string) []string { return []string{filepath.Join(p, "missing")} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			parent := t.TempDir()
			final := filepath.Join(parent, "files")
			if e := stageForTest(source, parent, tt.catalog, []byte(`{}`), tt.paths(final)); e == nil {
				t.Fatal("invalid bundle staged")
			}
			if _, e := os.Stat(final); !os.IsNotExist(e) {
				t.Fatal("partial output published")
			}
		})
	}
	cat := t.TempDir()
	name := fmt.Sprintf("skill-%x.md", sha256.Sum256([]byte("approved")))
	if e := os.WriteFile(filepath.Join(cat, name), []byte("tampered"), 0444); e != nil {
		t.Fatal(e)
	}
	parent := t.TempDir()
	if e := stageForTest(source, parent, cat, []byte(`{}`), []string{filepath.Join(parent, "files", "valid")}); e == nil {
		t.Fatal("digest mismatch accepted")
	}
}

func TestProjectedGenerationPinnedAcrossRead(t *testing.T) {
	source, parent := t.TempDir(), t.TempDir()
	for _, gen := range []string{"..old", "..new"} {
		dir := filepath.Join(source, gen)
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		for _, name := range []string{"config.json", "key"} {
			if e := os.WriteFile(filepath.Join(dir, name), []byte(gen), 0444); e != nil {
				t.Fatal(e)
			}
		}
	}
	if e := os.Symlink("..old", filepath.Join(source, "..data")); e != nil {
		t.Fatal(e)
	}
	bundle, e := OpenBundle(source)
	if e != nil {
		t.Fatal(e)
	}
	defer bundle.Close()
	raw, e := bundle.ReadConfig()
	if e != nil || string(raw) != "..old" {
		t.Fatal("wrong generation", e)
	}
	if e = os.Remove(filepath.Join(source, "..data")); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink("..new", filepath.Join(source, "..data")); e != nil {
		t.Fatal(e)
	}
	if e = bundle.Stage(parent, "", raw, []string{filepath.Join(parent, "files", "key")}); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(filepath.Join(parent, "files", "key"))
	if e != nil || string(b) != "..old" {
		t.Fatal("mixed Secret generation", e)
	}
}

func TestVerifiedCanaryEgressExactlyMatchesPrivateConfig(t *testing.T) {
	allow := []string{"10.0.0.2:9443", "10.0.0.3:8443"}
	deny := []string{"10.0.0.4:8443"}
	if e := ValidateVerificationEndpoints(allow, deny, "10.0.0.4:8443,10.0.0.3:8443,10.0.0.2:9443"); e != nil {
		t.Fatal(e)
	}
	for _, reviewed := range []string{"", "10.0.0.2:9443,10.0.0.3:8443", "10.0.0.2:9443,10.0.0.3:8443,10.0.0.4:8443,10.0.0.5:443", "10.0.0.2:9443,10.0.0.3:8443,10.0.0.3:8443", "10.0.0.2:9443,10.0.0.3:8443,10.0.0.4:8444", "10.0.0.2:9443,10.0.0.3:8443,8.8.8.8:53"} {
		if e := ValidateVerificationEndpoints(allow, deny, reviewed); e == nil {
			t.Fatalf("unmatched or public endpoint accepted: %s", reviewed)
		}
	}
	if e := ValidateVerificationEndpoints(allow, []string{"8.8.8.8:53"}, "10.0.0.2:9443,10.0.0.3:8443,8.8.8.8:53"); e == nil {
		t.Fatal("public verification canary accepted")
	}
}
