//go:build linux

package artifact

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

const aliceGitHubToken = "ghu_synthetic_alice_readonly"
const bobGitHubToken = "ghu_synthetic_bob_readonly"

func bindingAlice() GitHubBinding {
	return GitHubBinding{UserID: 1, AppID: 9, InstallationID: 101, OwnerID: 10, RepositoryID: 1001, Owner: "alice", Repository: "project", Branch: "release/approved"}
}
func bindingBob() GitHubBinding {
	return GitHubBinding{UserID: 2, AppID: 9, InstallationID: 202, OwnerID: 20, RepositoryID: 2002, Owner: "bob", Repository: "project", Branch: "release/approved"}
}

type syntheticGitRepository struct {
	root, commit, tree, head string
	entries                  []githubTreeEntry
	blobs                    map[string][]byte
}

func gitRaw(t *testing.T, dir string, args ...string) []byte {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ATTR_NOSYSTEM=1"}
	out, e := cmd.Output()
	if e != nil {
		t.Fatalf("synthetic Git read failed: %v", e)
	}
	return out
}
func syntheticRepository(t *testing.T, extra string, data []byte) syntheticGitRepository {
	t.Helper()
	r := syntheticGitRepository{root: t.TempDir(), blobs: map[string][]byte{}, entries: []githubTreeEntry{}}
	git(t, r.root, "init", "--template=", "--object-format=sha1", "-b", "main")
	for _, f := range []struct {
		path    string
		content []byte
		mode    os.FileMode
	}{{"alpha/x.txt", []byte("old\n"), 0600}, {"alpha.txt", []byte("same\n"), 0600}, {"copy.txt", []byte("same\n"), 0600}, {"exec.sh", []byte("#!/bin/sh\nexit 0\n"), 0700}, {"binary.bin", []byte{0, 1, 2, 255}, 0600}, {"Grüße.txt", []byte("synthetic UTF-8\n"), 0600}, {"empty.txt", []byte{}, 0600}} {
		write(t, r.root, f.path, f.content, f.mode)
	}
	if extra != "" {
		write(t, r.root, extra, data, 0600)
	}
	git(t, r.root, "add", "-A")
	git(t, r.root, "commit", "-m", "disposable pinned source")
	r.commit = git(t, r.root, "rev-parse", "HEAD")
	r.tree = git(t, r.root, "rev-parse", "HEAD^{tree}")
	rows := bytes.Split(gitRaw(t, r.root, "ls-tree", "-r", "-t", "-l", "-z", "--full-tree", r.tree), []byte{0})
	for _, row := range rows {
		if len(row) == 0 {
			continue
		}
		fields := bytes.SplitN(row, []byte{'\t'}, 2)
		if len(fields) != 2 {
			t.Fatal("wrong Git fixture tree format")
		}
		meta := strings.Fields(string(fields[0]))
		if len(meta) != 4 {
			t.Fatal("wrong fixture metadata")
		}
		entry := githubTreeEntry{Path: string(fields[1]), Mode: meta[0], Type: meta[1], SHA: meta[2]}
		if meta[3] != "-" {
			n, e := strconv.ParseInt(meta[3], 10, 64)
			if e != nil {
				t.Fatal(e)
			}
			entry.Size = &n
			r.blobs[entry.SHA] = gitRaw(t, r.root, "cat-file", "blob", entry.SHA)
		}
		r.entries = append(r.entries, entry)
	}
	write(t, r.root, "alpha/x.txt", []byte("later approved branch tip\n"), 0600)
	git(t, r.root, "add", "-A")
	git(t, r.root, "commit", "-m", "approved branch advanced")
	r.head = git(t, r.root, "rev-parse", "HEAD")
	return r
}

type githubFixture struct {
	r                                               syntheticGitRepository
	mode                                            string
	requests, blobRequests, writes, foreignRequests atomic.Int64
	redirect                                        string
}

func (f *githubFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	w.Header().Set("Content-Type", "application/json")
	if r.Method != "GET" {
		f.writes.Add(1)
		w.WriteHeader(405)
		return
	}
	var b GitHubBinding
	switch r.Header.Get("Authorization") {
	case "Bearer " + aliceGitHubToken:
		b = bindingAlice()
	case "Bearer " + bobGitHubToken:
		b = bindingBob()
	default:
		w.WriteHeader(401)
		return
	}
	send := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	path := r.URL.Path
	if f.mode == "redirect" {
		w.Header().Set("Location", f.redirect+"/leak")
		w.WriteHeader(302)
		return
	}
	if f.mode == "rate" {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(403)
		return
	}
	if f.mode == "bad-encoding" {
		w.Header().Set("Content-Encoding", "gzip")
		send(map[string]any{"id": b.UserID})
		return
	}
	if path == "/user" {
		id := b.UserID
		if f.mode == "wrong-user" {
			id++
		}
		send(map[string]any{"id": id})
		return
	}
	if path == "/user/installations" {
		if f.mode == "revoke" || (f.mode == "revoke-after-blob" && f.blobRequests.Load() > 0) {
			send(map[string]any{"total_count": 0, "installations": []any{}})
			return
		}
		contents := "read"
		if f.mode == "writable-app" {
			contents = "write"
		}
		app := b.AppID
		if f.mode == "wrong-app" {
			app++
		}
		owner := b.OwnerID
		if f.mode == "wrong-install-owner" {
			owner++
		}
		var suspended any
		if f.mode == "suspended" {
			suspended = "2026-01-01T00:00:00Z"
		}
		item := map[string]any{"id": b.InstallationID, "app_id": app, "account": map[string]any{"id": owner}, "target_id": owner, "suspended_at": suspended, "permissions": map[string]string{"contents": contents, "metadata": "read"}}
		if f.mode == "pagination" && r.URL.Query().Get("page") == "1" {
			items := make([]any, 100)
			for i := range items {
				items[i] = map[string]any{"id": 9000 + i}
			}
			send(map[string]any{"total_count": 101, "installations": items})
			return
		}
		if f.mode == "duplicate-install" {
			send(map[string]any{"total_count": 2, "installations": []any{item, item}})
			return
		}
		send(map[string]any{"total_count": 1, "installations": []any{item}})
		return
	}
	fullName := b.Owner + "/" + b.Repository
	id := b.RepositoryID
	pull := true
	disabled := false
	owner := b.OwnerID
	if f.mode == "wrong-repo" {
		id++
	}
	if f.mode == "renamed" {
		fullName = b.Owner + "/different"
	}
	if f.mode == "denied-pull" {
		pull = false
	}
	if f.mode == "disabled-repo" {
		disabled = true
	}
	if f.mode == "wrong-repo-owner" {
		owner++
	}
	repo := map[string]any{"id": id, "full_name": fullName, "owner": map[string]any{"id": owner}, "permissions": map[string]bool{"pull": pull}, "disabled": disabled, "url": "https://untrusted.invalid/never-follow"}
	if path == "/user/installations/"+strconv.FormatInt(b.InstallationID, 10)+"/repositories" {
		if f.mode == "pagination" && r.URL.Query().Get("page") == "1" {
			items := make([]any, 100)
			for i := range items {
				items[i] = map[string]any{"id": 9000 + i}
			}
			send(map[string]any{"total_count": 101, "repositories": items})
			return
		}
		send(map[string]any{"total_count": 1, "repositories": []any{repo}})
		return
	}
	prefix := b.repositoryPath()
	if path != prefix && !strings.HasPrefix(path, prefix+"/") {
		f.foreignRequests.Add(1)
		w.WriteHeader(404)
		return
	}
	switch {
	case path == prefix:
		if f.mode == "repo-recreated" {
			repo["id"] = b.RepositoryID + 1
		}
		send(repo)
	case path == prefix+"/git/ref/heads/"+b.Branch:
		ref := b.Branch
		if f.mode == "wrong-ref" {
			ref = "different"
		}
		head := f.r.head
		if f.mode == "tip" {
			head = f.r.commit
		}
		send(map[string]any{"ref": "refs/heads/" + ref, "object": map[string]string{"type": "commit", "sha": head}})
	case path == prefix+"/compare/"+f.r.commit+"..."+f.r.head:
		mergeBase := f.r.commit
		status := "ahead"
		behind := 0
		if f.mode == "unreachable-commit" {
			mergeBase = strings.Repeat("d", 40)
			status = "diverged"
			behind = 1
		}
		send(map[string]any{"status": status, "ahead_by": 1, "behind_by": behind, "base_commit": map[string]string{"sha": f.r.commit}, "merge_base_commit": map[string]string{"sha": mergeBase}})
	case path == prefix+"/git/commits/"+f.r.commit:
		commit := f.r.commit
		if f.mode == "wrong-commit" {
			commit = strings.Repeat("a", 40)
		}
		send(map[string]any{"sha": commit, "tree": map[string]string{"sha": f.r.tree, "url": "https://untrusted.invalid/never-follow"}})
	case path == prefix+"/git/trees/"+f.r.tree:
		if r.URL.Query().Get("recursive") != "1" {
			w.WriteHeader(400)
			return
		}
		entries := append([]githubTreeEntry(nil), f.r.entries...)
		truncated := false
		switch f.mode {
		case "truncate":
			truncated = true
		case "symlink":
			entries[0].Type = "blob"
			entries[0].Mode = "120000"
		case "submodule":
			entries[0].Type = "commit"
			entries[0].Mode = "160000"
		case "traversal":
			entries[0].Path = "../escape"
		case "duplicate-path":
			entries = append(entries, entries[0])
		case "missing-parent":
			for i, e := range entries {
				if e.Type == "tree" {
					entries = append(entries[:i], entries[i+1:]...)
					break
				}
			}
		case "missing-size":
			for i, e := range entries {
				if e.Type == "blob" {
					entries[i].Size = nil
					break
				}
			}
		case "too-many-blobs":
			entries = nil
			for i := 0; i < githubMaxUniqueBlobs+1; i++ {
				zero := int64(0)
				entries = append(entries, githubTreeEntry{Path: fmt.Sprintf("file-%d", i), Type: "blob", Mode: "100644", SHA: fmt.Sprintf("%040x", i+1), Size: &zero})
			}
		case "wrong-tree":
			entries[0].SHA = strings.Repeat("a", 40)
		}
		send(map[string]any{"sha": f.r.tree, "truncated": truncated, "tree": entries})
	case strings.HasPrefix(path, prefix+"/git/blobs/"):
		f.blobRequests.Add(1)
		id := strings.TrimPrefix(path, prefix+"/git/blobs/")
		blob, ok := f.r.blobs[id]
		if !ok {
			w.WriteHeader(404)
			return
		}
		if f.mode == "oversize-blob" {
			send(map[string]any{"sha": id, "encoding": "base64", "content": strings.Repeat("a", 1<<20), "size": len(blob)})
			return
		}
		if f.mode == "corrupt-blob" && len(blob) > 0 {
			blob = append([]byte(nil), blob...)
			blob[0] ^= 1
		}
		encoding := "base64"
		if f.mode == "wrong-blob-encoding" {
			encoding = "utf-8"
		}
		encoded := base64.StdEncoding.EncodeToString(blob)
		var wrapped strings.Builder
		for len(encoded) > 60 {
			wrapped.WriteString(encoded[:60])
			wrapped.WriteByte('\n')
			encoded = encoded[60:]
		}
		wrapped.WriteString(encoded)
		encoded = wrapped.String()
		send(map[string]any{"sha": id, "encoding": encoding, "content": encoded, "size": len(blob), "url": "https://untrusted.invalid/never-follow"})
	default:
		w.WriteHeader(404)
	}
}
func newGitHubFixture(t *testing.T, r syntheticGitRepository, mode string) (*GitHubMaterializer, *githubFixture) {
	t.Helper()
	f := &githubFixture{r: r, mode: mode}
	s := httptest.NewTLSServer(f)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	m := newGitHubMaterializer(s.URL, roots)
	if m == nil {
		t.Fatal("invalid fixture constructor")
	}
	t.Cleanup(s.Close)
	t.Cleanup(m.Close)
	return m, f
}
func noWorkspace(t *testing.T, parent string) {
	t.Helper()
	entries, e := os.ReadDir(parent)
	if e != nil || len(entries) != 0 {
		t.Fatal("unauthorized workspace remains", e)
	}
}

func TestGitHubStageExactPinnedTreeAndPatch(t *testing.T) {
	repo := syntheticRepository(t, "", nil)
	m, f := newGitHubFixture(t, repo, "pagination")
	parent := t.TempDir()
	limits := DefaultLimits()
	for _, item := range []struct {
		b     GitHubBinding
		token string
	}{{bindingAlice(), aliceGitHubToken}, {bindingBob(), bobGitHubToken}} {
		source, e := m.Stage(t.Context(), parent, item.b, repo.commit, item.token, limits, nil)
		if e != nil {
			t.Fatal("approved stage failed", e)
		}
		if source.Authorization().Commit() != repo.commit || source.Authorization().Tree() != repo.tree {
			t.Fatal("wrong commitment")
		}
		ids, e := snapshotTreeIDs(source.Base())
		if e != nil || ids[""] != repo.tree {
			t.Fatal("raw Git tree differs from real Git", e)
		}
		if _, e = os.Stat(filepath.Join(source.WorkspacePath(), ".git")); !os.IsNotExist(e) {
			t.Fatal("runner receives Git metadata")
		}
		contents, e := os.ReadFile(filepath.Join(source.WorkspacePath(), "alpha/x.txt"))
		if e != nil || string(contents) != "old\n" {
			t.Fatal("staged branch tip rather than pinned ancestor", e)
		}
		info, e := os.Stat(filepath.Join(source.WorkspacePath(), "exec.sh"))
		if e != nil || info.Mode().Perm()&0100 == 0 {
			t.Fatal("executable mode lost", e)
		}
		if e = source.Close(); e != nil {
			t.Fatal(e)
		}
	}
	noWorkspace(t, parent)
	// Content-addressed duplicate blob fetched once per authorized stage.
	if f.blobRequests.Load() != int64(2*len(repo.blobs)) || f.foreignRequests.Load() != 0 || f.writes.Load() != 0 {
		t.Fatal("unexpected network access or duplicate blob requests")
	}
	source, e := m.Stage(t.Context(), parent, bindingAlice(), repo.commit, aliceGitHubToken, limits, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = source.Close() })
	write(t, source.WorkspacePath(), "alpha/x.txt", []byte("agent edit\n"), 0600)
	write(t, source.WorkspacePath(), "new.txt", []byte("synthetic new file\n"), 0600)
	changed, e := Capture(t.Context(), source.WorkspacePath(), limits, nil)
	if e != nil {
		t.Fatal(e)
	}
	patch, e := BuildPatch(t.Context(), source.Authorization().Commit(), source.Authorization().Tree(), source.Base(), changed, limits, nil)
	if e != nil {
		t.Fatal(e)
	}
	patchFile := filepath.Join(t.TempDir(), "change.diff")
	if e = os.WriteFile(patchFile, patch.Data, 0600); e != nil {
		t.Fatal(e)
	}
	git(t, repo.root, "checkout", "--detach", repo.commit)
	git(t, repo.root, "apply", "--check", "--index", patchFile)
	git(t, repo.root, "apply", "--index", patchFile)
	if got := git(t, repo.root, "write-tree"); got != patch.ResultTree {
		t.Fatal("returned patch does not reproduce exact synthetic result")
	}
}

func TestGitHubStageDenialsAndCleanup(t *testing.T) {
	repo := syntheticRepository(t, "", nil)
	for _, item := range []struct {
		mode       string
		want       error
		beforeBlob bool
	}{
		{"wrong-user", ErrRepositoryAccess, true}, {"wrong-app", ErrRepositoryAccess, true}, {"wrong-install-owner", ErrRepositoryAccess, true}, {"writable-app", ErrRepositoryAccess, true}, {"suspended", ErrRepositoryAccess, true}, {"duplicate-install", ErrRepositoryAccess, true}, {"revoke", ErrRepositoryAccess, true}, {"wrong-repo", ErrRepositoryAccess, true}, {"repo-recreated", ErrRepositoryAccess, true}, {"renamed", ErrRepositoryAccess, true}, {"denied-pull", ErrRepositoryAccess, true}, {"disabled-repo", ErrRepositoryAccess, true}, {"wrong-repo-owner", ErrRepositoryAccess, true}, {"wrong-ref", ErrRepositoryAccess, true}, {"unreachable-commit", ErrRepositoryAccess, true}, {"wrong-commit", ErrBase, true}, {"truncate", ErrLimit, true}, {"symlink", ErrUnsafe, true}, {"submodule", ErrUnsafe, true}, {"traversal", ErrUnsafe, true}, {"duplicate-path", ErrUnsafe, true}, {"missing-parent", ErrBase, true}, {"missing-size", ErrUnsafe, true}, {"too-many-blobs", ErrLimit, true}, {"wrong-tree", ErrBase, true}, {"corrupt-blob", ErrBase, false}, {"oversize-blob", ErrLimit, false}, {"wrong-blob-encoding", ErrBase, false}, {"revoke-after-blob", ErrRepositoryAccess, false}, {"rate", ErrGitHubRateLimit, true}, {"bad-encoding", ErrGitHubUnavailable, true},
	} {
		t.Run(item.mode, func(t *testing.T) {
			m, f := newGitHubFixture(t, repo, item.mode)
			parent := t.TempDir()
			source, e := m.Stage(t.Context(), parent, bindingAlice(), repo.commit, aliceGitHubToken, DefaultLimits(), nil)
			if source != nil {
				source.Close()
				t.Fatal("unexpected staged source")
			}
			if !errors.Is(e, item.want) {
				t.Fatalf("got %v want %v", e, item.want)
			}
			if item.beforeBlob && f.blobRequests.Load() != 0 {
				t.Fatal("denied stage accessed blobs")
			}
			noWorkspace(t, parent)
		})
	}
	m, f := newGitHubFixture(t, repo, "tip")
	parent := t.TempDir()
	s, e := m.Stage(t.Context(), parent, bindingAlice(), repo.commit, aliceGitHubToken, DefaultLimits(), nil)
	if e != nil {
		t.Fatal("exact tip rejected", e)
	}
	s.Close()
	noWorkspace(t, parent)
	for _, item := range []struct {
		b     GitHubBinding
		token string
	}{{bindingAlice(), bobGitHubToken}, {bindingAlice(), "github_pat_synthetic_wrong_type"}} {
		before := f.blobRequests.Load()
		if s, e = m.Stage(t.Context(), parent, item.b, repo.commit, item.token, DefaultLimits(), nil); s != nil || !errors.Is(e, ErrRepositoryAccess) || f.blobRequests.Load() != before {
			t.Fatal("cross-user or non-app token accepted", e)
		}
	}
	invalid := bindingAlice()
	invalid.Branch = "main/../other"
	requests := f.requests.Load()
	if s, e = m.Stage(t.Context(), parent, invalid, repo.commit, aliceGitHubToken, DefaultLimits(), nil); s != nil || !errors.Is(e, ErrRepositoryAccess) || f.requests.Load() != requests {
		t.Fatal("unsafe branch requested")
	}
}
func TestGitHubStageRejectsRedirectCredentialAndLFS(t *testing.T) {
	var reached atomic.Int64
	foreign := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached.Add(1); w.WriteHeader(200) }))
	t.Cleanup(foreign.Close)
	repo := syntheticRepository(t, "", nil)
	m, f := newGitHubFixture(t, repo, "redirect")
	f.redirect = foreign.URL
	parent := t.TempDir()
	if s, e := m.Stage(t.Context(), parent, bindingAlice(), repo.commit, aliceGitHubToken, DefaultLimits(), nil); s != nil || !errors.Is(e, ErrGitHubUnavailable) || reached.Load() != 0 {
		t.Fatal("redirect destination contacted", e)
	}
	noWorkspace(t, parent)
	for _, item := range []struct {
		name string
		data []byte
		want error
	}{{"leak.txt", []byte(aliceGitHubToken), ErrSecret}, {"large.bin", []byte("version https://git-lfs.github.com/spec/v1\noid sha256:0000\nsize 100\n"), ErrUnsafe}} {
		t.Run(item.name, func(t *testing.T) {
			r := syntheticRepository(t, item.name, item.data)
			m, _ := newGitHubFixture(t, r, "")
			p := t.TempDir()
			if s, e := m.Stage(t.Context(), p, bindingAlice(), r.commit, aliceGitHubToken, DefaultLimits(), nil); s != nil || !errors.Is(e, item.want) {
				t.Fatal("unsafe content staged", e)
			}
			noWorkspace(t, p)
		})
	}
}

func TestGitHubStageWrappedBlobAndPreflightBounds(t *testing.T) {
	// The API inserts line breaks into base64; JSON escapes them. The response
	// bound must account for legitimate line wrapping without permitting an
	// arbitrary unbounded body.
	data := bytes.Repeat([]byte{0, 7, 255, 42}, 256*1024)
	repo := syntheticRepository(t, "large-but-approved.bin", data)
	m, f := newGitHubFixture(t, repo, "")
	p := t.TempDir()
	s, e := m.Stage(t.Context(), p, bindingAlice(), repo.commit, aliceGitHubToken, DefaultLimits(), nil)
	if e != nil {
		t.Fatal("valid wrapped blob refused", e)
	}
	actual, e := os.ReadFile(filepath.Join(s.WorkspacePath(), "large-but-approved.bin"))
	if e != nil || !bytes.Equal(actual, data) {
		t.Fatal("wrapped blob corrupted")
	}
	s.Close()
	noWorkspace(t, p)
	before := f.blobRequests.Load()
	limits := DefaultLimits()
	limits.FileBytes = 64 << 10
	if s, e = m.Stage(t.Context(), p, bindingAlice(), repo.commit, aliceGitHubToken, limits, nil); s != nil || !errors.Is(e, ErrLimit) || f.blobRequests.Load() != before {
		t.Fatal("oversized tree requested blobs", e)
	}
	noWorkspace(t, p)
}
