package artifact

import (
	"bytes"
	"context"
	"crypto/sha1" // Git object IDs are SHA-1; not used for secrets or authentication.
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var (
	ErrRepositoryAccess  = errors.New("repository access not currently approved")
	ErrGitHubUnavailable = errors.New("GitHub repository service unavailable")
	ErrGitHubRateLimit   = errors.New("GitHub repository service rate limited")
)

const (
	githubOrigin          = "https://api.github.com"
	githubAPIVersion      = "2026-03-10"
	githubMaxPages        = 10
	githubMaxUniqueBlobs  = 512
	githubMaxTreeResponse = 4 << 20
)

var githubOwnerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
var githubRepoPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
var githubUserTokenPattern = regexp.MustCompile(`^ghu_[A-Za-z0-9_]+$`)
var githubBranchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)

func validGithubToken(token string) bool {
	return len(token) >= 12 && len(token) <= 8192 && githubUserTokenPattern.MatchString(token)
}
func validGithubBranch(branch string) bool {
	if !githubBranchPattern.MatchString(branch) || strings.Contains(branch, "..") || strings.HasSuffix(branch, ".") {
		return false
	}
	for _, part := range strings.Split(branch, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}

// GitHubBinding is an operator-approved mapping from a Delegrove user/team
// and immutable repository snapshot to the upstream numeric identities.
// Never populate it from arbitrary task input. Only the exact checked repo
// and commit may be staged; renamed/transferred installations fail closed.
type GitHubBinding struct {
	UserID         int64  `json:"userId"`
	AppID          int64  `json:"appId"`
	InstallationID int64  `json:"installationId"`
	OwnerID        int64  `json:"ownerId"`
	RepositoryID   int64  `json:"repositoryId"`
	Owner          string `json:"owner"`
	Repository     string `json:"repository"`
	Branch         string `json:"branch"`
}

func (b GitHubBinding) Valid() bool { return b.valid() }
func (b GitHubBinding) valid() bool {
	return b.UserID > 0 && b.AppID > 0 && b.InstallationID > 0 && b.OwnerID > 0 && b.RepositoryID > 0 && githubOwnerPattern.MatchString(b.Owner) && githubRepoPattern.MatchString(b.Repository) && b.Repository != "." && b.Repository != ".." && validGithubBranch(b.Branch)
}
func (b GitHubBinding) MatchesRepositoryURL(raw string) bool {
	if !b.valid() {
		return false
	}
	canonical := "https://github.com/" + b.Owner + "/" + b.Repository
	return strings.EqualFold(raw, canonical) || strings.EqualFold(raw, canonical+".git")
}
func ValidGitHubUserToken(token string) bool   { return validGithubToken(token) }
func (b GitHubBinding) repositoryPath() string { return "/repos/" + b.Owner + "/" + b.Repository }

type GitHubAuthorization struct {
	binding      GitHubBinding
	commit, tree string
}

func (a GitHubAuthorization) Commit() string { return a.commit }
func (a GitHubAuthorization) Tree() string   { return a.tree }

// GitHubMaterializer has a fixed official endpoint in production and only
// issues the narrowly constructed GET requests below. It stores no user
// credentials, does not support caller-controlled URLs, redirects or writes,
// and does not consult the user's Git configuration or ambient proxies.
// The trusted connection resolver can use this native verifier; production
// task dispatch and workload transport remain separate. Tests use disposable TLS fixtures.
type GitHubMaterializer struct {
	origin string
	client *http.Client
	guard  func(context.Context) error
}

func NewGitHubMaterializer() *GitHubMaterializer { return newGitHubMaterializer(githubOrigin, nil) }

// NewGitHubFixtureMaterializer allows only literal loopback HTTPS and an
// explicit fixture CA for trusted tests of the native provider protocol.
// It is not a production policy option or an Enterprise-host configurator.
func NewGitHubFixtureMaterializer(origin string, roots *x509.CertPool) *GitHubMaterializer {
	u, e := url.Parse(origin)
	if e != nil || roots == nil || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		return nil
	}
	return newGitHubMaterializer(origin, roots)
}
func (m *GitHubMaterializer) withGuard(recheck func(context.Context) error) *GitHubMaterializer {
	if m == nil {
		return nil
	}
	copy := *m
	// Preserve an existing guard (e.g. stage -> authorize), and compose any
	// additional trusted check, never silently widen a previously bound read.
	previous := m.guard
	if previous == nil {
		copy.guard = recheck
	} else if recheck != nil {
		copy.guard = func(ctx context.Context) error {
			if e := previous(ctx); e != nil {
				return e
			}
			return recheck(ctx)
		}
	}
	return &copy
}
func (m *GitHubMaterializer) check(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if m == nil {
		return ErrGitHubUnavailable
	}
	if m.guard != nil {
		return m.guard(ctx)
	}
	return nil
}
func newGitHubMaterializer(origin string, roots *x509.CertPool) *GitHubMaterializer {
	// A nonofficial origin is only used by package-private loopback tests.
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || u.ForceQuery || (origin != githubOrigin && (net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() || roots == nil)) {
		return nil
	}
	var ca *x509.CertPool
	if roots != nil {
		ca = roots.Clone()
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{DialContext: dialer.DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: ca}, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, DisableCompression: true, MaxIdleConnsPerHost: 4, MaxConnsPerHost: 4, IdleConnTimeout: 30 * time.Second}
	return &GitHubMaterializer{origin: origin, client: &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}
func (m *GitHubMaterializer) Close() {
	if m != nil {
		m.client.CloseIdleConnections()
	}
}
func (m *GitHubMaterializer) get(ctx context.Context, token, path string, limit int64, out any) error {
	if m == nil || !validGithubToken(token) || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || limit <= 0 {
		return ErrRepositoryAccess
	}
	if e := m.check(ctx); e != nil {
		return e
	}
	req, e := http.NewRequestWithContext(ctx, "GET", m.origin+path, nil)
	if e != nil {
		return ErrGitHubUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	req.Header.Set("User-Agent", "Delegrove-repository-materializer")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("Accept-Encoding", "identity")
	res, e := m.client.Do(req)
	if e != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrGitHubUnavailable
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusTooManyRequests:
		return ErrGitHubRateLimit
	case http.StatusForbidden:
		if res.Header.Get("X-RateLimit-Remaining") == "0" || res.Header.Get("Retry-After") != "" {
			return ErrGitHubRateLimit
		}
		return ErrRepositoryAccess
	case http.StatusUnauthorized, http.StatusNotFound:
		return ErrRepositoryAccess
	case http.StatusOK:
	default:
		return ErrGitHubUnavailable
	}
	if enc := res.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		return ErrGitHubUnavailable
	}
	if res.ContentLength > limit {
		return ErrLimit
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil {
		return ErrGitHubUnavailable
	}
	if int64(len(data)) > limit {
		return ErrLimit
	}
	if e = m.check(ctx); e != nil {
		return e
	}
	if !utf8.Valid(data) {
		return ErrGitHubUnavailable
	}
	scan := json.NewDecoder(bytes.NewReader(data))
	if e = scanGitHubJSON(scan, 0); e != nil {
		return ErrGitHubUnavailable
	}
	if _, e = scan.Token(); e != io.EOF {
		return ErrGitHubUnavailable
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return ErrGitHubUnavailable
	}
	return m.check(ctx)
}

// GitHub includes unknown fields in native JSON responses. Reject duplicate
// or case-alias object keys and deeply nested/trailing malformed responses
// before decoding security-relevant typed fields; unknown values are never
// treated as an authority or followed as a URL.
func scanGitHubJSON(d *json.Decoder, depth int) error {
	if depth > 64 {
		return ErrGitHubUnavailable
	}
	token, e := d.Token()
	if e != nil {
		return e
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			name, ok := k.(string)
			if e != nil || !ok || seen[strings.ToLower(name)] {
				return ErrGitHubUnavailable
			}
			for _, r := range name {
				if r > 127 {
					return ErrGitHubUnavailable
				}
			}
			seen[strings.ToLower(name)] = true
			if e = scanGitHubJSON(d, depth+1); e != nil {
				return e
			}
		}
		end, e := d.Token()
		if e != nil || end != json.Delim('}') {
			return ErrGitHubUnavailable
		}
	case json.Delim('['):
		for d.More() {
			if e = scanGitHubJSON(d, depth+1); e != nil {
				return e
			}
		}
		end, e := d.Token()
		if e != nil || end != json.Delim(']') {
			return ErrGitHubUnavailable
		}
	}
	return nil
}

type githubIdentity struct {
	ID int64 `json:"id"`
}
type githubInstallation struct {
	ID          int64             `json:"id"`
	AppID       int64             `json:"app_id"`
	Account     githubIdentity    `json:"account"`
	TargetID    int64             `json:"target_id"`
	Suspended   json.RawMessage   `json:"suspended_at"`
	Permissions map[string]string `json:"permissions"`
}
type githubRepository struct {
	ID          int64           `json:"id"`
	FullName    string          `json:"full_name"`
	Owner       githubIdentity  `json:"owner"`
	Permissions map[string]bool `json:"permissions"`
	Disabled    bool            `json:"disabled"`
}

func pageQuery(page int) string { return "?per_page=100&page=" + strconv.Itoa(page) }

// Authorize rechecks the live GitHub App user token, app installation and
// repository intersection. The commit/tree pair is obtained from the same
// exact repository, not from a browser-supplied tree or another repo URL.
// Use again immediately before dispatch/result retrieval in the coordinator.
func (m *GitHubMaterializer) Authorize(ctx context.Context, b GitHubBinding, commit, token string) (GitHubAuthorization, error) {
	return m.authorizeChecked(ctx, b, commit, token, nil)
}
func (m *GitHubMaterializer) AuthorizeChecked(ctx context.Context, b GitHubBinding, commit, token string, recheck func(context.Context) error) (GitHubAuthorization, error) {
	return m.authorizeChecked(ctx, b, commit, token, recheck)
}

// recheck is supplied only by trusted service code. Revalidate local
// authority immediately before and after each read, not only around the
// complete multi-request repository authorization sequence.
// VerifyRepository checks native user/app/installation/repository identity
// and read-only access without assuming a task's commit. Used for credential
// enrollment and test; each task must still separately Authorize its pin.
func (m *GitHubMaterializer) VerifyRepository(ctx context.Context, b GitHubBinding, token string, recheck func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	m = m.withGuard(recheck)
	if e := m.verifyRepository(ctx, b, token); e != nil {
		return e
	}
	_, e := m.branchHead(ctx, b, token)
	return e
}

// VerifyPublicationRepository checks enrollment of the independent write App
// through the same bounded GET-only endpoints. It never grants a publication,
// authorizes a particular artifact, issues an installation token or writes.
func (m *GitHubMaterializer) VerifyPublicationRepository(ctx context.Context, b GitHubBinding, token string, guard func(context.Context) error) error {
	if m == nil || guard == nil {
		return ErrRepositoryAccess
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	m = m.withGuard(guard)
	if e := m.verifyRepositoryMode(ctx, b, token, true); e != nil {
		return e
	}
	_, e := m.branchHead(ctx, b, token)
	return e
}

func (m *GitHubMaterializer) verifyRepository(ctx context.Context, b GitHubBinding, token string) error {
	return m.verifyRepositoryMode(ctx, b, token, false)
}

// Write-permission verification is only for the separate, GET-only publication
// enrollment and entitlement paths. Source staging always selects false.
func (m *GitHubMaterializer) verifyRepositoryMode(ctx context.Context, b GitHubBinding, token string, publication bool) error {
	if m == nil || !b.valid() || !validGithubToken(token) {
		return ErrRepositoryAccess
	}
	var user githubIdentity
	if e := m.get(ctx, token, "/user", 1<<20, &user); e != nil {
		return e
	}
	if user.ID != b.UserID {
		return ErrRepositoryAccess
	}
	installed := false
	for page := 1; page <= githubMaxPages; page++ {
		var list struct {
			Total int                  `json:"total_count"`
			Items []githubInstallation `json:"installations"`
		}
		if e := m.get(ctx, token, "/user/installations"+pageQuery(page), 4<<20, &list); e != nil {
			return e
		}
		if list.Total < 0 || len(list.Items) > 100 || len(list.Items) > list.Total {
			return ErrGitHubUnavailable
		}
		for _, i := range list.Items {
			if i.ID == b.InstallationID {
				if installed || i.AppID != b.AppID || i.Account.ID != b.OwnerID || i.TargetID != b.OwnerID || !bytes.Equal(bytes.TrimSpace(i.Suspended), []byte("null")) || !installationPermissions(i.Permissions, publication) {
					return ErrRepositoryAccess
				}
				installed = true
			}
		}
		if installed || len(list.Items) < 100 || page*100 >= list.Total {
			break
		}
	}
	if !installed {
		return ErrRepositoryAccess
	}
	allowed := false
	for page := 1; page <= githubMaxPages; page++ {
		var list struct {
			Total int                `json:"total_count"`
			Items []githubRepository `json:"repositories"`
		}
		path := "/user/installations/" + strconv.FormatInt(b.InstallationID, 10) + "/repositories" + pageQuery(page)
		if e := m.get(ctx, token, path, 4<<20, &list); e != nil {
			return e
		}
		if list.Total < 0 || len(list.Items) > 100 || len(list.Items) > list.Total {
			return ErrGitHubUnavailable
		}
		for _, repo := range list.Items {
			if repo.ID == b.RepositoryID {
				if allowed || !repositoryMatches(b, repo) || !repo.Permissions["pull"] || (publication && !repo.Permissions["push"]) {
					return ErrRepositoryAccess
				}
				allowed = true
			}
		}
		if allowed || len(list.Items) < 100 || page*100 >= list.Total {
			break
		}
	}
	if !allowed {
		return ErrRepositoryAccess
	}
	// Revalidate the canonical name immediately before using the name-based Git
	// data API. This catches rename/transfer/recreation under the old path.
	var repo githubRepository
	if e := m.get(ctx, token, b.repositoryPath(), 2<<20, &repo); e != nil {
		return e
	}
	if !repositoryMatches(b, repo) || !repo.Permissions["pull"] || (publication && !repo.Permissions["push"]) {
		return ErrRepositoryAccess
	}
	return nil
}

func (m *GitHubMaterializer) authorizeChecked(ctx context.Context, b GitHubBinding, commit, token string, recheck func(context.Context) error) (GitHubAuthorization, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var out GitHubAuthorization
	if !hashPattern.MatchString(commit) {
		return out, ErrRepositoryAccess
	}
	m = m.withGuard(recheck)
	if e := m.verifyRepository(ctx, b, token); e != nil {
		return out, e
	}
	get := func(path string, limit int64, out any) error { return m.get(ctx, token, path, limit, out) }
	// GitHub can retain objects from related forks. Access to a repository
	// name plus a known SHA is not enough: prove the pinned commit is the tip
	// or an ancestor of an explicitly operator-approved branch in this repo.
	head, e := m.branchHead(ctx, b, token)
	if e != nil {
		return out, e
	}

	if head != commit {
		var comparison struct {
			Status string `json:"status"`
			Behind int    `json:"behind_by"`
			Ahead  int    `json:"ahead_by"`
			Base   struct {
				SHA string `json:"sha"`
			} `json:"base_commit"`
			MergeBase struct {
				SHA string `json:"sha"`
			} `json:"merge_base_commit"`
		}
		if e := get(b.repositoryPath()+"/compare/"+commit+"..."+head+"?per_page=1", 4<<20, &comparison); e != nil {
			return out, e
		}
		if comparison.Status != "ahead" || comparison.Behind != 0 || comparison.Ahead <= 0 || comparison.Base.SHA != commit || comparison.MergeBase.SHA != commit {
			return out, ErrRepositoryAccess
		}
	}
	var c struct {
		SHA  string `json:"sha"`
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if e := get(b.repositoryPath()+"/git/commits/"+commit, 2<<20, &c); e != nil {
		return out, e
	}
	if c.SHA != commit || !hashPattern.MatchString(c.Tree.SHA) {
		return out, ErrBase
	}
	return GitHubAuthorization{binding: b, commit: commit, tree: c.Tree.SHA}, nil
}
func (m *GitHubMaterializer) branchHead(ctx context.Context, b GitHubBinding, token string) (string, error) {
	var ref struct {
		Ref    string `json:"ref"`
		Object struct {
			Type string `json:"type"`
			SHA  string `json:"sha"`
		} `json:"object"`
	}
	if e := m.get(ctx, token, b.repositoryPath()+"/git/ref/heads/"+b.Branch, 1<<20, &ref); e != nil {
		return "", e
	}
	if ref.Ref != "refs/heads/"+b.Branch || ref.Object.Type != "commit" || !hashPattern.MatchString(ref.Object.SHA) {
		return "", ErrRepositoryAccess
	}
	return ref.Object.SHA, nil
}

func repositoryMatches(binding GitHubBinding, r githubRepository) bool {
	return r.ID == binding.RepositoryID && r.Owner.ID == binding.OwnerID && strings.EqualFold(r.FullName, binding.Owner+"/"+binding.Repository) && !r.Disabled
}

type githubTreeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size *int64 `json:"size,omitempty"`
}
type githubBlobRequest struct {
	sha  string
	size int64
}
type githubTreePlan struct {
	entries []githubTreeEntry
	dirs    map[string]string
	blobs   []githubBlobRequest
}

func (m *GitHubMaterializer) plan(ctx context.Context, a GitHubAuthorization, token string, limits Limits, canaries [][]byte) (githubTreePlan, error) {
	var plan githubTreePlan
	var tree struct {
		SHA       string            `json:"sha"`
		Truncated *bool             `json:"truncated"`
		Entries   []githubTreeEntry `json:"tree"`
	}
	if e := m.get(ctx, token, a.binding.repositoryPath()+"/git/trees/"+a.tree+"?recursive=1", githubMaxTreeResponse, &tree); e != nil {
		return plan, e
	}
	if tree.SHA != a.tree {
		return plan, ErrBase
	}
	if tree.Truncated == nil || *tree.Truncated || tree.Entries == nil {
		return plan, ErrLimit
	}
	if len(tree.Entries) > limits.Files*4 {
		return plan, ErrLimit
	}
	paths := map[string]bool{}
	sizes := map[string]int64{}
	plan.dirs = map[string]string{"": a.tree}
	var total int64
	for _, entry := range tree.Entries {
		if !validPath(entry.Path) || !hashPattern.MatchString(entry.SHA) || paths[entry.Path] {
			return githubTreePlan{}, ErrUnsafe
		}
		paths[entry.Path] = true
		if containsCanary([]byte(entry.Path), canaries) {
			return githubTreePlan{}, ErrSecret
		}
		if entry.Type == "tree" && entry.Mode == "040000" && entry.Size == nil {
			plan.dirs[entry.Path] = entry.SHA
			continue
		}
		if entry.Type != "blob" || (entry.Mode != "100644" && entry.Mode != "100755") || entry.Size == nil {
			return githubTreePlan{}, ErrUnsafe
		}
		size := *entry.Size
		if size < 0 || size > limits.FileBytes || total+size > limits.TotalBytes || len(plan.entries) >= limits.Files {
			return githubTreePlan{}, ErrLimit
		}
		total += size
		if other, ok := sizes[entry.SHA]; ok {
			if other != size {
				return githubTreePlan{}, ErrBase
			}
		} else {
			if len(plan.blobs) >= githubMaxUniqueBlobs {
				return githubTreePlan{}, ErrLimit
			}
			sizes[entry.SHA] = size
			plan.blobs = append(plan.blobs, githubBlobRequest{entry.SHA, size})
		}
		plan.entries = append(plan.entries, entry)
	}
	// Verify explicit directory parents before reading any blob. Git data only
	// permits a directory tree or regular file, never both at a path.
	for path := range paths {
		parent := filepath.ToSlash(filepath.Dir(path))
		if parent == "." {
			parent = ""
		}
		if _, ok := plan.dirs[parent]; !ok {
			return githubTreePlan{}, ErrBase
		}
	}
	// Prove every requested blob ID is referenced by the approved tree
	// BEFORE any blob GET. Otherwise a forged listing could turn a valid
	// commit into a request for a different object in the same repository.
	objects := make(map[string]treeFile, len(plan.entries))
	for _, entry := range plan.entries {
		objects[entry.Path] = treeFile{mode: entry.Mode, hash: entry.SHA}
	}
	ids, e := treeIDs(objects)
	if e != nil || !equalTreeIDs(ids, plan.dirs) {
		return githubTreePlan{}, ErrBase
	}
	return plan, nil
}
func gitObjectID(kind string, data []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "%s %d\x00", kind, len(data))
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}
func (m *GitHubMaterializer) blob(ctx context.Context, a GitHubAuthorization, token string, r githubBlobRequest, canaries [][]byte) ([]byte, error) {
	var blob struct {
		SHA      string `json:"sha"`
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
		Size     *int64 `json:"size"`
	}
	limit := (r.size+2)/3*4 + 8192 + r.size/15 // allow GitHub base64 line wrapping
	if e := m.get(ctx, token, a.binding.repositoryPath()+"/git/blobs/"+r.sha, limit, &blob); e != nil {
		return nil, e
	}
	if blob.SHA != r.sha || blob.Encoding != "base64" || blob.Size == nil || *blob.Size != r.size {
		return nil, ErrBase
	}
	data, e := base64.StdEncoding.Strict().DecodeString(blob.Content)
	if e != nil || int64(len(data)) != r.size || gitObjectID("blob", data) != r.sha {
		return nil, ErrBase
	}
	if containsCanary(data, canaries) {
		return nil, ErrSecret
	}
	// An LFS pointer is not the materialized object. Never silently give a
	// task an incomplete workspace; LFS requires a separate approved adapter.
	if bytes.HasPrefix(data, []byte("version https://git-lfs.github.com/spec/v1")) && bytes.Contains(data, []byte("\noid sha256:")) {
		return nil, ErrUnsafe
	}
	return data, nil
}
func (m *GitHubMaterializer) fetch(ctx context.Context, a GitHubAuthorization, token string, plan githubTreePlan, canaries [][]byte) (Snapshot, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	data := make([][]byte, len(plan.blobs))
	jobs := make(chan int)
	var wg sync.WaitGroup
	var once sync.Once
	var failed error
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				raw, e := m.blob(ctx, a, token, plan.blobs[index], canaries)
				if e != nil {
					once.Do(func() { failed = e; cancel() })
					return
				}
				data[index] = raw
			}
		}()
	}
enqueue:
	for i := range plan.blobs {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break enqueue
		}
	}
	close(jobs)
	wg.Wait()
	if failed != nil {
		return Snapshot{}, failed
	}
	if ctx.Err() != nil {
		return Snapshot{}, ctx.Err()
	}
	lookup := map[string][]byte{}
	for i, r := range plan.blobs {
		lookup[r.sha] = data[i]
	}
	snap := Snapshot{files: map[string]file{}}
	for _, r := range plan.entries {
		snap.files[r.Path] = file{mode: r.Mode, data: lookup[r.SHA]}
	}
	return snap, nil
}

// GitHubSource contains a verified, clean private directory and immutable
// base snapshot. Ownership stays in the trusted staging service; the caller
// must revalidate access before launching a workload or serving its result.
// The source contains no upstream token, Git directory, remote or auth config.
type GitHubSource struct {
	root          string
	authorization GitHubAuthorization
	base          Snapshot
	closeOnce     sync.Once
	closeErr      error
}

func (s *GitHubSource) WorkspacePath() string              { return s.root }
func (s *GitHubSource) Authorization() GitHubAuthorization { return s.authorization }
func (s *GitHubSource) Base() Snapshot                     { return s.base }
func (s *GitHubSource) Close() error {
	s.closeOnce.Do(func() { s.closeErr = os.RemoveAll(s.root) })
	return s.closeErr
}

// Stage is a bounded REST-based initial materializer. It is intentionally
// limited to 512 unique blob reads (deduplicated content), at most four
// concurrent requests, and approved snapshot limits. A shallow pack transport
// can be added later for large repositories without changing this contract.
func (m *GitHubMaterializer) Stage(ctx context.Context, parent string, b GitHubBinding, commit, token string, limits Limits, canaries [][]byte) (*GitHubSource, error) {
	return m.StageChecked(ctx, parent, b, commit, token, limits, canaries, nil)
}

// StageChecked rechecks the supplied trusted local lease/connection proof
// before and after each GitHub request, including concurrent blob reads,
// and immediately before exposing a verified directory.
func (m *GitHubMaterializer) StageChecked(ctx context.Context, parent string, b GitHubBinding, commit, token string, limits Limits, canaries [][]byte, recheck func(context.Context) error) (*GitHubSource, error) {
	m = m.withGuard(recheck)
	if e := m.check(ctx); e != nil {
		return nil, e
	}
	if runtime.GOOS != "linux" {
		return nil, ErrUnsafe
	}
	if !limits.valid() || !canariesValid(canaries) || len(canaries) >= 32 {
		return nil, ErrLimit
	}
	if !validGithubToken(token) {
		return nil, ErrRepositoryAccess
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	// The upstream token itself is always a known deny-canary. It is never
	// written or retained in the returned staging record.
	checked := append(append([][]byte(nil), canaries...), []byte(token))
	a, e := m.Authorize(ctx, b, commit, token)
	if e != nil {
		return nil, e
	}
	plan, e := m.plan(ctx, a, token, limits, checked)
	if e != nil {
		return nil, e
	}
	snap, e := m.fetch(ctx, a, token, plan, checked)
	if e != nil {
		return nil, e
	}
	if e = validateTransferSnapshot(ctx, snap, a.tree, limits, checked); e != nil {
		return nil, e
	}
	trees, e := snapshotTreeIDs(snap)
	if e != nil {
		return nil, e
	}
	if !equalTreeIDs(trees, plan.dirs) {
		return nil, ErrBase
	}
	root, e := os.MkdirTemp(parent, "delegrove-source-")
	if e != nil {
		return nil, ErrUnsafe
	}
	source := &GitHubSource{root: root, authorization: a, base: snap}
	success := false
	defer func() {
		if !success {
			_ = source.Close()
		}
	}()
	if e = writeSnapshot(ctx, root, snap); e != nil {
		return nil, e
	}
	// Re-capture the actual fresh workspace so caller never receives evidence
	// about an in-memory tree that does not match the delivered bytes/modes.
	materialized, e := Capture(ctx, root, limits, checked)
	if e != nil {
		return nil, e
	}
	ids, e := snapshotTreeIDs(materialized)
	if e != nil || ids[""] != a.tree {
		return nil, ErrBase
	}
	final, e := m.Authorize(ctx, b, commit, token)
	if e != nil {
		return nil, e
	}
	if final != a {
		return nil, ErrRepositoryAccess
	}
	if e = m.check(ctx); e != nil {
		return nil, e
	}
	success = true
	return source, nil
}
func writeSnapshot(ctx context.Context, dir string, s Snapshot) error {
	root, e := os.OpenRoot(dir)
	if e != nil {
		return ErrUnsafe
	}
	defer root.Close()
	return writeSnapshotRoot(ctx, root, s, false)
}

func writeSnapshotRoot(ctx context.Context, root *os.Root, s Snapshot, durable bool) error {
	dirs := map[string]bool{".": true}
	paths := make([]string, 0, len(s.files))
	for path := range s.files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		v := s.files[path]
		if !validPath(path) {
			return ErrUnsafe
		}
		parent := filepath.ToSlash(filepath.Dir(path))
		if durable {
			for d := parent; d != "."; d = filepath.ToSlash(filepath.Dir(d)) {
				dirs[d] = true
			}
		}
		if parent != "." {
			if e := root.MkdirAll(parent, 0700); e != nil {
				return ErrUnsafe
			}
		}
		mode := os.FileMode(0600)
		if v.mode == "100755" {
			mode = 0700
		}
		f, e := root.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if e != nil {
			return ErrUnsafe
		}
		n, e := f.Write(v.data)
		if durable && e == nil {
			e = f.Sync()
		}
		ce := f.Close()
		if e != nil || ce != nil || n != len(v.data) {
			return ErrUnsafe
		}
	}
	if durable {
		names := make([]string, 0, len(dirs))
		for name := range dirs {
			names = append(names, name)
		}
		sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
		for _, name := range names {
			if e := ctx.Err(); e != nil {
				return e
			}
			dir, e := root.Open(name)
			if e != nil {
				return ErrUnsafe
			}
			se := dir.Sync()
			ce := dir.Close()
			if se != nil || ce != nil {
				return ErrUnsafe
			}
		}
	}
	return nil
}

type treeFile struct{ mode, hash string }
type treeNode struct {
	files map[string]treeFile
	dirs  map[string]*treeNode
}

func newTreeNode() *treeNode {
	return &treeNode{files: map[string]treeFile{}, dirs: map[string]*treeNode{}}
}
func equalTreeIDs(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for path, hash := range a {
		if b[path] != hash {
			return false
		}
	}
	return true
}

// The tree listing is independently hashed before any blob requests, and
// the same encoding is applied again to actual received raw bytes.
func snapshotTreeIDs(s Snapshot) (map[string]string, error) {
	objects := make(map[string]treeFile, len(s.files))
	for path, v := range s.files {
		objects[path] = treeFile{v.mode, gitObjectID("blob", v.data)}
	}
	return treeIDs(objects)
}
func treeIDs(objects map[string]treeFile) (map[string]string, error) {
	root := newTreeNode()
	for path, v := range objects {
		if !validPath(path) || (v.mode != "100644" && v.mode != "100755") || !hashPattern.MatchString(v.hash) {
			return nil, ErrUnsafe
		}
		parts := strings.Split(path, "/")
		n := root
		for _, part := range parts[:len(parts)-1] {
			if _, ok := n.files[part]; ok {
				return nil, ErrUnsafe
			}
			if n.dirs[part] == nil {
				n.dirs[part] = newTreeNode()
			}
			n = n.dirs[part]
		}
		name := parts[len(parts)-1]
		if n.dirs[name] != nil {
			return nil, ErrUnsafe
		}
		n.files[name] = v
	}
	result := map[string]string{}
	var visit func(*treeNode, string) string
	visit = func(n *treeNode, prefix string) string {
		type entry struct{ name, sortKey, mode, hash string }
		entries := make([]entry, 0, len(n.files)+len(n.dirs))
		for name, v := range n.files {
			entries = append(entries, entry{name, name, v.mode, v.hash})
		}
		for name, d := range n.dirs {
			path := name
			if prefix != "" {
				path = prefix + "/" + name
			}
			entries = append(entries, entry{name, name + "/", "40000", visit(d, path)})
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].sortKey < entries[j].sortKey })
		var binary bytes.Buffer
		for _, v := range entries {
			fmt.Fprintf(&binary, "%s %s\x00", v.mode, v.name)
			digest, _ := hex.DecodeString(v.hash)
			binary.Write(digest)
		}
		id := gitObjectID("tree", binary.Bytes())
		result[prefix] = id
		return id
	}
	visit(root, "")
	return result, nil
}
