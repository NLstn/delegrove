//go:build linux

package broker

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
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
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

const githubAliceToken = "ghu_synthetic_alice_broker_not_a_real_token"
const githubAliceRotated = "ghu_synthetic_alice_rotated_not_a_real_token"
const githubPublicationToken = "ghu_synthetic_publication_broker_not_a_real_token"
const githubBobToken = "ghu_synthetic_bob_broker_not_a_real_token"

type sourceRepo struct {
	root, commit, tree string
	binding            artifact.GitHubBinding
	entries            []map[string]any
	blobs              map[string][]byte
}

func fixtureGit(t *testing.T, dir string, args ...string) []byte {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ATTR_NOSYSTEM=1", "GIT_AUTHOR_NAME=fixture", "GIT_AUTHOR_EMAIL=fixture@example.test", "GIT_COMMITTER_NAME=fixture", "GIT_COMMITTER_EMAIL=fixture@example.test"}
	out, e := cmd.Output()
	if e != nil {
		t.Fatalf("fixture git failed: %v", e)
	}
	return out
}
func makeSourceRepo(t *testing.T, b artifact.GitHubBinding, extra ...int) sourceRepo {
	t.Helper()
	r := sourceRepo{root: t.TempDir(), binding: b, blobs: map[string][]byte{}, entries: []map[string]any{}}
	fixtureGit(t, r.root, "init", "--template=", "--object-format=sha1", "-b", "main")
	if e := os.MkdirAll(filepath.Join(r.root, "nested"), 0700); e != nil {
		t.Fatal(e)
	}
	for path, data := range map[string][]byte{"nested/source.txt": []byte("private synthetic source " + b.Owner + "\n"), "binary.bin": {0, 1, 2, 255}, "script.sh": []byte("#!/bin/sh\nexit 0\n")} {
		mode := os.FileMode(0600)
		if path == "script.sh" {
			mode = 0700
		}
		if e := os.WriteFile(filepath.Join(r.root, path), data, mode); e != nil {
			t.Fatal(e)
		}
	}
	if len(extra) > 0 {
		dir := filepath.Join(r.root, "inventory")
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
		for i := 0; i < extra[0]; i++ {
			if e := os.WriteFile(filepath.Join(dir, fmt.Sprintf("file-%03d.txt", i)), []byte(fmt.Sprintf("disposable distinct file %d\n", i)), 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	fixtureGit(t, r.root, "add", "-A")
	fixtureGit(t, r.root, "commit", "-m", "fixture pinned source")
	r.commit = strings.TrimSpace(string(fixtureGit(t, r.root, "rev-parse", "HEAD")))
	r.tree = strings.TrimSpace(string(fixtureGit(t, r.root, "rev-parse", "HEAD^{tree}")))
	for _, row := range bytes.Split(fixtureGit(t, r.root, "ls-tree", "-r", "-t", "-l", "-z", "--full-tree", r.tree), []byte{0}) {
		if len(row) == 0 {
			continue
		}
		split := bytes.SplitN(row, []byte{'\t'}, 2)
		if len(split) != 2 {
			t.Fatal("unexpected Git tree record")
		}
		fields := strings.Fields(string(split[0]))
		if len(fields) != 4 {
			t.Fatal("unexpected Git tree metadata")
		}
		entry := map[string]any{"path": string(split[1]), "mode": fields[0], "type": fields[1], "sha": fields[2]}
		if fields[3] != "-" {
			size, e := strconv.ParseInt(fields[3], 10, 64)
			if e != nil {
				t.Fatal(e)
			}
			entry["size"] = size
			r.blobs[fields[2]] = fixtureGit(t, r.root, "cat-file", "blob", fields[2])
		}
		r.entries = append(r.entries, entry)
	}
	return r
}

type githubBrokerFixture struct {
	f                        *brokerFixture
	a, b                     sourceRepo
	provider                 *httptest.Server
	mode                     atomic.Value
	reads, blobs, unexpected atomic.Int64
	onPath                   atomic.Pointer[func(string)]
	policy                   Policy
}

func nativeRepo(r sourceRepo) map[string]any {
	return map[string]any{"id": r.binding.RepositoryID, "full_name": r.binding.Owner + "/" + r.binding.Repository, "owner": map[string]int64{"id": r.binding.OwnerID}, "permissions": map[string]bool{"pull": true}, "disabled": false, "html_url": "https://unapproved.example.test/"}
}
func makeGitHubBrokerFixture(t *testing.T) *githubBrokerFixture {
	t.Helper()
	return makeGitHubBrokerFixtureOn(t, makeBrokerFixture(t))
}

func makeGitHubBrokerFixtureOn(t *testing.T, base *brokerFixture) *githubBrokerFixture {
	t.Helper()
	f := &githubBrokerFixture{f: base}
	f.mode.Store("")
	f.a = makeSourceRepo(t, artifact.GitHubBinding{UserID: 1, AppID: 9, InstallationID: 101, OwnerID: 10, RepositoryID: 1001, Owner: "alice", Repository: "project", Branch: "main"})
	f.b = makeSourceRepo(t, artifact.GitHubBinding{UserID: 2, AppID: 9, InstallationID: 202, OwnerID: 20, RepositoryID: 2002, Owner: "bob", Repository: "project", Branch: "main"})
	f.provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.reads.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != "GET" || r.Header.Get("X-GitHub-Api-Version") == "" {
			f.unexpected.Add(1)
			w.WriteHeader(405)
			return
		}
		var repo sourceRepo
		publication := false
		switch r.Header.Get("Authorization") {
		case "Bearer " + githubAliceToken, "Bearer " + githubAliceRotated:
			repo = f.a
		case "Bearer " + githubPublicationToken:
			repo = f.a
			repo.binding.AppID, repo.binding.InstallationID = 19, 303
			publication = true
		case "Bearer " + githubBobToken:
			repo = f.b
		default:
			w.WriteHeader(401)
			return
		}
		if hook := f.onPath.Load(); hook != nil {
			(*hook)(r.URL.Path)
		}
		mode := f.mode.Load().(string)
		b := repo.binding
		path := r.URL.Path
		send := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		repoInfo := func() map[string]any {
			v := nativeRepo(repo)
			if publication && mode != "read-only-user" {
				v["permissions"] = map[string]bool{"pull": true, "push": true}
			}
			return v
		}
		switch {
		case path == "/user":
			if mode == "duplicate-user" {
				_, _ = w.Write([]byte(fmt.Sprintf(`{"id":999,"ID":%d}`, b.UserID)))
				return
			}
			send(map[string]int64{"id": b.UserID})
		case path == "/user/installations":
			if mode == "revoked" {
				send(map[string]any{"total_count": 0, "installations": []any{}})
				return
			}
			permissions := map[string]string{"metadata": "read", "contents": "read"}
			if publication {
				permissions["contents"], permissions["pull_requests"] = "write", "write"
			}
			if mode == "write-permission" {
				permissions["issues"] = "write"
			}
			app := b.AppID
			if mode == "wrong-app" {
				app++
			}
			send(map[string]any{"total_count": 1, "installations": []any{map[string]any{"id": b.InstallationID, "app_id": app, "account": map[string]int64{"id": b.OwnerID}, "target_id": b.OwnerID, "suspended_at": nil, "permissions": permissions}}})
		case path == fmt.Sprintf("/user/installations/%d/repositories", b.InstallationID):
			send(map[string]any{"total_count": 1, "repositories": []any{repoInfo()}})
		case path == "/repos/"+b.Owner+"/"+b.Repository:
			v := repoInfo()
			if mode == "wrong-repo" {
				v["id"] = 99999
			}
			send(v)
		case path == "/repos/"+b.Owner+"/"+b.Repository+"/git/ref/heads/"+b.Branch:
			send(map[string]any{"ref": "refs/heads/" + b.Branch, "object": map[string]string{"type": "commit", "sha": repo.commit}})
		case strings.HasPrefix(path, "/repos/"+b.Owner+"/"+b.Repository+"/compare/"):
			// Any commit other than the fixture tip is outside this fixture's approved history.
			w.WriteHeader(404)
		case path == "/repos/"+b.Owner+"/"+b.Repository+"/git/commits/"+repo.commit:
			send(map[string]any{"sha": repo.commit, "tree": map[string]string{"sha": repo.tree}})
		case path == "/repos/"+b.Owner+"/"+b.Repository+"/git/trees/"+repo.tree && r.URL.Query().Get("recursive") == "1":
			send(map[string]any{"sha": repo.tree, "truncated": false, "tree": repo.entries})
		case strings.HasPrefix(path, "/repos/"+b.Owner+"/"+b.Repository+"/git/blobs/"):
			f.blobs.Add(1)
			sha := strings.TrimPrefix(path, "/repos/"+b.Owner+"/"+b.Repository+"/git/blobs/")
			data, ok := repo.blobs[sha]
			if !ok {
				f.unexpected.Add(1)
				w.WriteHeader(404)
				return
			}
			send(map[string]any{"sha": sha, "encoding": "base64", "content": base64.StdEncoding.EncodeToString(data), "size": len(data)})
		default:
			f.unexpected.Add(1)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.provider.Close)
	roots := x509.NewCertPool()
	roots.AddCert(f.provider.Certificate())
	f.policy = f.f.b.policy
	f.policy.Bindings = append(f.policy.Bindings, Binding{Provider: "github-app", Name: "github-personal", Label: "GitHub source", Audience: "https://api.github.com", Mappings: []Mapping{
		{OwnerID: f.f.alice.Owner, TeamID: f.f.alice.Team, Subject: "1", GitHubRepositories: []artifact.GitHubBinding{f.a.binding}},
		{OwnerID: f.f.bob.Owner, TeamID: f.f.bob.Team, Subject: "2", GitHubRepositories: []artifact.GitHubBinding{f.b.binding}},
	}})
	broker, e := newBroker(f.f.db, f.f.secretStore(), f.policy, f.f.b.http.Transport)
	if e != nil {
		t.Fatal(e)
	}
	broker.github = artifact.NewGitHubFixtureMaterializer(f.provider.URL, roots)
	if broker.github == nil {
		t.Fatal("invalid TLS fixture")
	}
	t.Cleanup(broker.github.Close)
	f.f.b = broker
	return f
}
func (f *githubBrokerFixture) put(t *testing.T, scope model.Scope, rev int64, token string) {
	t.Helper()
	v, e := f.f.b.Put(t.Context(), scope, "github-personal", rev, token)
	if e != nil || v.Revision != rev+1 || v.State != "connected" {
		t.Fatal("GitHub source connection refused", e)
	}
	raw, _ := json.Marshal(v)
	if bytes.Contains(raw, []byte(token)) || strings.Contains(string(raw), "installationId") {
		t.Fatal("credential or internal binding exposed")
	}
}
func (f *githubBrokerFixture) claim(t *testing.T, scope model.Scope, repo sourceRepo, commit string) SourceStageRef {
	t.Helper()
	return f.claimPrompt(t, scope, repo, commit, "Fixed disposable source task")
}

func (f *githubBrokerFixture) claimPrompt(t *testing.T, scope model.Scope, repo sourceRepo, commit, prompt string) SourceStageRef {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"Title": "Synthetic source", "Prompt": prompt, "Repository": "https://github.com/" + repo.binding.Owner + "/" + repo.binding.Repository, "RepositoryCommit": commit, "TeamID": scope.Team.String(), "ProfileID": f.f.profile.ID.String()})
	var s model.Session
	if e := json.Unmarshal(f.f.request(t, scope, "POST", "/odata/Sessions", string(body), 201), &s); e != nil || s.EnvironmentDigest == "" {
		t.Fatal("fixture session failed", e)
	}
	var exec model.Execution
	if e := f.f.db.Take(&exec, "session_id = ?", s.ID).Error; e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	ref := SourceStageRef{ExecutionID: exec.ID, SessionID: s.ID, HolderID: uuid.New(), Fence: 1, Binding: f.f.bind}
	for _, op := range []func() error{
		func() error { return f.f.db.Model(&s).Update("status", model.Running).Error },
		func() error {
			return f.f.db.Model(&exec).Updates(map[string]any{"status": model.Running, "started_at": now}).Error
		},
		func() error {
			return f.f.db.Create(&model.WorkerLease{ExecutionID: exec.ID, SessionID: s.ID, HolderID: ref.HolderID, Fence: ref.Fence, OwnerID: &scope.Owner, TeamID: &scope.Team, Adapter: model.KubernetesProbeAdapter, Binding: ref.Binding, Phase: "starting", ExpiresAt: now.Add(3 * time.Minute), Deadline: now.Add(4 * time.Minute)}).Error
		},
	} {
		if e := op(); e != nil {
			t.Fatal(e)
		}
	}
	return ref
}
func (f *githubBrokerFixture) complete(t *testing.T, ref SourceStageRef) {
	t.Helper()
	now := time.Now().UTC()
	started := now.Add(-time.Second)
	for _, op := range []func() error{
		func() error {
			return f.f.db.Model(&model.Session{}).Where("id = ?", ref.SessionID).Update("status", model.Succeeded).Error
		},
		func() error {
			return f.f.db.Model(&model.Execution{}).Where("id = ?", ref.ExecutionID).Updates(map[string]any{"status": model.Succeeded, "finished_at": now}).Error
		},
		func() error {
			return f.f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", ref.ExecutionID).Updates(map[string]any{"phase": "terminal", "result": model.Succeeded, "work_started_at": started}).Error
		},
		func() error {
			return f.f.db.Create(&model.ExternalWorkload{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, Binding: ref.Binding, LaunchFence: ref.Fence, Namespace: "synthetic", NamespaceUID: uuid.NewString(), Name: "fixture-" + uuid.NewString(), PodUID: uuid.NewString(), PlanDigest: strings.Repeat("a", 64), RunSeconds: 60, PlannedAt: started, BoundAt: &started, ActivatedAt: &started, TerminalObservedAt: &now, TerminalDigest: strings.Repeat("b", 64), ContainerID: "fixture://" + ref.ExecutionID.String(), ContainerStartedAt: &started, ContainerFinishedAt: &now, ContainerPhase: "Succeeded", ContainerExitCode: 0, CleanupConfirmedAt: &now}).Error
		},
	} {
		if e := op(); e != nil {
			t.Fatal(e)
		}
	}
}
func (f *githubBrokerFixture) mutate(t *testing.T, fn func(*gorm.DB) error) {
	t.Helper()
	if e := f.f.db.Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		return fn(tx)
	}); e != nil {
		t.Fatal(e)
	}
}
func stageEmpty(t *testing.T, parent string) {
	t.Helper()
	entries, e := os.ReadDir(parent)
	if e != nil || len(entries) != 0 {
		t.Fatal("unauthorized stage remains", e)
	}
}

func TestBrokerGitHubNativeIdentityAndCurrentCredential(t *testing.T) {
	f := makeGitHubBrokerFixture(t)
	b := f.f.b
	for _, mode := range []string{"revoked", "write-permission", "wrong-app", "wrong-repo", "duplicate-user"} {
		f.mode.Store(mode)
		if _, e := b.Put(t.Context(), f.f.alice, "github-personal", 0, githubAliceToken); e == nil {
			t.Fatal("invalid GitHub application accepted", mode)
		}
	}
	f.mode.Store("")
	if _, e := b.Put(t.Context(), f.f.alice, "github-personal", 0, githubBobToken); !errors.Is(e, ErrIdentity) {
		t.Fatal("foreign user credential accepted", e)
	}
	if _, e := b.Put(t.Context(), f.f.alice, "github-personal", 0, "ghs_installation_token_not_user"); !errors.Is(e, ErrIdentity) {
		t.Fatal("installation-only token accepted", e)
	}
	if f.f.v.count() != 0 {
		t.Fatal("invalid credential persisted")
	}
	f.put(t, f.f.alice, 0, githubAliceToken)
	f.put(t, f.f.bob, 0, githubBobToken)
	if _, e := b.Test(t.Context(), f.f.alice, "github-personal", 1); e != nil {
		t.Fatal("connection verification failed", e)
	}
	resolver := b.GitHubCredentials()
	var ref artifact.RepositoryCredentialRef
	if e := f.f.db.Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		var e error
		ref, e = resolver.Current(t.Context(), tx, f.f.alice, f.a.binding)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	token, e := resolver.Read(t.Context(), f.f.alice, ref)
	if e != nil || token != githubAliceToken {
		t.Fatal("wrong native credential resolution", e)
	}
	reads := f.f.v.readCount()
	if _, e = resolver.Read(t.Context(), f.f.bob, ref); !errors.Is(e, ErrDenied) || f.f.v.readCount() != reads {
		t.Fatal("foreign credential read", e)
	}
	if e = f.f.db.Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		_, e := resolver.Current(t.Context(), tx, f.f.alice, f.b.binding)
		return e
	}); !errors.Is(e, ErrDenied) {
		t.Fatal("foreign repo credential resolved", e)
	}
	f.put(t, f.f.alice, 1, githubAliceRotated)
	reads = f.f.v.readCount()
	if _, e = resolver.Read(t.Context(), f.f.alice, ref); !errors.Is(e, ErrDenied) || f.f.v.readCount() != reads {
		t.Fatal("retired generation read", e)
	}
	f.mode.Store("revoked")
	if _, e = b.Test(t.Context(), f.f.alice, "github-personal", 2); e == nil {
		t.Fatal("revoked installation tested as connected")
	}
	// Generic trusted MCP grants cannot use the source connection.
	refExec := f.f.execution(t, f.f.alice)
	if _, e = b.Mint(t.Context(), refExec, "github-personal", "read-check"); !errors.Is(e, ErrDenied) {
		t.Fatal("source credential exposed as generic operation", e)
	}
	if f.unexpected.Load() != 0 || f.blobs.Load() != 0 {
		t.Fatal("unexpected enrollment provider activity")
	}
}

func TestBrokerGitHubStageTransferAndEncryptedArtifact(t *testing.T) {
	f := makeGitHubBrokerFixture(t)
	b := f.f.b
	f.put(t, f.f.alice, 0, githubAliceToken)
	f.put(t, f.f.bob, 0, githubBobToken)
	claim := f.claim(t, f.f.alice, f.a, f.a.commit)
	parent := t.TempDir()
	stage, e := b.StageGitHubSource(t.Context(), claim, parent, artifact.DefaultLimits(), nil)
	if e != nil {
		t.Fatal("authorized pinned source staging failed", e)
	}
	t.Cleanup(func() { _ = stage.Close() })
	if stage.Proof().GitTree != f.a.tree || stage.ArtifactSource() != nil {
		t.Fatal("source proof mismatch")
	}
	var wire bytes.Buffer
	proof, e := b.WriteStagedSource(t.Context(), claim, stage, &wire, nil)
	if e != nil || proof != stage.Proof() {
		t.Fatal("authorized staged handoff failed", e)
	}
	if stage.ArtifactSource() == nil || stage.ArtifactSource().Authorization().Commit() != f.a.commit {
		t.Fatal("handed-off source missing")
	}
	var receipt model.SourceStageReceipt
	if e = f.f.db.Take(&receipt, "execution_id = ?", claim.ExecutionID).Error; e != nil || receipt.State != sourceHandedOff || receipt.HandedOffAt == nil || receiptDeliveredProof(receipt) != proof || receipt.Attempts != 1 {
		t.Fatal("durable handoff proof missing", e)
	}
	serialized, _ := json.Marshal(receipt)
	if bytes.Contains(serialized, []byte(githubAliceToken)) || bytes.Contains(serialized, []byte(parent)) {
		t.Fatal("private token or staging path stored")
	}
	var duplicate bytes.Buffer
	if _, e = b.WriteStagedSource(t.Context(), claim, stage, &duplicate, nil); e == nil || duplicate.Len() != 0 || stage.ArtifactSource() == nil {
		t.Fatal("duplicate handoff or destroyed completed source", e)
	}

	// The trusted receiver uses the independently returned proof, not data
	// supplied by the workload. No credentials or .git enter its workspace.
	dest, e := artifact.MaterializeSnapshotTransfer(t.Context(), t.TempDir(), &wire, proof, artifact.DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dest) })
	data, e := os.ReadFile(filepath.Join(dest, "nested", "source.txt"))
	if e != nil || !strings.Contains(string(data), "alice") {
		t.Fatal("wrong repository source", e)
	}
	if _, e = os.Stat(filepath.Join(dest, ".git")); !os.IsNotExist(e) {
		t.Fatal("Git credentials/config transferred")
	}
	if e = os.WriteFile(filepath.Join(dest, "nested", "source.txt"), []byte("synthetic reviewed edit\n"), 0600); e != nil {
		t.Fatal(e)
	}
	stopped, e := artifact.Capture(t.Context(), dest, artifact.DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	// Only a trusted writer-stopped fixture receipt, not a real K8s agent;
	// production dispatch remains deliberately unwired.
	f.complete(t, claim)
	var key [32]byte
	_, _ = rand.Read(key[:])
	store, e := artifact.NewResultStore(f.f.db, artifact.ResultKeyring{Active: "fixture-key", Keys: map[string][]byte{"fixture-key": key[:]}}, b.github, b.GitHubCredentials(), artifact.DefaultResultConfig())
	if e != nil {
		t.Fatal(e)
	}
	// A corrupted durable stage proof or different actual launch fence
	// cannot be relabeled as the trusted source of the artifact.
	f.mutate(t, func(tx *gorm.DB) error {
		return tx.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", claim.ExecutionID).Update("wire_sha256", strings.Repeat("0", 64)).Error
	})
	if _, e = b.SaveStagedExecutionArtifact(t.Context(), store, claim, stage, stopped, nil, nil); !errors.Is(e, ErrDenied) {
		t.Fatal("corrupted source receipt accepted", e)
	}
	f.mutate(t, func(tx *gorm.DB) error {
		return tx.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", claim.ExecutionID).Update("wire_sha256", proof.WireSHA256).Error
	})
	f.mutate(t, func(tx *gorm.DB) error {
		return tx.Model(&model.ExternalWorkload{}).Where("execution_id = ?", claim.ExecutionID).Update("launch_fence", claim.Fence+1).Error
	})
	if _, e = b.SaveStagedExecutionArtifact(t.Context(), store, claim, stage, stopped, nil, nil); !errors.Is(e, ErrDenied) {
		t.Fatal("foreign launch fence accepted", e)
	}
	f.mutate(t, func(tx *gorm.DB) error {
		return tx.Model(&model.ExternalWorkload{}).Where("execution_id = ?", claim.ExecutionID).Update("launch_fence", claim.Fence).Error
	})
	if _, e = b.SaveStagedExecutionArtifact(t.Context(), store, claim, stage, stopped, []byte("synthetic test completed "+githubAliceToken), nil); e != nil {
		t.Fatal("encrypted result save failed", e)
	}
	result, e := store.Get(t.Context(), f.f.alice, claim.ExecutionID)
	if e != nil || result.BaseCommit != f.a.commit || result.BaseTree != f.a.tree || len(result.Patch) == 0 || !result.TestOutputRedacted || strings.Contains(result.TestOutput, githubAliceToken) {
		t.Fatal("retrieved source result invalid", e)
	}
	patchPath := filepath.Join(t.TempDir(), "received.patch")
	if e = os.WriteFile(patchPath, result.Patch, 0600); e != nil {
		t.Fatal(e)
	}
	fixtureGit(t, f.a.root, "apply", "--check", "--index", patchPath)
	fixtureGit(t, f.a.root, "apply", "--index", patchPath)
	if got := strings.TrimSpace(string(fixtureGit(t, f.a.root, "write-tree"))); got != result.ResultTree {
		t.Fatal("native source/result patch did not apply")
	}
	before := f.f.v.readCount()
	if _, e = store.Get(t.Context(), f.f.bob, claim.ExecutionID); !errors.Is(e, artifact.ErrArtifactDenied) || f.f.v.readCount() != before {
		t.Fatal("foreign result accessed native credential", e)
	}
	// A fresh generation for the same verified GitHub user can read the
	// historical artifact, but removing upstream access cannot.
	f.put(t, f.f.alice, 1, githubAliceRotated)
	if _, e = store.Get(t.Context(), f.f.alice, claim.ExecutionID); e != nil {
		t.Fatal("fresh valid credential unable to retrieve artifact", e)
	}
	f.mode.Store("revoked")
	if out, e := store.Get(t.Context(), f.f.alice, claim.ExecutionID); !errors.Is(e, artifact.ErrArtifactDenied) || len(out.Patch) != 0 {
		t.Fatal("revoked upstream repository still delivered", e)
	}
	if f.unexpected.Load() != 0 {
		t.Fatal("unexpected upstream GitHub write or foreign endpoint")
	}
}

func TestBrokerGitHubStageRevocationAndClaimBoundaries(t *testing.T) {
	f := makeGitHubBrokerFixture(t)
	b := f.f.b
	f.put(t, f.f.alice, 0, githubAliceToken)
	parent := t.TempDir()
	valid := f.claim(t, f.f.alice, f.a, f.a.commit)
	reads, provider := f.f.v.readCount(), f.reads.Load()
	bad := valid
	bad.HolderID = uuid.New()
	stale := valid
	stale.Fence++
	wrongRepo := f.claim(t, f.f.alice, f.b, f.b.commit)
	for _, claim := range []SourceStageRef{bad, stale, wrongRepo} {
		if _, e := b.StageGitHubSource(t.Context(), claim, parent, artifact.DefaultLimits(), nil); !errors.Is(e, ErrDenied) {
			t.Fatal("unapproved staging accepted", e)
		}
	}
	if f.f.v.readCount() != reads || f.reads.Load() != provider {
		t.Fatal("invalid claim reached vault/provider")
	}
	noWorkspace := func() { stageEmpty(t, parent) }
	noWorkspace()
	// Current app access but pinned commit is outside the approved ref.
	wrongCommit := f.claim(t, f.f.alice, f.a, strings.Repeat("0", 40))
	blobs := f.blobs.Load()
	if _, e := b.StageGitHubSource(t.Context(), wrongCommit, parent, artifact.DefaultLimits(), nil); !errors.Is(e, ErrDenied) || f.blobs.Load() != blobs {
		t.Fatal("unapproved pin fetched blobs", e)
	}
	noWorkspace()
	// Revoke local membership at the tree response, before any blob requests.
	hook := func(path string) {
		if strings.Contains(path, "/git/trees/") {
			f.onPath.Store(nil)
			f.mutate(t, func(tx *gorm.DB) error {
				return tx.Where("user_id = ? AND team_id = ?", f.f.alice.Owner, f.f.alice.Team).Delete(&model.Membership{}).Error
			})
		}
	}
	f.onPath.Store(&hook)
	if _, e := b.StageGitHubSource(t.Context(), valid, parent, artifact.DefaultLimits(), nil); !errors.Is(e, ErrDenied) || f.blobs.Load() != blobs {
		t.Fatal("revoked stage continued to blobs", e)
	}
	noWorkspace()
	f.mutate(t, func(tx *gorm.DB) error {
		return tx.Create(&model.Membership{UserID: f.f.alice.Owner, TeamID: f.f.alice.Team, ManualRole: model.TeamMember}).Error
	})
	stage, e := b.StageGitHubSource(t.Context(), valid, parent, artifact.DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	// Rotation invalidates the exact staged generation before source transfer.
	f.put(t, f.f.alice, 1, githubAliceRotated)
	reads = f.f.v.readCount()
	var out bytes.Buffer
	if _, e = b.WriteStagedSource(t.Context(), valid, stage, &out, nil); !errors.Is(e, ErrDenied) || out.Len() != 0 || f.f.v.readCount() != reads {
		t.Fatal("stale stage transferred or reached old vault generation", e)
	}
	noWorkspace()
	// A newer stage is valid, but once create intent is recorded it is too
	// late for this pre-launch interface to deliver source.
	stage, e = b.StageGitHubSource(t.Context(), valid, parent, artifact.DefaultLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	f.mutate(t, func(tx *gorm.DB) error {
		return tx.Create(&model.ExternalWorkload{ExecutionID: valid.ExecutionID, SessionID: valid.SessionID, Binding: valid.Binding, LaunchFence: valid.Fence, Namespace: "synthetic", NamespaceUID: uuid.NewString(), Name: "fixture-" + uuid.NewString(), PlanDigest: "synthetic", RunSeconds: 60, PlannedAt: now, CreateRequestedAt: &now}).Error
	})
	out.Reset()
	if _, e = b.WriteStagedSource(t.Context(), valid, stage, &out, nil); !errors.Is(e, ErrDenied) || out.Len() != 0 {
		t.Fatal("post-create stage handoff accepted", e)
	}
	noWorkspace()
}

func TestBrokerGitHubStageScopedEpoch(t *testing.T) {
	f := makeGitHubBrokerFixture(t)
	b := f.f.b
	f.put(t, f.f.alice, 0, githubAliceToken)
	f.put(t, f.f.bob, 0, githubBobToken)
	operator := model.User{ID: uuid.New(), Issuer: "https://identity.example.test", Subject: "source-epoch-admin", Email: "source-epoch-admin@example.test", PlatformAdmin: true}
	combinedMust(t, f.f.db.Create(&operator).Error)
	accessStore := access.New(f.f.db)
	parent := t.TempDir()
	claim := f.claim(t, f.f.alice, f.a, f.a.commit)
	stage, e := b.StageGitHubSource(t.Context(), claim, parent, artifact.DefaultLimits(), nil)
	combinedMust(t, e)
	defer stage.Close()
	combinedMust(t, accessStore.SetManualRole(t.Context(), operator.ID, f.f.bob.Team, f.f.bob.Owner, model.TeamAdmin))
	var wire bytes.Buffer
	got, e := b.WriteStagedSource(t.Context(), claim, stage, &wire, nil)
	if e != nil || got != stage.Proof() || wire.Len() == 0 {
		t.Fatal("unrelated role change invalidated authorized source", e)
	}
	// A genuine remove/re-add between staging and handoff invalidates the
	// previous receipt even though current membership is valid again.
	replay := f.claim(t, f.f.alice, f.a, f.a.commit)
	oldStage, e := b.StageGitHubSource(t.Context(), replay, parent, artifact.DefaultLimits(), nil)
	combinedMust(t, e)
	defer oldStage.Close()
	combinedMust(t, accessStore.SetManualRole(t.Context(), operator.ID, f.f.alice.Team, f.f.alice.Owner, ""))
	combinedMust(t, accessStore.SetManualRole(t.Context(), operator.ID, f.f.alice.Team, f.f.alice.Owner, model.TeamMember))
	before := f.f.v.readCount()
	var denied bytes.Buffer
	if _, e = b.WriteStagedSource(t.Context(), replay, oldStage, &denied, nil); !errors.Is(e, ErrDenied) || denied.Len() != 0 || f.f.v.readCount() != before {
		t.Fatal("old staged source revived after re-grant", e)
	}
}

func TestBrokerGitHubPolicyRequiresExactNativeMapping(t *testing.T) {
	scope := model.Scope{Owner: uuid.New(), Team: uuid.New()}
	repo := artifact.GitHubBinding{UserID: 1, AppID: 2, InstallationID: 3, OwnerID: 4, RepositoryID: 5, Owner: "fixture", Repository: "source", Branch: "main"}
	base := Binding{Provider: "github-app", Audience: "https://api.github.com", Name: "github-source", Label: "GitHub", Mappings: []Mapping{{OwnerID: scope.Owner, TeamID: scope.Team, Subject: "1", GitHubRepositories: []artifact.GitHubBinding{repo}}}}
	if e := (Policy{Bindings: []Binding{base}}).validate(); e != nil {
		t.Fatal(e)
	}
	for i, mutate := range []func(*Binding){
		func(b *Binding) { b.Audience = "https://other.example.test" },
		func(b *Binding) { b.MCPBinding = "arbitrary-proxy" },
		func(b *Binding) { b.Operations = map[string]string{"write": "/issue"} },
		func(b *Binding) { b.Mappings[0].Subject = "2" },
		func(b *Binding) { b.Mappings[0].Team = "unverified" },
		func(b *Binding) { b.Mappings[0].GitHubRepositories = nil },
		func(b *Binding) { b.Mappings[0].GitHubRepositories[0].Branch = "../outside" },
	} {
		c := base
		c.Mappings = append([]Mapping(nil), base.Mappings...)
		c.Mappings[0].GitHubRepositories = append([]artifact.GitHubBinding(nil), repo)
		mutate(&c)
		if e := (Policy{Bindings: []Binding{c}}).validate(); !errors.Is(e, ErrInvalid) {
			t.Fatal("invalid native policy accepted", i, e)
		}
	}
	second := base
	second.Name = "other-source"
	if e := (Policy{Bindings: []Binding{base, second}}).validate(); !errors.Is(e, ErrInvalid) {
		t.Fatal("ambiguous repo credential policy accepted", e)
	}
}

func TestBrokerGitHubDurableReservationRecoveryAndCap(t *testing.T) {
	f := makeGitHubBrokerFixture(t)
	b := f.f.b
	f.put(t, f.f.alice, 0, githubAliceToken)
	ref := f.claim(t, f.f.alice, f.a, f.a.commit)
	limits := artifact.DefaultLimits()
	reads, provider := f.f.v.readCount(), f.reads.Load()
	first, stage1, _, e := b.reserveSource(t.Context(), ref, limits)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, _, e = b.reserveSource(t.Context(), ref, limits); !errors.Is(e, ErrConflict) {
		t.Fatal("concurrent staging allowed", e)
	}
	f.mutate(t, func(tx *gorm.DB) error {
		return tx.Model(&model.SourceStageReceipt{}).Where("execution_id = ?", ref.ExecutionID).Update("reserved_until", time.Now().UTC().Add(-time.Second)).Error
	})
	_, stage2, _, e := b.reserveSource(t.Context(), ref, limits)
	if e != nil || stage2 == stage1 {
		t.Fatal("expired reservation not recovered", e)
	}
	if e = b.sourceStageGuard(first, stage1, sourceStaging)(t.Context()); !errors.Is(e, ErrDenied) {
		t.Fatal("stale stage still valid", e)
	}
	b.failSource(ref.ExecutionID, stage1)
	var row model.SourceStageReceipt
	if e = f.f.db.Take(&row, "execution_id = ?", ref.ExecutionID).Error; e != nil || row.StageID != stage2 || row.State != sourceStaging || row.Attempts != 2 {
		t.Fatal("old holder cleared new receipt", e)
	}
	b.failSource(ref.ExecutionID, stage2)
	// A takeover with a higher fence can recover the same execution, but its
	// source attempt budget is not reset.
	newer := ref
	newer.Fence++
	f.mutate(t, func(tx *gorm.DB) error {
		return tx.Model(&model.WorkerLease{}).Where("execution_id = ?", ref.ExecutionID).Update("fence", newer.Fence).Error
	})
	if _, _, _, e = b.reserveSource(t.Context(), ref, limits); !errors.Is(e, ErrDenied) {
		t.Fatal("old fence could reserve", e)
	}
	for i := 3; i <= int(maximumSourceStageAttempts); i++ {
		_, stage, _, e := b.reserveSource(t.Context(), newer, limits)
		if e != nil {
			t.Fatal(e)
		}
		b.failSource(ref.ExecutionID, stage)
	}
	if _, _, _, e = b.reserveSource(t.Context(), newer, limits); !errors.Is(e, ErrDenied) {
		t.Fatal("takeover reset attempt cap", e)
	}
	if f.f.v.readCount() != reads || f.reads.Load() != provider {
		t.Fatal("metadata-only reservation touched provider")
	}
}

func TestBrokerGitHubBoundedLargerStage(t *testing.T) {
	f := makeGitHubBrokerFixture(t)
	f.a = makeSourceRepo(t, f.a.binding, 128)
	f.put(t, f.f.alice, 0, githubAliceToken)
	claim := f.claim(t, f.f.alice, f.a, f.a.commit)
	now := time.Now()
	stage, e := f.f.b.StageGitHubSource(t.Context(), claim, t.TempDir(), artifact.DefaultLimits(), nil)
	if e != nil {
		t.Fatal("bounded larger stage failed", e)
	}
	defer stage.Close()
	elapsed := time.Since(now)
	if stage.Proof().Files != 131 || stage.Proof().GitTree != f.a.tree || f.blobs.Load() != 131 {
		t.Fatal("wrong larger stage inventory or duplicate blob requests")
	}
	var wire bytes.Buffer
	if proof, e := f.f.b.WriteStagedSource(t.Context(), claim, stage, &wire, nil); e != nil || proof != stage.Proof() {
		t.Fatal("bounded larger stage handoff failed", e)
	}
	if f.unexpected.Load() != 0 {
		t.Fatal("unexpected provider request")
	}
	t.Logf("131 unique files staged with current local authorization in %s, handoff total %s on disposable DB/TLS fixture.", elapsed, time.Since(now))
}

func TestBrokerGitHubPolicyPreservesLegacyGenericDigest(t *testing.T) {
	f := makeBrokerFixture(t)
	old := f.b.policy.Bindings[0]
	var selected Mapping
	for _, m := range old.Mappings {
		if m.OwnerID == f.alice.Owner && m.TeamID == f.alice.Team {
			selected = m
		}
	}
	type legacyMapping struct {
		OwnerID uuid.UUID `json:"ownerId"`
		TeamID  uuid.UUID `json:"teamId"`
		Subject string    `json:"subject"`
		Team    string    `json:"upstreamTeam"`
	}
	type legacyBinding struct {
		MCPBinding   string            `json:"mcpBinding"`
		Name         string            `json:"name"`
		Label        string            `json:"label"`
		Audience     string            `json:"audience"`
		IdentityPath string            `json:"identityPath"`
		Operations   map[string]string `json:"operations"`
		Mappings     []legacyMapping   `json:"mappings"`
	}
	previous := legacyBinding{MCPBinding: old.MCPBinding, Name: old.Name, Label: old.Label, Audience: old.Audience, IdentityPath: old.IdentityPath, Operations: old.Operations, Mappings: []legacyMapping{{selected.OwnerID, selected.TeamID, selected.Subject, selected.Team}}}
	raw, e := json.Marshal(previous)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	proof, e := f.b.policy.approval(f.alice, old.Name)
	if e != nil || proof.digest != hex.EncodeToString(sum[:]) {
		t.Fatal("valid old generic credential policy digest changed", e)
	}
}
