package artifact

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// A real TLS transport to a disposable fake GitHub provider. Every accepted
// POST must be the exact typed plan body. It witnesses lost replies after
// accepted writes without touching a real repository, token or account.
type publicationWriteFixture struct {
	mu           sync.Mutex
	plan         publicationExecutionPlan
	installation publicationInstallation
	stored       map[int]bool
	posts        map[int]int
	lost         map[publicationStepKind]bool
	dropBefore   map[publicationStepKind]bool
	hook         func(publicationStep)
	mode         string
	unexpected   int
	requests     int
}

func newPublicationWriteFixture(t *testing.T, plan publicationExecutionPlan, installation publicationInstallation) (*publicationWriteFixture, *publicationGitHub) {
	t.Helper()
	f := &publicationWriteFixture{plan: plan, installation: installation, stored: map[int]bool{}, posts: map[int]int{}, lost: map[publicationStepKind]bool{}, dropBefore: map[publicationStepKind]bool{}}
	srv := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	provider := newPublicationGitHub(srv.URL, roots)
	t.Cleanup(provider.Close)
	return f, provider
}
func (f *publicationWriteFixture) setMode(mode string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode = mode
}
func (f *publicationWriteFixture) lose(kind publicationStepKind) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lost[kind] = true
}
func (f *publicationWriteFixture) counts() (map[int]int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[int]int{}
	for k, v := range f.posts {
		out[k] = v
	}
	return out, f.unexpected
}
func (f *publicationWriteFixture) repo() map[string]any {
	b := f.plan.intent.Write
	return map[string]any{"id": b.RepositoryID, "full_name": b.Owner + "/" + b.Repository, "owner": map[string]any{"id": b.OwnerID}, "disabled": false}
}
func (f *publicationWriteFixture) pull(step publicationStep) map[string]any {
	r := step.body.(publicationPullRequest)
	draft := r.Draft
	if f.mode == "not-draft" {
		draft = false
	}
	bot := f.plan.actor.BotUserID
	if f.mode == "wrong-pull-author" {
		bot = f.plan.intent.Write.UserID
	}
	base := f.plan.intent.Review.BaseCommit
	if f.mode == "changed-pr-base" {
		base = f.plan.commit.SHA
	}
	return map[string]any{"number": 42, "state": "open", "draft": draft, "merged_at": nil, "title": r.Title, "body": r.Body, "user": map[string]any{"id": bot, "login": f.plan.actor.Slug + "[bot]"}, "head": map[string]any{"ref": r.Head, "sha": f.plan.commit.SHA, "repo": f.repo()}, "base": map[string]any{"ref": r.Base, "sha": base, "repo": f.repo()}}
}
func (f *publicationWriteFixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	w.Header().Set("Content-Type", "application/json")
	send := func(status int, v any) { w.WriteHeader(status); _ = json.NewEncoder(w).Encode(v) }
	bad := func() { f.unexpected++; w.WriteHeader(400) }
	if r.Header.Get("Authorization") != "Bearer "+f.installation.token || r.Header.Get("X-GitHub-Api-Version") != githubAPIVersion {
		bad()
		return
	}
	b := f.plan.intent.Write
	path := b.repositoryPath()
	if r.Method == http.MethodPost {
		raw, e := io.ReadAll(io.LimitReader(r.Body, 16<<20))
		if e != nil {
			bad()
			return
		}
		for _, step := range f.plan.steps {
			if r.URL.Path != publicationStepPath(b, step.Descriptor.Kind) {
				continue
			}
			expected, _ := json.Marshal(step.body)
			if !bytes.Equal(raw, expected) {
				continue
			}
			d := step.Descriptor
			if f.stored[d.Ordinal] {
				bad()
				return
			}
			f.posts[d.Ordinal]++
			if f.dropBefore[d.Kind] {
				delete(f.dropBefore, d.Kind)
				panic(http.ErrAbortHandler)
			}
			f.stored[d.Ordinal] = true
			if f.hook != nil {
				f.hook(step)
			}
			if f.lost[d.Kind] {
				delete(f.lost, d.Kind)
				panic(http.ErrAbortHandler)
			}
			if d.Kind == pubPull {
				send(201, f.pull(step))
				return
			}
			if d.Kind == pubBranch {
				send(201, map[string]any{"ref": "refs/heads/" + f.plan.intent.Review.HeadBranch, "object": map[string]any{"sha": d.ExpectedSHA, "type": "commit"}})
				return
			}
			send(201, map[string]any{"sha": d.ExpectedSHA})
			return
		}
		bad()
		return
	}
	if r.Method != http.MethodGet {
		bad()
		return
	}
	if r.URL.Path == path+"/git/ref/heads/"+f.plan.intent.Review.Source.Branch {
		sha := f.plan.intent.Review.BaseCommit
		if f.mode == "moved-base" {
			sha = f.plan.commit.SHA
		}
		send(200, map[string]any{"ref": "refs/heads/" + f.plan.intent.Review.Source.Branch, "object": map[string]any{"type": "commit", "sha": sha}})
		return
	}
	for _, step := range f.plan.steps {
		d := step.Descriptor
		want := publicationStepPath(b, d.Kind) + "/" + d.ExpectedSHA
		if d.Kind == pubBranch {
			want = path + "/git/ref/heads/" + f.plan.intent.Review.HeadBranch
		}
		if d.Kind == pubPull {
			want = path + "/pulls"
		}
		if r.URL.Path != want {
			continue
		}
		if d.Kind == pubPull {
			q := r.URL.Query()
			if q.Get("head") != b.Owner+":"+f.plan.intent.Review.HeadBranch || q.Get("base") != f.plan.intent.Review.Source.Branch || q.Get("state") != "all" || q.Get("per_page") != "100" {
				bad()
				return
			}
			if !f.stored[d.Ordinal] {
				send(200, []any{})
				return
			}
			pull := f.pull(step)
			items := []any{pull}
			if f.mode == "duplicate-pull" {
				items = append(items, pull)
			}
			send(200, items)
			return
		}
		if !f.stored[d.Ordinal] {
			w.WriteHeader(404)
			return
		}
		switch d.Kind {
		case pubBlob:
			body := step.body.(publicationBlobRequest)
			decoded, _ := base64.StdEncoding.DecodeString(body.Content)
			content := body.Content
			if f.mode == "wrong-blob" {
				content = base64.StdEncoding.EncodeToString([]byte("different"))
			}
			send(200, map[string]any{"sha": d.ExpectedSHA, "encoding": "base64", "content": content, "size": len(decoded)})
		case pubTree:
			body := step.body.(publicationTreeRequest)
			send(200, map[string]any{"sha": d.ExpectedSHA, "tree": body.Tree, "truncated": f.mode == "truncated-tree"})
		case pubCommit:
			body := step.body.(publicationCommitRequest)
			parent := body.Parents[0]
			if f.mode == "wrong-parent" {
				parent = d.ExpectedSHA
			}
			send(200, map[string]any{"sha": d.ExpectedSHA, "message": body.Message, "tree": map[string]any{"sha": body.Tree}, "parents": []any{map[string]any{"sha": parent}}, "author": body.Author, "committer": body.Committer})
		case pubBranch:
			sha := d.ExpectedSHA
			if f.mode == "branch-conflict" {
				sha = f.plan.intent.Review.BaseCommit
			}
			send(200, map[string]any{"ref": "refs/heads/" + f.plan.intent.Review.HeadBranch, "object": map[string]any{"sha": sha, "type": "commit"}})
		}
		return
	}
	bad()
}

func TestPublicationProviderExactObjectsAndLostReplies(t *testing.T) {
	p, claim, token, plan := makeClaimedExecutionPlan(t)
	ctx := t.Context()
	f, provider := newPublicationWriteFixture(t, plan, token)
	guard := func(context.Context) error { return nil }
	_ = claim
	for _, step := range plan.steps {
		if _, e := provider.observePublicationStep(ctx, guard, plan, step, token); !errors.Is(e, errPublicationAbsent) {
			t.Fatal("absent step incorrectly observed", step.Descriptor.Kind, e)
		}
		if step.Descriptor.Kind == pubBranch || step.Descriptor.Kind == pubPull {
			f.lose(step.Descriptor.Kind)
		}
		if step.Descriptor.Kind == pubBranch {
			f.setMode("moved-base")
			if _, e := provider.createPublicationStep(ctx, guard, plan, step, token); !errors.Is(e, ErrPublicationConflict) {
				t.Fatal("changed target allowed branch write", e)
			}
			f.setMode("")
		}
		witness, e := provider.createPublicationStep(ctx, guard, plan, step, token)
		if step.Descriptor.Kind == pubBranch || step.Descriptor.Kind == pubPull {
			if !errors.Is(e, ErrPublicationUncertain) {
				t.Fatal("lost accepted reply not uncertain", e)
			}
			witness, e = provider.observePublicationStep(ctx, guard, plan, step, token)
		}
		if e != nil || witness.Descriptor != step.Descriptor {
			t.Fatal("exact accepted object not observed", step.Descriptor.Kind, e)
		}
		modes := map[publicationStepKind][]string{pubBlob: {"wrong-blob"}, pubTree: {"truncated-tree"}, pubCommit: {"wrong-parent"}, pubBranch: {"branch-conflict"}, pubPull: {"not-draft", "wrong-pull-author", "changed-pr-base", "duplicate-pull"}}
		for _, mode := range modes[step.Descriptor.Kind] {
			f.setMode(mode)
			if _, e = provider.observePublicationStep(ctx, guard, plan, step, token); !errors.Is(e, ErrPublicationConflict) {
				t.Fatal("incorrect provider evidence accepted", mode, e)
			}
		}
		f.setMode("")
		if step.Descriptor.Kind == pubPull {
			link, e := publicationPullURL(plan, witness)
			if e != nil || link != "https://github.com/"+plan.intent.Write.Owner+"/"+plan.intent.Write.Repository+"/pull/42" {
				t.Fatal("wrong verified PR URL", link, e)
			}
		}
	}
	posts, unexpected := f.counts()
	if unexpected != 0 || len(posts) != len(plan.steps) {
		t.Fatal("unexpected provider access", unexpected, posts)
	}
	for _, n := range posts {
		if n != 1 {
			t.Fatal("POST replayed", posts)
		}
	}
	if p.writes.Load() != 0 || p.foreign.Load() != 0 || strings.Contains(plan.steps[len(plan.steps)-1].String(), syntheticInstallationToken) {
		t.Fatal("wrong authority or exposed token")
	}
}
