package artifact

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPublicationCommitDeterministicAppAttribution(t *testing.T) {
	p := makePublicationFixture(t)
	ctx := t.Context()
	intent, e := p.store.Approve(ctx, p.f.alice, p.f.aliceExec, uuid.New(), p.review.Digest())
	if e != nil {
		t.Fatal(e)
	}
	actor := publicationAppIdentity{AppID: intent.Write.AppID, BotUserID: intent.Write.UserID + 500, Slug: "fixture-publisher"}
	first, e := planPublicationCommit(intent, actor)
	if e != nil {
		t.Fatal(e)
	}
	second, e := planPublicationCommit(intent, actor)
	if e != nil || first.SHA != second.SHA || first.Request.Message != second.Request.Message {
		t.Fatal("unstable commit plan", e)
	}
	if first.Request.Author != first.Request.Committer || first.Request.Author.Name != "fixture-publisher[bot]" || !strings.Contains(first.Request.Message, "Requested-by-GitHub-User-ID:") || len(first.Request.Parents) != 1 || first.Request.Parents[0] != p.review.BaseCommit || first.Request.Tree != p.review.ResultTree {
		t.Fatal("wrong attribution or Git parent")
	}
	// Independently compare actual Git's raw commit object serialization to
	// the deterministic REST request plan, without a remote or a provider.
	executable, e := exec.LookPath("git")
	if e != nil {
		t.Fatal(e)
	}
	root := t.TempDir()
	git(t, root, "init", "--bare", "--object-format=sha1", "--template=")
	when := time.UnixMilli(intent.CreatedMillis).UTC().Truncate(time.Second)
	identity := first.Request.Author
	// git hash-object -t commit independently hashes the canonical Git
	// byte representation, even though the fixture's parent lives elsewhere.
	cmd := exec.CommandContext(ctx, executable, "hash-object", "-t", "commit", "--stdin")
	cmd.Dir = root
	stamp := fmt.Sprint(when.Unix())
	cmd.Stdin = strings.NewReader("tree " + first.Request.Tree + "\nparent " + first.Request.Parents[0] + "\nauthor " + identity.Name + " <" + identity.Email + "> " + stamp + " +0000\ncommitter " + identity.Name + " <" + identity.Email + "> " + stamp + " +0000\n\n" + first.Request.Message)
	out, e := cmd.Output()
	if e != nil || strings.TrimSpace(string(out)) != first.SHA {
		t.Fatal("Git commit hash differs", e)
	}
	wrong := actor
	wrong.AppID = intent.Review.Source.AppID
	if _, e = planPublicationCommit(intent, wrong); e == nil {
		t.Fatal("source App attribution accepted")
	}
	wrong = actor
	wrong.BotUserID = intent.Write.UserID
	if _, e = planPublicationCommit(intent, wrong); e == nil {
		t.Fatal("requester impersonation accepted")
	}
	wrong = actor
	wrong.Slug = "evil\ncommitter"
	if _, e = planPublicationCommit(intent, wrong); e == nil {
		t.Fatal("malformed actor accepted")
	}
	changed := intent
	changed.RequestID = uuid.New()
	alternative, e := planPublicationCommit(changed, actor)
	if e != nil || alternative.SHA == first.SHA {
		t.Fatal("different approval had identical commit", e)
	}
}
