package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestPublicationReviewUsesAuthorizedImmutableResult(t *testing.T) {
	f := makeResultFixture(t)
	saved := f.save(t, f.alice, f.aliceExec)
	f.save(t, f.bob, f.bobExec)
	ctx := t.Context()
	r, e := f.store.ReviewPublication(ctx, f.alice, f.aliceExec)
	if e != nil {
		t.Fatal(e)
	}
	out, e := f.store.Get(ctx, f.alice, f.aliceExec)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(out.Patch)
	if r.Scope != f.alice || r.ExecutionID != f.aliceExec || r.SessionID != saved.SessionID || r.Source != bindingAlice() || r.BaseCommit != out.BaseCommit || r.BaseTree != out.BaseTree || r.ResultTree != out.ResultTree || r.HeadBranch != "delegrove/"+f.aliceExec.String() || r.PatchDigest != hex.EncodeToString(sum[:]) || r.ArtifactExpiresMillis != saved.ExpiresAt.UnixMilli() {
		t.Fatal("incorrect review binding")
	}
	current, e := f.store.ReviewPublication(ctx, f.alice, f.aliceExec)
	if e != nil || !r.Matches(current, time.Now()) || r.Digest() != current.Digest() {
		t.Fatal("stable review does not match", e)
	}
	if r.Matches(current, saved.ExpiresAt) {
		t.Fatal("expired review accepted")
	}
	mutations := []func(*PublicationReview){
		func(v *PublicationReview) { v.Scope = f.otherTeam },
		func(v *PublicationReview) { v.SessionID = uuid.New() },
		func(v *PublicationReview) { v.ExecutionID = uuid.New() },
		func(v *PublicationReview) { v.Source.RepositoryID++ },
		func(v *PublicationReview) { v.Source.InstallationID++ },
		func(v *PublicationReview) { v.Source.UserID++ },
		func(v *PublicationReview) { v.Source.Branch = "other" },
		func(v *PublicationReview) { v.BaseCommit = out.ResultTree },
		func(v *PublicationReview) { v.BaseTree = out.ResultTree },
		func(v *PublicationReview) { v.ResultTree = out.BaseTree },
		func(v *PublicationReview) { v.HeadBranch = "main" },
		func(v *PublicationReview) { v.PatchDigest = "changed" },
		func(v *PublicationReview) { v.ArtifactExpiresMillis++ },
	}
	for n, change := range mutations {
		changed := r
		change(&changed)
		if changed.Digest() == r.Digest() || changed.Matches(current, time.Now()) {
			t.Fatalf("changed review field %d accepted", n)
		}
	}
	changedResult := out
	changedResult.Patch = append(append([]byte(nil), out.Patch...), '\n')
	changed, e := reviewPublication(f.alice, changedResult, bindingAlice())
	if e != nil || changed.Matches(r, time.Now()) || changed.PatchDigest == r.PatchDigest {
		t.Fatal("different patch bytes match", e)
	}
	changedResult = out
	changedResult.Patch = nil
	if _, e = reviewPublication(f.alice, changedResult, bindingAlice()); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("empty patch proposed", e)
	}
	target := bindingAlice()
	target.Branch = r.HeadBranch
	if _, e = reviewPublication(f.alice, out, target); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("head equals target", e)
	}
	requests := f.gateway.requests.Load()
	for _, scope := range []model.Scope{f.bob, f.otherTeam, {}} {
		if candidate, e := f.store.ReviewPublication(ctx, scope, f.aliceExec); !errors.Is(e, ErrArtifactDenied) || candidate != (PublicationReview{}) {
			t.Fatal("foreign candidate returned", e)
		}
	}
	if f.gateway.requests.Load() != requests {
		t.Fatal("foreign candidate queried upstream")
	}
	f.upstreamRevoked.Store(true)
	if candidate, e := f.store.ReviewPublication(ctx, f.alice, f.aliceExec); !errors.Is(e, ErrArtifactDenied) || candidate != (PublicationReview{}) {
		t.Fatal("revoked candidate returned", e)
	}
	if f.gateway.writes.Load() != 0 || f.gateway.foreignRequests.Load() != 0 {
		t.Fatal("review performed provider write or foreign access")
	}
}
