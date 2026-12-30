package artifact

import (
	"errors"
	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"strings"
	"testing"
	"time"
)

func TestPublicationIntentBindsExplicitReviewAndCurrentWriteGrant(t *testing.T) {
	f := makeResultFixture(t)
	f.save(t, f.alice, f.aliceExec)
	review, e := f.store.ReviewPublication(t.Context(), f.alice, f.aliceExec)
	if e != nil {
		t.Fatal(e)
	}
	write := review.Source
	write.AppID += 100
	write.InstallationID += 100
	ref := RepositoryCredentialRef{ConnectionID: uuid.New(), GenerationID: uuid.New(), Revision: 3, PolicyDigest: strings.Repeat("a", 64)}
	now := time.Now().UTC().Truncate(time.Millisecond)
	request := uuid.New()
	epoch := uint64(12)
	approval, e := NewPublicationIntent(f.alice, request, review.Digest(), review, write, ref, epoch, now)
	if e != nil || !approval.MatchesCurrent(f.alice, review, write, ref, epoch, now.Add(time.Minute)) || approval.ExpiresMillis != now.Add(5*time.Minute).UnixMilli() {
		t.Fatal("valid intent rejected", e)
	}
	if approval.MatchesCurrent(f.alice, review, write, ref, epoch, now.Add(5*time.Minute)) {
		t.Fatal("expired approval accepted")
	}
	// Zero is the valid freshly initialized access epoch, not missing
	// evidence: the trusted caller must have read its persisted global floor.
	initial, e := NewPublicationIntent(f.alice, request, review.Digest(), review, write, ref, 0, now)
	if e != nil || !initial.MatchesCurrent(f.alice, review, write, ref, 0, now) || initial.MatchesCurrent(f.alice, review, write, ref, 1, now) {
		t.Fatal("initial authorization epoch mishandled", e)
	}
	if approval.MatchesCurrent(f.alice, review, write, ref, epoch+1, now) {
		t.Fatal("access epoch changed")
	}
	if approval.MatchesCurrent(f.otherTeam, review, write, ref, epoch, now) {
		t.Fatal("foreign team matched")
	}
	for _, updated := range []RepositoryCredentialRef{{ConnectionID: uuid.New(), GenerationID: ref.GenerationID, Revision: ref.Revision, PolicyDigest: ref.PolicyDigest}, {ConnectionID: ref.ConnectionID, GenerationID: uuid.New(), Revision: ref.Revision, PolicyDigest: ref.PolicyDigest}, {ConnectionID: ref.ConnectionID, GenerationID: ref.GenerationID, Revision: ref.Revision + 1, PolicyDigest: ref.PolicyDigest}, {ConnectionID: ref.ConnectionID, GenerationID: ref.GenerationID, Revision: ref.Revision, PolicyDigest: strings.Repeat("b", 64)}} {
		if approval.MatchesCurrent(f.alice, review, write, updated, epoch, now) {
			t.Fatal("changed write grant accepted")
		}
	}
	changed := review
	changed.PatchDigest = strings.Repeat("f", 64)
	if approval.MatchesCurrent(f.alice, changed, write, ref, epoch, now) {
		t.Fatal("changed patch accepted")
	}
	if _, e = NewPublicationIntent(f.alice, request, review.Digest(), changed, write, ref, epoch, now); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("stale owner digest accepted", e)
	}
	if _, e = NewPublicationIntent(model.Scope{}, request, review.Digest(), review, write, ref, epoch, now); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("local owner accepted", e)
	}
	if _, e = NewPublicationIntent(f.alice, request, review.Digest(), review, review.Source, ref, epoch, now); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("source App accepted", e)
	}
	short := review
	short.ArtifactExpiresMillis = now.Add(time.Second).UnixMilli()
	limited, e := NewPublicationIntent(f.alice, request, short.Digest(), short, write, ref, epoch, now)
	if e != nil || limited.ExpiresMillis != short.ArtifactExpiresMillis || limited.MatchesCurrent(f.alice, short, write, ref, epoch, now.Add(time.Second)) {
		t.Fatal("artifact expiry not respected", e)
	}
	altered := approval
	altered.ExpiresMillis++
	if altered.Digest() == approval.Digest() || altered.MatchesCurrent(f.alice, review, write, ref, epoch, now) {
		t.Fatal("tampered lifetime accepted")
	}
}
