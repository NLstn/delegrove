package artifact

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestPublicationOwnerViewsDoNotExposeAuthorityOrDispatch(t *testing.T) {
	p := makePublicationFixture(t)
	ctx := t.Context()
	p.store.role = model.PublicationApprover
	reads := p.requests.Load()
	view, e := p.store.ReviewForOwner(ctx, p.f.alice, p.review.ExecutionID)
	if e != nil || view.ReviewDigest != p.review.Digest() || view.PatchSHA256 != p.review.PatchDigest || !view.Draft || view.Title != publicationDraftTitle || view.Repository != p.review.Source.Owner+"/"+p.review.Source.Repository || view.BaseBranch != p.review.Source.Branch || view.HeadBranch != p.review.HeadBranch || p.requests.Load() != reads {
		t.Fatal("review projection did not match exact immutable proposal", view, e)
	}
	for _, scope := range []model.Scope{p.f.bob, p.f.otherTeam, {}} {
		if got, e := p.store.ReviewForOwner(ctx, scope, p.review.ExecutionID); !errors.Is(e, ErrArtifactDenied) || got != (PublicationReviewView{}) {
			t.Fatal("wrong owner received review", e)
		}
	}
	id := uuid.New()
	if got, e := p.store.ApproveForOwner(ctx, p.f.alice, p.review.ExecutionID, id, strings.Repeat("a", 64)); !errors.Is(e, ErrArtifactDenied) || got != (PublicationApprovalView{}) {
		t.Fatal("changed digest approved", e)
	}
	approved, e := p.store.ApproveForOwner(ctx, p.f.alice, p.review.ExecutionID, id, view.ReviewDigest)
	if e != nil || approved.RequestID != id || approved.ExecutionID != view.ExecutionID || approved.ReviewDigest != view.ReviewDigest || approved.State != "approval_recorded" {
		t.Fatal("exact review not approved", approved, e)
	}
	retry, e := p.store.ApproveForOwner(ctx, p.f.alice, p.review.ExecutionID, id, view.ReviewDigest)
	if e != nil || retry != approved {
		t.Fatal("approval retry changed", e)
	}
	raw, _ := json.Marshal([]any{view, approved})
	for _, forbidden := range []string{syntheticWriteUserToken, p.creds.ref.GenerationID.String(), p.creds.ref.ConnectionID.String(), p.creds.ref.PolicyDigest, p.f.alice.Owner.String(), p.f.alice.Team.String(), "installationId", "accessEpoch", "intentDigest", "pullUrl"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatal("view leaked private authority or falsely reported publication")
		}
	}
	var count int64
	if e := p.f.db.Model(&model.PublicationOperation{}).Count(&count).Error; e != nil || count != 0 || p.writes.Load() != 0 || p.f.gateway.writes.Load() != 0 {
		t.Fatal("approval dispatched or wrote upstream", e)
	}
	p.store.role = model.PublicationPublisher
	if _, e := p.store.ReviewForOwner(ctx, p.f.alice, p.review.ExecutionID); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("publisher can serve review", e)
	}
	if _, e := p.store.ApproveForOwner(ctx, p.f.alice, p.review.ExecutionID, uuid.New(), view.ReviewDigest); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("publisher can serve approval", e)
	}
}
