package artifact

import (
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestClaimedPublicationPlanRequiresFreshExactAuthority(t *testing.T) {
	p := makePublicationFixture(t)
	f := p.f
	ctx := t.Context()
	request := uuid.New()
	prepare := func() (claimedPublicationPlan, error) {
		return p.store.prepareClaimedPublication(ctx, f.alice, f.aliceExec, request)
	}
	before := p.requests.Load()
	reads := f.gateway.requests.Load()
	if _, e := prepare(); !errors.Is(e, ErrArtifactDenied) || before != p.requests.Load() || reads != f.gateway.requests.Load() {
		t.Fatal("unapproved publication fetched source", e)
	}
	intent, e := p.store.Approve(ctx, f.alice, f.aliceExec, request, p.review.Digest())
	if e != nil {
		t.Fatal(e)
	}
	before = p.requests.Load()
	reads = f.gateway.requests.Load()
	if _, e = prepare(); !errors.Is(e, ErrArtifactDenied) || before != p.requests.Load() || reads != f.gateway.requests.Load() {
		t.Fatal("unclaimed approval fetched source", e)
	}
	if _, e = p.store.Claim(ctx, f.alice, f.aliceExec, request); e != nil {
		t.Fatal(e)
	}
	plan, e := prepare()
	if e != nil || plan.intent != intent || plan.objects.Review != p.review || len(plan.objects.Blobs) == 0 || len(plan.objects.Trees) == 0 {
		t.Fatal("qualified claim failed to rebuild artifact", e)
	}
	if plan.operation.IntentDigest != intent.Digest() || plan.objects.Trees[len(plan.objects.Trees)-1].SHA != p.review.ResultTree {
		t.Fatal("plan not tied to original exclusive claim and result")
	}
	for _, scope := range []model.Scope{f.bob, f.otherTeam, {}} {
		if _, e = p.store.prepareClaimedPublication(ctx, scope, f.aliceExec, request); !errors.Is(e, ErrArtifactDenied) {
			t.Fatal("foreign claim fetched source", e)
		}
	}
	f.upstreamRevoked.Store(true)
	if _, e = prepare(); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("revoked source prepared publication", e)
	}
	f.upstreamRevoked.Store(false)
	p.mode.Store("revoked")
	if _, e = prepare(); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("revoked write entitlement prepared publication", e)
	}
	p.mode.Store("")
	// Revoke while an actual synthetic source blob is being downloaded,
	// after fresh source/write qualification. No partial plan may escape.
	var revoked atomic.Bool
	hook := func(r *http.Request) {
		if strings.Contains(r.URL.Path, "/git/blobs/") && revoked.CompareAndSwap(false, true) {
			f.onRequest.Store(nil)
			if e := model.AdvanceGlobalAccessEpoch(f.db); e != nil {
				t.Error(e)
			}
		}
	}
	f.onRequest.Store(&hook)
	if _, e = prepare(); !errors.Is(e, ErrArtifactDenied) || !revoked.Load() {
		t.Fatal("revoked claimed approval prepared publication", e)
	}
	if e = p.store.recheckClaimed(ctx, plan); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("old plan remained current after policy revocation", e)
	}
	var count int64
	if e = f.db.Model(&model.PublicationOperation{}).Count(&count).Error; e != nil || count != 1 {
		t.Fatal("claim was duplicated or removed", e)
	}
	if p.writes.Load() != 0 || p.foreign.Load() != 0 || f.gateway.writes.Load() != 0 {
		t.Fatal("unexpected provider write")
	}
}
