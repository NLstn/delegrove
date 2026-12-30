package artifact

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestPublicationDriverReconcilesAcceptedBranchAndDraftWithoutReplay(t *testing.T) {
	p, claim, token, plan := makeClaimedExecutionPlan(t)
	ctx := t.Context()
	f, provider := newPublicationWriteFixture(t, plan, token)
	f.lose(pubBranch)
	f.lose(pubPull)
	result, e := p.store.executeClaimedPublication(ctx, claim, plan, token, provider)
	if e != nil || result.ExecutionID != p.review.ExecutionID || result.SessionID != p.review.SessionID || result.PullNumber != 42 || result.CommitSHA != plan.commit.SHA || result.URL != "https://github.com/"+plan.intent.Write.Owner+"/"+plan.intent.Write.Repository+"/pull/42" {
		t.Fatal("actual synthetic accepted replies were not reconciled", e)
	}
	// A new execution of the trusted operation must read and reconcile the
	// same pinned plan and return exactly one draft, never replay a POST.
	again, e := p.store.executeClaimedPublication(ctx, claim, plan, token, provider)
	if e != nil || again != result {
		t.Fatal("completed retry changed exact result", e)
	}
	posts, unexpected := f.counts()
	if unexpected != 0 || len(posts) != len(plan.steps) {
		t.Fatal("unexpected provider access", unexpected, posts)
	}
	for _, count := range posts {
		if count != 1 {
			t.Fatal("provider POST replay", posts)
		}
	}
	var receipts []model.PublicationStepReceipt
	if e = p.f.db.Where("execution_id=?", p.review.ExecutionID).Order("ordinal").Find(&receipts).Error; e != nil || len(receipts) != len(plan.steps) || receipts[len(receipts)-1].PullNumber != 42 {
		t.Fatal("draft receipt missing", e)
	}
	// Re-read against actual mutable provider state, not just stored receipt.
	f.setMode("not-draft")
	if _, e = p.store.executeClaimedPublication(ctx, claim, plan, token, provider); !errors.Is(e, ErrPublicationConflict) {
		t.Fatal("non-draft provider state reported successful", e)
	}
}

func TestPublicationDriverNeverAdoptsPreexistingBranchOrRetriesMissingPost(t *testing.T) {
	t.Run("preexisting branch", func(t *testing.T) {
		p, claim, token, plan := makeClaimedExecutionPlan(t)
		ctx := t.Context()
		f, provider := newPublicationWriteFixture(t, plan, token)
		branchOrdinal := len(plan.steps) - 1
		f.mu.Lock()
		f.stored[branchOrdinal] = true
		f.mu.Unlock()
		for range 2 {
			if _, e := p.store.executeClaimedPublication(ctx, claim, plan, token, provider); !errors.Is(e, ErrPublicationConflict) {
				t.Fatal("preexisting branch adopted", e)
			}
		}
		posts, unexpected := f.counts()
		if unexpected != 0 || posts[branchOrdinal] != 0 || posts[len(plan.steps)] != 0 {
			t.Fatal("collision created branch/PR", posts)
		}
		var count int64
		if e := p.f.db.Model(&model.PublicationStepIntent{}).Where("execution_id=? AND ordinal>=?", p.review.ExecutionID, branchOrdinal).Count(&count).Error; e != nil || count != 0 {
			t.Fatal("unrelated branch was falsely reserved for reconciliation", e)
		}
	})
	t.Run("lost before provider accepted", func(t *testing.T) {
		p, claim, token, plan := makeClaimedExecutionPlan(t)
		ctx := t.Context()
		f, provider := newPublicationWriteFixture(t, plan, token)
		f.mu.Lock()
		f.dropBefore[pubBranch] = true
		f.mu.Unlock()
		for range 2 {
			if _, e := p.store.executeClaimedPublication(ctx, claim, plan, token, provider); !errors.Is(e, ErrPublicationUncertain) {
				t.Fatal("missing uncertain branch interpreted as retry permission", e)
			}
		}
		branchOrdinal := len(plan.steps) - 1
		posts, unexpected := f.counts()
		if unexpected != 0 || posts[branchOrdinal] != 1 || posts[len(plan.steps)] != 0 {
			t.Fatal("uncertain POST replayed", posts)
		}
		var intentCount, receiptCount int64
		if e := p.f.db.Model(&model.PublicationStepIntent{}).Where("execution_id=? AND ordinal=?", p.review.ExecutionID, branchOrdinal).Count(&intentCount).Error; e != nil {
			t.Fatal(e)
		}
		if e := p.f.db.Model(&model.PublicationStepReceipt{}).Where("execution_id=? AND ordinal=?", p.review.ExecutionID, branchOrdinal).Count(&receiptCount).Error; e != nil || intentCount != 1 || receiptCount != 0 {
			t.Fatal("uncertain intent not retained", e)
		}
	})
}

func TestPublicationDriverRevocationDuringAcceptedWriteStopsFurtherProviderActions(t *testing.T) {
	p, claim, token, plan := makeClaimedExecutionPlan(t)
	ctx := t.Context()
	f, provider := newPublicationWriteFixture(t, plan, token)
	var revoked atomic.Bool
	f.mu.Lock()
	f.hook = func(step publicationStep) {
		if step.Descriptor.Kind == pubBranch && revoked.CompareAndSwap(false, true) {
			if e := model.AdvanceGlobalAccessEpoch(p.f.db); e != nil {
				t.Error(e)
			}
		}
	}
	f.mu.Unlock()
	if _, e := p.store.executeClaimedPublication(ctx, claim, plan, token, provider); !errors.Is(e, ErrArtifactDenied) || !revoked.Load() {
		t.Fatal("revoked approval accepted provider response", e)
	}
	branchOrdinal := len(plan.steps) - 1
	posts, unexpected := f.counts()
	if unexpected != 0 || posts[branchOrdinal] != 1 || posts[len(plan.steps)] != 0 {
		t.Fatal("revocation did not stop subsequent PR write", posts)
	}
	var n int64
	if e := p.f.db.Model(&model.PublicationStepReceipt{}).Where("execution_id=? AND ordinal=?", p.review.ExecutionID, branchOrdinal).Count(&n).Error; e != nil || n != 0 {
		t.Fatal("revoked response created positive receipt", e)
	}
	if _, e := p.store.executeClaimedPublication(ctx, claim, plan, token, provider); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("revoked operation resumed", e)
	}
	posts, unexpected = f.counts()
	if unexpected != 0 || posts[branchOrdinal] != 1 || posts[len(plan.steps)] != 0 {
		t.Fatal("revoked operation repeated write", posts)
	}
}
