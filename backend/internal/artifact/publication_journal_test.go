package artifact

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func TestPublicationJournalOnlyOneMutationAndExactOrderedReceipt(t *testing.T) {
	p, claim, token, plan := makeClaimedExecutionPlan(t)
	ctx := t.Context()
	pin, e := p.store.pinPublicationPlan(ctx, claim, plan, token)
	if e != nil {
		t.Fatal(e)
	}
	duplicate, e := p.store.pinPublicationPlan(ctx, claim, plan, token)
	if e != nil || duplicate != pin {
		t.Fatal("pin retry changed immutable plan", e)
	}
	replacementToken := token
	replacementToken.actor.BotUserID++
	replacement, e := buildPublicationExecutionPlan(claim, replacementToken)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.store.pinPublicationPlan(ctx, claim, replacement, replacementToken); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("replaced actor/commit pin", e)
	}
	changed := plan
	changed.steps = append([]publicationStep(nil), plan.steps...)
	changed.steps[0].Descriptor.RequestDigest = strings.Repeat("a", 64)
	if _, e = p.store.pinPublicationPlan(ctx, claim, changed, token); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("changed manifest pin", e)
	}
	reserve := func(n int) (publicationStepDecision, error) {
		return p.store.reservePublicationStep(ctx, claim, plan, pin, n)
	}
	observe := func(n int, pull int64) error {
		return p.store.recordPublicationObservation(ctx, claim, plan, pin, verifiedPublicationStep{plan.steps[n-1].Descriptor, pull})
	}
	if _, e = reserve(2); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("out-of-order step reservation accepted", e)
	}
	if e = observe(1, 0); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("observation without committed mutation intent accepted", e)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make(chan publicationStepDecision, 2)
	errs := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; d, e := reserve(1); results <- d; errs <- e }()
	}
	close(start)
	wg.Wait()
	close(results)
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	sends, reconciles := 0, 0
	for d := range results {
		if d == publicationSendOnce {
			sends++
		} else if d == publicationReconcileOnly {
			reconciles++
		}
	}
	if sends != 1 || reconciles != 1 {
		t.Fatal("multiple send authorities", sends, reconciles)
	}
	// No receipt after a hypothetical lost response: retries are GET-only.
	if d, e := reserve(1); e != nil || d != publicationReconcileOnly {
		t.Fatal("ambiguous outcome allowed a second POST", d, e)
	}
	wrong := plan.steps[0].Descriptor
	wrong.ExpectedSHA = strings.Repeat("f", 40)
	if e = p.store.recordPublicationObservation(ctx, claim, plan, pin, verifiedPublicationStep{wrong, 0}); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("wrong object receipt accepted", e)
	}
	if e = observe(1, 42); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("non-PR receipt accepted PR number", e)
	}
	// These are synthetic *journal-level* observations, not actual GitHub
	// evidence. The separate TLS provider tests validate actual observations.
	if e = observe(1, 0); e != nil {
		t.Fatal(e)
	}
	if e = observe(1, 0); e != nil {
		t.Fatal("exact receipt retry changed", e)
	}
	if d, e := reserve(1); e != nil || d != publicationAlreadyObserved {
		t.Fatal("observed mutation was repeated", d, e)
	}
	for n := 2; n <= len(plan.steps); n++ {
		d, e := reserve(n)
		if e != nil || d != publicationSendOnce {
			t.Fatal("ordered reservation failed", n, d, e)
		}
		number := int64(0)
		if n == len(plan.steps) {
			number = 19
			if e = observe(n, 0); !errors.Is(e, ErrArtifactDenied) {
				t.Fatal("pull without provider number accepted", e)
			}
		}
		if e = observe(n, number); e != nil {
			t.Fatal("ordered observation failed", n, e)
		}
	}
	if e = observe(len(plan.steps), 20); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("changed PR number accepted", e)
	}
	var intents, receipts int64
	db := p.f.db
	if e = db.Model(&model.PublicationStepIntent{}).Count(&intents).Error; e != nil {
		t.Fatal(e)
	}
	if e = db.Model(&model.PublicationStepReceipt{}).Count(&receipts).Error; e != nil || intents != int64(len(plan.steps)) || receipts != intents {
		t.Fatal("wrong journal count", intents, receipts, e)
	}
	if e = db.Model(&model.PublicationStepReceipt{}).Where("execution_id=? AND ordinal=1", pin.ExecutionID).Update("request_digest", strings.Repeat("f", 64)).Error; e != nil {
		t.Fatal(e)
	}
	if _, e = reserve(2); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("tampered earlier receipt accepted", e)
	}
	if p.writes.Load() != 0 || p.foreign.Load() != 0 || p.f.gateway.writes.Load() != 0 {
		t.Fatal("journal invoked provider")
	}
}

func TestPublicationJournalRevocationLeavesUncertainIntent(t *testing.T) {
	p, claim, token, plan := makeClaimedExecutionPlan(t)
	ctx := t.Context()
	pin, e := p.store.pinPublicationPlan(ctx, claim, plan, token)
	if e != nil {
		t.Fatal(e)
	}
	if d, e := p.store.reservePublicationStep(ctx, claim, plan, pin, 1); e != nil || d != publicationSendOnce {
		t.Fatal("reservation failed", e)
	}
	if e = model.AdvanceGlobalAccessEpoch(p.f.db); e != nil {
		t.Fatal(e)
	}
	if e = p.store.recordPublicationObservation(ctx, claim, plan, pin, verifiedPublicationStep{plan.steps[0].Descriptor, 0}); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("revoked approval accepted provider response", e)
	}
	if _, e = p.store.reservePublicationStep(ctx, claim, plan, pin, 1); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("revocation permitted repeat", e)
	}
	var intents, receipts int64
	if e = p.f.db.Model(&model.PublicationStepIntent{}).Count(&intents).Error; e != nil {
		t.Fatal(e)
	}
	if e = p.f.db.Model(&model.PublicationStepReceipt{}).Count(&receipts).Error; e != nil || intents != 1 || receipts != 0 {
		t.Fatal("uncertain intent deleted or false receipt added", e)
	}
	// The persisted intent carries no raw patch/provider credential.
	var row model.PublicationStepIntent
	if e = p.f.db.Take(&row, "execution_id=?", pin.ExecutionID).Error; e != nil {
		t.Fatal(e)
	}
	if row.RequestDigest != plan.steps[0].Descriptor.RequestDigest || row.ExpectedSHA != plan.steps[0].Descriptor.ExpectedSHA {
		t.Fatal("incorrect retained uncertain intent")
	}
	// The database enforces uniqueness even if a separate process tried to
	// bypass the helper. No approval or receipt is updated.
	if e = p.f.db.Session(&gorm.Session{SkipHooks: true}).Create(&row).Error; e == nil {
		t.Fatal("duplicate step inserted")
	}
}
