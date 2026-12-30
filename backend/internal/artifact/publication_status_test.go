package artifact

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestPublicationStatusIsOwnerScopedHistoricalDraftProjection(t *testing.T) {
	p, claim, token, plan := makeClaimedExecutionPlan(t)
	ctx := t.Context()
	_, provider := newPublicationWriteFixture(t, plan, token)
	status, e := p.store.Status(ctx, p.f.alice, p.review.ExecutionID)
	if e != nil || status.State != "claimed" || status.PullURL != "" {
		t.Fatal("wrong prepublication status", status, e)
	}
	result, e := p.store.executeClaimedPublication(ctx, claim, plan, token, provider)
	if e != nil {
		t.Fatal(e)
	}
	// Historical status must not require or renew write permission. It reads
	// current source access and the exact durable positive receipt only.
	p.mode.Store("revoked")
	before := p.requests.Load()
	status, e = p.store.Status(ctx, p.f.alice, p.review.ExecutionID)
	if e != nil || status.State != "draft_created" || status.PullNumber != result.PullNumber || status.PullURL != result.URL || status.CommitSHA != result.CommitSHA || status.ObservedAt == nil || p.requests.Load() != before {
		t.Fatal("wrong historical draft projection", status, e)
	}
	raw, e := json.Marshal(status)
	if e != nil {
		t.Fatal(e)
	}
	for _, private := range []string{syntheticInstallationToken, syntheticWriteUserToken, "IntentDigest", "requestDigest", claim.intent.RequestID.String(), p.creds.ref.GenerationID.String()} {
		if strings.Contains(string(raw), private) {
			t.Fatal("private authority exposed")
		}
	}
	reads := p.f.gateway.requests.Load()
	for _, scope := range []model.Scope{p.f.bob, p.f.otherTeam, {}} {
		if _, e = p.store.Status(ctx, scope, p.review.ExecutionID); !errors.Is(e, ErrArtifactDenied) {
			t.Fatal("foreign publication status", e)
		}
	}
	if p.f.gateway.requests.Load() != reads {
		t.Fatal("foreign status contacted upstream")
	}
	p.f.upstreamRevoked.Store(true)
	if denied, e := p.store.Status(ctx, p.f.alice, p.review.ExecutionID); !errors.Is(e, ErrArtifactDenied) || denied.PullURL != "" {
		t.Fatal("revoked source exposed draft URL", e)
	}
	p.f.upstreamRevoked.Store(false)
	// The immutable positive receipt remains historical after its short
	// approval lifetime. This does not reactivate or renew mutation authority.
	var pin model.PublicationPlanPin
	var intents []model.PublicationStepIntent
	var receipts []model.PublicationStepReceipt
	if e = p.f.db.Take(&pin, "execution_id=?", p.review.ExecutionID).Error; e != nil {
		t.Fatal(e)
	}
	if e = p.f.db.Where("execution_id=?", p.review.ExecutionID).Order("ordinal").Find(&intents).Error; e != nil {
		t.Fatal(e)
	}
	if e = p.f.db.Where("execution_id=?", p.review.ExecutionID).Order("ordinal").Find(&receipts).Error; e != nil {
		t.Fatal(e)
	}
	expired, e := journalPublicationStatus(claim.intent, pin, intents, receipts, time.UnixMilli(claim.intent.ExpiresMillis+1))
	if e != nil || expired.State != "draft_created" || expired.PullURL != result.URL {
		t.Fatal("historical positive receipt disappeared at approval expiry", e)
	}
	if e = p.f.db.Model(&model.PublicationStepReceipt{}).Where("execution_id=? AND ordinal=?", p.review.ExecutionID, len(plan.steps)).Update("request_digest", strings.Repeat("f", 64)).Error; e != nil {
		t.Fatal(e)
	}
	if hidden, e := p.store.Status(ctx, p.f.alice, p.review.ExecutionID); !errors.Is(e, ErrArtifactDenied) || hidden.PullURL != "" {
		t.Fatal("tampered receipt exposed URL", e)
	}
}

func TestPublicationStatusDistinguishesUncertainFromPublished(t *testing.T) {
	p, claim, token, plan := makeClaimedExecutionPlan(t)
	ctx := t.Context()
	pin, e := p.store.pinPublicationPlan(ctx, claim, plan, token)
	if e != nil {
		t.Fatal(e)
	}
	if d, e := p.store.reservePublicationStep(ctx, claim, plan, pin, 1); e != nil || d != publicationSendOnce {
		t.Fatal(e)
	}
	status, e := p.store.Status(ctx, p.f.alice, p.review.ExecutionID)
	if e != nil || status.State != "reconciliation_required" || status.PullURL != "" || status.PullNumber != 0 {
		t.Fatal("uncertain intent reported published", status, e)
	}
}
