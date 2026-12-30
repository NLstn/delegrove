package artifact

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func TestPublicationApprovalAndExclusiveClaim(t *testing.T) {
	p := makePublicationFixture(t)
	f := p.f
	ctx := t.Context()
	digest := p.review.Digest()
	first, second := uuid.New(), uuid.New()
	approve := func(id uuid.UUID) (PublicationIntent, error) {
		return p.store.Approve(ctx, f.alice, f.aliceExec, id, digest)
	}
	claim := func(id uuid.UUID) (PublicationIntent, error) { return p.store.Claim(ctx, f.alice, f.aliceExec, id) }
	counts := func(wantApprovals, wantClaims int64) {
		t.Helper()
		var approvals, claims int64
		if e := f.db.Model(&model.PublicationApproval{}).Count(&approvals).Error; e != nil {
			t.Fatal(e)
		}
		if e := f.db.Model(&model.PublicationOperation{}).Count(&claims).Error; e != nil || approvals != wantApprovals || claims != wantClaims {
			t.Fatalf("unexpected authority rows %d/%d: %v", approvals, claims, e)
		}
	}
	if _, e := claim(first); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("unapproved publication claimed", e)
	}
	if _, e := p.store.Approve(ctx, f.bob, f.aliceExec, first, digest); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("foreign admin approved", e)
	}
	if _, e := p.store.Approve(ctx, f.alice, f.aliceExec, first, strings.Repeat("a", 64)); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("wrong digest approved", e)
	}
	counts(0, 0)
	firstIntent, e := approve(first)
	if e != nil {
		t.Fatal(e)
	}
	again, e := approve(first)
	if e != nil || again != firstIntent {
		t.Fatal("duplicate approval changed lifetime or content", e)
	}
	if firstIntent.Review != p.review || firstIntent.RequestID != first || firstIntent.Credential != p.creds.ref {
		t.Fatal("wrong approval")
	}
	counts(1, 0)
	secondIntent, e := approve(second)
	if e != nil {
		t.Fatal(e)
	}
	counts(2, 0)
	// The persisted rows contain only the canonical bounded, non-secret intent.
	row, e := readApproval(f.db, f.alice, f.aliceExec, first)
	if e != nil || row.IntentDigest != firstIntent.Digest() || strings.Contains(string(row.IntentJSON), syntheticWriteUserToken) || strings.Contains(string(row.IntentJSON), aliceGitHubToken) || strings.Contains(string(row.IntentJSON), "synthetic private result text") {
		t.Fatal("approval persisted wrong or sensitive material", e)
	}
	for _, scope := range []model.Scope{f.bob, f.otherTeam, {}} {
		if _, e = p.store.Claim(ctx, scope, f.aliceExec, first); !errors.Is(e, ErrArtifactDenied) {
			t.Fatal("foreign claim", e)
		}
	}
	// The two independently approved request IDs still compete for ONE result.
	// Exact access-policy lock plus unique execution claim prevents duplicate
	// authority, even after simultaneous provider requalification on PostgreSQL.
	start := make(chan struct{})
	type outcome struct {
		intent PublicationIntent
		err    error
	}
	out := make(chan outcome, 2)
	var wg sync.WaitGroup
	for _, id := range []uuid.UUID{first, second} {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; intent, e := claim(id); out <- outcome{intent, e} }()
	}
	close(start)
	wg.Wait()
	close(out)
	var winner PublicationIntent
	success, denials := 0, 0
	for result := range out {
		if result.err == nil {
			winner = result.intent
			success++
		} else if errors.Is(result.err, ErrPublicationClaimed) {
			denials++
		} else {
			t.Fatal("unexpected concurrent claim", result.err)
		}
	}
	if success != 1 || denials != 1 || (winner != firstIntent && winner != secondIntent) {
		t.Fatal("not exactly one independent claim", success, denials)
	}
	counts(2, 1)
	var operation model.PublicationOperation
	if e = f.db.Take(&operation, "execution_id=?", f.aliceExec).Error; e != nil || operation.RequestID != winner.RequestID || operation.IntentDigest != winner.Digest() || operation.ClaimedMillis >= winner.ExpiresMillis {
		t.Fatal("incorrect exclusive operation", e)
	}
	if _, e = claim(winner.RequestID); !errors.Is(e, ErrPublicationClaimed) {
		t.Fatal("replay reacquired claim", e)
	}
	if _, e = approve(uuid.New()); !errors.Is(e, ErrPublicationClaimed) {
		t.Fatal("new approval bypassed existing claim", e)
	}
	// Database uniqueness independently rejects a different approval or result
	// trying to create a second operation. Neither is a remote write receipt.
	duplicate := operation
	duplicate.RequestID = uuid.New()
	if e = f.db.Create(&duplicate).Error; e == nil {
		t.Fatal("second result claim persisted")
	}
	duplicate = operation
	duplicate.ExecutionID = uuid.New()
	if e = f.db.Create(&duplicate).Error; e == nil {
		t.Fatal("approval reused for another result")
	}
	counts(2, 1)
	if p.writes.Load() != 0 || p.foreign.Load() != 0 || f.gateway.writes.Load() != 0 {
		t.Fatal("provider write or foreign access")
	}
}

func TestPublicationClaimRechecksExpiryTamperAndRevocation(t *testing.T) {
	p := makePublicationFixture(t)
	f := p.f
	ctx := t.Context()
	digest := p.review.Digest()
	request := uuid.New()
	approve := func(id uuid.UUID) (PublicationIntent, error) {
		return p.store.Approve(ctx, f.alice, f.aliceExec, id, digest)
	}
	claim := func(id uuid.UUID) (PublicationIntent, error) { return p.store.Claim(ctx, f.alice, f.aliceExec, id) }
	intent, e := approve(request)
	if e != nil {
		t.Fatal(e)
	}
	// Canonical record must be intact even if a privileged database fixture
	// corrupts the JSON without changing its semantic values or digest.
	row, e := readApproval(f.db, f.alice, f.aliceExec, request)
	if e != nil {
		t.Fatal(e)
	}
	original := append([]byte(nil), row.IntentJSON...)
	if e = f.db.Model(&model.PublicationApproval{}).Where("request_id=?", request).Update("intent_json", append(original, ' ')).Error; e != nil {
		t.Fatal(e)
	}
	before := p.requests.Load()
	if _, e = claim(request); !errors.Is(e, ErrArtifactDenied) || p.requests.Load() != before {
		t.Fatal("tampered row reached provider", e)
	}
	if e = f.db.Model(&model.PublicationApproval{}).Where("request_id=?", request).Update("intent_json", original).Error; e != nil {
		t.Fatal(e)
	}
	oldReview := p.review
	oldReview.ArtifactCreatedMillis -= int64((10 * time.Minute) / time.Millisecond)
	expired, e := NewPublicationIntent(f.alice, uuid.New(), oldReview.Digest(), oldReview, p.creds.binding, p.creds.ref, intent.AccessEpoch, time.Now().Add(-6*time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	oldRow, e := approvalRow(expired)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = decodeApproval(oldRow, time.UnixMilli(expired.ExpiresMillis-1)); e != nil {
		t.Fatal("expiry witness setup failed", e)
	}
	if e = f.db.Create(&oldRow).Error; e != nil {
		t.Fatal(e)
	}
	if _, e = claim(expired.RequestID); !errors.Is(e, ErrArtifactDenied) || p.requests.Load() != before {
		t.Fatal("expired approval contacted provider", e)
	}
	// Column bounds are enforced by the actual database, not just Go JSON.
	bad := row
	bad.RequestID = uuid.New()
	bad.IntentJSON = make([]byte, maxPublicationIntentBytes+1)
	if e = f.db.Create(&bad).Error; e == nil {
		t.Fatal("oversized record persisted")
	}
	bad = row
	bad.RequestID = uuid.New()
	bad.ExpiresMillis = bad.CreatedMillis + 300001
	if e = f.db.Create(&bad).Error; e == nil {
		t.Fatal("overlong lifetime persisted")
	}
	f.upstreamRevoked.Store(true)
	if _, e = claim(request); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("revoked source claim succeeded", e)
	}
	f.upstreamRevoked.Store(false)
	p.mode.Store("revoked")
	if _, e = claim(request); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("revoked installation claim succeeded", e)
	}
	p.mode.Store("")
	p.mode.Store("moved")
	if _, e = claim(request); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("changed base claim succeeded", e)
	}
	p.mode.Store("")
	// A current membership with a newer durable access epoch still cannot
	// reuse the old approval, even with both provider permissions restored.
	if e = model.AdvanceGlobalAccessEpoch(f.db); e != nil {
		t.Fatal(e)
	}
	if _, e = claim(request); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("old access epoch claimed", e)
	}
	fresh, e := approve(uuid.New())
	if e != nil || fresh.AccessEpoch == intent.AccessEpoch {
		t.Fatal("new owner approval did not bind new epoch", e)
	}
	// Rotate the write credential; an old approved generation is never used.
	ref := p.creds.ref
	gen := uuid.New()
	now := time.Now().UTC()
	createFixtureRow(t, f.db, &model.VaultGeneration{ID: gen, OwnerID: f.alice.Owner, TeamID: f.alice.Team, ConnectionName: "github-publication", State: "active", StoreBinding: "fixture", PendingUntil: now.Add(time.Hour), CreatedAt: now})
	f.mutatePolicy(t, func(tx *gorm.DB) error {
		return tx.Model(&model.Connection{}).Where("id=?", ref.ConnectionID).Updates(map[string]any{"generation_id": gen, "revision": ref.Revision + 1}).Error
	})
	p.creds.ref.GenerationID = gen
	p.creds.ref.Revision++
	if _, e = claim(fresh.RequestID); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("rotated generation claimed", e)
	}
	current, e := approve(uuid.New())
	if e != nil {
		t.Fatal(e)
	}
	// Membership revocation during final provider verification must prevent
	// claim insertion, not merely fail a downstream provider request.
	hook := func(r *http.Request) {
		if r.URL.Path == "/user" {
			p.hook.Store(nil)
			f.mutatePolicy(t, func(tx *gorm.DB) error {
				return tx.Where("user_id=? AND team_id=?", f.alice.Owner, f.alice.Team).Delete(&model.Membership{}).Error
			})
		}
	}
	p.hook.Store(&hook)
	if _, e = claim(current.RequestID); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("revoked owner claim succeeded", e)
	}
	var count int64
	if e = f.db.Model(&model.PublicationOperation{}).Count(&count).Error; e != nil || count != 0 {
		t.Fatal("invalid approval created claim", e)
	}
	if p.writes.Load() != 0 || p.foreign.Load() != 0 || f.gateway.writes.Load() != 0 {
		t.Fatal("unexpected external side effect")
	}
}
