package artifact

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func newPublicationBrowserLogin(t *testing.T, p *publicationProviderFixture) (context.Context, model.BrowserSession) {
	t.Helper()
	id := uuid.New()
	var version uint64
	if e := p.f.db.Model(&model.User{}).Select("session_version").Where("id=?", p.f.alice.Owner).Scan(&version).Error; e != nil {
		t.Fatal(e)
	}
	login := model.BrowserSession{TokenDigest: strings.ReplaceAll(uuid.NewString(), "-", "") + strings.ReplaceAll(uuid.NewString(), "-", ""), ManagementID: &id, UserID: p.f.alice.Owner, SessionVersion: version, ExpiresAt: time.Now().Add(time.Hour)}
	if e := p.f.db.Create(&login).Error; e != nil {
		t.Fatal(e)
	}
	return withPublicationLogin(t.Context(), publicationLogin{scope: p.f.alice, id: id, version: version, until: time.Now().Add(time.Minute)}), login
}
func deletePublicationLogin(t *testing.T, p *publicationProviderFixture, login model.BrowserSession) {
	t.Helper()
	if e := p.f.db.Delete(&model.BrowserSession{}, "token_digest=?", login.TokenDigest).Error; e != nil {
		t.Error(e)
	}
}
func TestPublicationDurableApprovalRetainsExactOriginalLogin(t *testing.T) {
	p := makePublicationFixture(t)
	if p.f.db.Dialector.Name() != "postgres" {
		t.Skip("requires disposable PostgreSQL login projection")
	}
	if e := model.MigrateManaged(p.f.db); e != nil {
		t.Fatal(e)
	}
	ctx, login := newPublicationBrowserLogin(t, p)
	req := uuid.New()
	intent, e := p.store.Approve(ctx, p.f.alice, p.review.ExecutionID, req, p.review.Digest())
	if e != nil || intent.LoginID != login.ManagementID.String() || intent.LoginVersion != login.SessionVersion {
		t.Fatal("approval did not bind exact authenticated login", e)
	}
	other, _ := newPublicationBrowserLogin(t, p)
	if _, e = p.store.Approve(other, p.f.alice, p.review.ExecutionID, req, p.review.Digest()); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("new login replayed previous approval", e)
	}
	if _, e = p.store.Approve(t.Context(), p.f.alice, p.review.ExecutionID, req, p.review.Digest()); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("unbound source replayed login approval", e)
	}
	deletePublicationLogin(t, p, login)
	before, sourceReads := p.requests.Load(), p.f.gateway.requests.Load()
	if _, e = p.store.Claim(t.Context(), p.f.alice, p.review.ExecutionID, req); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("expired original login claimed", e)
	}
	if p.requests.Load() != before || p.f.gateway.requests.Load() != sourceReads {
		t.Fatal("revoked login contacted provider")
	}
	var count int64
	if e = p.f.db.Model(&model.PublicationOperation{}).Count(&count).Error; e != nil || count != 0 {
		t.Fatal("revoked login acquired claim", e)
	}
	// Historical owner UI status is still readable through another current
	// login (it is not a permission to execute the old approval).
	status, e := p.store.Status(other, p.f.alice, p.review.ExecutionID)
	if e != nil || status.State != "approval_revoked" || status.PullURL != "" {
		t.Fatal("revoked approval status incorrectly required old login", status, e)
	}
}
func TestPublicationLogoutDuringProviderWriteStopsFurtherSteps(t *testing.T) {
	p := makePublicationFixture(t)
	if p.f.db.Dialector.Name() != "postgres" {
		t.Skip("requires disposable PostgreSQL login projection")
	}
	if e := model.MigrateManaged(p.f.db); e != nil {
		t.Fatal(e)
	}
	owner, login := newPublicationBrowserLogin(t, p)
	req := uuid.New()
	intent, e := p.store.Approve(owner, p.f.alice, p.review.ExecutionID, req, p.review.Digest())
	if e != nil {
		t.Fatal(e)
	}
	ctx := t.Context()
	if _, e = p.store.Claim(ctx, p.f.alice, p.review.ExecutionID, req); e != nil {
		t.Fatal(e)
	}
	claim, e := p.store.prepareClaimedPublication(ctx, p.f.alice, p.review.ExecutionID, req)
	if e != nil {
		t.Fatal(e)
	}
	token := publicationInstallation{token: syntheticInstallationToken, binding: intent.Write, actor: publicationAppIdentity{intent.Write.AppID, intent.Write.UserID + 500, "fixture-publisher"}, until: time.UnixMilli(intent.ExpiresMillis)}
	plan, e := buildPublicationExecutionPlan(claim, token)
	if e != nil {
		t.Fatal(e)
	}
	f, provider := newPublicationWriteFixture(t, plan, token)
	f.mu.Lock()
	f.hook = func(step publicationStep) {
		if step.Descriptor.Kind == pubBranch {
			deletePublicationLogin(t, p, login)
		}
	}
	f.mu.Unlock()
	if _, e = p.store.executeClaimedPublication(ctx, claim, plan, token, provider); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("revoked browser login accepted subsequent operation", e)
	}
	branchOrdinal := len(plan.steps) - 1
	posts, unexpected := f.counts()
	if unexpected != 0 || posts[branchOrdinal] != 1 || posts[len(plan.steps)] != 0 {
		t.Fatal("logout did not stop subsequent draft write", posts)
	}
	var count int64
	if e = p.f.db.Model(&model.PublicationStepReceipt{}).Where("execution_id=? AND ordinal=?", p.review.ExecutionID, branchOrdinal).Count(&count).Error; e != nil || count != 0 {
		t.Fatal("logout response created positive receipt", e)
	}
	before, sourceReads := p.requests.Load(), p.f.gateway.requests.Load()
	if _, e = p.store.prepareClaimedPublication(ctx, p.f.alice, p.review.ExecutionID, req); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("logout still allowed claimed operation", e)
	}
	if p.requests.Load() != before || p.f.gateway.requests.Load() != sourceReads {
		t.Fatal("revoked resume contacted provider")
	}
	fresh, _ := newPublicationBrowserLogin(t, p)
	status, e := p.store.Status(fresh, p.f.alice, p.review.ExecutionID)
	if e != nil || status.State != "reconciliation_required" || status.PullURL != "" {
		t.Fatal("new login must see uncertainty without publishing", status, e)
	}
}

func TestPublicationCanReviewAgainOnlyWithoutLiveApprovalOrClaim(t *testing.T) {
	p := makePublicationFixture(t)
	if p.f.db.Dialector.Name() != "postgres" {
		t.Skip("requires disposable PostgreSQL live login")
	}
	if e := model.MigrateManaged(p.f.db); e != nil {
		t.Fatal(e)
	}
	ctx := t.Context()
	status, e := p.store.Status(ctx, p.f.alice, p.review.ExecutionID)
	if e != nil || status.State != "awaiting_approval" || !status.CanApprove {
		t.Fatal("new result cannot review", status, e)
	}
	first, login1 := newPublicationBrowserLogin(t, p)
	second, login2 := newPublicationBrowserLogin(t, p)
	firstID, secondID := uuid.New(), uuid.New()
	if _, e = p.store.Approve(first, p.f.alice, p.review.ExecutionID, firstID, p.review.Digest()); e != nil {
		t.Fatal(e)
	}
	if _, e = p.store.Approve(second, p.f.alice, p.review.ExecutionID, secondID, p.review.Digest()); e != nil {
		t.Fatal(e)
	}
	deletePublicationLogin(t, p, login2)
	status, e = p.store.Status(ctx, p.f.alice, p.review.ExecutionID)
	if e != nil || status.State != "approval_recorded" || status.CanApprove {
		t.Fatal("newest revoked approval masked still-live approval", status, e)
	}
	deletePublicationLogin(t, p, login1)
	status, e = p.store.Status(ctx, p.f.alice, p.review.ExecutionID)
	if e != nil || status.State != "approval_revoked" || !status.CanApprove {
		t.Fatal("unclaimed revoked approval cannot review again", status, e)
	}
	fresh, login3 := newPublicationBrowserLogin(t, p)
	freshID := uuid.New()
	if _, e = p.store.Approve(fresh, p.f.alice, p.review.ExecutionID, freshID, p.review.Digest()); e != nil {
		t.Fatal(e)
	}
	if _, e = p.store.Claim(ctx, p.f.alice, p.review.ExecutionID, freshID); e != nil {
		t.Fatal(e)
	}
	deletePublicationLogin(t, p, login3)
	status, e = p.store.Status(ctx, p.f.alice, p.review.ExecutionID)
	if e != nil || status.State != "approval_revoked" || status.CanApprove {
		t.Fatal("claimed revoked result offers another write approval", status, e)
	}
	if _, e = p.store.Approve(ctx, p.f.alice, p.review.ExecutionID, uuid.New(), p.review.Digest()); !errors.Is(e, ErrPublicationClaimed) {
		t.Fatal("claimed result accepted another approval", e)
	}
}
