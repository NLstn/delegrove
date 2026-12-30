package artifact

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestPublicationReadOnlyInspectionAfterOriginalLoginRevoked(t *testing.T) {
	p := makePublicationFixture(t)
	if p.f.db.Dialector.Name() != "postgres" {
		t.Skip("requires disposable PostgreSQL live login")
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
		if step.Descriptor.Kind == pubPull {
			deletePublicationLogin(t, p, login)
		}
	}
	f.mu.Unlock()
	if _, e = p.store.executeClaimedPublication(ctx, claim, plan, token, provider); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("logout during accepted draft was reported successful", e)
	}
	posts, bad := f.counts()
	if bad != 0 || posts[len(plan.steps)] != 1 {
		t.Fatal("draft not accepted exactly once", posts)
	}
	var beforeCount int64
	if e = p.f.db.Model(&model.PublicationStepReceipt{}).Count(&beforeCount).Error; e != nil || beforeCount != int64(len(plan.steps)-1) {
		t.Fatal("unobserved final receipt was persisted", beforeCount, e)
	}
	// Composite TLS write-user fixture provides only GET; no installation
	// token, RSA issuer or provider mutation can be reached by inspection.
	var branchReads, pullReads, unexpected atomic.Int64
	var mode atomic.Value
	mode.Store("")
	var revoke atomic.Bool
	b := intent.Write
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+syntheticWriteUserToken {
			unexpected.Add(1)
			w.WriteHeader(405)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case b.repositoryPath() + "/git/ref/heads/" + intent.Review.HeadBranch:
			branchReads.Add(1)
			if mode.Load().(string) == "missing" {
				w.WriteHeader(404)
				return
			}
			sha := plan.commit.SHA
			if mode.Load().(string) == "foreign" {
				sha = intent.Review.BaseCommit
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/heads/" + intent.Review.HeadBranch, "object": map[string]string{"type": "commit", "sha": sha}})
		case b.repositoryPath() + "/pulls":
			pullReads.Add(1)
			if r.URL.Query().Get("head") != b.Owner+":"+intent.Review.HeadBranch || r.URL.Query().Get("base") != intent.Review.Source.Branch || r.URL.Query().Get("state") != "all" {
				unexpected.Add(1)
				w.WriteHeader(400)
				return
			}
			if mode.Load().(string) == "no-pull" {
				_ = json.NewEncoder(w).Encode([]any{})
				return
			}
			f.mu.Lock()
			got := f.pull(plan.steps[len(plan.steps)-1])
			f.mu.Unlock()
			if mode.Load().(string) == "different-pull" {
				got["draft"] = false
			}
			if mode.Load().(string) == "source-revoked" {
				p.f.upstreamRevoked.Store(true)
			}
			if revoke.Load() {
				p.mode.Store("revoked")
				if e := model.AdvanceGlobalAccessEpoch(p.f.db); e != nil {
					t.Error(e)
				}
			}
			_ = json.NewEncoder(w).Encode([]any{got})
		default:
			p.serve(w, r)
		}
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	p.store.writeGitHub = NewGitHubFixtureMaterializer(server.URL, roots)
	defer p.store.writeGitHub.Close()
	p.store.role = model.PublicationPublisher
	fresh, _ := newPublicationBrowserLogin(t, p)
	status, e := p.store.Status(fresh, p.f.alice, p.review.ExecutionID)
	if e != nil || status.State != "reconciliation_required" || !status.CanInspect || status.CanApprove {
		t.Fatal("incomplete mutable intent not projected for inspection", status, e)
	}
	// Foreign ownership is denied before any inspection provider GET.
	if _, e = p.store.InspectIncomplete(fresh, p.f.bob, p.review.ExecutionID); !errors.Is(e, ErrArtifactDenied) {
		t.Fatal("foreign inspection succeeded", e)
	}
	if branchReads.Load() != 0 || pullReads.Load() != 0 {
		t.Fatal("foreign inspection reached provider")
	}
	inspection, e := p.store.InspectIncomplete(fresh, p.f.alice, p.review.ExecutionID)
	if e != nil || inspection.State != "draft_observed" || inspection.PullNumber != 42 || inspection.CommitSHA != plan.commit.SHA || inspection.PullURL != "https://github.com/"+b.Owner+"/"+b.Repository+"/pull/42" {
		t.Fatal("exact live draft inspection failed", inspection, e)
	}
	for _, tc := range []struct{ mode, state string }{{"missing", "not_confirmed"}, {"foreign", "different_remote_state"}, {"no-pull", "branch_observed"}, {"different-pull", "different_remote_state"}} {
		mode.Store(tc.mode)
		got, e := p.store.InspectIncomplete(fresh, p.f.alice, p.review.ExecutionID)
		if e != nil || got.State != tc.state || got.PullURL != "" || got.PullNumber != 0 {
			t.Fatal("inspection misreported provider state", tc, got, e)
		}
	}
	mode.Store("source-revoked")
	if _, e = p.store.InspectIncomplete(fresh, p.f.alice, p.review.ExecutionID); e == nil {
		t.Fatal("source App revocation during write-App read exposed draft")
	}
	p.f.upstreamRevoked.Store(false)
	mode.Store("")
	revoke.Store(true)
	if _, e = p.store.InspectIncomplete(fresh, p.f.alice, p.review.ExecutionID); e == nil {
		t.Fatal("revocation during live read returned draft")
	}
	var afterCount int64
	if e = p.f.db.Model(&model.PublicationStepReceipt{}).Count(&afterCount).Error; e != nil || afterCount != beforeCount || unexpected.Load() != 0 || p.writes.Load() != 0 {
		t.Fatal("inspection mutated provider or journal", afterCount, e)
	}
}
