package artifact

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPublicationOwnerResponseValidation(t *testing.T) {
	now := time.Now().UTC()
	id, request := uuid.New(), uuid.New()
	digest := strings.Repeat("a", 64)
	view := PublicationReviewView{ExecutionID: id, Repository: "example/project", BaseBranch: "main", HeadBranch: "delegrove/" + id.String(), BaseCommit: strings.Repeat("b", 40), ResultTree: strings.Repeat("c", 40), PatchSHA256: digest, ReviewDigest: digest, ArtifactExpiresAt: now.Add(time.Hour), Draft: true, Title: publicationDraftTitle, BodyDescription: publicationBodyDescription}
	if !view.valid(id, now) {
		t.Fatal("valid review rejected")
	}
	for _, change := range []func(*PublicationReviewView){
		func(v *PublicationReviewView) { v.ExecutionID = uuid.New() }, func(v *PublicationReviewView) { v.Repository = "example/.." }, func(v *PublicationReviewView) { v.BaseBranch = "main/../private" }, func(v *PublicationReviewView) { v.HeadBranch = "main" },
		func(v *PublicationReviewView) { v.Draft = false }, func(v *PublicationReviewView) { v.Title = "arbitrary" }, func(v *PublicationReviewView) { v.ArtifactExpiresAt = now }, func(v *PublicationReviewView) { v.PatchSHA256 = "bad" },
	} {
		copy := view
		change(&copy)
		if copy.valid(id, now) {
			t.Fatal("malformed review accepted")
		}
	}
	approval := PublicationApprovalView{RequestID: request, ExecutionID: id, ReviewDigest: digest, ExpiresAt: now.Add(time.Minute), State: "approval_recorded"}
	if !approval.valid(id, request, digest, now) || approval.valid(id, uuid.New(), digest, now) || approval.valid(id, request, strings.Repeat("b", 64), now) {
		t.Fatal("approval identity mismatch")
	}
	approval.ExpiresAt = now.Add(time.Hour)
	if approval.valid(id, request, digest, now) {
		t.Fatal("long approval accepted")
	}
	status := PublicationStatus{State: "draft_created", ObservedAt: &now, PullNumber: 4, PullURL: "https://github.com/example/project/pull/4", CommitSHA: strings.Repeat("b", 40)}
	if !status.valid(now) {
		t.Fatal("correct draft status rejected")
	}
	for _, u := range []string{"https://example.test/example/project/pull/4", "https://github.com@evil.example/example/project/pull/4", "https://github.com/example/project/pull/5", "https://github.com/example/%2e%2e/pull/4", "https://github.com/example/project/pull/4?x=1", "https://github.com/example/project/pull/4#secret", "http://github.com/example/project/pull/4"} {
		bad := status
		bad.PullURL = u
		if bad.valid(now) {
			t.Fatal("unsafe or mismatched draft URL accepted", u)
		}
	}
	status.State = "approval_recorded"
	if status.valid(now) {
		t.Fatal("unobserved approval returned draft URL")
	}
	expiry := now.Add(time.Minute)
	for _, state := range []string{"approval_recorded", "claimed", "publishing", "approval_expired", "approval_revoked", "reconciliation_required"} {
		if !(PublicationStatus{State: state, ApprovalExpiresAt: &expiry}).valid(now) {
			t.Fatal("valid pending state rejected", state)
		}
	}
	if !(PublicationStatus{State: "awaiting_approval", CanApprove: true}).valid(now) || (PublicationStatus{State: "unexpected", ApprovalExpiresAt: &expiry}).valid(now) {
		t.Fatal("unexpected state accepted")
	}
}

func TestPublicationInspectionResponseValidation(t *testing.T) {
	now := time.Now().UTC()
	v := PublicationInspection{State: "draft_observed", ObservedAt: now, CommitSHA: strings.Repeat("b", 40), PullNumber: 3, PullURL: "https://github.com/fixture/project/pull/3"}
	if !v.valid(now) {
		t.Fatal("valid draft observation denied")
	}
	bad := v
	bad.PullURL = "https://github.com.evil.example/fixture/project/pull/3"
	if bad.valid(now) {
		t.Fatal("unsafe inspected URL accepted")
	}
	bad = v
	bad.State = "not_confirmed"
	if bad.valid(now) {
		t.Fatal("unconfirmed observation returned a link")
	}
	if !(PublicationInspection{State: "not_confirmed", ObservedAt: now}).valid(now) {
		t.Fatal("safe uncertainty denied")
	}
}
