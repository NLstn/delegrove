package artifact

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func makeClaimedExecutionPlan(t *testing.T) (*publicationProviderFixture, claimedPublicationPlan, publicationInstallation, publicationExecutionPlan) {
	t.Helper()
	p := makePublicationFixture(t)
	ctx := t.Context()
	req := uuid.New()
	intent, e := p.store.Approve(ctx, p.f.alice, p.f.aliceExec, req, p.review.Digest())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.store.Claim(ctx, p.f.alice, p.f.aliceExec, req); e != nil {
		t.Fatal(e)
	}
	claim, e := p.store.prepareClaimedPublication(ctx, p.f.alice, p.f.aliceExec, req)
	if e != nil {
		t.Fatal(e)
	}
	// The installation response/identity have their own actual TLS tests.
	// This is a fixed synthetic witness for offline plan/journal tests only.
	token := publicationInstallation{token: syntheticInstallationToken, binding: intent.Write, actor: publicationAppIdentity{intent.Write.AppID, intent.Write.UserID + 500, "fixture-publisher"}, until: time.UnixMilli(intent.ExpiresMillis)}
	plan, e := buildPublicationExecutionPlan(claim, token)
	if e != nil {
		t.Fatal(e)
	}
	return p, claim, token, plan
}

func TestPublicationExecutionPlanBindsEveryExactPost(t *testing.T) {
	p, claim, token, plan := makeClaimedExecutionPlan(t)
	if !plan.valid() || len(plan.steps) != len(claim.objects.Blobs)+len(claim.objects.Trees)+3 {
		t.Fatal("wrong plan dimensions")
	}
	second, e := buildPublicationExecutionPlan(claim, token)
	if e != nil || second.digest != plan.digest {
		t.Fatal("plan not deterministic", e)
	}
	if strings.Contains(fmt.Sprintf("%v %#v", plan, plan), syntheticInstallationToken) {
		t.Fatal("plan exposed token")
	}
	for n, step := range plan.steps {
		if step.Descriptor.Ordinal != n+1 || !step.valid(plan.intent.Write) {
			t.Fatal("invalid step", n)
		}
		raw, e := json.Marshal(step.body)
		if e != nil {
			t.Fatal(e)
		}
		if step.Descriptor.Kind == pubTree && (!strings.Contains(string(raw), `"tree"`) || strings.Contains(string(raw), `"Path"`)) {
			t.Fatal("GitHub tree request has wrong field names")
		}
	}
	branch := plan.steps[len(plan.steps)-2].body.(publicationRefRequest)
	pr := plan.steps[len(plan.steps)-1].body.(publicationPullRequest)
	if branch.Ref != "refs/heads/"+p.review.HeadBranch || branch.SHA != plan.commit.SHA || pr.Base != p.review.Source.Branch || pr.Head != p.review.HeadBranch || !pr.Draft || pr.MaintainerCanModify || strings.Contains(pr.Body, "synthetic private result text") {
		t.Fatal("incorrect branch or draft PR")
	}
	// Tampering with exact request body is rejected before any external call.
	changed := plan
	changed.steps = append([]publicationStep(nil), plan.steps...)
	wrong := pr
	wrong.Draft = false
	changed.steps[len(changed.steps)-1].body = wrong
	if changed.valid() {
		t.Fatal("non-draft modified request accepted")
	}
	changed = plan
	changed.steps = append([]publicationStep(nil), plan.steps...)
	changed.steps[0].Descriptor.RequestDigest = strings.Repeat("a", 64)
	if changed.valid() {
		t.Fatal("changed request digest accepted")
	}
	wrongToken := token
	wrongToken.binding.RepositoryID++
	if _, e = buildPublicationExecutionPlan(claim, wrongToken); e == nil {
		t.Fatal("foreign installation token planned publication")
	}
	if p.writes.Load() != 0 || p.foreign.Load() != 0 || p.f.gateway.writes.Load() != 0 {
		t.Fatal("plan performed provider write")
	}
}
