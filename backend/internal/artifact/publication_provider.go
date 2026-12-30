package artifact

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"time"
)

type publicationProviderRef struct {
	Ref    string `json:"ref"`
	Object struct {
		SHA  string `json:"sha"`
		Type string `json:"type"`
	} `json:"object"`
}
type publicationProviderPull struct {
	Number   int64           `json:"number"`
	State    string          `json:"state"`
	Draft    *bool           `json:"draft"`
	MergedAt json.RawMessage `json:"merged_at"`
	Title    string          `json:"title"`
	Body     string          `json:"body"`
	User     struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
	} `json:"user"`
	Head struct {
		Ref  string           `json:"ref"`
		SHA  string           `json:"sha"`
		Repo githubRepository `json:"repo"`
	} `json:"head"`
	Base struct {
		Ref  string           `json:"ref"`
		SHA  string           `json:"sha"`
		Repo githubRepository `json:"repo"`
	} `json:"base"`
}

func (p publicationProviderPull) matches(plan publicationExecutionPlan, expected publicationPullRequest) bool {
	b := plan.intent.Write
	return p.Number > 0 && p.State == "open" && p.Draft != nil && *p.Draft && (len(p.MergedAt) == 0 || bytes.Equal(bytes.TrimSpace(p.MergedAt), []byte("null"))) && p.Title == expected.Title && p.Body == expected.Body && p.User.ID == plan.actor.BotUserID && p.User.Login == plan.actor.Slug+"[bot]" && repositoryMatches(b, p.Head.Repo) && repositoryMatches(b, p.Base.Repo) && p.Head.Ref == expected.Head && p.Head.SHA == plan.commit.SHA && p.Base.Ref == expected.Base && p.Base.SHA == plan.intent.Review.BaseCommit
}

func (p *publicationGitHub) checkStepToken(plan publicationExecutionPlan, step publicationStep, installation publicationInstallation, guard func(context.Context) error) error {
	if p == nil || guard == nil || installation.actor != plan.actor || !installation.valid(time.Now(), plan.intent.Write) || !plan.descriptorsValid() || step.Descriptor.Ordinal < 1 || step.Descriptor.Ordinal > len(plan.steps) || step.Descriptor != plan.steps[step.Descriptor.Ordinal-1].Descriptor || !step.valid(plan.intent.Write) {
		return ErrRepositoryAccess
	}
	return nil
}
func (p *publicationGitHub) getExactRef(ctx context.Context, guard func(context.Context) error, installation publicationInstallation, branch, sha string) error {
	if !validGithubBranch(branch) || !hashPattern.MatchString(sha) || !installation.valid(time.Now(), installation.binding) {
		return ErrRepositoryAccess
	}
	var got publicationProviderRef
	if e := p.request(ctx, guard, http.MethodGet, installation.binding.repositoryPath()+"/git/ref/heads/"+branch, installation.token, nil, 200, 1<<20, &got); e != nil {
		return e
	}
	if got.Ref != "refs/heads/"+branch || got.Object.Type != "commit" || got.Object.SHA != sha {
		return ErrPublicationConflict
	}
	return nil
}

// observePublicationStep is the only constructor of provider-side positive
// witnesses. A missing object/ref/PR is not a negative mutation receipt:
// after an existing durable intent, it means the write may still be unknown.
// Compare exact content-addressed objects, branch identity, or a single
// exact open draft by the verified publishing bot in the approved repo.
func (p *publicationGitHub) observePublicationStep(ctx context.Context, guard func(context.Context) error, plan publicationExecutionPlan, step publicationStep, installation publicationInstallation) (verifiedPublicationStep, error) {
	var empty verifiedPublicationStep
	if e := p.checkStepToken(plan, step, installation, guard); e != nil {
		return empty, e
	}
	d := step.Descriptor
	b := plan.intent.Write
	path := publicationStepPath(b, d.Kind)
	token := installation.token
	witness := verifiedPublicationStep{Descriptor: d}
	switch d.Kind {
	case pubBlob:
		body, ok := step.body.(publicationBlobRequest)
		if !ok || body.Encoding != "base64" {
			return empty, ErrArtifactDenied
		}
		var got struct {
			SHA      string `json:"sha"`
			Encoding string `json:"encoding"`
			Content  string `json:"content"`
			Size     *int64 `json:"size"`
		}
		if e := p.request(ctx, guard, http.MethodGet, path+"/"+d.ExpectedSHA, token, nil, 200, int64(len(body.Content)+len(body.Content)/15+8192), &got); e != nil {
			return empty, e
		}
		expected, e := base64.StdEncoding.Strict().DecodeString(body.Content)
		if e != nil {
			return empty, ErrArtifactDenied
		}
		defer clear(expected)
		data, e := base64.StdEncoding.Strict().DecodeString(got.Content)
		defer clear(data)
		if e != nil || got.SHA != d.ExpectedSHA || got.Encoding != "base64" || got.Size == nil || *got.Size != int64(len(expected)) || !bytes.Equal(expected, data) || gitObjectID("blob", data) != d.ExpectedSHA {
			return empty, ErrPublicationConflict
		}
	case pubTree:
		body, ok := step.body.(publicationTreeRequest)
		if !ok {
			return empty, ErrArtifactDenied
		}
		var got struct {
			SHA       string                 `json:"sha"`
			Tree      []publicationTreeEntry `json:"tree"`
			Truncated *bool                  `json:"truncated"`
		}
		if e := p.request(ctx, guard, http.MethodGet, path+"/"+d.ExpectedSHA, token, nil, 200, 4<<20, &got); e != nil {
			return empty, e
		}
		if got.SHA != d.ExpectedSHA || got.Truncated == nil || *got.Truncated || got.Tree == nil || len(got.Tree) != len(body.Tree) {
			return empty, ErrPublicationConflict
		}
		entries := append([]publicationTreeEntry(nil), body.Tree...)
		sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
		sort.Slice(got.Tree, func(i, j int) bool { return got.Tree[i].Path < got.Tree[j].Path })
		if !slices.Equal(entries, got.Tree) {
			return empty, ErrPublicationConflict
		}
	case pubCommit:
		body, ok := step.body.(publicationCommitRequest)
		if !ok {
			return empty, ErrArtifactDenied
		}
		var got struct {
			SHA     string `json:"sha"`
			Message string `json:"message"`
			Tree    struct {
				SHA string `json:"sha"`
			} `json:"tree"`
			Parents []struct {
				SHA string `json:"sha"`
			} `json:"parents"`
			Author    publicationCommitIdentity `json:"author"`
			Committer publicationCommitIdentity `json:"committer"`
		}
		if e := p.request(ctx, guard, http.MethodGet, path+"/"+d.ExpectedSHA, token, nil, 200, 2<<20, &got); e != nil {
			return empty, e
		}
		sameIdentity := func(a, b publicationCommitIdentity) bool {
			at, e := time.Parse(time.RFC3339, a.Date)
			bt, other := time.Parse(time.RFC3339, b.Date)
			return e == nil && other == nil && at.Equal(bt) && a.Name == b.Name && a.Email == b.Email
		}
		if got.SHA != d.ExpectedSHA || got.Message != body.Message || got.Tree.SHA != body.Tree || len(body.Parents) != 1 || len(got.Parents) != 1 || got.Parents[0].SHA != body.Parents[0] || !sameIdentity(got.Author, body.Author) || !sameIdentity(got.Committer, body.Committer) {
			return empty, ErrPublicationConflict
		}
	case pubBranch:
		body, ok := step.body.(publicationRefRequest)
		if !ok || body.Ref != "refs/heads/"+plan.intent.Review.HeadBranch || body.SHA != d.ExpectedSHA {
			return empty, ErrArtifactDenied
		}
		if e := p.getExactRef(ctx, guard, installation, plan.intent.Review.HeadBranch, d.ExpectedSHA); e != nil {
			return empty, e
		}
	case pubPull:
		body, ok := step.body.(publicationPullRequest)
		if !ok || !body.Draft || body.MaintainerCanModify || body.Head != plan.intent.Review.HeadBranch || body.Base != plan.intent.Review.Source.Branch {
			return empty, ErrArtifactDenied
		}
		q := url.Values{"state": {"all"}, "head": {b.Owner + ":" + body.Head}, "base": {body.Base}, "per_page": {"100"}}
		var pulls []publicationProviderPull
		if e := p.request(ctx, guard, http.MethodGet, path+"?"+q.Encode(), token, nil, 200, 4<<20, &pulls); e != nil {
			return empty, e
		}
		if pulls == nil {
			return empty, ErrGitHubUnavailable
		}
		if len(pulls) == 0 {
			return empty, errPublicationAbsent
		}
		if len(pulls) != 1 || !pulls[0].matches(plan, body) {
			return empty, ErrPublicationConflict
		}
		witness.PullNumber = pulls[0].Number
	default:
		return empty, ErrArtifactDenied
	}
	return witness, nil
}

// createPublicationStep may be called only after the one-time durable send
// reservation. It POSTs only the fixed typed body, never PATCHes/ref-updates,
// deletes, merges or targets a user-supplied URL. The branch and pull
// boundaries also independently confirm the exact current target and head
// before writing. A successful response is not a receipt until a separate
// read verifies the exact object. Ambiguous writes are reconciled by GET.
func (p *publicationGitHub) createPublicationStep(ctx context.Context, guard func(context.Context) error, plan publicationExecutionPlan, step publicationStep, installation publicationInstallation) (verifiedPublicationStep, error) {
	var empty verifiedPublicationStep
	if e := p.checkStepToken(plan, step, installation, guard); e != nil {
		return empty, e
	}
	if step.Descriptor.Kind == pubBranch || step.Descriptor.Kind == pubPull {
		e := p.getExactRef(ctx, guard, installation, plan.intent.Review.Source.Branch, plan.intent.Review.BaseCommit)
		if errors.Is(e, errPublicationAbsent) {
			return empty, ErrPublicationConflict
		}
		if e != nil {
			return empty, e
		}
		if step.Descriptor.Kind == pubPull {
			e = p.getExactRef(ctx, guard, installation, plan.intent.Review.HeadBranch, plan.commit.SHA)
			if errors.Is(e, errPublicationAbsent) {
				return empty, ErrPublicationConflict
			}
			if e != nil {
				return empty, e
			}
		}
	}
	path := publicationStepPath(plan.intent.Write, step.Descriptor.Kind)
	token := installation.token
	if step.Descriptor.Kind == pubPull {
		var created publicationProviderPull
		if e := p.request(ctx, guard, http.MethodPost, path, token, step.body, 201, 4<<20, &created); e != nil {
			return empty, e
		}
		body, ok := step.body.(publicationPullRequest)
		if !ok || !created.matches(plan, body) {
			return empty, ErrPublicationUncertain
		}
		observed, e := p.observePublicationStep(ctx, guard, plan, step, installation)
		if e != nil || observed.PullNumber != created.Number {
			return empty, ErrPublicationUncertain
		}
		return observed, nil
	}
	var got struct {
		SHA    string `json:"sha"`
		Ref    string `json:"ref"`
		Object struct {
			SHA  string `json:"sha"`
			Type string `json:"type"`
		} `json:"object"`
	}
	if e := p.request(ctx, guard, http.MethodPost, path, token, step.body, 201, 4<<20, &got); e != nil {
		return empty, e
	}
	if step.Descriptor.Kind == pubBranch {
		if got.Ref != "refs/heads/"+plan.intent.Review.HeadBranch || got.Object.Type != "commit" || got.Object.SHA != step.Descriptor.ExpectedSHA {
			return empty, ErrPublicationUncertain
		}
	} else if got.SHA != step.Descriptor.ExpectedSHA {
		return empty, ErrPublicationUncertain
	}
	observed, e := p.observePublicationStep(ctx, guard, plan, step, installation)
	if e != nil {
		return empty, ErrPublicationUncertain
	}
	return observed, nil
}

// A stable public-facing PR URL is reconstructed from verified IDs, never
// copied from an arbitrary provider response or agent text. No link is
// created unless the final exact pull witness is positively verified.
func publicationPullURL(plan publicationExecutionPlan, witness verifiedPublicationStep) (string, error) {
	if !plan.descriptorsValid() || witness.Descriptor != plan.steps[len(plan.steps)-1].Descriptor || witness.Descriptor.Kind != pubPull || witness.PullNumber <= 0 {
		return "", ErrArtifactDenied
	}
	return "https://github.com/" + plan.intent.Write.Owner + "/" + plan.intent.Write.Repository + "/pull/" + strconv.FormatInt(witness.PullNumber, 10), nil
}
