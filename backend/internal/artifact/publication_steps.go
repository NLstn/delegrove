package artifact

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

const publicationMaxSteps = maxPublicationNewBlobs + maxPublicationNewTrees + 3

type publicationStepKind string

const (
	pubBlob   publicationStepKind = "blob"
	pubTree   publicationStepKind = "tree"
	pubCommit publicationStepKind = "commit"
	pubBranch publicationStepKind = "branch"
	pubPull   publicationStepKind = "pull"
)

type publicationStepDescriptor struct {
	Ordinal                    int
	Kind                       publicationStepKind
	ExpectedSHA, RequestDigest string
}
type publicationStep struct {
	Descriptor publicationStepDescriptor
	body       any
}

func (s publicationStep) String() string   { return "[private publication step]" }
func (s publicationStep) GoString() string { return s.String() }

type publicationBlobRequest struct {
	Content  string `json:"content"`
	Encoding string `json:"encoding"`
}
type publicationTreeRequest struct {
	Tree []publicationTreeEntry `json:"tree"`
}
type publicationRefRequest struct {
	Ref string `json:"ref"`
	SHA string `json:"sha"`
}
type publicationPullRequest struct {
	Title               string `json:"title"`
	Body                string `json:"body"`
	Head                string `json:"head"`
	Base                string `json:"base"`
	Draft               bool   `json:"draft"`
	MaintainerCanModify bool   `json:"maintainer_can_modify"`
}

type publicationExecutionPlan struct {
	intent PublicationIntent
	actor  publicationAppIdentity
	commit publicationCommitPlan
	steps  []publicationStep
	digest string
}

func (p publicationExecutionPlan) String() string   { return "[private exact publication plan]" }
func (p publicationExecutionPlan) GoString() string { return p.String() }

func publicationStepPath(b GitHubBinding, kind publicationStepKind) string {
	if !b.Valid() {
		return ""
	}
	path := b.repositoryPath()
	switch kind {
	case pubBlob:
		return path + "/git/blobs"
	case pubTree:
		return path + "/git/trees"
	case pubCommit:
		return path + "/git/commits"
	case pubBranch:
		return path + "/git/refs"
	case pubPull:
		return path + "/pulls"
	default:
		return ""
	}
}
func publicationStepDigest(binding GitHubBinding, d publicationStepDescriptor, body any) (string, error) {
	path := publicationStepPath(binding, d.Kind)
	if path == "" || d.Ordinal < 1 || d.Ordinal > publicationMaxSteps || !hashPattern.MatchString(d.ExpectedSHA) {
		return "", ErrArtifactDenied
	}
	// The exact fixed POST path is part of the digest as well as payload and
	// immutable ordinal; reconstruct it from trusted binding, never a URL.
	raw, e := json.Marshal(struct {
		Ordinal           int
		Kind              publicationStepKind
		ExpectedSHA, Path string
		Body              any
	}{d.Ordinal, d.Kind, d.ExpectedSHA, path, body})
	if e != nil || len(raw) > 16<<20 {
		return "", ErrLimit
	}
	defer clear(raw)
	hash := sha256.New()
	hash.Write([]byte("delegrove.publication.step.v1\x00"))
	hash.Write(raw)
	return hex.EncodeToString(hash.Sum(nil)), nil
}
func makePublicationStep(b GitHubBinding, ordinal int, kind publicationStepKind, sha string, body any) (publicationStep, error) {
	d := publicationStepDescriptor{Ordinal: ordinal, Kind: kind, ExpectedSHA: sha}
	digest, e := publicationStepDigest(b, d, body)
	if e != nil {
		return publicationStep{}, e
	}
	d.RequestDigest = digest
	return publicationStep{d, body}, nil
}
func (s publicationStep) valid(b GitHubBinding) bool {
	digest, e := publicationStepDigest(b, s.Descriptor, s.body)
	return e == nil && digest == s.Descriptor.RequestDigest
}
func planExecutionDigest(intent PublicationIntent, actor publicationAppIdentity, commitSHA string, steps []publicationStep) (string, error) {
	for _, step := range steps {
		if !step.valid(intent.Write) {
			return "", ErrArtifactDenied
		}
	}
	return planDescriptorDigest(intent, actor, commitSHA, steps)
}

// The journal checks the much smaller descriptor manifest at each phase;
// only the currently attempted body is rehashed before its POST. Pinning
// validates every actual body once, including large bounded blobs.
func planDescriptorDigest(intent PublicationIntent, actor publicationAppIdentity, commitSHA string, steps []publicationStep) (string, error) {
	if len(steps) < 3 || len(steps) > publicationMaxSteps || !hashPattern.MatchString(commitSHA) {
		return "", ErrArtifactDenied
	}
	descriptors := make([]publicationStepDescriptor, 0, len(steps))
	for n, step := range steps {
		if step.Descriptor.Ordinal != n+1 || !validSHA256Digest(step.Descriptor.RequestDigest) || !hashPattern.MatchString(step.Descriptor.ExpectedSHA) || publicationStepPath(intent.Write, step.Descriptor.Kind) == "" {
			return "", ErrArtifactDenied
		}
		descriptors = append(descriptors, step.Descriptor)
	}
	raw, e := json.Marshal(struct {
		IntentDigest, CommitSHA string
		Actor                   publicationAppIdentity
		Steps                   []publicationStepDescriptor
	}{intent.Digest(), commitSHA, actor, descriptors})
	if e != nil {
		return "", ErrArtifactUnavailable
	}
	sum := sha256.Sum256(append([]byte("delegrove.publication.plan.v1\x00"), raw...))
	return hex.EncodeToString(sum[:]), nil
}
func (p publicationExecutionPlan) valid() bool {
	for _, step := range p.steps {
		if !step.valid(p.intent.Write) {
			return false
		}
	}
	return p.descriptorsValid()
}
func (p publicationExecutionPlan) descriptorsValid() bool {
	d, e := planDescriptorDigest(p.intent, p.actor, p.commit.SHA, p.steps)
	if e != nil || d != p.digest {
		return false
	}
	final := p.steps[len(p.steps)-3:]
	if final[0].Descriptor.Kind != pubCommit || final[1].Descriptor.Kind != pubBranch || final[2].Descriptor.Kind != pubPull || final[0].Descriptor.ExpectedSHA != p.commit.SHA || final[1].Descriptor.ExpectedSHA != p.commit.SHA || final[2].Descriptor.ExpectedSHA != p.commit.SHA {
		return false
	}
	expected, e := planPublicationCommit(p.intent, p.actor)
	if e != nil || expected.SHA != p.commit.SHA {
		return false
	}
	commit, ok := final[0].body.(publicationCommitRequest)
	if !ok || commit.Tree != expected.Request.Tree || commit.Message != expected.Request.Message || commit.Author != expected.Request.Author || commit.Committer != expected.Request.Committer || len(commit.Parents) != 1 || commit.Parents[0] != p.intent.Review.BaseCommit {
		return false
	}
	ref, ok := final[1].body.(publicationRefRequest)
	if !ok || ref.Ref != "refs/heads/"+p.intent.Review.HeadBranch || ref.SHA != p.commit.SHA {
		return false
	}
	pull, ok := final[2].body.(publicationPullRequest)
	if !ok || !pull.Draft || pull.MaintainerCanModify || pull.Head != p.intent.Review.HeadBranch || pull.Base != p.intent.Review.Source.Branch {
		return false
	}
	seen := map[string]bool{}
	trees := false
	for _, step := range p.steps[:len(p.steps)-3] {
		switch step.Descriptor.Kind {
		case pubBlob:
			if trees {
				return false
			}
		case pubTree:
			trees = true
		default:
			return false
		}
		key := string(step.Descriptor.Kind) + ":" + step.Descriptor.ExpectedSHA
		if seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

// Construct the exact ordered immutable write sequence only after a scoped
// installation was verified. The token is not carried in the plan. Every
// POST is represented by its canonical request digest; recovery must compare
// the durable manifest before resuming. No HTTP call or mutation is made here.
func buildPublicationExecutionPlan(claim claimedPublicationPlan, installation publicationInstallation) (publicationExecutionPlan, error) {
	var empty publicationExecutionPlan
	intent := claim.intent
	b := intent.Write
	if claim.objects.Review != intent.Review || claim.operation.IntentDigest != intent.Digest() || claim.operation.RequestID != intent.RequestID || claim.operation.ExecutionID != intent.Review.ExecutionID || !installation.valid(time.Now(), b) || len(claim.objects.Blobs) > maxPublicationNewBlobs || len(claim.objects.Trees) > maxPublicationNewTrees {
		return empty, ErrArtifactDenied
	}
	commit, e := planPublicationCommit(intent, installation.actor)
	if e != nil {
		return empty, e
	}
	plan := publicationExecutionPlan{intent: intent, actor: installation.actor, commit: commit}
	add := func(kind publicationStepKind, sha string, body any) error {
		s, e := makePublicationStep(b, len(plan.steps)+1, kind, sha, body)
		if e != nil {
			return e
		}
		plan.steps = append(plan.steps, s)
		return nil
	}
	for _, blob := range claim.objects.Blobs {
		if gitObjectID("blob", blob.Data) != blob.SHA {
			return empty, ErrArtifactDenied
		}
		if e = add(pubBlob, blob.SHA, publicationBlobRequest{Content: base64.StdEncoding.EncodeToString(blob.Data), Encoding: "base64"}); e != nil {
			return empty, e
		}
	}
	for _, tree := range claim.objects.Trees {
		if e = add(pubTree, tree.SHA, publicationTreeRequest{Tree: tree.Entries}); e != nil {
			return empty, e
		}
	}
	if e = add(pubCommit, commit.SHA, commit.Request); e != nil {
		return empty, e
	}
	if e = add(pubBranch, commit.SHA, publicationRefRequest{Ref: "refs/heads/" + intent.Review.HeadBranch, SHA: commit.SHA}); e != nil {
		return empty, e
	}
	// Fixed pull metadata deliberately excludes task prompts, native output,
	// private history or arbitrary caller text. The exact head/base and draft
	// flag must later be verified in provider receipts.
	pull := publicationPullForIntent(intent)
	if e = add(pubPull, commit.SHA, pull); e != nil {
		return empty, e
	}
	plan.digest, e = planExecutionDigest(intent, plan.actor, commit.SHA, plan.steps)
	if e != nil || !plan.valid() {
		return empty, ErrArtifactDenied
	}
	return plan, nil
}

// One deterministic request body is shared by the mutation plan and the
// separate read-only historical inspection path.
func publicationPullForIntent(intent PublicationIntent) publicationPullRequest {
	b := intent.Write
	return publicationPullRequest{Title: publicationDraftTitle, Body: fmt.Sprintf("Requested by GitHub user ID %d and published by GitHub App ID %d.\n\nReviewed patch SHA-256: `%s`\n\nDelegrove approval: `%s`", b.UserID, b.AppID, intent.Review.PatchDigest, intent.RequestID), Head: intent.Review.HeadBranch, Base: intent.Review.Source.Branch, Draft: true, MaintainerCanModify: false}
}
