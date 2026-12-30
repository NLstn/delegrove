package broker

import (
	"context"
	"net/http"
	"time"

	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

const privateRestoredInteractiveIssuePath = "/internal/workspaces/issue-restored-interactive-v1"

// restoredHandler is a separate reserved controller-only route. It is
// not mounted by an installed ordinary issuer.
func (a *interactiveWorkloadAuthority) restoredHandler(b *Broker, connection string, keys *resumeStageKeys) (http.Handler, error) {
	if a == nil || a.verifier == nil || b == nil || keys == nil || keys.runtime == nil || keys.native == nil || keys.workspace == nil || !namePattern.MatchString(connection) {
		return nil, ErrInvalid
	}
	j := workspace.New(b.db)
	authorizeModel := b.interactiveModelAuthorizer(connection)
	return a.issueHandler(privateRestoredInteractiveIssuePath, func(ctx context.Context, proof controllerProof, req interactiveIssueRequest) (interactiveIssueResponse, error) {
		return a.issueWith(ctx, j, keys.runtime, proof, req, func(ref workspace.Ref, id workspace.PhaseIdentity, limit time.Time, sign workspace.InteractiveCertificateSigner) (runtimegrant.RuntimeGrantPin, runtimegrant.RuntimeGrantSecrets, error) {
			return b.issueRestoredInteractive(ctx, j, keys, ref, id, req, limit, authorizeModel, sign)
		})
	}), nil
}

// First delivery requires both complete current upstream qualifications
// plus the exact locked source/immutable journal checks at signing and
// after commit. A denied or lost response leaves only cleanup authority;
// no second grant or ordinary fallback may return plaintext.
func (b *Broker) issueRestoredInteractive(ctx context.Context, j *workspace.Journal, keys *resumeStageKeys, ref workspace.Ref, id workspace.PhaseIdentity, req interactiveIssueRequest, limit time.Time, authorizeModel workspace.InteractiveModelAuthorizer, sign workspace.InteractiveCertificateSigner) (runtimegrant.RuntimeGrantPin, runtimegrant.RuntimeGrantSecrets, error) {
	deny := func() (runtimegrant.RuntimeGrantPin, runtimegrant.RuntimeGrantSecrets, error) {
		return runtimegrant.RuntimeGrantPin{}, runtimegrant.RuntimeGrantSecrets{}, ErrDenied
	}
	if b == nil || j == nil || keys == nil || keys.runtime == nil || authorizeModel == nil || sign == nil {
		return deny()
	}
	pre, e := b.qualifyResumeIssuance(ctx, ref, keys, req.PodID, nil)
	if e != nil {
		return deny()
	}
	token, e := b.GitHubCredentials().Read(ctx, pre.destination.scope, pre.destination.github.credential)
	if e != nil {
		return deny()
	}
	modelGuard := func(tx *gorm.DB, scope model.Scope, alias string) (model.InteractiveModelPin, error) {
		p, e := authorizeModel(tx, scope, alias)
		if e != nil || p != pre.predecessor.source.modelPin {
			return model.InteractiveModelPin{}, ErrDenied
		}
		return p, nil
	}
	var issued *runtimegrant.RuntimeGrantPin
	sourceGuard := func(tx *gorm.DB) (env.WorkspaceResumeBinding, error) {
		current, e := b.resumeIssuanceQualificationLocked(tx, ref, keys, req.PodID, issued, token)
		if e != nil || current != pre {
			return env.WorkspaceResumeBinding{}, ErrDenied
		}
		return current.binding, nil
	}
	pin, secrets, e := j.IssueRestoredInteractiveCredential(ctx, ref, id, keys.runtime, limit, sourceGuard, modelGuard, sign)
	if e != nil {
		return deny()
	}
	issued = &pin
	post, e := b.qualifyResumeIssuance(ctx, ref, keys, req.PodID, issued)
	if e != nil || post != pre || j.VerifyIssuedRestoredInteractiveGrant(ctx, ref, pin, sourceGuard, modelGuard) != nil || ctx.Err() != nil {
		return deny()
	}
	return pin, secrets, nil
}
