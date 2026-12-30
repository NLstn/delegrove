package broker

import (
	"context"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

// This distinct owner path starts only from the independently
// authenticated current management proof. It never uses, derives or
// accepts a workload bearer as owner authority.
func (b *Broker) resumeActivatedOwnerLocked(tx *gorm.DB, keys *resumeStageKeys, proof interactiveOwnerProof, sourceToken string) (activatedResumeQualification, error) {
	var zero activatedResumeQualification
	if b == nil || keys == nil || keys.runtime == nil || keys.native == nil || proof.check == nil || proof.check(tx) != nil {
		return zero, ErrDenied
	}
	s := proof.scope
	var grant model.InteractiveRuntimeGrant
	if tx.Take(&grant, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", s.ExecutionID, s.SessionID, s.OwnerID, s.TeamID, s.Fence).Error != nil {
		return zero, ErrDenied
	}
	ref := workspace.Ref{ExecutionID: grant.ExecutionID, SessionID: grant.SessionID, HolderID: grant.HolderID, Fence: grant.Fence, Binding: grant.Installation}
	dest, e := b.resumeCompletedDestinationLocked(tx, ref, true)
	if e != nil {
		return zero, e
	}
	checked, e := workspace.New(tx).AuthorizeRestoredInteractiveOwner(tx.Statement.Context, ref, keys.runtime, s, dest.binding)
	if e != nil {
		return zero, ErrDenied
	}
	defer checked.Clear()
	q, e := b.qualifyResumePredecessorWithRuntimeLocked(tx, dest.source, keys, sourceToken, &checked, nil, nil, resumeActivated)
	if e != nil || q.destination.resume != dest.source.resume || q.predecessor.partial.Base != dest.base || q.intent != dest.intent {
		return zero, ErrDenied
	}
	return activatedResumeQualification{resumeRuntimeQualification{completedResumeQualification{q, dest.binding}, checked.Pin, checked.Model}}, nil
}

func (b *Broker) qualifyActivatedResumeOwner(ctx context.Context, keys *resumeStageKeys, proof interactiveOwnerProof) (activatedResumeQualification, error) {
	return b.qualifyActivatedResumeOwnerCanaries(ctx, keys, proof, nil)
}
func (b *Broker) qualifyActivatedResumeOwnerCanaries(ctx context.Context, keys *resumeStageKeys, proof interactiveOwnerProof, canaries *[][]byte) (activatedResumeQualification, error) {
	var zero activatedResumeQualification
	if b == nil {
		return zero, ErrDenied
	}
	check := func(ctx context.Context, token string) (activatedResumeQualification, error) {
		var out activatedResumeQualification
		e := b.trustedTx(ctx, func(tx *gorm.DB) error {
			var err error
			out, err = b.resumeActivatedOwnerLocked(tx, keys, proof, token)
			return err
		})
		return out, e
	}
	first, e := check(ctx, "")
	if e != nil {
		return zero, e
	}
	token, e := b.GitHubCredentials().Read(ctx, first.destination.scope, first.destination.github.credential)
	if e != nil {
		return zero, ErrDenied
	}
	guard := func(ctx context.Context) error {
		current, err := check(ctx, token)
		if err != nil || current != first {
			return ErrDenied
		}
		return nil
	}
	a, e := b.github.AuthorizeChecked(ctx, first.destination.github.binding, first.destination.commit, token, guard)
	if e != nil || a.Commit() != first.binding.BaseCommit || a.Tree() != first.binding.BaseTree || guard(ctx) != nil {
		return zero, ErrDenied
	}
	if canaries != nil {
		c, e := activatedResumeCanaries(keys, first.resumeRuntimeQualification, token)
		if e != nil {
			return zero, e
		}
		*canaries = c
	}
	return first, nil
}

// Fresh owner/source authorization before and after each operation,
// exact locked current proof plus owner guard within the journal.
// No installed management endpoint uses this private integration yet.
func (b *Broker) withActivatedResumeOwnerMessages(ctx context.Context, keys *resumeStageKeys, proof interactiveOwnerProof, perform func(*interactive.ActivatedResumeMessageJournal, interactive.MessageOwnerGuard, interactive.OwnerGuard, [][]byte) error) error {
	if perform == nil {
		return ErrDenied
	}
	var canaries [][]byte
	first, e := b.qualifyActivatedResumeOwnerCanaries(ctx, keys, proof, &canaries)
	if e != nil {
		return e
	}
	defer clearResumeCanaries(canaries)
	journal, e := interactive.NewActivatedResumeMessageJournal(b.db, keys.native, func(tx *gorm.DB) (runtimegrant.RuntimeGrantPin, model.InteractiveModelPin, error) {
		current, err := b.resumeActivatedOwnerLocked(tx, keys, proof, "")
		if err != nil || current != first {
			return runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, ErrDenied
		}
		return current.pin, current.modelPin, nil
	})
	if e != nil {
		return e
	}
	scope := interactive.Scope(first.pin.Binding.Scope)
	ownerGuard := func(tx *gorm.DB, owner model.Scope, sessionID uuid.UUID) error {
		if owner.Owner != scope.OwnerID || owner.Team != scope.TeamID || sessionID != scope.SessionID || proof.check(tx) != nil {
			return ErrDenied
		}
		return nil
	}
	commandGuard := func(tx *gorm.DB) (interactive.Scope, error) {
		old := first.predecessor.native.Scope.Scope
		if proof.check(tx) != nil || interactive.CheckOwnerInitialAdmission(tx, old) != nil {
			return interactive.Scope{}, ErrDenied
		}
		return scope, nil
	}
	if e = perform(journal, commandGuard, ownerGuard, canaries); e != nil {
		return e
	}
	current, e := b.qualifyActivatedResumeOwner(ctx, keys, proof)
	if e != nil || current != first || ctx.Err() != nil {
		return ErrDenied
	}
	return nil
}

func (b *Broker) admitActivatedResumeOwnerMessage(ctx context.Context, keys *resumeStageKeys, proof interactiveOwnerProof, id uuid.UUID, text string) (interactive.MessageStatus, error) {
	var out interactive.MessageStatus
	e := b.withActivatedResumeOwnerMessages(ctx, keys, proof, func(j *interactive.ActivatedResumeMessageJournal, guard interactive.MessageOwnerGuard, _ interactive.OwnerGuard, _ [][]byte) error {
		var err error
		out, err = j.AdmitMessage(ctx, guard, id, text)
		return err
	})
	if e != nil {
		return interactive.MessageStatus{}, e
	}
	return out, nil
}

func (b *Broker) replayActivatedResumeOwner(ctx context.Context, keys *resumeStageKeys, proof interactiveOwnerProof, after int64) (interactive.ReplayPage, error) {
	var out interactive.ReplayPage
	e := b.withActivatedResumeOwnerMessages(ctx, keys, proof, func(j *interactive.ActivatedResumeMessageJournal, _ interactive.MessageOwnerGuard, guard interactive.OwnerGuard, _ [][]byte) error {
		var err error
		out, err = j.ReplayActivated(ctx, interactive.Scope(proof.scope), after, guard)
		return err
	})
	if e != nil {
		return interactive.ReplayPage{}, e
	}
	return out, nil
}

func (b *Broker) readActivatedResumeOwnerMessageStatus(ctx context.Context, keys *resumeStageKeys, proof interactiveOwnerProof, id uuid.UUID) (interactive.MessageStatus, error) {
	var out interactive.MessageStatus
	e := b.withActivatedResumeOwnerMessages(ctx, keys, proof, func(j *interactive.ActivatedResumeMessageJournal, _ interactive.MessageOwnerGuard, guard interactive.OwnerGuard, _ [][]byte) error {
		var err error
		out, err = j.GetMessageStatus(ctx, interactive.Scope(proof.scope), id, guard)
		return err
	})
	if e != nil {
		return interactive.MessageStatus{}, e
	}
	return out, nil
}

func (b *Broker) readActivatedResumeOwnerFinish(ctx context.Context, keys *resumeStageKeys, proof interactiveOwnerProof) (*interactive.FinishStatus, error) {
	var out *interactive.FinishStatus
	e := b.withActivatedResumeOwnerMessages(ctx, keys, proof, func(j *interactive.ActivatedResumeMessageJournal, guard interactive.MessageOwnerGuard, _ interactive.OwnerGuard, _ [][]byte) error {
		var err error
		out, err = j.ReadFinishStatus(ctx, guard)
		return err
	})
	if e != nil {
		return nil, e
	}
	return out, nil
}
func (b *Broker) requestActivatedResumeOwnerFinish(ctx context.Context, keys *resumeStageKeys, proof interactiveOwnerProof, readyID, id uuid.UUID) (interactive.FinishStatus, error) {
	var out interactive.FinishStatus
	e := b.withActivatedResumeOwnerMessages(ctx, keys, proof, func(j *interactive.ActivatedResumeMessageJournal, guard interactive.MessageOwnerGuard, _ interactive.OwnerGuard, _ [][]byte) error {
		var err error
		out, err = j.RequestFinish(ctx, guard, readyID, id)
		return err
	})
	if e != nil {
		return interactive.FinishStatus{}, e
	}
	return out, nil
}

func (b *Broker) pendingActivatedResumePermissions(ctx context.Context, keys *resumeStageKeys, proof interactiveOwnerProof) ([]interactive.PermissionView, error) {
	var out []interactive.PermissionView
	e := b.withActivatedResumeOwnerMessages(ctx, keys, proof, func(j *interactive.ActivatedResumeMessageJournal, guard interactive.MessageOwnerGuard, _ interactive.OwnerGuard, canaries [][]byte) error {
		var err error
		out, err = j.ListPendingReadPermissions(ctx, guard, canaries)
		return err
	})
	if e != nil {
		return nil, e
	}
	return out, nil
}
func (b *Broker) readActivatedResumePermission(ctx context.Context, keys *resumeStageKeys, proof interactiveOwnerProof, id uuid.UUID) (interactive.PermissionView, error) {
	var out interactive.PermissionView
	e := b.withActivatedResumeOwnerMessages(ctx, keys, proof, func(j *interactive.ActivatedResumeMessageJournal, guard interactive.MessageOwnerGuard, _ interactive.OwnerGuard, canaries [][]byte) error {
		var err error
		out, err = j.GetReadPermission(ctx, guard, id, canaries)
		return err
	})
	if e != nil {
		return interactive.PermissionView{}, e
	}
	return out, nil
}
func (b *Broker) decideActivatedResumePermission(ctx context.Context, keys *resumeStageKeys, proof interactiveOwnerProof, permission, id uuid.UUID, decision string) (interactive.MessageStatus, error) {
	var out interactive.MessageStatus
	e := b.withActivatedResumeOwnerMessages(ctx, keys, proof, func(j *interactive.ActivatedResumeMessageJournal, guard interactive.MessageOwnerGuard, _ interactive.OwnerGuard, canaries [][]byte) error {
		var err error
		out, err = j.AdmitPermissionDecision(ctx, guard, permission, id, decision, canaries)
		return err
	})
	if e != nil {
		return interactive.MessageStatus{}, e
	}
	return out, nil
}
