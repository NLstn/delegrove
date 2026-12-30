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

// interactiveOwnerProof must originate from a separate authenticated owner
// management ingress. It is NOT a workload credential or public request
// schema. The trusted guard must check current identity/authorization and
// attestation freshness inside every locked operation, with no network I/O.
// No installed management endpoint uses this primitive yet.
type interactiveOwnerProof struct {
	scope runtimegrant.Scope
	check func(*gorm.DB) error
}

func (b *Broker) interactiveOwnerSourceLocked(tx *gorm.DB, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof) (interactiveSourceDelivery, error) {
	var out interactiveSourceDelivery
	if b == nil || b.github == nil || keys == nil || proof.check == nil || proof.check(tx) != nil {
		return out, ErrDenied
	}
	s := proof.scope
	var g model.InteractiveRuntimeGrant
	if tx.Take(&g, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ?", s.ExecutionID, s.SessionID, s.OwnerID, s.TeamID, s.Fence).Error != nil {
		return out, ErrDenied
	}
	ref := workspace.Ref{ExecutionID: g.ExecutionID, SessionID: g.SessionID, HolderID: g.HolderID, Fence: g.Fence, Binding: g.Installation}
	checked, err := workspace.New(tx).AuthorizeInteractiveOwner(tx.Statement.Context, ref, keys, s)
	if err != nil {
		return out, ErrDenied
	}
	defer checked.Clear()
	return b.interactiveSourceFromChecked(tx, checked)
}

func (b *Broker) interactiveOwnerSourceCheck(ctx context.Context, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof) (interactiveSourceDelivery, error) {
	var out interactiveSourceDelivery
	if b == nil {
		return out, ErrDenied
	}
	err := b.trustedTx(ctx, func(tx *gorm.DB) error {
		var e error
		out, e = b.interactiveOwnerSourceLocked(tx, keys, proof)
		return e
	})
	if err != nil {
		out.clear()
		return interactiveSourceDelivery{}, ErrDenied
	}
	return out, nil
}

func (b *Broker) authorizeInteractiveOwnerSource(ctx context.Context, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof) (interactiveSourceDelivery, error) {
	return b.reauthorizeInteractiveSource(ctx, func(ctx context.Context) (interactiveSourceDelivery, error) {
		return b.interactiveOwnerSourceCheck(ctx, keys, proof)
	})
}

func (b *Broker) interactiveOwnerJournalGuard(expected interactiveSourceAuthorization, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof) interactive.MessageOwnerGuard {
	return func(tx *gorm.DB) (interactive.Scope, error) {
		current, err := b.interactiveOwnerSourceLocked(tx, keys, proof)
		defer current.clear()
		if err != nil || current.auth != expected {
			return interactive.Scope{}, ErrDenied
		}
		scope := current.auth.pin.Binding.Scope
		return interactive.Scope{SessionID: scope.SessionID, ExecutionID: scope.ExecutionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: scope.Fence}, nil
	}
}

// An owner cannot insert a follow-up before the reserved initial submission
// has been positively admitted. Initial commands are created only by the
// existing authenticated workload route, never by management requests.
func (b *Broker) interactiveOwnerCommandGuard(expected interactiveSourceAuthorization, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof) interactive.MessageOwnerGuard {
	guard := b.interactiveOwnerJournalGuard(expected, keys, proof)
	return func(tx *gorm.DB) (interactive.Scope, error) {
		scope, err := guard(tx)
		if err != nil {
			return interactive.Scope{}, ErrDenied
		}
		if interactive.CheckOwnerInitialAdmission(tx, scope) != nil {
			return interactive.Scope{}, ErrDenied
		}
		return scope, nil
	}
}

// admitInteractiveOwnerMessage persists an idempotent follow-up only with
// a verified current owner and live source. A lost or revoked response
// never rolls back the durable command or grants authority to redispatch.
func (b *Broker) admitInteractiveOwnerMessage(ctx context.Context, journal *interactive.Journal, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof, id uuid.UUID, text string) (interactive.MessageStatus, error) {
	if journal == nil || id == uuid.Nil {
		return interactive.MessageStatus{}, interactive.ErrDenied
	}
	first, err := b.authorizeInteractiveOwnerSource(ctx, keys, proof)
	if err != nil {
		return interactive.MessageStatus{}, interactive.ErrDenied
	}
	defer first.clear()
	status, err := journal.AdmitMessage(ctx, b.interactiveOwnerCommandGuard(first.auth, keys, proof), id, text)
	if err != nil {
		return interactive.MessageStatus{}, err
	}
	current, err := b.authorizeInteractiveOwnerSource(ctx, keys, proof)
	defer current.clear()
	if err != nil || current.auth != first.auth {
		return interactive.MessageStatus{}, interactive.ErrDenied
	}
	return status, nil
}
