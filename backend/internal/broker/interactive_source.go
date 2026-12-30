package broker

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

// The authenticated bridge must prove both the distinct runtime grant and
// the original exact source intersection. A still-valid TLS leaf or
// successful inference is not an entitlement to retained session output.
type interactiveSourceAuthorization struct {
	pin      runtimegrant.RuntimeGrantPin
	modelPin model.InteractiveModelPin
	source   sourceAuthorization
	stage    uuid.UUID
	proof    artifact.TransferProof
}
type interactiveSourceDelivery struct {
	auth     interactiveSourceAuthorization
	canaries [][]byte
}

func (interactiveSourceDelivery) String() string { return "[private interactive source authorization]" }
func (interactiveSourceDelivery) GoString() string {
	return "[private interactive source authorization]"
}

// This locked operation does not do network I/O. It independently checks
// the exact immutable runtime grant, active workspace and current approved
// GitHub connection against the original acknowledged source handoff.
func (b *Broker) interactiveSourceLocked(tx *gorm.DB, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveWorkloadProof, bearer string) (interactiveSourceDelivery, error) {
	var out interactiveSourceDelivery
	if b == nil || b.github == nil || keys == nil || proof.executionID == uuid.Nil || proof.podID == uuid.Nil {
		return out, ErrDenied
	}
	var grant model.InteractiveRuntimeGrant
	if tx.Take(&grant, "execution_id = ?", proof.executionID).Error != nil ||
		grant.PodID != proof.podID || grant.Installation != proof.binding || grant.CertificateDigest != proof.certificateDigest {
		return out, ErrDenied
	}
	ref := workspace.Ref{ExecutionID: grant.ExecutionID, SessionID: grant.SessionID, HolderID: grant.HolderID, Fence: grant.Fence, Binding: grant.Installation}
	binding := runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope{SessionID: grant.SessionID, ExecutionID: grant.ExecutionID, OwnerID: grant.OwnerID, TeamID: grant.TeamID, Fence: grant.Fence},
		HolderID: grant.HolderID, PodID: proof.podID, Installation: proof.binding, InputDigest: grant.InputDigest, PhasePlanDigest: grant.PhasePlanDigest,
		CertificateDigest: proof.certificateDigest, AccessEpoch: grant.AccessEpoch, Mode: grant.Mode}
	checked, e := workspace.New(tx).AuthorizeInteractiveRuntime(tx.Statement.Context, ref, keys, func(*gorm.DB) (runtimegrant.RuntimeBinding, time.Time, error) {
		return binding, proof.certificateExpiresAt, nil
	}, bearer)
	if e != nil {
		return out, ErrDenied
	}
	defer checked.Clear()
	return b.interactiveSourceFromChecked(tx, checked)
}

// Shared exact source intersection for two distinct authenticated roles.
func (b *Broker) interactiveSourceFromChecked(tx *gorm.DB, checked workspace.InteractiveRuntimeAuthorization) (interactiveSourceDelivery, error) {
	return b.interactiveSourceFromPin(tx, checked.Pin, checked.Model, checked.Canaries())
}

func (b *Broker) interactiveSourceFromPin(tx *gorm.DB, pin runtimegrant.RuntimeGrantPin, modelPin model.InteractiveModelPin, canaries [][]byte) (interactiveSourceDelivery, error) {
	var out interactiveSourceDelivery
	binding := pin.Binding
	accepted := false
	defer func() {
		if !accepted {
			for _, c := range canaries {
				clear(c)
			}
		}
	}()
	ref := workspace.Ref{ExecutionID: binding.Scope.ExecutionID, SessionID: binding.Scope.SessionID, HolderID: binding.HolderID, Fence: binding.Scope.Fence, Binding: binding.Installation}
	scope := model.Scope{Owner: binding.Scope.OwnerID, Team: binding.Scope.TeamID}
	var session model.Session
	if scope.Rows(tx).Select("id", "owner_id", "team_id", "execution_adapter", "repository", "repository_commit", "scratch_mib").Take(&session, "id = ?", ref.SessionID).Error != nil || session.ExecutionAdapter != model.WorkspaceAdapter {
		return out, ErrDenied
	}
	var w model.ExecutionWorkspace
	if scope.Rows(tx).Take(&w, "execution_id = ? AND session_id = ?", ref.ExecutionID, ref.SessionID).Error != nil || w.StageSenderDigest == "" || w.StageSenderDigest != w.StageReceiverDigest {
		return out, ErrDenied
	}
	var receipt model.SourceStageReceipt
	if scope.Rows(tx).Take(&receipt, "execution_id = ? AND session_id = ?", ref.ExecutionID, ref.SessionID).Error != nil || receipt.State != sourceHandedOff || receipt.HandedOffAt == nil || receipt.StageID == uuid.Nil {
		return out, ErrDenied
	}
	selected, e := b.githubSelect(tx, scope, func(repo artifact.GitHubBinding) bool { return repo.MatchesRepositoryURL(session.Repository) })
	if e != nil {
		return out, e
	}
	source := sourceAuthorization{ref: SourceStageRef{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, HolderID: ref.HolderID, Fence: ref.Fence, Binding: ref.Binding},
		scope: scope, github: selected, repository: session.Repository, commit: session.RepositoryCommit, manifest: w.EnvironmentDigest, resolution: w.ResolutionDigest, revision: w.AccessRevision, scratchMiB: session.ScratchMiB}
	if !sourceReceiptMatches(receipt, source, receipt.StageID) || !sourceHandoffMatchesWorkspace(tx, w, receipt) {
		return out, ErrDenied
	}
	out.auth = interactiveSourceAuthorization{pin, modelPin, source, receipt.StageID, receiptBaseProof(receipt)}
	out.canaries = canaries
	accepted = true
	return out, nil
}

func (b *Broker) interactiveSourceCheck(ctx context.Context, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveWorkloadProof, bearer string) (interactiveSourceDelivery, error) {
	var out interactiveSourceDelivery
	if b == nil {
		return out, ErrDenied
	}
	e := b.trustedTx(ctx, func(tx *gorm.DB) error {
		var err error
		out, err = b.interactiveSourceLocked(tx, keys, proof, bearer)
		return err
	})
	if e != nil {
		out.clear()
		return interactiveSourceDelivery{}, ErrDenied
	}
	return out, nil
}

// Reauthorize the exact pinned commit/tree with the current approved
// upstream identity. All provider requests are outside journal locks and
// guarded before/after; never implicitly trust a previous stage as ongoing
// repo authorization. The private control retains no reusable token in
// runtime state. No actual listener calls this method yet.
func (b *Broker) authorizeInteractiveSource(ctx context.Context, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveWorkloadProof, bearer string) (interactiveSourceDelivery, error) {
	return b.reauthorizeInteractiveSource(ctx, func(ctx context.Context) (interactiveSourceDelivery, error) {
		return b.interactiveSourceCheck(ctx, keys, proof, bearer)
	})
}

func (b *Broker) reauthorizeInteractiveSource(ctx context.Context, check func(context.Context) (interactiveSourceDelivery, error)) (interactiveSourceDelivery, error) {
	first, e := check(ctx)
	if e != nil {
		return interactiveSourceDelivery{}, e
	}
	accepted := false
	defer func() {
		if !accepted {
			first.clear()
		}
	}()
	guard := func(callCtx context.Context) error {
		current, err := check(callCtx)
		defer current.clear()
		if err != nil || current.auth != first.auth {
			return ErrDenied
		}
		return nil
	}
	token, e := b.GitHubCredentials().Read(ctx, first.auth.source.scope, first.auth.source.github.credential)
	if e != nil || guard(ctx) != nil {
		return interactiveSourceDelivery{}, ErrDenied
	}
	verified, e := b.github.AuthorizeChecked(ctx, first.auth.source.github.binding, first.auth.source.commit, token, guard)
	if e != nil || verified.Tree() != first.auth.proof.GitTree || guard(ctx) != nil {
		return interactiveSourceDelivery{}, ErrDenied
	}
	// The provider token remains a private control canary, never a
	// projection or a returned browser/agent field.
	first.canaries = append(first.canaries, []byte(token))
	accepted = true
	return first, nil
}

// The journal must execute this guard inside the same transaction as each
// append/claim/receipt. Only a fresh independent upstream check may supply
// the expected authorization; a caller must repeat it for each request
// and recheck before delivery, not cache it across SSE/reconnects.
func (b *Broker) interactiveJournalGuard(expected interactiveSourceAuthorization, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveWorkloadProof, bearer string) interactive.LiveGuard {
	return func(tx *gorm.DB) (interactive.Scope, error) {
		current, e := b.interactiveSourceLocked(tx, keys, proof, bearer)
		defer current.clear()
		if e != nil || current.auth != expected {
			return interactive.Scope{}, ErrDenied
		}
		scope := current.auth.pin.Binding.Scope
		return interactive.Scope{SessionID: scope.SessionID, ExecutionID: scope.ExecutionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: scope.Fence}, nil
	}
}

func (d *interactiveSourceDelivery) clear() {
	for _, c := range d.canaries {
		clear(c)
	}
	d.canaries = nil
}
