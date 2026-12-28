package broker

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

const maximumMCPCalls int64 = 64

type mcpAuthorization struct {
	ticket model.InferenceTicket
	ref    ExecutionRef
	jira   jiraSelection
	now    time.Time
}

func (b *Broker) authorizeMCP(tx *gorm.DB, digest string, proof WorkloadProof) (mcpAuthorization, error) {
	var out mcpAuthorization
	// The same private workload ticket is accepted only with its explicitly
	// provisioned Jira capability, never just because inference is authorized.
	auth, e := b.authorizeInference(tx, digest, proof, "")
	if e != nil {
		return out, e
	}
	t := auth.ticket
	if t.JiraConnectionID == nil || t.JiraGenerationID == nil || t.JiraConnectionRevision < 1 || t.JiraPolicyDigest == "" {
		return out, ErrDenied
	}
	ref := ExecutionRef{ExecutionID: t.ExecutionID, SessionID: t.SessionID, HolderID: t.HolderID, Fence: t.Fence, PodUID: t.PodUID, Binding: t.ExecutionBinding}
	live, e := b.liveForInference(tx, ref)
	if e != nil || live.lease.Adapter != model.KubernetesOpenCodeAdapter && live.lease.Adapter != model.WorkspaceAdapter {
		return out, ErrDenied
	}
	if live.lease.Adapter == model.WorkspaceAdapter {
		var row model.ExecutionWorkspace
		if tx.Take(&row, "execution_id = ?", ref.ExecutionID).Error != nil {
			return out, ErrDenied
		}
		pin, e := workspace.PinnedAgentInput(row)
		if e != nil || !pin.JiraEnabled {
			return out, ErrDenied
		}
	}
	s, e := b.jiraSelectionLocked(tx, ref, live)
	if e != nil {
		return out, e
	}
	if s == nil || s.connection.ID != *t.JiraConnectionID || s.generation.ID != *t.JiraGenerationID || s.connection.Revision != t.JiraConnectionRevision || s.approval.digest != t.JiraPolicyDigest {
		return out, ErrDenied
	}
	return mcpAuthorization{ticket: t, ref: ref, jira: *s, now: live.now}, nil
}
func (b *Broker) mcpCheck(ctx context.Context, digest string, proof WorkloadProof) (mcpAuthorization, error) {
	var a mcpAuthorization
	e := b.trustedTx(ctx, func(tx *gorm.DB) error { var e error; a, e = b.authorizeMCP(tx, digest, proof); return e })
	return a, e
}

// Bound calls across inference ticket renewals, including failed attempts,
// and allow only one active provider operation per execution. A crashed
// handler's short reservation expires without restoring its spent call.
func (b *Broker) reserveMCP(ctx context.Context, digest string, proof WorkloadProof, key string) (mcpAuthorization, uuid.UUID, error) {
	var auth mcpAuthorization
	var claim uuid.UUID
	e := b.trustedTx(ctx, func(tx *gorm.DB) error {
		var e error
		auth, e = b.authorizeMCP(tx, digest, proof)
		if e != nil {
			return e
		}
		if _, _, ok := jiraProject(auth.jira.approval, key); !ok {
			return ErrDenied
		}
		var budget model.MCPBudget
		e = tx.Take(&budget, "execution_id = ?", auth.ref.ExecutionID).Error
		if errors.Is(e, gorm.ErrRecordNotFound) {
			budget = model.MCPBudget{ExecutionID: auth.ref.ExecutionID}
		} else if e != nil {
			return e
		}
		if budget.Calls < 0 || budget.Calls >= maximumMCPCalls {
			return ErrDenied
		}
		if budget.ActiveUntil != nil && auth.now.Before(*budget.ActiveUntil) {
			return ErrConflict
		}
		claim = uuid.New()
		until := auth.now.Add(15 * time.Second)
		budget.ActiveID = &claim
		budget.ActiveUntil = &until
		budget.Calls++
		return tx.Save(&budget).Error
	})
	return auth, claim, e
}
func (b *Broker) releaseMCP(execution, claim uuid.UUID) {
	if execution == uuid.Nil || claim == uuid.Nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = b.trustedTx(ctx, func(tx *gorm.DB) error {
		return tx.Model(&model.MCPBudget{}).Where("execution_id = ? AND active_id = ?", execution, claim).Updates(map[string]any{"active_id": nil, "active_until": nil}).Error
	})
}
func (b *Broker) invokeMCPJira(ctx context.Context, digest string, proof WorkloadProof, args JiraIssueArgs) (JiraIssue, error) {
	var empty JiraIssue
	auth, claim, e := b.reserveMCP(ctx, digest, proof, args.Key)
	if e != nil {
		return empty, e
	}
	defer b.releaseMCP(auth.ref.ExecutionID, claim)
	end := auth.now.Add(10 * time.Second)
	for _, limit := range []time.Time{auth.ticket.ExpiresAt, proof.CertificateExpiresAt} {
		if limit.Before(end) {
			end = limit
		}
	}
	work, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	if _, e = b.mcpCheck(work, digest, proof); e != nil {
		return empty, e
	}
	// The token is only used within the trusted broker, never passed to the
	// workload. Even if policy changes between mint and consume the locked
	// guard below denies the new generation before a vault read.
	guard := func(tx *gorm.DB, g model.ConnectionGrant, a approved) error {
		current, e := b.authorizeMCP(tx, digest, proof)
		if e != nil {
			return e
		}
		if current.ref != auth.ref || g.ConnectionID != current.jira.connection.ID || g.GenerationID != current.jira.generation.ID || g.ConnectionRevision != current.jira.connection.Revision || a.digest != current.jira.approval.digest {
			return ErrDenied
		}
		var budget model.MCPBudget
		if e = tx.Take(&budget, "execution_id = ?", auth.ref.ExecutionID).Error; e != nil || budget.ActiveID == nil || *budget.ActiveID != claim || budget.ActiveUntil == nil || !current.now.Before(*budget.ActiveUntil) {
			return ErrDenied
		}
		return nil
	}
	token, e := b.mintScopedWithGuard(work, auth.ref, auth.jira.definition.connection, jiraIssueOperation, args.Key, guard)
	if e != nil {
		return empty, e
	}
	out, e := b.useJiraIssue(work, auth.ref, token, args, guard)
	if e != nil {
		return empty, e
	}
	if _, e = b.mcpCheck(work, digest, proof); e != nil || work.Err() != nil {
		return empty, ErrDenied
	}
	return out, nil
}
