package broker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const grantLife = 30 * time.Second

// ExecutionRef must come from an authenticated trusted controller, never a
// browser or a claim made by a sandbox. No public mint/use route is registered
// in this milestone; a provider-specific authenticated proxy is the next step.
type ExecutionRef struct {
	ExecutionID uuid.UUID
	SessionID   uuid.UUID
	HolderID    uuid.UUID
	Fence       int64
	PodUID      string
	Binding     string
}

type liveExecution struct {
	scope    model.Scope
	lease    model.WorkerLease
	revision uint64
	now      time.Time
}

func (b *Broker) trustedTx(ctx context.Context, f func(*gorm.DB) error) error {
	return safeError(b.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if model.LockAccessPolicy(tx) != nil {
			return ErrUnavailable
		}
		return f(tx)
	}))
}

// Match the existing lock order: policy, session, lease. Check the durable
// activated workload, not a caller-supplied identity or cached lease result.
func (b *Broker) live(tx *gorm.DB, ref ExecutionRef) (liveExecution, error) {
	return b.liveChecked(tx, ref, false)
}
func (b *Broker) liveForInference(tx *gorm.DB, ref ExecutionRef) (liveExecution, error) {
	return b.liveChecked(tx, ref, true)
}
func (b *Broker) liveChecked(tx *gorm.DB, ref ExecutionRef, inference bool) (liveExecution, error) {
	var l liveExecution
	uid, e := uuid.Parse(ref.PodUID)
	if e != nil || uid == uuid.Nil || ref.ExecutionID == uuid.Nil || ref.SessionID == uuid.Nil || ref.HolderID == uuid.Nil || ref.Fence <= 0 || !model.ValidExecutionBinding(ref.Binding) {
		return l, ErrDenied
	}
	var s model.Session
	if e = tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "owner_id", "team_id", "status", "runner_mode", "execution_adapter", "execution_binding").Take(&s, "id = ?", ref.SessionID).Error; e != nil {
		return l, ErrDenied
	}
	if s.OwnerID == nil || s.TeamID == nil || s.RunnerMode != "shared" || (s.ExecutionAdapter != model.KubernetesProbeAdapter && s.ExecutionAdapter != model.KubernetesOpenCodeAdapter && !(inference && s.ExecutionAdapter == model.WorkspaceAdapter)) || s.ExecutionBinding != ref.Binding || s.Status != model.Running {
		return l, ErrDenied
	}
	l.scope = model.Scope{Owner: *s.OwnerID, Team: *s.TeamID}
	if l.scope.Local() || !l.scope.Valid() || l.scope.CheckMembership(tx, false) != nil {
		return l, ErrDenied
	}
	if e = tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&l.lease, "execution_id = ? AND session_id = ?", ref.ExecutionID, ref.SessionID).Error; e != nil {
		return l, ErrDenied
	}
	lease := l.lease
	if lease.OwnerID == nil || lease.TeamID == nil || *lease.OwnerID != l.scope.Owner || *lease.TeamID != l.scope.Team || lease.HolderID != ref.HolderID || lease.Fence != ref.Fence || lease.Adapter != s.ExecutionAdapter || lease.Binding != ref.Binding || lease.Phase != "executing" {
		return l, ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil {
		return l, ErrUnavailable
	}
	l.now = now
	if !now.Before(lease.ExpiresAt) || !now.Before(lease.Deadline) {
		return l, ErrDenied
	}
	var execution model.Execution
	if e = tx.Select("id", "session_id", "owner_id", "team_id", "status", "finished_at").Take(&execution, "id = ? AND session_id = ?", ref.ExecutionID, ref.SessionID).Error; e != nil || execution.OwnerID == nil || execution.TeamID == nil || *execution.OwnerID != l.scope.Owner || *execution.TeamID != l.scope.Team || execution.Status != model.Running || execution.FinishedAt != nil {
		return l, ErrDenied
	}
	var w model.ExternalWorkload
	if e = tx.Take(&w, "execution_id = ? AND session_id = ?", ref.ExecutionID, ref.SessionID).Error; e != nil {
		return l, ErrDenied
	}
	if w.Binding != ref.Binding || w.PodUID != ref.PodUID || w.LaunchFence != ref.Fence || w.BoundAt == nil || w.ActivatedAt == nil || w.TerminalObservedAt != nil || w.CleanupConfirmedAt != nil {
		return l, ErrDenied
	}
	if s.ExecutionAdapter == model.WorkspaceAdapter {
		if e = workspace.New(tx).CheckAgentExecution(tx.Statement.Context, workspace.Ref{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, HolderID: ref.HolderID, Fence: ref.Fence, Binding: ref.Binding}, ref.PodUID); e != nil {
			return l, ErrDenied
		}
	}
	var p model.AccessPolicy
	if e = tx.Select("id", "revision").Take(&p, "id = ?", 1).Error; e != nil {
		return l, ErrUnavailable
	}
	l.revision = p.Revision
	return l, nil
}
func approvedForExecution(tx *gorm.DB, ref ExecutionRef, live liveExecution, a approved) error {
	r, e := model.CheckSessionEnvironment(tx, ref.SessionID, live.scope)
	if e != nil {
		return ErrDenied
	}
	for _, binding := range r.Manifest.MCP {
		if binding.Binding == a.binding.MCPBinding && binding.CredentialName == a.binding.Name {
			return nil
		}
	}
	return ErrDenied
}
func grantDigest(token string) (string, error) {
	if len(token) != 43 {
		return "", ErrDenied
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(token)
	if e != nil || len(raw) != 32 {
		return "", ErrDenied
	}
	d := sha256.Sum256(raw)
	return hex.EncodeToString(d[:]), nil
}

// Mint creates a short-lived, single-operation capability for one currently
// fenced execution, connection revision, exact audience and operation.
func (b *Broker) Mint(ctx context.Context, ref ExecutionRef, name, operation string) (string, error) {
	return b.mintScoped(ctx, ref, name, operation, "")
}
func (b *Broker) mintScoped(ctx context.Context, ref ExecutionRef, name, operation, argument string) (string, error) {
	return b.mintScopedWithGuard(ctx, ref, name, operation, argument, nil)
}

// Only the internal MCP path can supply its authenticated ticket and budget
// guard. Generic mint/use remains unable to access the workspace adapter.
func (b *Broker) mintScopedWithGuard(ctx context.Context, ref ExecutionRef, name, operation, argument string, guard jiraGrantGuard) (string, error) {
	if guard != nil && operation != jiraIssueOperation {
		return "", ErrDenied
	}
	if !namePattern.MatchString(name) || !namePattern.MatchString(operation) {
		return "", ErrInvalid
	}
	var raw [32]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", ErrUnavailable
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	digest, _ := grantDigest(token)
	e := b.trustedTx(ctx, func(tx *gorm.DB) error {
		live, e := b.liveChecked(tx, ref, guard != nil)
		if e != nil {
			return e
		}
		c, g, a, e := b.loadActive(tx, live.scope, name)
		if e != nil {
			return e
		}
		if !grantOperationApproved(a, operation, argument) {
			return ErrDenied
		}
		if e = approvedForExecution(tx, ref, live, a); e != nil {
			return e
		}
		expiry := live.now.Add(grantLife)
		for _, limit := range []time.Time{live.lease.ExpiresAt, live.lease.Deadline} {
			if limit.Before(expiry) {
				expiry = limit
			}
		}
		if !live.now.Before(expiry) {
			return ErrDenied
		}
		receipt := model.ConnectionGrant{Digest: digest, ConnectionID: c.ID, ConnectionRevision: c.Revision, GenerationID: g.ID, PolicyDigest: a.digest, OwnerID: live.scope.Owner, TeamID: live.scope.Team, ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, HolderID: ref.HolderID, Fence: ref.Fence, PodUID: ref.PodUID, ExecutionBinding: ref.Binding, AccessRevision: live.revision, Audience: a.binding.Audience, Operation: operation, ArgumentDigest: grantArgumentDigest(argument), ExpiresAt: expiry}
		if guard != nil {
			if e := guard(tx, receipt, a); e != nil {
				return e
			}
		}
		return tx.Create(&receipt).Error
	})
	if e != nil {
		return "", e
	}
	return token, nil
}
func (b *Broker) checkGrant(tx *gorm.DB, ref ExecutionRef, digest, operation string, consumed bool) (model.ConnectionGrant, approved, error) {
	return b.checkScopedGrant(tx, ref, digest, operation, "", consumed)
}
func (b *Broker) checkScopedGrant(tx *gorm.DB, ref ExecutionRef, digest, operation, argument string, consumed bool) (model.ConnectionGrant, approved, error) {
	return b.checkScopedGrantWithGuard(tx, ref, digest, operation, argument, consumed, nil)
}
func (b *Broker) checkScopedGrantWithGuard(tx *gorm.DB, ref ExecutionRef, digest, operation, argument string, consumed bool, guard jiraGrantGuard) (model.ConnectionGrant, approved, error) {
	var grant model.ConnectionGrant
	var a approved
	if guard != nil && operation != jiraIssueOperation {
		return grant, a, ErrDenied
	}
	live, e := b.liveChecked(tx, ref, guard != nil)
	if e != nil {
		return grant, a, e
	}
	if e = tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&grant, "digest = ?", digest).Error; e != nil {
		return grant, a, ErrDenied
	}
	if grant.ExecutionID != ref.ExecutionID || grant.SessionID != ref.SessionID || grant.HolderID != ref.HolderID || grant.Fence != ref.Fence || grant.PodUID != ref.PodUID || grant.ExecutionBinding != ref.Binding || grant.OwnerID != live.scope.Owner || grant.TeamID != live.scope.Team || grant.AccessRevision != live.revision || grant.Operation != operation || grant.ArgumentDigest != grantArgumentDigest(argument) || !live.now.Before(grant.ExpiresAt) || (grant.ConsumedAt != nil) != consumed {
		return grant, a, ErrDenied
	}
	var c model.Connection
	if e = tx.Take(&c, "id = ? AND owner_id = ? AND team_id = ?", grant.ConnectionID, live.scope.Owner, live.scope.Team).Error; e != nil {
		return grant, a, ErrDenied
	}
	c, g, a, e := b.loadActive(tx, live.scope, c.Name)
	if e != nil {
		return grant, a, e
	}
	if c.ID != grant.ConnectionID || c.Revision != grant.ConnectionRevision || g.ID != grant.GenerationID || a.digest != grant.PolicyDigest || a.binding.Audience != grant.Audience {
		return grant, a, ErrDenied
	}
	if !grantOperationApproved(a, operation, argument) {
		return grant, a, ErrDenied
	}
	if e = approvedForExecution(tx, ref, live, a); e != nil {
		return grant, a, e
	}
	if guard != nil {
		if e := guard(tx, grant, a); e != nil {
			return grant, a, e
		}
	}
	if !consumed {
		r := tx.Model(&grant).Where("consumed_at IS NULL").Update("consumed_at", live.now)
		if r.Error != nil || r.RowsAffected != 1 {
			return grant, a, ErrDenied
		}
	}
	return grant, a, nil
}

// Use consumes the grant before any vault read. It rechecks live authority
// after reading the vault, after upstream identity validation and before
// returning a result. The trusted outbound GET has a short timeout and is
// linearized at the final authorization check before dispatch; revocation
// cannot undo a request the upstream has already received. No caller receives
// the vault value, provider headers/body, or identity response.
func (b *Broker) Use(ctx context.Context, ref ExecutionRef, token, operation string) error {
	digest, e := grantDigest(token)
	if e != nil {
		return e
	}
	var grant model.ConnectionGrant
	var a approved
	if e = b.trustedTx(ctx, func(tx *gorm.DB) error {
		var e error
		grant, a, e = b.checkGrant(tx, ref, digest, operation, false)
		return e
	}); e != nil {
		return e
	}
	work, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	secret, e := b.vault.Read(work, grant.GenerationID)
	if e != nil {
		return ErrUnavailable
	}
	recheck := func() error {
		return b.trustedTx(work, func(tx *gorm.DB) error { _, _, e := b.checkGrant(tx, ref, digest, operation, true); return e })
	}
	if e = recheck(); e != nil {
		return e
	}
	if e = verifyIdentity(work, b.http, a, secret); e != nil {
		return e
	}
	if e = recheck(); e != nil {
		return e
	}
	if e = runApproved(work, b.http, a, operation, secret); e != nil {
		return e
	}
	return recheck()
}
