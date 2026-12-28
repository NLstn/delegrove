package broker

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

const usageReady = "ready"
const usageMaxChecks int64 = 5

type usageTarget struct {
	attempt     model.InferenceAttempt
	approval    approved
	generation  uuid.UUID
	expectation usageExpectation
	status      string
}

// usageTargetLocked runs with the same access-policy lock as membership and
// credential changes. Historical usage may be viewed after disconnect, but
// a new upstream read requires the exact still-active dispatch generation.
func (b *Broker) usageTargetLocked(tx *gorm.DB, scope model.Scope, id uuid.UUID) (usageTarget, error) {
	var out usageTarget
	if id == uuid.Nil {
		return out, ErrInvalid
	}
	var attempt model.InferenceAttempt
	if e := tx.Take(&attempt, "id = ? AND owner_id = ? AND team_id = ?", id, scope.Owner, scope.Team).Error; e != nil {
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return out, ErrDenied
		}
		return out, e
	}
	var session model.Session
	if e := tx.Take(&session, "id = ? AND owner_id = ? AND team_id = ?", attempt.SessionID, scope.Owner, scope.Team).Error; e != nil || !scope.Owns(&session) || session.RunnerMode != "shared" {
		return out, ErrDenied
	}
	var execution model.Execution
	if e := tx.Take(&execution, "id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", attempt.ExecutionID, attempt.SessionID, scope.Owner, scope.Team).Error; e != nil {
		return out, ErrDenied
	}
	if attempt.FinishedAt == nil || attempt.State == "authorized" {
		return out, ErrDenied
	}
	out.attempt = attempt
	out.status = model.ModelUsageUnattributed
	if attempt.GatewayCallID == nil || *attempt.GatewayCallID == uuid.Nil || attempt.ConnectionID == nil || *attempt.ConnectionID == uuid.Nil || attempt.GenerationID == nil || *attempt.GenerationID == uuid.Nil || attempt.ConnectionRevision < 1 || attempt.PolicyDigest == "" || !digestPattern.MatchString(attempt.GatewayAudienceDigest) || !digestPattern.MatchString(attempt.GatewayKeyDigest) || !validText(attempt.GatewayUser, 256) || !validText(attempt.GatewayTeam, 256) || !validText(attempt.GatewayTarget, 200) || attempt.StartedAt.IsZero() || attempt.FinishedAt.Before(attempt.StartedAt) {
		return out, nil
	}
	var duplicates int64
	if e := tx.Model(&model.InferenceAttempt{}).Where("gateway_audience_digest = ? AND gateway_key_digest = ? AND gateway_call_id = ?", attempt.GatewayAudienceDigest, attempt.GatewayKeyDigest, *attempt.GatewayCallID).Count(&duplicates).Error; e != nil {
		return out, e
	}
	if duplicates != 1 {
		out.status = model.ModelUsageAmbiguous
		return out, nil
	}
	out.status = model.ModelUsageConnectionUnavailable
	var current model.Connection
	if e := tx.Take(&current, "id = ? AND owner_id = ? AND team_id = ?", *attempt.ConnectionID, scope.Owner, scope.Team).Error; e != nil {
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return out, nil
		}
		return out, e
	}
	c, g, a, e := b.loadActive(tx, scope, current.Name)
	if e != nil {
		if errors.Is(e, ErrDenied) || errors.Is(e, ErrIdentity) {
			return out, nil
		}
		return out, e
	}
	if c.ID != *attempt.ConnectionID || c.Revision != attempt.ConnectionRevision || g.ID != *attempt.GenerationID || a.digest != attempt.PolicyDigest || a.binding.Provider != "litellm" || digestKey(a.binding.Audience) != attempt.GatewayAudienceDigest || a.identity.Subject != attempt.GatewayUser || a.identity.Team != attempt.GatewayTeam || a.binding.ModelAliases[attempt.ModelAlias] != attempt.GatewayTarget {
		return out, nil
	}
	out.status = usageReady
	out.approval = a
	out.generation = g.ID
	out.expectation = usageExpectation{CallID: *attempt.GatewayCallID, ExecutionID: attempt.ExecutionID, SessionID: attempt.SessionID, TeamID: attempt.TeamID, KeyDigest: attempt.GatewayKeyDigest, GatewayUser: attempt.GatewayUser, GatewayTeam: attempt.GatewayTeam, ModelAlias: attempt.ModelAlias, Target: attempt.GatewayTarget, StartedAt: attempt.StartedAt, FinishedAt: *attempt.FinishedAt}
	return out, nil
}
func sameUsageTarget(a, c usageTarget) bool {
	if a.status != usageReady || c.status != usageReady || a.attempt.ID != c.attempt.ID || a.attempt.OwnerID != c.attempt.OwnerID || a.attempt.TeamID != c.attempt.TeamID || a.generation != c.generation || a.attempt.ConnectionID == nil || c.attempt.ConnectionID == nil || *a.attempt.ConnectionID != *c.attempt.ConnectionID || a.attempt.ConnectionRevision != c.attempt.ConnectionRevision || a.attempt.PolicyDigest != c.attempt.PolicyDigest || a.approval.digest != c.approval.digest || a.attempt.GatewayAudienceDigest != c.attempt.GatewayAudienceDigest {
		return false
	}
	x, y := a.expectation, c.expectation
	if !x.StartedAt.Equal(y.StartedAt) || !x.FinishedAt.Equal(y.FinishedAt) {
		return false
	}
	x.StartedAt = time.Time{}
	y.StartedAt = time.Time{}
	x.FinishedAt = time.Time{}
	y.FinishedAt = time.Time{}
	return x == y
}
func (b *Broker) loadUsageTarget(ctx context.Context, scope model.Scope, id uuid.UUID) (usageTarget, error) {
	var target usageTarget
	e := b.tx(ctx, scope, func(tx *gorm.DB) error { var e error; target, e = b.usageTargetLocked(tx, scope, id); return e })
	return target, e
}

func usageRetryAt(now time.Time, status string, checks int64, after time.Duration) *time.Time {
	// A rate-limit cooldown is shared by other receipts using the same key,
	// even if this receipt has exhausted its retries. Never retry before an
	// upstream Retry-After; >30 days is outside the reconciliation horizon.
	if status == model.ModelUsageRateLimited {
		if after < 30*time.Second {
			after = 30 * time.Second
		}
		at := now.Add(after)
		return &at
	}
	if checks >= usageMaxChecks {
		return nil
	}
	if status != model.ModelUsageMissing && status != model.ModelUsageUnavailable {
		return nil
	}
	delays := []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour}
	i := max(0, min(int(checks)-1, len(delays)-1))
	at := now.Add(delays[i])
	return &at
}
func usageCheckStatus(v usageObservation, e error) (string, time.Duration) {
	switch {
	case e == nil && v.Known:
		return model.ModelUsageObserved, 0
	case e == nil:
		return model.ModelUsageMissing, 0
	case errors.Is(e, errUsageAmbiguous):
		return model.ModelUsageAmbiguous, 0
	case errors.Is(e, errUsageRateLimited):
		var rate usageRateLimitError
		_ = errors.As(e, &rate)
		return model.ModelUsageRateLimited, rate.after
	case errors.Is(e, ErrDenied) || errors.Is(e, ErrIdentity) || errors.Is(e, errUsageBudget):
		return model.ModelUsageDenied, 0
	default:
		return model.ModelUsageUnavailable, 0
	}
}

func usageRowLocked(tx *gorm.DB, a model.InferenceAttempt) (model.InferenceUsage, error) {
	var row model.InferenceUsage
	e := tx.Take(&row, "attempt_id = ?", a.ID).Error
	if errors.Is(e, gorm.ErrRecordNotFound) {
		row = model.InferenceUsage{AttemptID: a.ID, OwnerID: a.OwnerID, TeamID: a.TeamID, SessionID: a.SessionID, ExecutionID: a.ExecutionID, ModelAlias: a.ModelAlias}
	} else if e != nil {
		return model.InferenceUsage{}, e
	}
	if row.OwnerID != a.OwnerID || row.TeamID != a.TeamID || row.SessionID != a.SessionID || row.ExecutionID != a.ExecutionID || row.ModelAlias != a.ModelAlias {
		return model.InferenceUsage{}, ErrDenied
	}
	return row, nil
}
func usageLeaseOwned(row model.InferenceUsage, claim uuid.UUID, now time.Time) bool {
	return row.CheckLeaseID != nil && *row.CheckLeaseID == claim && row.CheckLeaseUntil != nil && now.Before(*row.CheckLeaseUntil)
}
func incrementCheck(row *model.InferenceUsage) {
	if row.CheckCount < 1000 {
		row.CheckCount++
	}
}
func (b *Broker) storeUsageLocked(tx *gorm.DB, target usageTarget, claim uuid.UUID, status string, observed usageObservation, after time.Duration) (model.InferenceUsage, error) {
	row, e := usageRowLocked(tx, target.attempt)
	if e != nil {
		return model.InferenceUsage{}, e
	}
	now, e := capacity.Now(tx)
	if e != nil {
		return row, e
	}
	if claim != uuid.Nil {
		if !usageLeaseOwned(row, claim, now) {
			return model.InferenceUsage{}, ErrConflict
		}
	} else {
		if row.CheckLeaseUntil != nil && now.Before(*row.CheckLeaseUntil) {
			return model.InferenceUsage{}, ErrConflict
		}
		incrementCheck(&row)
	}
	row.CheckLeaseID = nil
	row.CheckLeaseUntil = nil
	row.LastCheckedAt = now
	row.CheckStatus = status
	row.NextCheckAt = usageRetryAt(now, status, row.CheckCount, after)
	if status == model.ModelUsageObserved && observed.Known {
		// Replace, do not add: retrying the same receipt is idempotent and a
		// corrected gateway report remains the gateway's authoritative amount.
		spend, prompt, completion, total := observed.SpendUSD, observed.PromptTokens, observed.CompletionTokens, observed.TotalTokens
		row.SpendUSD = &spend
		row.PromptTokens = &prompt
		row.CompletionTokens = &completion
		row.TotalTokens = &total
		row.ObservedAt = &now
	} else if status == model.ModelUsageAmbiguous {
		row.SpendUSD = nil
		row.PromptTokens = nil
		row.CompletionTokens = nil
		row.TotalTokens = nil
		row.ObservedAt = nil
	}
	// Missing, throttled, revoked or unavailable refresh does not overwrite a
	// verified historical measurement. Its last-check status exposes staleness.
	if e = tx.Save(&row).Error; e != nil {
		return model.InferenceUsage{}, e
	}
	return row, nil
}

// A durable per-attempt lease and per-key exclusion/cooldown are serialized
// by the access-policy lock. Multiple API replicas cannot issue simultaneous
// reads of the same key. Crashed readers expire and consume a bounded retry.
func (b *Broker) claimUsage(ctx context.Context, scope model.Scope, id uuid.UUID) (usageTarget, uuid.UUID, model.InferenceUsage, error) {
	var target usageTarget
	var claim uuid.UUID
	var row model.InferenceUsage
	e := b.tx(ctx, scope, func(tx *gorm.DB) error {
		var e error
		target, e = b.usageTargetLocked(tx, scope, id)
		if e != nil {
			return e
		}
		if target.status != usageReady {
			row, e = b.storeUsageLocked(tx, target, uuid.Nil, target.status, usageObservation{}, 0)
			return e
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return e
		}
		row, e = usageRowLocked(tx, target.attempt)
		if e != nil {
			return e
		}
		if row.CheckLeaseUntil != nil && now.Before(*row.CheckLeaseUntil) {
			return ErrConflict
		}
		if row.CheckCount >= usageMaxChecks {
			return ErrConflict
		}
		var blocked int64
		if e = tx.Table("inference_usages AS u").Joins("JOIN inference_attempts AS a ON a.id = u.attempt_id").Where("a.gateway_audience_digest = ? AND a.gateway_key_digest = ? AND ((u.check_lease_id IS NOT NULL AND u.check_lease_until > ?) OR (u.check_status = ? AND u.next_check_at > ?))", target.attempt.GatewayAudienceDigest, target.attempt.GatewayKeyDigest, now, model.ModelUsageRateLimited, now).Count(&blocked).Error; e != nil {
			return e
		}
		if blocked > 0 {
			return ErrConflict
		}
		claim = uuid.New()
		until := now.Add(45 * time.Second)
		row.CheckLeaseID = &claim
		row.CheckLeaseUntil = &until
		row.NextCheckAt = &until
		incrementCheck(&row)
		if row.LastCheckedAt.IsZero() {
			row.LastCheckedAt = now
			row.CheckStatus = model.ModelUsageChecking
		}
		return tx.Save(&row).Error
	})
	return target, claim, row, e
}

// ReconcileInferenceUsage is an internal trusted operation, not a public
// request handler. It never uses an old/revoked key, and never reports raw
// gateway data. The local scope/connection proof and lease are revalidated
// around each outbound operation and under the final observation transaction.
func (b *Broker) ReconcileInferenceUsage(ctx context.Context, scope model.Scope, id uuid.UUID) (model.InferenceUsage, error) {
	var out model.InferenceUsage
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	original, claim, row, e := b.claimUsage(ctx, scope, id)
	if e != nil {
		return out, e
	}
	if original.status != usageReady {
		return row, nil
	}
	check := func(checkCtx context.Context) error {
		return b.tx(checkCtx, scope, func(tx *gorm.DB) error {
			current, e := b.usageTargetLocked(tx, scope, id)
			if e != nil {
				return e
			}
			if !sameUsageTarget(original, current) {
				return ErrDenied
			}
			row, e := usageRowLocked(tx, current.attempt)
			if e != nil {
				return e
			}
			now, e := capacity.Now(tx)
			if e != nil {
				return e
			}
			if !usageLeaseOwned(row, claim, now) {
				return ErrConflict
			}
			return nil
		})
	}
	var observed usageObservation
	if e = check(ctx); e == nil {
		secret, vaultErr := b.vault.Read(ctx, original.generation)
		if vaultErr != nil {
			e = ErrUnavailable
		} else if subtleDigestMismatch(secret, original.expectation.KeyDigest) {
			e = ErrIdentity
		} else if e = check(ctx); e == nil {
			observed, e = readLiteLLMUsageChecked(ctx, b.http, original.approval, secret, original.expectation, check)
		}
	}
	status, after := usageCheckStatus(observed, e)
	// The upstream may have acted before we learned of revocation, but no new
	// data is stored or returned after local scope/generation/lease loss.
	e = b.tx(ctx, scope, func(tx *gorm.DB) error {
		current, e := b.usageTargetLocked(tx, scope, id)
		if e != nil {
			return e
		}
		if current.status != usageReady {
			status = current.status
			observed = usageObservation{}
			after = 0
		} else if !sameUsageTarget(original, current) {
			status = model.ModelUsageConnectionUnavailable
			observed = usageObservation{}
			after = 0
		}
		out, e = b.storeUsageLocked(tx, current, claim, status, observed, after)
		return e
	})
	if e != nil {
		return model.InferenceUsage{}, e
	}
	return out, nil
}
func subtleDigestMismatch(secret, expected string) bool {
	return !validSecret(secret) || subtle.ConstantTimeCompare([]byte(digestKey(secret)), []byte(expected)) != 1
}

type dueUsage struct {
	ID, OwnerID, TeamID                     uuid.UUID
	GatewayAudienceDigest, GatewayKeyDigest string
}

// ReconcileDueUsage is a bounded pass over recent finished receipts. Limit
// total operations and operations per gateway credential; a rate-limit
// cooldown on any receipt also blocks subsequent reads of that same key.
// This pass is called only by an explicitly enabled trusted service, never
// a sandbox worker. Missing/legacy receipts remain unknown in reports.
func (b *Broker) ReconcileDueUsage(ctx context.Context) error {
	now := time.Now().UTC()
	var due []dueUsage
	e := b.db.WithContext(ctx).Table("inference_attempts AS a").Select("a.id, a.owner_id, a.team_id, a.gateway_audience_digest, a.gateway_key_digest").
		Joins("LEFT JOIN inference_usages AS u ON u.attempt_id = a.id").Joins("JOIN users ON users.id = a.owner_id").Joins("JOIN memberships AS m ON m.user_id = a.owner_id AND m.team_id = a.team_id").
		Where("users.suspended = ? AND (m.manual_role IN ? OR (m.managed_role IN ? AND m.managed_until > ?))", false, []model.TeamRole{model.TeamMember, model.TeamAdmin}, []model.TeamRole{model.TeamMember, model.TeamAdmin}, now).
		Where("a.finished_at IS NOT NULL AND a.started_at >= ? AND a.started_at <= ? AND a.gateway_call_id IS NOT NULL AND a.connection_id IS NOT NULL AND a.generation_id IS NOT NULL AND a.gateway_key_digest <> '' AND a.gateway_audience_digest <> ''", now.Add(-30*24*time.Hour), now).
		Where("(u.attempt_id IS NULL OR (u.next_check_at IS NOT NULL AND u.next_check_at <= ? AND u.check_count < ? AND (u.check_lease_until IS NULL OR u.check_lease_until <= ?)))", now, usageMaxChecks, now).
		Where("NOT EXISTS (SELECT 1 FROM inference_usages AS cooldown JOIN inference_attempts AS other ON other.id = cooldown.attempt_id WHERE cooldown.check_status = ? AND cooldown.next_check_at > ? AND other.gateway_audience_digest = a.gateway_audience_digest AND other.gateway_key_digest = a.gateway_key_digest)", model.ModelUsageRateLimited, now).
		Order("a.started_at ASC, a.id ASC").Limit(64).Scan(&due).Error
	if e != nil {
		return ErrUnavailable
	}
	counts := map[string]int{}
	blocked := map[string]bool{}
	visited := 0
	for _, item := range due {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		key := item.GatewayAudienceDigest + ":" + item.GatewayKeyDigest
		if blocked[key] || counts[key] >= 2 {
			continue
		}
		counts[key]++
		visited++
		row, e := b.ReconcileInferenceUsage(ctx, model.Scope{Owner: item.OwnerID, Team: item.TeamID}, item.ID)
		if e != nil && !errors.Is(e, ErrDenied) && !errors.Is(e, ErrConflict) {
			return e
		}
		if row.CheckStatus == model.ModelUsageRateLimited {
			blocked[key] = true
		}
		if visited >= 8 {
			break
		}
	}
	return nil
}
