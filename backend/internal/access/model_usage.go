package access

import (
	"context"
	"database/sql"
	"math/big"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

const maximumModelUsageRows = 20_000

type ModelUsageSummary struct {
	Truncated        bool       `json:"truncated"`
	Attempts         int64      `json:"attempts"`
	GatewayReceipts  int64      `json:"gatewayReceipts"`
	Known            int64      `json:"known"`
	Unknown          int64      `json:"unknown"`
	StaleKnown       int64      `json:"staleKnown"`
	SpendUSD         *string    `json:"spendUsd"`
	PromptTokens     *string    `json:"promptTokens"`
	CompletionTokens *string    `json:"completionTokens"`
	TotalTokens      *string    `json:"totalTokens"`
	OldestObservedAt *time.Time `json:"oldestObservedAt"`
	LatestObservedAt *time.Time `json:"latestObservedAt"`
}
type ModelUsageEntry struct {
	AttemptID        uuid.UUID  `json:"attemptId"`
	SessionID        uuid.UUID  `json:"sessionId"`
	ExecutionID      uuid.UUID  `json:"executionId"`
	ModelAlias       string     `json:"modelAlias"`
	AttemptState     string     `json:"attemptState"`
	FinishedAt       time.Time  `json:"finishedAt"`
	CheckStatus      string     `json:"checkStatus"`
	SpendUSD         *string    `json:"spendUsd"`
	PromptTokens     *int64     `json:"promptTokens"`
	CompletionTokens *int64     `json:"completionTokens"`
	TotalTokens      *int64     `json:"totalTokens"`
	ObservedAt       *time.Time `json:"observedAt"`
	LastCheckedAt    *time.Time `json:"lastCheckedAt"`
	NextCheckAt      *time.Time `json:"nextCheckAt"`
}
type ModelUsageView struct {
	From      time.Time          `json:"from"`
	Through   time.Time          `json:"through"`
	SessionID *uuid.UUID         `json:"sessionId,omitempty"`
	Personal  ModelUsageSummary  `json:"personal"`
	Team      *ModelUsageSummary `json:"team,omitempty"`
	Recent    []ModelUsageEntry  `json:"recent"`
}

// Preserve the exact finite decimal sum, not a local model-price estimate.
// All validated amounts are rational numbers with denominator 2^a * 5^b.
func exactDecimal(r *big.Rat) string {
	d := new(big.Int).Set(r.Denom())
	rem := new(big.Int)
	q := new(big.Int)
	scale := 0
	for _, factor := range []int64{2, 5} {
		n := big.NewInt(factor)
		count := 0
		for {
			q.QuoRem(d, n, rem)
			if rem.Sign() != 0 {
				break
			}
			d.Set(q)
			count++
		}
		if count > scale {
			scale = count
		}
	}
	s := r.FloatString(scale)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return s
}
func knownUsage(spend *string, prompt, completion, total *int64, observed *time.Time, status string) (*big.Rat, bool) {
	switch status {
	case model.ModelUsageObserved, model.ModelUsageMissing, model.ModelUsageConnectionUnavailable, model.ModelUsageDenied, model.ModelUsageRateLimited, model.ModelUsageUnavailable, model.ModelUsageChecking:
	default:
		return nil, false
	}
	if spend == nil || prompt == nil || completion == nil || total == nil || observed == nil || observed.IsZero() || *prompt < 0 || *completion < 0 || *total < 0 || *prompt > 1<<40 || *completion > 1<<40 || *total > 1<<40 {
		return nil, false
	}
	return model.ParseReportedUSD(*spend)
}
func nullInt(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	return &v.Int64
}
func nullString(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	return &v.String
}
func nullTime(v sql.NullTime) *time.Time {
	if !v.Valid {
		return nil
	}
	return &v.Time
}
func summarizeModelUsage(q *gorm.DB) (ModelUsageSummary, error) {
	var out ModelUsageSummary
	var spend big.Rat
	var prompt, completion, total big.Int
	rows, e := q.Select("CASE WHEN a.gateway_call_id IS NULL THEN 0 ELSE 1 END, u.spend_usd, u.prompt_tokens, u.completion_tokens, u.total_tokens, u.observed_at, u.check_status").Order("a.finished_at DESC, a.id DESC").Limit(maximumModelUsageRows + 1).Rows()
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		if out.Attempts >= maximumModelUsageRows {
			out.Truncated = true
			break
		}
		var hasID int64
		var amount, status sql.NullString
		var p, c, n sql.NullInt64
		var observed sql.NullTime
		if e = rows.Scan(&hasID, &amount, &p, &c, &n, &observed, &status); e != nil {
			return out, e
		}
		out.Attempts++
		out.GatewayReceipts += hasID
		v, ok := knownUsage(nullString(amount), nullInt(p), nullInt(c), nullInt(n), nullTime(observed), status.String)
		if !ok {
			continue
		}
		out.Known++
		if status.String != model.ModelUsageObserved {
			out.StaleKnown++
		}
		spend.Add(&spend, v)
		prompt.Add(&prompt, big.NewInt(p.Int64))
		completion.Add(&completion, big.NewInt(c.Int64))
		total.Add(&total, big.NewInt(n.Int64))
		at := observed.Time.UTC()
		if out.OldestObservedAt == nil || at.Before(*out.OldestObservedAt) {
			out.OldestObservedAt = &at
		}
		if out.LatestObservedAt == nil || at.After(*out.LatestObservedAt) {
			out.LatestObservedAt = &at
		}
	}
	if e = rows.Err(); e != nil {
		return out, e
	}
	out.Unknown = out.Attempts - out.Known
	if out.Known > 0 {
		d, p, c, n := exactDecimal(&spend), prompt.String(), completion.String(), total.String()
		out.SpendUSD = &d
		out.PromptTokens = &p
		out.CompletionTokens = &c
		out.TotalTokens = &n
	}
	return out, nil
}

// ModelUsage follows the compute dashboard's owner-only details/team-admin
// aggregate contract. An optional session filter is always personal; a team
// admin cannot use it to inspect a different user's session. No receipt key,
// gateway account, call ID or upstream metadata is selected or returned.
func (s *Store) ModelUsage(ctx context.Context, actor, team, session uuid.UUID) (ModelUsageView, error) {
	var out ModelUsageView
	if actor == uuid.Nil || team == uuid.Nil {
		return out, ErrInvalid
	}
	scope := model.Scope{Owner: actor, Team: team}
	e := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if e := scope.CheckMembership(tx, true); e != nil {
			return ErrDenied
		}
		user, e := activeUser(tx, actor)
		if e != nil {
			return e
		}
		grant, e := membership(tx, actor, team)
		if e != nil {
			return ErrDenied
		}
		if session != uuid.Nil {
			var found model.Session
			if e = tx.Take(&found, "id = ? AND owner_id = ? AND team_id = ?", session, actor, team).Error; e != nil {
				return ErrDenied
			}
			out.SessionID = &session
		}
		now := time.Now().UTC()
		out.From = now.Add(-30 * 24 * time.Hour)
		out.Through = now
		out.Recent = []ModelUsageEntry{}
		q := func() *gorm.DB {
			db := tx.Session(&gorm.Session{NewDB: true}).Table("inference_attempts AS a").Joins("LEFT JOIN inference_usages AS u ON u.attempt_id = a.id AND u.owner_id = a.owner_id AND u.team_id = a.team_id AND u.session_id = a.session_id AND u.execution_id = a.execution_id AND u.model_alias = a.model_alias").Where("a.team_id = ? AND a.finished_at >= ? AND a.finished_at <= ?", team, out.From, now)
			if session != uuid.Nil {
				db = db.Where("a.session_id = ?", session)
			}
			return db
		}
		out.Personal, e = summarizeModelUsage(q().Where("a.owner_id = ?", actor))
		if e != nil {
			return e
		}
		if session == uuid.Nil && (user.PlatformAdmin || effectiveRole(grant, now) == model.TeamAdmin) {
			v, e := summarizeModelUsage(q())
			if e != nil {
				return e
			}
			out.Team = &v
		}
		rows, e := q().Where("a.owner_id = ?", actor).Select("a.id, a.session_id, a.execution_id, a.model_alias, a.state, a.finished_at, u.check_status, u.spend_usd, u.prompt_tokens, u.completion_tokens, u.total_tokens, u.observed_at, u.last_checked_at, u.next_check_at").Order("a.finished_at DESC, a.id DESC").Limit(50).Rows()
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var v ModelUsageEntry
			var status, spend sql.NullString
			var prompt, completion, total sql.NullInt64
			var observed, checked, next sql.NullTime
			if e = rows.Scan(&v.AttemptID, &v.SessionID, &v.ExecutionID, &v.ModelAlias, &v.AttemptState, &v.FinishedAt, &status, &spend, &prompt, &completion, &total, &observed, &checked, &next); e != nil {
				return e
			}
			v.CheckStatus = "not_checked"
			if status.Valid {
				switch status.String {
				case model.ModelUsageChecking, model.ModelUsageObserved, model.ModelUsageMissing, model.ModelUsageAmbiguous, model.ModelUsageUnattributed, model.ModelUsageConnectionUnavailable, model.ModelUsageDenied, model.ModelUsageRateLimited, model.ModelUsageUnavailable:
					v.CheckStatus = status.String
				}
			}
			v.LastCheckedAt = nullTime(checked)
			v.NextCheckAt = nullTime(next)
			if _, known := knownUsage(nullString(spend), nullInt(prompt), nullInt(completion), nullInt(total), nullTime(observed), v.CheckStatus); known {
				v.SpendUSD = nullString(spend)
				v.PromptTokens = nullInt(prompt)
				v.CompletionTokens = nullInt(completion)
				v.TotalTokens = nullInt(total)
				v.ObservedAt = nullTime(observed)
			}
			out.Recent = append(out.Recent, v)
		}
		return rows.Err()
	})
	return out, e
}
