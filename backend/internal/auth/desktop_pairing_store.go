package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/desktopwire"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

const (
	desktopPairLifetime = 5 * time.Minute
	desktopLiveLifetime = time.Duration(desktopwire.MaxLiveSeconds) * time.Second
	desktopPairLimit    = 64
	desktopAttemptLimit = 5
)

var errDesktopPairing = errors.New("desktop pairing unavailable")

// desktopSocketProof remains only in the trusted socket-owning API process.
// It is neither the public challenge ID nor the short human code. Never
// serialize it to a browser/client or log it.
type desktopSocketProof [32]byte

type desktopPending struct {
	id    uuid.UUID
	code  string
	proof desktopSocketProof
}

type desktopPairingGrant struct {
	login      model.ManagementLogin
	scope      mw.Scope
	binding    string
	after      int64
	expiresAt  time.Time
	observedAt time.Time
}

// desktopPairingStore is deliberately dormant: nothing mounts a pairing
// endpoint. The future handler must enforce the existing OIDC session, CSRF,
// explicit human approval, pre-upgrade rate limits, socket lifetime/limits
// and shared owner-stream capacity. The store is only the private, durable
// atomic handoff, not a credential issuer or transcript access path.
type desktopPairingStore struct{ db *gorm.DB }

func newDesktopPairingStore(db *gorm.DB) (*desktopPairingStore, error) {
	if db == nil || model.CheckManagedManagementRole(db) != nil {
		return nil, errDesktopPairing
	}
	var allow bool
	if e := db.Raw(`SELECT has_table_privilege(current_user,'desktop_pairing_attempts','SELECT')
 AND has_table_privilege(current_user,'desktop_pairing_attempts','INSERT')
 AND has_table_privilege(current_user,'desktop_pairing_attempts','UPDATE')
 AND has_table_privilege(current_user,'desktop_pairing_attempts','DELETE')
 AND NOT has_table_privilege(current_user,'desktop_pairing_attempts','TRUNCATE,TRIGGER,MAINTAIN')
 AND NOT has_any_column_privilege(current_user,'desktop_pairing_attempts','REFERENCES')`).Scan(&allow).Error; e != nil || !allow {
		return nil, errDesktopPairing
	}
	// GORM's error/slow-query logging can otherwise include challenge
	// identifiers or digests. The caller receives a fixed generic error.
	return &desktopPairingStore{db: db.Session(&gorm.Session{Logger: logger.Discard})}, nil
}

func desktopDigest(domain string, v []byte) string {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(v)
	return hex.EncodeToString(h.Sum(nil))
}

// A short code is a human comparison value, not an authentication secret.
// Its digest is salted by the unpredictable challenge ID. Online comparisons
// require an authenticated owner and are limited to five per challenge.
// Neither knowledge of the code nor of its digest enables socket redemption.
func desktopCodeDigest(id uuid.UUID, code string) string {
	raw := append(id[:0:0], id[:]...)
	raw = append(raw, code...)
	defer clear(raw)
	return desktopDigest("delegrove-desktop-code-v1", raw)
}

func desktopProofDigest(proof desktopSocketProof) string {
	defer clear(proof[:])
	return desktopDigest("delegrove-desktop-socket-v1", proof[:])
}

func desktopDBNow(tx *gorm.DB) (time.Time, error) {
	var now time.Time
	err := tx.Raw("SELECT clock_timestamp()").Scan(&now).Error
	if err != nil || now.IsZero() {
		return time.Time{}, errDesktopPairing
	}
	return now, nil
}

func desktopCodeValid(code string) bool {
	if len(code) != 8 {
		return false
	}
	for i := range code {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

// start does not look up the requested session. Even an unknown or foreign
// ID can receive the same non-authorizing challenge. The transaction caps
// installation-wide state across replicas and removes only expired ephemeral
// pairing rows. Handler-level rate limits are still required before upgrade.
func (s *desktopPairingStore) start(ctx context.Context, session uuid.UUID, after int64) (desktopPending, error) {
	var out desktopPending
	if session == uuid.Nil || after < 0 || after > desktopwire.MaxSafeSequence {
		return out, errDesktopPairing
	}
	id, e := uuid.NewRandom()
	if e != nil {
		return out, errDesktopPairing
	}
	code, e := rand.Int(rand.Reader, big.NewInt(100000000))
	if e != nil {
		return out, errDesktopPairing
	}
	out = desktopPending{id: id, code: fmt.Sprintf("%08d", code.Int64())}
	if _, e = rand.Read(out.proof[:]); e != nil {
		return desktopPending{}, errDesktopPairing
	}
	e = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if e := tx.Exec("SELECT pg_advisory_xact_lock(hashtext('delegrove-desktop-pairing-v1'), hashtext(current_schema()))").Error; e != nil {
			return e
		}
		now, e := desktopDBNow(tx)
		if e != nil {
			return e
		}
		// Expired pairing state has no effect on any real journal, grant,
		// reservation or cleanup evidence. Its removal cannot release capacity.
		if e := tx.Exec("DELETE FROM desktop_pairing_attempts WHERE id IN (SELECT id FROM desktop_pairing_attempts WHERE expires_at<=? ORDER BY expires_at LIMIT ?)", now, desktopPairLimit).Error; e != nil {
			return e
		}
		var n int64
		if e := tx.Model(&model.DesktopPairingAttempt{}).Count(&n).Error; e != nil || n >= desktopPairLimit {
			return errDesktopPairing
		}
		return tx.Create(&model.DesktopPairingAttempt{
			ID: id, SessionID: session, AfterSequence: after, SocketDigest: desktopProofDigest(out.proof),
			CodeDigest: desktopCodeDigest(id, out.code), ExpiresAt: now.Add(desktopPairLifetime),
		}).Error
	})
	if e != nil {
		clear(out.proof[:])
		return desktopPending{}, errDesktopPairing
	}
	return out, nil
}

// desktopLoginLocked reads the API's existing browser-session table, not a
// provider token or a forged browser cookie. The caller must own the same
// access-policy-locked transaction as logout/suspension/membership changes.
func desktopLoginLocked(tx *gorm.DB, scope model.Scope, requested model.ManagementLogin) (model.ManagementLogin, error) {
	if !scope.Valid() || scope.Local() || requested.ID == uuid.Nil || requested.UserID != scope.Owner ||
		scope.CheckMembership(tx, false) != nil {
		return model.ManagementLogin{}, errDesktopPairing
	}
	var out model.ManagementLogin
	e := tx.Raw(`SELECT b.management_id AS id,b.user_id,b.session_version,b.expires_at
FROM browser_sessions b JOIN users u ON u.id=b.user_id
WHERE b.management_id=? AND b.user_id=? AND b.session_version=? AND b.expires_at>clock_timestamp()
 AND u.session_version=b.session_version AND NOT u.suspended
 AND EXISTS (SELECT 1 FROM memberships m WHERE m.user_id=b.user_id AND m.team_id=?
   AND (m.manual_role IN ('member','team_admin') OR (m.managed_role IN ('member','team_admin') AND m.managed_until>clock_timestamp())))`, requested.ID, scope.Owner, requested.SessionVersion, scope.Team).Scan(&out).Error
	if e != nil || out.ID != requested.ID || out.UserID != scope.Owner || out.SessionVersion != requested.SessionVersion || out.ExpiresAt.IsZero() {
		return model.ManagementLogin{}, errDesktopPairing
	}
	return out, nil
}

// The native interface is intentionally narrower than historical browser
// replay: bind only the latest scoped workspace/interactive execution.
// Never silently select a replacement or fall back to an older checkpoint.
func desktopLatestTargetLocked(tx *gorm.DB, scope model.Scope, binding string, sessionID uuid.UUID) (mw.Scope, error) {
	if !scope.Valid() || scope.Local() || sessionID == uuid.Nil || !model.ValidExecutionBinding(binding) {
		return mw.Scope{}, errDesktopPairing
	}
	var session model.Session
	if e := scope.Rows(tx).Select("id", "owner_id", "team_id", "execution_adapter", "execution_binding", "runner_mode").
		Take(&session, "id=?", sessionID).Error; e != nil ||
		session.ExecutionAdapter != model.WorkspaceAdapter || session.ExecutionBinding != binding || session.RunnerMode != "shared" {
		return mw.Scope{}, errDesktopPairing
	}
	var execution model.Execution
	if e := scope.Rows(tx.Model(&model.Execution{})).Select("id", "session_id", "owner_id", "team_id").
		Where("session_id=?", sessionID).Order("created_at desc,id desc").Take(&execution).Error; e != nil {
		return mw.Scope{}, errDesktopPairing
	}
	var workspace model.ExecutionWorkspace
	if e := scope.Rows(tx).Select("execution_id", "session_id", "owner_id", "team_id", "binding", "launch_fence", "agent_run_mode").
		Take(&workspace, "execution_id=? AND session_id=?", execution.ID, sessionID).Error; e != nil ||
		workspace.Binding != binding || workspace.AgentRunMode != env.WorkspaceInteractiveV1 || workspace.LaunchFence < 1 {
		return mw.Scope{}, errDesktopPairing
	}
	out := mw.Scope{OwnerID: scope.Owner, TeamID: scope.Team, SessionID: sessionID, ExecutionID: execution.ID, Fence: workspace.LaunchFence}
	if !out.Valid() {
		return mw.Scope{}, errDesktopPairing
	}
	return out, nil
}

func desktopPairLocked(tx *gorm.DB, id uuid.UUID) (model.DesktopPairingAttempt, error) {
	var p model.DesktopPairingAttempt
	if id == uuid.Nil || tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&p, "id=? AND expires_at>clock_timestamp()", id).Error != nil {
		return model.DesktopPairingAttempt{}, errDesktopPairing
	}
	return p, nil
}

// Only these bounded fields may be displayed in the browser's explicit
// approval dialog. The review digest is a stale-review fence, NOT a bearer
// credential. It includes the private login identity but never exposes it.
type desktopPairingPreview struct {
	SessionID     uuid.UUID `json:"sessionId"`
	ExecutionID   uuid.UUID `json:"executionId"`
	Title         string    `json:"title"`
	ExpiresMillis int64     `json:"expiresMillis"`
	ReviewDigest  string    `json:"reviewDigest"`
}

func desktopReviewedTarget(tx *gorm.DB, p model.DesktopPairingAttempt, scope model.Scope, current model.ManagementLogin, binding string) (desktopPairingPreview, mw.Scope, uint64, error) {
	var out desktopPairingPreview
	target, e := desktopLatestTargetLocked(tx, scope, binding, p.SessionID)
	if e != nil {
		return out, mw.Scope{}, 0, e
	}
	revision, e := scope.AccessEpoch(tx)
	if e != nil {
		return out, mw.Scope{}, 0, e
	}
	var session model.Session
	if e := scope.Rows(tx).Select("title").Take(&session, "id=?", target.SessionID).Error; e != nil || session.Title == "" || len(session.Title) > 800 || !utf8.ValidString(session.Title) {
		return out, mw.Scope{}, 0, errDesktopPairing
	}
	expires := minTime(p.ExpiresAt, current.ExpiresAt)
	now, e := desktopDBNow(tx)
	if e != nil || !expires.After(now) {
		return out, mw.Scope{}, 0, errDesktopPairing
	}
	raw, e := json.Marshal(struct {
		Challenge                    uuid.UUID
		Target                       mw.Scope
		Binding                      string
		Title                        string
		Login                        uuid.UUID
		LoginVersion, AccessRevision uint64
		ExpiresMillis                int64
		After                        int64
	}{p.ID, target, binding, session.Title, current.ID, current.SessionVersion, revision, expires.UnixMilli(), p.AfterSequence})
	if e != nil {
		return out, mw.Scope{}, 0, errDesktopPairing
	}
	defer clear(raw)
	out = desktopPairingPreview{SessionID: target.SessionID, ExecutionID: target.ExecutionID, Title: session.Title, ExpiresMillis: expires.UnixMilli(), ReviewDigest: desktopDigest("delegrove-desktop-review-v1", raw)}
	return out, target, revision, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// preview returns no data before a current browser login and exact owner
// membership/target have been established. It never approves the socket.
func (s *desktopPairingStore) preview(ctx context.Context, id uuid.UUID, scope model.Scope, login model.ManagementLogin, binding string) (desktopPairingPreview, error) {
	var out desktopPairingPreview
	e := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		current, e := desktopLoginLocked(tx, scope, login)
		if e != nil {
			return e
		}
		p, e := desktopPairLocked(tx, id)
		if e != nil || p.ApprovedAt != nil || p.ClaimedAt != nil || p.Attempts >= desktopAttemptLimit {
			return errDesktopPairing
		}
		out, _, _, e = desktopReviewedTarget(tx, p, scope, current, binding)
		return e
	})
	if e != nil {
		return desktopPairingPreview{}, errDesktopPairing
	}
	return out, nil
}

// approve is invoked only after explicit, CSRF-protected confirmation from
// the current browser login and its selected effective team. Values here
// must come from the trusted browser authentication layer, never the socket.
// Compare the code only after checking owner/target; failures are generic.
func (s *desktopPairingStore) approve(ctx context.Context, id uuid.UUID, code, review string, scope model.Scope, login model.ManagementLogin, binding string) error {
	var approved bool
	e := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		current, e := desktopLoginLocked(tx, scope, login)
		if e != nil {
			return e
		}
		p, e := desktopPairLocked(tx, id)
		if e != nil || p.ApprovedAt != nil || p.ClaimedAt != nil || p.Attempts >= desktopAttemptLimit {
			return errDesktopPairing
		}
		preview, target, revision, e := desktopReviewedTarget(tx, p, scope, current, binding)
		if e != nil || len(review) != 64 || subtle.ConstantTimeCompare([]byte(review), []byte(preview.ReviewDigest)) != 1 {
			return errDesktopPairing
		}
		if !desktopCodeValid(code) || subtle.ConstantTimeCompare([]byte(p.CodeDigest), []byte(desktopCodeDigest(p.ID, code))) != 1 {
			// A rejected code attempt is committed (not rolled back) and
			// charged only against the authenticated owner's challenge.
			return tx.Model(&p).UpdateColumn("attempts", p.Attempts+1).Error
		}
		now, e := desktopDBNow(tx)
		if e != nil || !p.ExpiresAt.After(now) || !current.ExpiresAt.After(now) {
			return errDesktopPairing
		}
		result := tx.Model(&p).Where("expires_at>clock_timestamp()").Updates(map[string]any{
			"owner_id": scope.Owner, "team_id": scope.Team, "execution_id": target.ExecutionID,
			"login_id": current.ID, "login_version": current.SessionVersion, "access_revision": revision, "binding": binding,
			"fence": target.Fence, "approved_at": now,
		})
		if result.Error != nil || result.RowsAffected != 1 {
			return errDesktopPairing
		}
		approved = true
		return nil
	})
	if e != nil || !approved {
		return errDesktopPairing
	}
	return nil
}

func desktopGrantLocked(tx *gorm.DB, p model.DesktopPairingAttempt, proof desktopSocketProof) (desktopPairingGrant, error) {
	if p.ApprovedAt == nil || p.OwnerID == nil || p.TeamID == nil || p.ExecutionID == nil || p.LoginID == nil ||
		p.LoginVersion == nil || p.AccessRevision == nil || p.Binding == nil || p.Fence == nil ||
		subtle.ConstantTimeCompare([]byte(p.SocketDigest), []byte(desktopProofDigest(proof))) != 1 {
		return desktopPairingGrant{}, errDesktopPairing
	}
	scope := model.Scope{Owner: *p.OwnerID, Team: *p.TeamID}
	login, e := desktopLoginLocked(tx, scope, model.ManagementLogin{ID: *p.LoginID, UserID: *p.OwnerID, SessionVersion: *p.LoginVersion})
	if e != nil {
		return desktopPairingGrant{}, e
	}
	revision, e := scope.AccessEpoch(tx)
	if e != nil || revision != *p.AccessRevision {
		return desktopPairingGrant{}, errDesktopPairing
	}
	target, e := desktopLatestTargetLocked(tx, scope, *p.Binding, p.SessionID)
	if e != nil || target.ExecutionID != *p.ExecutionID || target.Fence != *p.Fence {
		return desktopPairingGrant{}, errDesktopPairing
	}
	now, e := desktopDBNow(tx)
	if e != nil || !p.ExpiresAt.After(now) || !login.ExpiresAt.After(now) {
		return desktopPairingGrant{}, errDesktopPairing
	}
	return desktopPairingGrant{login: login, scope: target, binding: *p.Binding, after: p.AfterSequence, expiresAt: minTime(p.ExpiresAt, login.ExpiresAt), observedAt: now}, nil
}

// claim is one-use and requires the original process-held socket proof;
// check is for that same already-claimed socket, before and after each
// private replay. Neither returns a reusable credential or grants a worker.
func (s *desktopPairingStore) claim(ctx context.Context, id uuid.UUID, proof desktopSocketProof) (desktopPairingGrant, error) {
	return s.recheck(ctx, id, proof, true)
}
func (s *desktopPairingStore) check(ctx context.Context, id uuid.UUID, proof desktopSocketProof) (desktopPairingGrant, error) {
	return s.recheck(ctx, id, proof, false)
}

func (s *desktopPairingStore) recheck(ctx context.Context, id uuid.UUID, proof desktopSocketProof, claim bool) (desktopPairingGrant, error) {
	defer clear(proof[:])
	var out desktopPairingGrant
	e := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		p, e := desktopPairLocked(tx, id)
		if e != nil || (p.ClaimedAt == nil) != claim {
			return errDesktopPairing
		}
		out, e = desktopGrantLocked(tx, p, proof)
		if e != nil {
			return e
		}
		if claim {
			// Only a one-use, still-approved claim by the original socket
			// extends pending expiry into the bounded live window. The
			// original browser login's expiry remains an absolute upper
			// bound; a subsequent check or reconnect never extends it.
			out.expiresAt = minTime(out.observedAt.Add(desktopLiveLifetime), out.login.ExpiresAt)
			if out.expiresAt.Sub(out.observedAt) < time.Second {
				return errDesktopPairing
			}
			result := tx.Model(&p).Where("expires_at>clock_timestamp()").Updates(map[string]any{
				"claimed_at": out.observedAt, "expires_at": out.expiresAt,
			})
			if result.Error != nil || result.RowsAffected != 1 {
				return errDesktopPairing
			}
		}
		return nil
	})
	if e != nil {
		return desktopPairingGrant{}, errDesktopPairing
	}
	return out, nil
}

// cancel is only for the socket's own ephemeral row; a lost connection has
// no surviving proof and its pending/live deadline expires even if deletion fails.
func (s *desktopPairingStore) cancel(ctx context.Context, id uuid.UUID, proof desktopSocketProof) error {
	defer clear(proof[:])
	if id == uuid.Nil {
		return errDesktopPairing
	}
	result := s.db.WithContext(ctx).Where("id=? AND socket_digest=?", id, desktopProofDigest(proof)).Delete(&model.DesktopPairingAttempt{})
	if result.Error != nil || result.RowsAffected != 1 {
		return errDesktopPairing
	}
	return nil
}

// awaitingApproval is a non-authorizing, proof-matching readiness query.
// The pending socket may poll without taking the global access-policy lock.
// No owner/session metadata is returned and no control capacity is consumed.
func (s *desktopPairingStore) awaitingApproval(ctx context.Context, id uuid.UUID, proof desktopSocketProof) (bool, error) {
	defer clear(proof[:])
	var p model.DesktopPairingAttempt
	e := s.db.WithContext(ctx).Select("id", "attempts", "approved_at", "claimed_at").
		Take(&p, "id=? AND socket_digest=? AND expires_at>clock_timestamp()", id, desktopProofDigest(proof)).Error
	if e != nil || p.ClaimedAt != nil || p.Attempts >= desktopAttemptLimit {
		return false, errDesktopPairing
	}
	return p.ApprovedAt != nil, nil
}
