// Package capacity applies compute policy in the shared admission and claim
// transactions. All new allocations and policy edits serialize on AccessPolicy.
package capacity

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

const WaitingWorker = "Waiting for a worker"
const PolicyBlocked = "Runner size or runtime is no longer permitted by policy"
const SizeChanged = "Runner size definition changed; cancel and submit a new session"
const LegacyBlocked = "Waiting for a previous unaccounted execution to finish"

type Rejection struct {
	Status        int
	Code, Message string
	RetryAfter    int
}

func (e *Rejection) Error() string { return e.Message }
func reject(status int, code, message string, retry int) error {
	return &Rejection{status, code, message, retry}
}
func Now(db *gorm.DB) (time.Time, error) {
	if db.Dialector.Name() != "postgres" {
		return time.Now().UTC(), nil
	}
	var now time.Time
	err := db.Raw("SELECT clock_timestamp()").Scan(&now).Error
	return now.UTC(), err
}

type ScopeKind string

const (
	User   ScopeKind = "cross-team user"
	Team   ScopeKind = "team"
	Member ScopeKind = "team member"
	Global ScopeKind = "platform"
)

type scopedLimits struct {
	kind  ScopeKind
	scope access.ResolvedScope
}

func scopes(q access.EffectiveQuota) []scopedLimits {
	return []scopedLimits{{User, q.User}, {Team, q.Team}, {Member, q.Member}}
}
func restriction(db *gorm.DB, scope model.Scope, kind ScopeKind) *gorm.DB {
	switch kind {
	case User:
		return db.Where("owner_id = ?", scope.Owner)
	case Team:
		return db.Where("team_id = ?", scope.Team)
	default:
		return db.Where("owner_id = ? AND team_id = ?", scope.Owner, scope.Team)
	}
}

// Choose a requested size or the smallest eligible size for older clients.
// A zero runtime cannot run any workload; zero active capacity can queue.
func SelectSize(q access.EffectiveQuota, name string) (model.RunnerSize, error) {
	if q.Binding["runtimeSeconds"].Value <= 0 {
		return model.RunnerSize{}, reject(403, "RuntimeDisabled", "Task runtime is disabled by quota policy.", 0)
	}
	if name == "" {
		sizes := append([]access.EffectiveSize(nil), q.Sizes...)
		sort.SliceStable(sizes, func(i, j int) bool {
			if sizes[i].CPUMilli != sizes[j].CPUMilli {
				return sizes[i].CPUMilli < sizes[j].CPUMilli
			}
			if sizes[i].MemoryMiB != sizes[j].MemoryMiB {
				return sizes[i].MemoryMiB < sizes[j].MemoryMiB
			}
			return sizes[i].Name < sizes[j].Name
		})
		for _, s := range sizes {
			if s.Allowed {
				return s.RunnerSize, nil
			}
		}
		return model.RunnerSize{}, reject(403, "NoRunnerSize", "No runner size is permitted by quota policy.", 0)
	}
	for _, s := range q.Sizes {
		if s.Name == name {
			if s.Allowed {
				return s.RunnerSize, nil
			}
			return model.RunnerSize{}, reject(403, "RunnerSizeDenied", "Selected runner size is blocked by quota policy.", 0)
		}
	}
	return model.RunnerSize{}, reject(400, "UnknownRunnerSize", "Select a known runner size.", 0)
}
func Snapshot(s *model.Session, size model.RunnerSize) {
	s.RunnerSize = size.Name
	s.RunnerSizeRevision = size.RevisionDigest()
	s.RunnerWeightMilli = size.EffectiveWeightMilli()
	s.CPUMilli = size.CPUMilli
	s.MemoryMiB = size.MemoryMiB
	s.ScratchMiB = size.ScratchMiB
	s.Processes = size.Processes
}
func Matches(s model.Session, size model.RunnerSize) bool {
	return s.RunnerSize == size.Name && s.CPUMilli == size.CPUMilli && s.MemoryMiB == size.MemoryMiB && s.ScratchMiB == size.ScratchMiB && s.Processes == size.Processes
}

// Admit is called inside the native Session creation transaction after taking
// AccessPolicy. Accepted submissions (including later cancellations) are rate
// charged using their persisted database-clock CreatedAt. Failed transactions
// consume neither queue capacity nor rate allowance.
func Admit(tx *gorm.DB, s *model.Session, scope model.Scope) error {
	now, err := Now(tx)
	if err != nil {
		return err
	}
	q, err := access.ResolveQuota(tx.Session(&gorm.Session{NewDB: true}), scope, now)
	if errors.Is(err, access.ErrDenied) {
		return reject(403, "TeamAccessDenied", "Team access is required.", 0)
	}
	if err != nil {
		return err
	}
	size, err := SelectSize(q, s.RunnerSize)
	if err != nil {
		return err
	}
	if err = checkQueueAndRate(tx, scope, q, now); err != nil {
		return err
	}
	Snapshot(s, size)
	s.CreatedAt = now
	s.QueueReason = WaitingWorker
	blocks, err := Blockers(tx.Session(&gorm.Session{NewDB: true}), scope, q, size)
	if err != nil {
		return err
	}
	if len(blocks) > 0 {
		s.QueueReason = Reason(blocks)
	}
	return nil
}

// CheckResumeAdmission is called by the trusted control under the same
// policy lock as ordinary submission and claim. It cannot change the frozen
// runner size or reserve capacity. A full queue or rate limit leaves the
// prepared successor unqueued and retryable while its checkpoint is valid.
func CheckResumeAdmission(tx *gorm.DB, sessionID uuid.UUID, scope model.Scope) error {
	now, err := Now(tx)
	if err != nil {
		return err
	}
	var s model.Session
	if err = scope.Rows(tx.Session(&gorm.Session{NewDB: true})).Select("id", "owner_id", "team_id", "status", "runner_mode", "runner_size", "runner_size_revision", "runner_weight_milli", "cpu_milli", "memory_mib", "scratch_mib", "processes").Take(&s, "id = ?", sessionID).Error; err != nil {
		return err
	}
	if !scope.Owns(&s) || s.Status != model.Suspended || s.RunnerMode != "shared" {
		return reject(409, "ResumeUnavailable", "Session is not suspended.", 0)
	}
	q, err := access.ResolveQuota(tx.Session(&gorm.Session{NewDB: true}), scope, now)
	if errors.Is(err, access.ErrDenied) {
		return reject(403, "TeamAccessDenied", "Team access is required.", 0)
	}
	if err != nil {
		return err
	}
	size, err := SelectSize(q, s.RunnerSize)
	if err != nil {
		return err
	}
	if !Matches(s, size) || s.RunnerSizeRevision != size.RevisionDigest() || s.RunnerWeightMilli != size.EffectiveWeightMilli() {
		return reject(409, "RunnerSizeChanged", "The frozen runner size has changed.", 0)
	}
	return checkQueueAndRate(tx, scope, q, now)
}

func checkQueueAndRate(tx *gorm.DB, scope model.Scope, q access.EffectiveQuota, now time.Time) error {
	var rateRetry int
	var rateScope ScopeKind
	for _, v := range scopes(q) {
		rate := v.scope.Limits["ratePerMinute"].Value
		depth := v.scope.Limits["queued"].Value
		if rate == 0 || depth == 0 {
			return reject(403, "SubmissionDisabled", fmt.Sprintf("Submission is disabled by the %s quota.", v.kind), 0)
		}
		var count int64
		if err := restriction(tx.Session(&gorm.Session{NewDB: true}).Model(&model.Session{}), scope, v.kind).Where("runner_mode = ? AND status = ?", "shared", model.Queued).Count(&count).Error; err != nil {
			return err
		}
		if count >= depth {
			return reject(429, "QueueFull", fmt.Sprintf("The %s queue is full. Cancel a queued task or try again later.", v.kind), 5)
		}
		rateRows := func() *gorm.DB {
			// Root submissions preserve their existing session timestamp.
			// A later execution is rate-charged only after it becomes an
			// accepted successor of a positively suspended earlier execution.
			// Its creation timestamp is reset to the admission DB clock by
			// the narrow managed operation, not by the prepare operation.
			// API and control both use this nonsecret scoped projection; no
			// private resume intent/checkpoint table is exposed to the API.
			window := now.Add(-time.Minute)
			history := tx.Session(&gorm.Session{NewDB: true}).Raw(`SELECT id,owner_id,team_id,created_at FROM sessions
     WHERE runner_mode='shared' AND created_at > ?
     UNION ALL SELECT e.id,e.owner_id,e.team_id,e.created_at FROM executions e
     JOIN sessions s ON s.id=e.session_id AND s.owner_id=e.owner_id AND s.team_id=e.team_id
     WHERE s.runner_mode='shared' AND e.status NOT IN ('resume_pending','resume_abandoned') AND e.created_at > ?
       AND EXISTS (SELECT 1 FROM executions p WHERE p.session_id=e.session_id AND p.owner_id=e.owner_id AND p.team_id=e.team_id
         AND p.id<>e.id AND p.status='suspended' AND p.finished_at IS NOT NULL AND p.finished_at<=e.created_at AND p.created_at<e.created_at)`, window, window)
			return restriction(tx.Session(&gorm.Session{NewDB: true}).Table("(?) AS accepted_submissions", history), scope, v.kind)
		}
		if err := rateRows().Count(&count).Error; err != nil {
			return err
		}
		if count >= rate {
			// If policy was reduced, multiple old entries may need to expire.
			var oldest model.Session
			err := rateRows().Select("created_at").Order("created_at,id").Offset(int(count - rate)).Take(&oldest).Error
			if err != nil {
				return err
			}
			delay := oldest.CreatedAt.Add(time.Minute).Sub(now)
			seconds := int((delay + time.Second - 1) / time.Second)
			if seconds < 1 {
				seconds = 1
			}
			if seconds > rateRetry {
				rateRetry = seconds
				rateScope = v.kind
			}
		}
	}
	if rateRetry > 0 {
		return reject(429, "RateLimit", fmt.Sprintf("The %s submission rate limit was reached.", rateScope), rateRetry)
	}
	return nil
}

type Block struct {
	Kind      ScopeKind
	Dimension string
	Transient bool
}

func Reason(blocks []Block) string {
	if len(blocks) == 0 {
		return WaitingWorker
	}
	if blocks[0].Kind == Global {
		return LegacyBlocked
	}
	parts := []string{}
	permanent := false
	for _, b := range blocks {
		if !b.Transient {
			permanent = true
		}
		parts = append(parts, fmt.Sprintf("%s %s", b.Kind, b.Dimension))
	}
	if permanent {
		return "Execution disabled by quota: " + strings.Join(parts, ", ")
	}
	return "Waiting for capacity: " + strings.Join(parts, ", ")
}

// Blockers is evaluated while holding the same allocation lock. A lease is a
// reservation from claim through proven cleanup, regardless of expiry or the
// public session status. A pre-migration live lease with unknown resources
// conservatively blocks all new allocations until it terminates.
func Blockers(tx *gorm.DB, scope model.Scope, q access.EffectiveQuota, size model.RunnerSize) ([]Block, error) {
	var legacy int64
	if err := tx.Session(&gorm.Session{NewDB: true}).Model(&model.WorkerLease{}).Where("phase <> ? AND (owner_id IS NULL OR team_id IS NULL OR reserved_cpu_milli <= 0 OR reserved_memory_mib <= 0)", "terminal").Count(&legacy).Error; err != nil {
		return nil, err
	}
	if legacy > 0 {
		return []Block{{Kind: Global, Dimension: "unknown previous allocation", Transient: true}}, nil
	}
	blocks := []Block{}
	for _, v := range scopes(q) {
		var used struct {
			Active int64
			CPU    int64
			Memory int64
		}
		qdb := restriction(tx.Session(&gorm.Session{NewDB: true}).Model(&model.WorkerLease{}), scope, v.kind).Where("phase <> ?", "terminal")
		if err := qdb.Select("COUNT(*) AS active, COALESCE(SUM(reserved_cpu_milli),0) AS cpu, COALESCE(SUM(reserved_memory_mib),0) AS memory").Scan(&used).Error; err != nil {
			return nil, err
		}
		for _, n := range []struct {
			name              string
			used, need, limit int64
		}{{"active slots", used.Active, 1, v.scope.Limits["active"].Value}, {"CPU", used.CPU, size.CPUMilli, v.scope.Limits["cpuMilli"].Value}, {"memory", used.Memory, size.MemoryMiB, v.scope.Limits["memoryMiB"].Value}} {
			if n.need > n.limit || n.used > n.limit-n.need {
				blocks = append(blocks, Block{Kind: v.kind, Dimension: n.name, Transient: n.need <= n.limit})
			}
		}
	}
	return blocks, nil
}
func IsRejection(err error) bool { var r *Rejection; return errors.As(err, &r) }
