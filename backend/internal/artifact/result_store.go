package artifact

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// RepositoryCredentialRef is a non-secret, immutable credential generation
// and operator-approved policy identity. The resolver is a trusted service
// dependency, not an HTTP/client-supplied argument. The vault resolver
// must read this reference under the existing access-policy transaction,
// validate the exact account/installation/repository mapping, and return a
// token only from the referenced currently active generation.
type RepositoryCredentialRef struct {
	ConnectionID, GenerationID uuid.UUID
	Revision                   int64
	PolicyDigest               string
}

func validSHA256Digest(v string) bool {
	if len(v) != 64 {
		return false
	}
	for _, c := range v {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func (r RepositoryCredentialRef) valid() bool {
	// Match the existing broker's hex-encoded SHA-256 policy digests.
	return r.ConnectionID != uuid.Nil && r.GenerationID != uuid.Nil && r.Revision > 0 && validSHA256Digest(r.PolicyDigest)
}

type RepositoryCredentials interface {
	Current(ctx context.Context, tx *gorm.DB, scope model.Scope, binding GitHubBinding) (RepositoryCredentialRef, error)
	Read(ctx context.Context, scope model.Scope, ref RepositoryCredentialRef) (string, error)
}

// ResultConfig bounds encrypted DB storage and expiry; there is one immutable
// artifact per completed execution. Expired artifacts are never readable,
// even if an operator has not yet run the bounded purge.
type ResultConfig struct {
	Limits            Limits
	Retention         time.Duration
	MaxOwnerArtifacts int
	MaxOwnerBytes     int64
}

func DefaultResultConfig() ResultConfig {
	return ResultConfig{Limits: DefaultLimits(), Retention: 7 * 24 * time.Hour, MaxOwnerArtifacts: 100, MaxOwnerBytes: 128 << 20}
}
func (c ResultConfig) valid() bool {
	return c.Limits.valid() && c.Retention >= time.Minute && c.Retention <= 30*24*time.Hour && c.MaxOwnerArtifacts > 0 && c.MaxOwnerArtifacts <= 1024 && c.MaxOwnerBytes >= 1<<20 && c.MaxOwnerBytes <= 1<<30
}

type ResultStore struct {
	db          *gorm.DB
	cipher      *resultCipher
	github      *GitHubMaterializer
	credentials RepositoryCredentials
	config      ResultConfig
}

// A trusted service may configure this store with a protected operator
// keyring and current scoped credentials. The OIDC API only mounts its read
// handler when explicitly configured; the private controller owns writes.
// There is no demo bypass, raw token route or caller-controlled key.
func NewResultStore(db *gorm.DB, keys ResultKeyring, github *GitHubMaterializer, credentials RepositoryCredentials, cfg ResultConfig) (*ResultStore, error) {
	if db == nil || github == nil || credentials == nil || !cfg.valid() {
		return nil, ErrArtifactUnavailable
	}
	c, e := newResultCipher(keys)
	if e != nil {
		return nil, e
	}
	return &ResultStore{db: db, cipher: c, github: github, credentials: credentials, config: cfg}, nil
}

type ResultReceipt struct {
	ExecutionID uuid.UUID `json:"executionId"`
	SessionID   uuid.UUID `json:"sessionId"`
	CreatedAt   time.Time `json:"createdAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

type ExecutionResult struct {
	ResultReceipt
	BaseCommit         string   `json:"baseCommit"`
	BaseTree           string   `json:"baseTree"`
	ResultTree         string   `json:"resultTree"`
	Changes            []Change `json:"changes"`
	TestOutput         string   `json:"testOutput"`
	TestOutputRedacted bool     `json:"testOutputRedacted"`
	ExitCode           int32    `json:"exitCode"`
	Patch              []byte   `json:"-"`
}

func resultReceipt(row model.ExecutionArtifact) ResultReceipt {
	return ResultReceipt{ExecutionID: row.ExecutionID, SessionID: row.SessionID, CreatedAt: time.UnixMilli(row.CreatedMillis).UTC(), ExpiresAt: time.UnixMilli(row.ExpiresMillis).UTC()}
}
func artifactResult(row model.ExecutionArtifact, p sealedResult) ExecutionResult {
	return ExecutionResult{ResultReceipt: resultReceipt(row), BaseCommit: p.BaseCommit, BaseTree: p.BaseTree, ResultTree: p.ResultTree, Changes: p.Changes, TestOutput: p.TestOutput, TestOutputRedacted: p.TestOutputRedacted, ExitCode: p.ExitCode, Patch: p.Patch}
}

func (s *ResultStore) tx(ctx context.Context, scope model.Scope, f func(*gorm.DB) error) error {
	if s == nil || !scope.Valid() || scope.Local() {
		return ErrArtifactDenied
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if e := scope.CheckMembership(tx, true); e != nil {
			if errors.Is(e, model.ErrTeamAccessDenied) {
				return ErrArtifactDenied
			}
			return ErrArtifactUnavailable
		}
		if e := publicationLoginLocked(ctx, tx, scope); e != nil {
			return e
		}
		if e := f(tx); e != nil {
			return e
		}
		return publicationLoginLocked(ctx, tx, scope)
	})
}
func refFor(ctx context.Context, tx *gorm.DB, s *ResultStore, scope model.Scope, b GitHubBinding) (RepositoryCredentialRef, error) {
	r, e := s.credentials.Current(ctx, tx, scope, b)
	if e != nil || !r.valid() {
		return RepositoryCredentialRef{}, ErrArtifactDenied
	}
	return r, nil
}

type completedExecution struct {
	session                                  uuid.UUID
	exit                                     int32
	fence, finishedMillis                    int64
	terminalDigest, workloadBinding, podUID  string
	workspaceStageID                         uuid.UUID
	workspaceCollectorDigest, artifactDigest string
	workspaceResumeBinding                   env.WorkspaceResumeBinding
	workspaceResumeDigest                    string
}

func (s *ResultStore) completedLocked(tx *gorm.DB, scope model.Scope, id uuid.UUID, binding GitHubBinding, commit string) (completedExecution, error) {
	var out completedExecution
	if id == uuid.Nil || !binding.valid() || !hashPattern.MatchString(commit) {
		return out, ErrArtifactDenied
	}
	var exec model.Execution
	if e := scope.Rows(tx).Take(&exec, "id = ?", id).Error; e != nil {
		return out, ErrArtifactDenied
	}
	var session model.Session
	if e := scope.Rows(tx).Select("id", "owner_id", "team_id", "runner_mode", "repository_commit", "execution_binding", "repository", "status", "execution_adapter").Take(&session, "id = ?", exec.SessionID).Error; e != nil || !scope.Owns(&session) || session.RunnerMode != "shared" || session.RepositoryCommit != commit || !model.ValidExecutionBinding(session.ExecutionBinding) {
		return out, ErrArtifactDenied
	}
	repo := "https://github.com/" + binding.Owner + "/" + binding.Repository
	if !strings.EqualFold(session.Repository, repo) && !strings.EqualFold(session.Repository, repo+".git") {
		return out, ErrArtifactDenied
	}
	if exec.FinishedAt == nil || exec.StartedAt == nil || exec.FinishedAt.Before(*exec.StartedAt) || exec.Status != session.Status || (exec.Status != model.Succeeded && exec.Status != model.Failed) {
		return out, ErrArtifactDenied
	}
	var lease model.WorkerLease
	if e := scope.Rows(tx).Take(&lease, "execution_id = ? AND session_id = ?", id, session.ID).Error; e != nil || lease.HolderID == uuid.Nil || lease.Fence < 1 || lease.Phase != "terminal" || lease.Result != exec.Status || lease.Binding != session.ExecutionBinding || lease.Adapter != session.ExecutionAdapter || lease.WorkStartedAt == nil {
		return out, ErrArtifactDenied
	}
	if session.ExecutionAdapter == model.WorkspaceAdapter {
		if exec.Status != model.Succeeded {
			return out, ErrArtifactDenied
		}
		finished, e := s.finalizedWorkspaceLocked(tx, scope, id, session.ID, binding, commit)
		if e != nil || finished.workloadBinding != lease.Binding || finished.fence < 1 || finished.fence > lease.Fence {
			return out, ErrArtifactDenied
		}
		return finished, nil
	}
	var receipt model.ExternalWorkload
	if e := tx.Take(&receipt, "execution_id = ? AND session_id = ?", id, session.ID).Error; e != nil {
		return out, ErrArtifactDenied
	}
	// The receipt must refer to the same installation, workload and launch
	// fence. A trusted takeover may advance the lease fence after launch.
	if receipt.Binding != lease.Binding || receipt.LaunchFence < 1 || receipt.LaunchFence > lease.Fence ||
		receipt.PodUID == "" || receipt.ContainerID == "" || !validSHA256Digest(receipt.TerminalDigest) {
		return out, ErrArtifactDenied
	}
	// No artifact is admissible from an unstarted, still-running, or
	// uncleared sandbox, even if an agent claimed completion.
	if receipt.BoundAt == nil || receipt.ActivatedAt == nil || receipt.TerminalObservedAt == nil ||
		receipt.CleanupConfirmedAt == nil || receipt.ContainerStartedAt == nil || receipt.ContainerFinishedAt == nil ||
		receipt.ContainerFinishedAt.Before(*receipt.ContainerStartedAt) ||
		receipt.CleanupConfirmedAt.Before(*receipt.TerminalObservedAt) {
		return out, ErrArtifactDenied
	}
	if receipt.ContainerPhase != "Succeeded" && receipt.ContainerPhase != "Failed" {
		return out, ErrArtifactDenied
	}
	if receipt.ContainerExitCode < 0 || receipt.ContainerExitCode > 255 ||
		(receipt.ContainerPhase == "Succeeded" && receipt.ContainerExitCode != 0) ||
		(exec.Status == model.Succeeded && receipt.ContainerPhase != "Succeeded") {
		return out, ErrArtifactDenied
	}
	return completedExecution{session: session.ID, exit: receipt.ContainerExitCode, fence: lease.Fence, terminalDigest: receipt.TerminalDigest, workloadBinding: receipt.Binding, podUID: receipt.PodUID, finishedMillis: exec.FinishedAt.UnixMilli()}, nil
}

func (p sealedResult) matchesFinished(f completedExecution) bool {
	markers := p.WorkspaceStageID == nil && f.workspaceStageID == uuid.Nil && p.WorkspaceCollectorDigest == "" && f.workspaceCollectorDigest == ""
	if p.WorkspaceStageID != nil {
		markers = *p.WorkspaceStageID == f.workspaceStageID && f.workspaceStageID != uuid.Nil && p.WorkspaceCollectorDigest == f.workspaceCollectorDigest
	}
	return markers && p.WorkspaceResumeDigest == f.workspaceResumeDigest && p.ExitCode == f.exit && p.TerminalFence == f.fence && p.TerminalDigest == f.terminalDigest && p.WorkloadBinding == f.workloadBinding && p.PodUID == f.podUID && p.FinishedMillis == f.finishedMillis
}
func (s *ResultStore) checkCurrent(ctx context.Context, scope model.Scope, id uuid.UUID, b GitHubBinding, commit string, expected completedExecution, ref RepositoryCredentialRef) error {
	return s.tx(ctx, scope, func(tx *gorm.DB) error {
		now, e := s.completedLocked(tx, scope, id, b, commit)
		if e != nil || now != expected {
			return ErrArtifactDenied
		}
		current, e := refFor(ctx, tx, s, scope, b)
		if e != nil || current != ref {
			return ErrArtifactDenied
		}
		return nil
	})
}
func (s *ResultStore) authorizedToken(ctx context.Context, scope model.Scope, id uuid.UUID, a GitHubAuthorization, finished completedExecution, ref RepositoryCredentialRef) (string, error) {
	if e := s.checkCurrent(ctx, scope, id, a.binding, a.commit, finished, ref); e != nil {
		return "", e
	}
	token, e := s.credentials.Read(ctx, scope, ref)
	if e != nil || !validGithubToken(token) {
		return "", ErrArtifactDenied
	}
	if e = s.checkCurrent(ctx, scope, id, a.binding, a.commit, finished, ref); e != nil {
		return "", e
	}
	current, e := s.github.authorizeChecked(ctx, a.binding, a.commit, token, func(checkCtx context.Context) error {
		return s.checkCurrent(checkCtx, scope, id, a.binding, a.commit, finished, ref)
	})
	if e != nil {
		if errors.Is(e, ErrRepositoryAccess) || errors.Is(e, ErrBase) || errors.Is(e, ErrArtifactDenied) {
			return "", ErrArtifactDenied
		}
		return "", ErrArtifactUnavailable
	}
	if current != a {
		return "", ErrArtifactDenied
	}
	if e = s.checkCurrent(ctx, scope, id, a.binding, a.commit, finished, ref); e != nil {
		return "", e
	}
	return token, nil
}

// Save accepts snapshots only from trusted staging and stopped-workspace
// collection. Capture must already have been made on an immutable fenced
// workspace; an agent cannot supply a patch, source proof, exit code or raw
// receipt via this interface. The persistent result is created only after the
// trusted worker has recorded terminal evidence and cleanup. The exit code
// comes from that evidence rather than the test output. No upstream writes.
func (s *ResultStore) Save(ctx context.Context, scope model.Scope, id uuid.UUID, source *GitHubSource, stopped Snapshot, rawLog []byte, canaries [][]byte) (ResultReceipt, error) {
	var empty ResultReceipt
	if s == nil || source == nil || !canariesValid(canaries) || len(canaries) >= 32 || len(rawLog) > maximumTestOutput {
		return empty, ErrLimit
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	a := source.Authorization()
	var finished completedExecution
	var ref RepositoryCredentialRef
	e := s.tx(ctx, scope, func(tx *gorm.DB) error {
		var e error
		finished, e = s.completedLocked(tx, scope, id, a.binding, a.commit)
		if e != nil {
			return e
		}
		if finished.workspaceStageID != uuid.Nil {
			return ErrArtifactDenied
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return ErrArtifactUnavailable
		}
		if finished.finishedMillis > now.UnixMilli() || finished.finishedMillis+s.config.Retention.Milliseconds() <= now.UnixMilli() {
			return ErrArtifactDenied
		}
		var exists int64
		if e = tx.Model(&model.ExecutionArtifact{}).Where("execution_id = ?", id).Count(&exists).Error; e != nil {
			return ErrArtifactUnavailable
		}
		if exists != 0 {
			return ErrArtifactConflict
		}
		ref, e = refFor(ctx, tx, s, scope, a.binding)
		return e
	})
	if e != nil {
		return empty, e
	}
	token, e := s.authorizedToken(ctx, scope, id, a, finished, ref)
	if e != nil {
		return empty, e
	}
	checked := append(append([][]byte(nil), canaries...), []byte(token))
	patch, e := BuildPatch(ctx, a.commit, a.tree, source.Base(), stopped, s.config.Limits, checked)
	if e != nil {
		return empty, e
	}
	if e = checkArtifactSecretMaterial(ctx, source.Base(), stopped, patch, checked); e != nil {
		return empty, e
	}
	log, redacted, e := redactTestOutput(rawLog, checked)
	if e != nil {
		return empty, e
	}
	payload := sealedResult{Binding: a.binding, BaseCommit: patch.BaseCommit, BaseTree: patch.BaseTree, ResultTree: patch.ResultTree, Changes: patch.Changes, Patch: patch.Data, TestOutput: log, TestOutputRedacted: redacted, ExitCode: finished.exit, TerminalFence: finished.fence, TerminalDigest: finished.terminalDigest, WorkloadBinding: finished.workloadBinding, PodUID: finished.podUID, FinishedMillis: finished.finishedMillis}
	// Recheck both local and upstream authority after potentially expensive
	// patch construction. A changed token generation or repository denies.
	if _, e = s.authorizedToken(ctx, scope, id, a, finished, ref); e != nil {
		return empty, e
	}
	var saved model.ExecutionArtifact
	e = s.tx(ctx, scope, func(tx *gorm.DB) error {
		current, e := s.completedLocked(tx, scope, id, a.binding, a.commit)
		if e != nil || current != finished {
			return ErrArtifactDenied
		}
		latest, e := refFor(ctx, tx, s, scope, a.binding)
		if e != nil || latest != ref {
			return ErrArtifactDenied
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return ErrArtifactUnavailable
		}
		var exists int64
		if e = tx.Model(&model.ExecutionArtifact{}).Where("execution_id = ?", id).Count(&exists).Error; e != nil {
			return ErrArtifactUnavailable
		}
		if exists != 0 {
			return ErrArtifactConflict
		}
		// Anchor expiry to terminal execution time, not retries or storage
		// creation. Purging an expired row must not extend its lifetime.
		expires := finished.finishedMillis + s.config.Retention.Milliseconds()
		if finished.finishedMillis > now.UnixMilli() || expires <= now.UnixMilli() {
			return ErrArtifactDenied
		}
		saved = model.ExecutionArtifact{ExecutionID: id, SessionID: finished.session, OwnerID: scope.Owner, TeamID: scope.Team, CreatedMillis: now.UnixMilli(), ExpiresMillis: expires}
		if e = s.cipher.seal(&saved, payload); e != nil {
			return e
		}
		// Owner-wide quota includes expired-but-not-yet-purged ciphertext;
		// accumulating multiple teams cannot bypass the storage bound.
		var total struct{ Count, Size int64 }
		if e = tx.Model(&model.ExecutionArtifact{}).Select("COUNT(*) AS count, COALESCE(SUM(length(ciphertext)),0) AS size").Where("owner_id = ?", scope.Owner).Scan(&total).Error; e != nil {
			return ErrArtifactUnavailable
		}
		if total.Count >= int64(s.config.MaxOwnerArtifacts) || total.Size < 0 || int64(len(saved.Ciphertext)) > s.config.MaxOwnerBytes-total.Size {
			return ErrLimit
		}
		if e = tx.Create(&saved).Error; e != nil {
			return ErrArtifactUnavailable
		}
		return nil
	})
	if e != nil {
		return empty, e
	}
	return resultReceipt(saved), nil
}

func (s *ResultStore) rowLocked(tx *gorm.DB, scope model.Scope, id uuid.UUID) (model.ExecutionArtifact, error) {
	var row model.ExecutionArtifact
	now, e := capacity.Now(tx)
	if e != nil {
		return row, ErrArtifactUnavailable
	}
	if id == uuid.Nil {
		return row, ErrArtifactDenied
	}
	// The size predicate prevents loading an oversized DB value into memory.
	e = scope.Rows(tx).Where("execution_id = ? AND expires_millis > ? AND length(ciphertext) <= ?", id, now.UnixMilli(), maxArtifactCiphertext).Take(&row).Error
	if e != nil {
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return row, ErrArtifactDenied
		}
		return row, ErrArtifactUnavailable
	}
	if row.OwnerID != scope.Owner || row.TeamID != scope.Team || row.SessionID == uuid.Nil || row.ExecutionID != id {
		return model.ExecutionArtifact{}, ErrArtifactDenied
	}
	return row, nil
}
func sameArtifact(a, b model.ExecutionArtifact) bool {
	return a.ExecutionID == b.ExecutionID && a.OwnerID == b.OwnerID && a.TeamID == b.TeamID && a.SessionID == b.SessionID && a.CreatedMillis == b.CreatedMillis && a.ExpiresMillis == b.ExpiresMillis && a.KeyID == b.KeyID && bytes.Equal(a.Ciphertext, b.Ciphertext)
}

// Get is owner-only even for administrators and requires current GitHub
// repository/installation access and a currently approved credential. No
// cached authorization, download URL, or retained old token grants access.
func (s *ResultStore) Get(ctx context.Context, scope model.Scope, id uuid.UUID) (ExecutionResult, error) {
	result, _, e := s.getAuthorized(ctx, scope, id)
	return result, e
}

// getAuthorized returns the binding from the very same authenticated encrypted
// payload as the result, exclusively to other trusted artifact operations.
func (s *ResultStore) getAuthorized(ctx context.Context, scope model.Scope, id uuid.UUID) (ExecutionResult, GitHubBinding, error) {
	var empty ExecutionResult
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var row model.ExecutionArtifact
	var payload sealedResult
	var finished completedExecution
	var ref RepositoryCredentialRef
	e := s.tx(ctx, scope, func(tx *gorm.DB) error {
		var e error
		row, e = s.rowLocked(tx, scope, id)
		if e != nil {
			return e
		}
		payload, e = s.cipher.open(row)
		if e != nil {
			return e
		}
		finished, e = s.completedLocked(tx, scope, id, payload.Binding, payload.BaseCommit)
		if e != nil || finished.session != row.SessionID || !payload.matchesFinished(finished) || (finished.artifactDigest != "" && ArtifactDigest(row) != finished.artifactDigest) {
			return ErrArtifactDenied
		}
		ref, e = refFor(ctx, tx, s, scope, payload.Binding)
		return e
	})
	if e != nil {
		return empty, GitHubBinding{}, e
	}
	a := GitHubAuthorization{binding: payload.Binding, commit: payload.BaseCommit, tree: payload.BaseTree}
	if _, e = s.authorizedToken(ctx, scope, id, a, finished, ref); e != nil {
		return empty, GitHubBinding{}, e
	}
	// Expiry, local membership, execution evidence, credential reference and
	// ciphertext identity must still match immediately before delivery.
	e = s.tx(ctx, scope, func(tx *gorm.DB) error {
		current, e := s.rowLocked(tx, scope, id)
		if e != nil || !sameArtifact(row, current) {
			return ErrArtifactDenied
		}
		actual, e := s.completedLocked(tx, scope, id, payload.Binding, payload.BaseCommit)
		if e != nil || actual != finished {
			return ErrArtifactDenied
		}
		latest, e := refFor(ctx, tx, s, scope, payload.Binding)
		if e != nil || latest != ref {
			return ErrArtifactDenied
		}
		return nil
	})
	if e != nil {
		return empty, GitHubBinding{}, e
	}
	return artifactResult(row, payload), payload.Binding, nil
}

// PurgeExpired is a bounded trusted maintenance operation with no scope or
// user input. Expiry is enforced by Get even before deletion. Database backup
// copies still need operator retention; do not promise physical secure erase.
func (s *ResultStore) PurgeExpired(ctx context.Context) (int64, error) {
	if s == nil {
		return 0, ErrArtifactUnavailable
	}
	var removed int64
	e := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return ErrArtifactUnavailable
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return ErrArtifactUnavailable
		}
		var ids []uuid.UUID
		if e = tx.Model(&model.ExecutionArtifact{}).Where("expires_millis <= ?", now.UnixMilli()).Order("expires_millis, execution_id").Limit(100).Pluck("execution_id", &ids).Error; e != nil {
			return ErrArtifactUnavailable
		}
		if len(ids) == 0 {
			return nil
		}
		res := tx.Where("execution_id IN ? AND expires_millis <= ?", ids, now.UnixMilli()).Delete(&model.ExecutionArtifact{})
		removed = res.RowsAffected
		if res.Error != nil {
			return ErrArtifactUnavailable
		}
		return nil
	})
	return removed, e
}
