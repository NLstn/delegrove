package model

import (
	"time"

	"gorm.io/gorm"
)

// OperationsSnapshot is a fixed, installation-wide aggregate of durable
// lifecycle evidence. It is not a task, audit, user, repository or billing
// report. A missing measurement is NULL, not an estimated zero.
type OperationsSnapshot struct {
	ObservedAt                   time.Time `json:"observedAt"`
	WindowFrom                   time.Time `json:"windowFrom"`
	Queued                       int64     `json:"queued"`
	QueueAgeKnown                int64     `json:"queueAgeKnown"`
	OldestQueuedSeconds          *float64  `json:"oldestQueuedSeconds"`
	ActiveReservations           int64     `json:"activeReservations"`
	ReservationCapacityKnown     int64     `json:"reservationCapacityKnown"`
	ReservedCPUMilli             *int64    `gorm:"column:reserved_cpu_milli" json:"reservedCpuMilli"`
	ReservedMemoryMiB            *int64    `gorm:"column:reserved_memory_mib" json:"reservedMemoryMiB"`
	ExpiredReservations          int64     `json:"expiredReservations"`
	OldestExpiredSeconds         *float64  `json:"oldestExpiredSeconds"`
	OrphanCandidates             int64     `json:"orphanCandidates"`
	OldestOrphanCandidateSeconds *float64  `json:"oldestOrphanCandidateSeconds"`
	TerminalReceipts             int64     `json:"terminalReceipts"`
	WorkerLost                   int64     `json:"workerLost"`
	FailedStarts                 int64     `json:"failedStarts"`
	InfrastructureFailures       int64     `json:"infrastructureFailures"`
	QueueClaimKnown              int64     `json:"queueClaimKnown"`
	QueueClaimP95Seconds         *float64  `json:"queueClaimP95Seconds"`
	StartDelayKnown              int64     `json:"startDelayKnown"`
	StartDelayP95Seconds         *float64  `json:"startDelayP95Seconds"`
	WorkspaceStopReleaseKnown    int64     `json:"workspaceStopReleaseKnown"`
	WorkspaceStopReleaseP95Sec   *float64  `json:"workspaceStopReleaseP95Seconds"`
	StorageReleaseKnown          int64     `json:"storageReleaseKnown"`
	StorageReleaseP95Seconds     *float64  `json:"storageReleaseP95Seconds"`
	GatewayFinished              int64     `json:"gatewayFinished"`
	GatewayErrors                int64     `json:"gatewayErrors"`
	GatewayDenied                int64     `json:"gatewayDenied"`
	GatewayThrottled             int64     `json:"gatewayThrottled"`
	GatewayBudgetExceeded        int64     `json:"gatewayBudgetExceeded"`
	GatewayCancelled             int64     `json:"gatewayCancelled"`
	PreclaimCheckKnown           int64     `json:"preclaimCheckKnown"`
	PreclaimCheckP95Seconds      *float64  `json:"preclaimCheckP95Seconds"`
}

// Only the schema owner creates this view. The optional consumer gets SELECT
// on this one aggregate, never new privileges on the underlying private
// tables. No filters/parameters/dimensions can reveal individual rows.
func migrateOperationsView(tx *gorm.DB) error {
	if err := tx.Exec(`CREATE INDEX IF NOT EXISTS idx_execution_usage_released_at ON execution_usage (released_at)`).Error; err != nil {
		return err
	}
	if err := tx.Exec(`CREATE INDEX IF NOT EXISTS idx_worker_lease_active_expiry ON worker_leases (expires_at) WHERE phase <> 'terminal'`).Error; err != nil {
		return err
	}
	if err := tx.Exec(operationsViewSQL).Error; err != nil {
		return err
	}
	return tx.Exec("REVOKE ALL ON operator_operations FROM PUBLIC").Error
}

const operationsViewSQL = `CREATE OR REPLACE VIEW operator_operations WITH (security_barrier = true) AS
WITH period AS (
    SELECT CURRENT_TIMESTAMP AS observed_at,
           CURRENT_TIMESTAMP - INTERVAL '24 hours' AS window_from
), queued_rows AS (
    SELECT x.created_at
    FROM executions x JOIN sessions s ON s.id=x.session_id
      AND s.owner_id=x.owner_id AND s.team_id=x.team_id
    WHERE s.runner_mode='shared' AND s.status='queued' AND x.status='queued'
), queue_summary AS (
    SELECT count(*) AS queued,
      count(*) FILTER (WHERE q.created_at > TIMESTAMPTZ '0001-01-01 00:00:00+00' AND q.created_at <= t.observed_at) AS queue_age_known,
      max(extract(epoch FROM t.observed_at-q.created_at)) FILTER (WHERE q.created_at > TIMESTAMPTZ '0001-01-01 00:00:00+00' AND q.created_at <= t.observed_at)::double precision AS oldest_queued_seconds
    FROM queued_rows q CROSS JOIN period t
), reservations AS (
    SELECT count(*) AS active_reservations,
      count(*) FILTER (WHERE l.owner_id IS NOT NULL AND l.team_id IS NOT NULL AND l.reserved_cpu_milli>0 AND l.reserved_memory_mib>0) AS reservation_capacity_known,
      CASE WHEN count(*)=0 THEN 0
           WHEN bool_and(l.owner_id IS NOT NULL AND l.team_id IS NOT NULL AND l.reserved_cpu_milli>0 AND l.reserved_memory_mib>0)
             THEN sum(l.reserved_cpu_milli)::bigint END AS reserved_cpu_milli,
      CASE WHEN count(*)=0 THEN 0
           WHEN bool_and(l.owner_id IS NOT NULL AND l.team_id IS NOT NULL AND l.reserved_cpu_milli>0 AND l.reserved_memory_mib>0)
             THEN sum(l.reserved_memory_mib)::bigint END AS reserved_memory_mib,
      count(*) FILTER (WHERE l.expires_at <= t.observed_at) AS expired_reservations,
      max(extract(epoch FROM t.observed_at-l.expires_at)) FILTER (WHERE l.expires_at > TIMESTAMPTZ '0001-01-01 00:00:00+00' AND l.expires_at <= t.observed_at)::double precision AS oldest_expired_seconds
    FROM worker_leases l CROSS JOIN period t WHERE l.phase <> 'terminal'
), orphan_rows AS (
    SELECT w.claim_create_requested_at AS requested_at
      FROM execution_workspaces w LEFT JOIN worker_leases l ON l.execution_id=w.execution_id
      WHERE w.claim_create_requested_at IS NOT NULL AND w.reclaimed_at IS NULL
        AND (l.execution_id IS NULL OR l.phase = 'terminal')
    UNION ALL
    SELECT w.create_requested_at AS requested_at
      FROM external_workloads w LEFT JOIN worker_leases l ON l.execution_id=w.execution_id
      WHERE w.create_requested_at IS NOT NULL AND w.cleanup_confirmed_at IS NULL
        AND (l.execution_id IS NULL OR l.phase = 'terminal')
), orphan_summary AS (
    SELECT count(*) AS orphan_candidates,
      max(extract(epoch FROM t.observed_at-o.requested_at)) FILTER (WHERE o.requested_at > TIMESTAMPTZ '0001-01-01 00:00:00+00' AND o.requested_at <= t.observed_at)::double precision AS oldest_orphan_candidate_seconds
    FROM orphan_rows o CROSS JOIN period t
), receipts AS MATERIALIZED (
    SELECT u.execution_id,u.session_id,u.owner_id,u.team_id,u.adapter,u.released_at,u.end_reason,u.failed_start,u.infrastructure_failure,
      CASE WHEN u.adapter='kubernetes-workspace' AND u.reserved_at IS NOT NULL AND u.preclaim_check_micros BETWEEN 0 AND 3600000000 THEN (u.preclaim_check_micros/1000000.0)::double precision END AS preclaim_seconds,
      CASE WHEN u.reserved_at IS NOT NULL AND u.queue_wait_micros>=0
         AND x.created_at > TIMESTAMPTZ '0001-01-01 00:00:00+00'
         AND x.created_at <= u.reserved_at AND u.reserved_at <= u.released_at
         THEN extract(epoch FROM u.reserved_at-x.created_at)::double precision END AS queue_seconds,
      CASE WHEN u.reserved_at IS NOT NULL AND u.work_started_at >= u.reserved_at AND u.work_started_at <= u.released_at
         THEN extract(epoch FROM u.work_started_at-u.reserved_at)::double precision END AS start_seconds
    FROM execution_usage u CROSS JOIN period t
    LEFT JOIN executions x ON x.id=u.execution_id AND x.session_id=u.session_id AND x.owner_id=u.owner_id AND x.team_id=u.team_id
    WHERE u.released_at >= t.window_from AND u.released_at <= t.observed_at
), usage_summary AS (
    SELECT count(*) AS terminal_receipts,
      count(*) FILTER (WHERE end_reason='worker_lost') AS worker_lost,
      count(*) FILTER (WHERE failed_start) AS failed_starts,
      count(*) FILTER (WHERE infrastructure_failure) AS infrastructure_failures,
      count(queue_seconds) AS queue_claim_known,
      percentile_cont(0.95) WITHIN GROUP (ORDER BY queue_seconds) AS queue_claim_p95_seconds,
      count(start_seconds) AS start_delay_known,
      percentile_cont(0.95) WITHIN GROUP (ORDER BY start_seconds) AS start_delay_p95_seconds
    FROM receipts
), cleanup_rows AS (
    SELECT CASE WHEN p.terminal_observed_at <= u.released_at AND p.terminal_observed_at <= p.absent_at
                  AND p.absent_at <= w.reclaimed_at AND p.secret_removed_at <= w.reclaimed_at
                THEN extract(epoch FROM u.released_at-p.terminal_observed_at)::double precision END AS stop_release,
           extract(epoch FROM u.released_at-w.reclaimed_at)::double precision AS storage_release
    FROM receipts u
    JOIN execution_workspaces w ON w.execution_id=u.execution_id AND w.session_id=u.session_id AND w.owner_id=u.owner_id AND w.team_id=u.team_id
    JOIN workspace_phases p ON p.execution_id=w.execution_id AND p.phase='agent' AND p.launch_fence=w.launch_fence
    WHERE u.adapter='kubernetes-workspace' AND w.finalized_at IS NOT NULL
      AND w.reclaimed_at IS NOT NULL AND w.reclaim_proof_digest <> ''
      AND w.reclaimed_at <= w.finalized_at AND w.finalized_at <= u.released_at
      AND p.terminal_digest <> '' AND p.absent_at IS NOT NULL AND p.secret_removed_at IS NOT NULL
), cleanup_summary AS (
    SELECT count(stop_release) AS workspace_stop_release_known,
      percentile_cont(0.95) WITHIN GROUP (ORDER BY stop_release) AS workspace_stop_release_p95_sec,
      count(storage_release) AS storage_release_known,
      percentile_cont(0.95) WITHIN GROUP (ORDER BY storage_release) AS storage_release_p95_seconds
    FROM cleanup_rows
), gateway_summary AS (
    SELECT count(*) AS gateway_finished,
      count(*) FILTER (WHERE state IN ('unavailable','invalid_response')) AS gateway_errors,
      count(*) FILTER (WHERE state='denied') AS gateway_denied,
      count(*) FILTER (WHERE state='throttled') AS gateway_throttled,
      count(*) FILTER (WHERE state='budget_exceeded') AS gateway_budget_exceeded,
      count(*) FILTER (WHERE state='cancelled') AS gateway_cancelled
    FROM inference_attempts a CROSS JOIN period t
    WHERE a.finished_at >= t.window_from AND a.finished_at <= t.observed_at
      AND a.state IN ('completed','denied','throttled','budget_exceeded','unavailable','cancelled','invalid_response')
), preclaim_summary AS (
    SELECT count(preclaim_seconds) AS preclaim_check_known,
      percentile_cont(0.95) WITHIN GROUP (ORDER BY preclaim_seconds) AS preclaim_check_p95_seconds
    FROM receipts
)
SELECT period.*,queue_summary.*,reservations.*,orphan_summary.*,usage_summary.*,cleanup_summary.*,gateway_summary.*,preclaim_summary.*
FROM period CROSS JOIN queue_summary CROSS JOIN reservations CROSS JOIN orphan_summary CROSS JOIN usage_summary
CROSS JOIN cleanup_summary CROSS JOIN gateway_summary CROSS JOIN preclaim_summary`
