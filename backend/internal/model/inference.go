package model

import (
	"github.com/google/uuid"
	"time"
)

// Private capability for an activated, fenced execution. The raw capability
// is never persisted. Only the trusted controller may issue it, and each
// inference request independently authenticates the workload's certificate.
type InferenceTicket struct {
	Digest             string    `gorm:"primaryKey;size:64"`
	ConnectionID       uuid.UUID `gorm:"type:uuid;not null"`
	ConnectionRevision int64     `gorm:"not null"`
	GenerationID       uuid.UUID `gorm:"type:uuid;not null"`
	PolicyDigest       string    `gorm:"not null"`
	AccessRevision     uint64    `gorm:"not null"`
	OwnerID            uuid.UUID `gorm:"type:uuid;not null"`
	TeamID             uuid.UUID `gorm:"type:uuid;not null"`
	ExecutionID        uuid.UUID `gorm:"type:uuid;not null;index"`
	SessionID          uuid.UUID `gorm:"type:uuid;not null"`
	HolderID           uuid.UUID `gorm:"type:uuid;not null"`
	Fence              int64     `gorm:"not null"`
	PodUID             string    `gorm:"not null"`
	ExecutionBinding   string    `gorm:"not null"`
	ModelAlias         string    `gorm:"not null"`
	ExpiresAt          time.Time `gorm:"not null;index"`
	// Nil on legacy/inference-only tickets. The trusted provisioner explicitly
	// opts in and binds the exact approved Jira connection generation.
	JiraConnectionID       *uuid.UUID `gorm:"type:uuid"`
	JiraGenerationID       *uuid.UUID `gorm:"type:uuid"`
	JiraConnectionRevision int64
	JiraPolicyDigest       string `gorm:"size:64"`
}

// InferenceAttempt is a status-only receipt, not a spend report. Retain the
// validated gateway call ID for future usage reconciliation. No prompts,
// responses, tokens, provider headers, auth material, or traces.
type InferenceAttempt struct {
	ID            uuid.UUID  `gorm:"type:uuid;primaryKey"`
	OwnerID       uuid.UUID  `gorm:"type:uuid;not null;index:idx_inference_owner,priority:1;index:idx_inference_scope_finish,priority:1"`
	TeamID        uuid.UUID  `gorm:"type:uuid;not null;index:idx_inference_owner,priority:2;index:idx_inference_scope_finish,priority:2;index:idx_inference_team_finish,priority:1"`
	ExecutionID   uuid.UUID  `gorm:"type:uuid;not null;index"`
	SessionID     uuid.UUID  `gorm:"type:uuid;not null;index"`
	ModelAlias    string     `gorm:"not null"`
	State         string     `gorm:"not null"`
	GatewayCallID *uuid.UUID `gorm:"type:uuid;index;index:idx_inference_attribution,priority:3"`
	StartedAt     time.Time  `gorm:"index"`
	FinishedAt    *time.Time `gorm:"index;index:idx_inference_scope_finish,priority:3;index:idx_inference_team_finish,priority:2"`
	// These private, nullable-on-migration fields bind observed charges to
	// the exact gateway credential generation and approved mapping in use
	// at dispatch. Legacy receipts without them are unknown, not backfilled
	// using a newer connection. No reusable credential is persisted.
	ConnectionID          *uuid.UUID `gorm:"type:uuid"`
	ConnectionRevision    int64
	GenerationID          *uuid.UUID `gorm:"type:uuid"`
	PolicyDigest          string     `gorm:"size:64"`
	GatewayAudienceDigest string     `gorm:"size:64;index:idx_inference_attribution,priority:1"`
	GatewayKeyDigest      string     `gorm:"size:64;index:idx_inference_attribution,priority:2"`
	GatewayUser           string     `gorm:"size:256"`
	GatewayTeam           string     `gorm:"size:256"`
	GatewayTarget         string     `gorm:"size:200"`
}

// InferenceUsage is a mutable reconciliation observation, not a local bill.
// One row per attempt, no raw gateway data or reusable credentials. The
// last retrieval status is separate from the most recent validated metrics.
// Absent observations remain NULL; a failed refresh cannot invent zero.
// Never register this private table as an OData entity.
type InferenceUsage struct {
	AttemptID        uuid.UUID `gorm:"type:uuid;primaryKey"`
	OwnerID          uuid.UUID `gorm:"type:uuid;not null;index:idx_model_usage_scope,priority:1"`
	TeamID           uuid.UUID `gorm:"type:uuid;not null;index:idx_model_usage_scope,priority:2"`
	SessionID        uuid.UUID `gorm:"type:uuid;not null;index"`
	ExecutionID      uuid.UUID `gorm:"type:uuid;not null;index"`
	ModelAlias       string    `gorm:"not null"`
	SpendUSD         *string   `gorm:"size:64"`
	PromptTokens     *int64
	CompletionTokens *int64
	TotalTokens      *int64
	ObservedAt       *time.Time
	LastCheckedAt    time.Time  `gorm:"not null"`
	CheckStatus      string     `gorm:"not null"`
	CheckCount       int64      `gorm:"not null"`
	NextCheckAt      *time.Time `gorm:"index"`
	CheckLeaseID     *uuid.UUID `gorm:"type:uuid"`
	CheckLeaseUntil  *time.Time `gorm:"index"`
}

const (
	ModelUsageChecking              = "checking"
	ModelUsageObserved              = "observed"
	ModelUsageMissing               = "missing"
	ModelUsageAmbiguous             = "ambiguous"
	ModelUsageUnattributed          = "unattributed"
	ModelUsageConnectionUnavailable = "connection_unavailable"
	ModelUsageDenied                = "denied"
	ModelUsageRateLimited           = "rate_limited"
	ModelUsageUnavailable           = "unavailable"
)
