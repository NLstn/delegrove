package model

import (
	"time"

	"github.com/google/uuid"
)

// WorkspaceAdapter is reserved for the future trusted workspace coordinator.
// It is deliberately NOT accepted by ValidSharedAssignment or any existing
// public assignment or probe/demo claim path. The private coordinator owns it.
const WorkspaceAdapter = "kubernetes-workspace"

// ExecutionWorkspace and WorkspacePhase are private coordinator records.
// They contain only allocation, immutable identities and evidence digests,
// never repository contents, prompts, provider handles, tokens, or paths.
type ExecutionWorkspace struct {
	ExecutionID            uuid.UUID `gorm:"type:uuid;primaryKey"`
	SessionID              uuid.UUID `gorm:"type:uuid;not null;index"`
	OwnerID                uuid.UUID `gorm:"type:uuid;not null"`
	TeamID                 uuid.UUID `gorm:"type:uuid;not null"`
	LaunchHolderID         uuid.UUID `gorm:"type:uuid;not null"`
	LaunchFence            int64     `gorm:"not null"`
	Binding                string    `gorm:"not null;size:71;uniqueIndex:idx_workspace_pv_uid,priority:1,where:pv_uid <> ''"`
	AccessRevision         uint64    `gorm:"not null"`
	RepositoryCommit       string    `gorm:"not null;size:40"`
	EnvironmentDigest      string    `gorm:"not null;size:71"`
	ResolutionDigest       string    `gorm:"not null;size:71"`
	AgentInputDigest       string    `gorm:"not null;default:'';size:64"`
	AgentImage             string    `gorm:"not null;default:'';size:512"`
	AgentModelAlias        string    `gorm:"not null;default:'';size:63"`
	AgentJiraEnabled       bool      `gorm:"not null;default:false"`
	AgentRunMode           string    `gorm:"not null;default:'';size:32;check:workspace_agent_run_mode,agent_run_mode IN ('','interactive-v1')"`
	PlanJSON               string    `gorm:"not null;size:4096"`
	PlanDigest             string    `gorm:"not null;size:64"`
	NamespaceUID           string    `gorm:"not null;uniqueIndex:idx_workspace_claim_name,priority:1;uniqueIndex:idx_workspace_claim_uid,priority:1,where:claim_uid <> ''"`
	ClaimName              string    `gorm:"not null;uniqueIndex:idx_workspace_claim_name,priority:2"`
	ClaimUID               string    `gorm:"not null;default:'';uniqueIndex:idx_workspace_claim_uid,priority:2,where:claim_uid <> ''"`
	ClaimCreateRequestedAt *time.Time
	ClaimObservedAt        *time.Time
	PVName                 string `gorm:"not null;default:''"`
	PVUID                  string `gorm:"not null;default:'';uniqueIndex:idx_workspace_pv_uid,priority:2,where:pv_uid <> ''"`
	VolumeDigest           string `gorm:"not null;default:'';size:64"`
	BoundAt                *time.Time
	AbortedAt              *time.Time
	StageSenderDigest      string     `gorm:"not null;default:'';size:64"`
	StageReceiverDigest    string     `gorm:"not null;default:'';size:64"`
	CollectorDigest        string     `gorm:"not null;default:'';size:64"`
	ArtifactID             *uuid.UUID `gorm:"type:uuid"`
	ArtifactDigest         string     `gorm:"not null;default:'';size:64"`
	// Control-only marker: exact encrypted candidates reopened before reclaim.
	SuspendVerifiedAt  *time.Time
	SuspendReceiptTag  string `gorm:"not null;default:'';size:64"`
	ReclaimRequestedAt *time.Time
	ReclaimProofDigest string `gorm:"not null;default:'';size:64"`
	ReclaimedAt        *time.Time
	FinalizedAt        *time.Time
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// WorkspaceResumePlanPin is the immutable, nonsecret controller-authored
// provenance required to reconstruct a restored Pod after revocation or
// worker loss. It holds no native/prompt bytes or reusable credential.
// Only the restricted coordinator may read it; the private controller may
// insert exactly one row with the separately verified input transaction.
type WorkspaceResumePlanPin struct {
	ExecutionID  uuid.UUID `gorm:"type:uuid;primaryKey" json:"-"`
	SessionID    uuid.UUID `gorm:"type:uuid;not null;index" json:"-"`
	OwnerID      uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	TeamID       uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	LaunchFence  int64     `gorm:"not null;check:resume_plan_fence,launch_fence > 0" json:"-"`
	Installation string    `gorm:"size:71;not null" json:"-"`
	InputDigest  string    `gorm:"size:64;not null" json:"-"`
	BindingJSON  string    `gorm:"size:2048;not null;check:resume_plan_binding_size,length(binding_json) > 0 AND length(binding_json) <= 2048" json:"-"`
	CreatedAt    time.Time `json:"-"`
}

func (WorkspaceResumePlanPin) String() string   { return "[private workspace resume plan pin]" }
func (WorkspaceResumePlanPin) GoString() string { return "[private workspace resume plan pin]" }

type WorkspacePhase struct {
	ExecutionID                uuid.UUID `gorm:"type:uuid;primaryKey"`
	Phase                      string    `gorm:"primaryKey;size:16"`
	LaunchFence                int64     `gorm:"not null"`
	NamespaceUID               string    `gorm:"not null;uniqueIndex:idx_workspace_pod_name,priority:1;uniqueIndex:idx_workspace_pod_uid,priority:1,where:pod_uid <> ''"`
	PodName                    string    `gorm:"not null;uniqueIndex:idx_workspace_pod_name,priority:2"`
	PlanDigest                 string    `gorm:"not null;size:64"`
	RunSeconds                 int64     `gorm:"not null"`
	PodUID                     string    `gorm:"not null;default:'';uniqueIndex:idx_workspace_pod_uid,priority:2,where:pod_uid <> ''"`
	CreateRequestedAt          *time.Time
	BoundAt                    *time.Time
	AgentCredentialRequestedAt *time.Time
	CredentialIssuedAt         *time.Time
	CredentialExpiresAt        *time.Time
	CredentialDigest           string `gorm:"not null;default:'';size:64"`
	ActivationRequestedAt      *time.Time
	ActivatedAt                *time.Time
	SecretCreateRequestedAt    *time.Time
	SecretObservedAt           *time.Time
	SecretUID                  string `gorm:"not null;default:''"`
	SecretDataDigest           string `gorm:"not null;default:'';size:64"`
	SecretDeleteRequestedAt    *time.Time
	SecretRemovedAt            *time.Time
	ProviderStopJSON           string `gorm:"not null;default:'';size:4096"`
	NeverActivatedAt           *time.Time
	NeverActivatedDigest       string `gorm:"not null;default:'';size:64"`
	TerminalObservedAt         *time.Time
	TerminalDigest             string `gorm:"not null;default:'';size:64"`
	TerminalSuccess            bool   `gorm:"not null;default:false"`
	TerminalFinishedAt         *time.Time
	AbsentAt                   *time.Time
	CreatedAt                  time.Time
	UpdatedAt                  time.Time
}

// WorkspaceCapabilityGrant is private durable authorization-object intent.
// No Kubernetes bearer token, signing key or raw user data is persisted.
type WorkspaceCapabilityGrant struct {
	Digest            string    `gorm:"primaryKey;size:64"`
	ExecutionID       uuid.UUID `gorm:"type:uuid;not null;index"`
	HolderID          uuid.UUID `gorm:"type:uuid;not null"`
	Fence             int64     `gorm:"not null"`
	Generation        int64     `gorm:"not null"`
	Actor             string    `gorm:"not null;size:16"`
	Mode              string    `gorm:"not null;size:16"`
	PlanJSON          string    `gorm:"not null;size:8192"`
	ProgressJSON      string    `gorm:"not null;size:8192"`
	TokenRequestedAt  *time.Time
	TokenIssuedAt     *time.Time
	TokenExpiresAt    *time.Time
	RevokeRequestedAt *time.Time
	RevokedAt         *time.Time
	RevocationDigest  string `gorm:"not null;default:'';size:64"`
	CreatedAt         time.Time
	UpdatedAt         time.Time
}
