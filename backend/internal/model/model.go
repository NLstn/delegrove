package model

import (
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

const (
	Queued    = "queued"
	Running   = "running"
	Succeeded = "succeeded"
	// Suspended is reserved for an independently stopped, collected and reclaimed interactive execution.
	// A suspended execution remains terminal even when its logical session resumes or is abandoned.
	Suspended = "suspended"
	// ResumePending is never claimable; only qualified control admission may queue it.
	ResumePending = "resume_pending"
	// A prepared but never admitted successor can be abandoned without rate or compute charge.
	ResumeAbandoned = "resume_abandoned"
	Failed          = "failed"
	CancelRequested = "cancel_requested"
	Cancelled       = "cancelled"
)

func ID() uuid.UUID { return uuid.Must(uuid.NewV7()) }

type Profile struct {
	ID            uuid.UUID  `json:"ID" gorm:"type:uuid;primaryKey" odata:"key"`
	Name          string     `json:"Name"`
	Model         string     `json:"Model"`
	Version       int        `json:"Version"`
	CreatedAt     time.Time  `json:"CreatedAt"`
	OwnerID       *uuid.UUID `json:"OwnerID" gorm:"type:uuid;index" odata:"auto"`
	TeamID        *uuid.UUID `json:"TeamID" gorm:"type:uuid;index" odata:"auto"`
	SharedDefault bool       `json:"SharedDefault" gorm:"not null;default:false" odata:"auto"`
}

type Session struct {
	ID                 uuid.UUID  `json:"ID" gorm:"type:uuid;primaryKey" odata:"key,auto"`
	OwnerID            *uuid.UUID `json:"OwnerID" gorm:"type:uuid;index:idx_session_owner_team;index:idx_session_owner_submit,priority:1" odata:"auto"`
	TeamID             *uuid.UUID `json:"TeamID" gorm:"type:uuid;index:idx_session_owner_team;index:idx_session_team_submit,priority:1" odata:"annotation:Core.Immutable"`
	ProfileID          uuid.UUID  `json:"ProfileID" gorm:"type:uuid;index" odata:"required,annotation:Core.Immutable"`
	ProfileVersion     int        `json:"ProfileVersion" odata:"auto"`
	Title              string     `json:"Title" odata:"required,maxlength=200"`
	Repository         string     `json:"Repository" odata:"required,maxlength=250,annotation:Core.Immutable"`
	RepositoryCommit   string     `json:"RepositoryCommit" gorm:"not null;default:''" odata:"maxlength=64,annotation:Core.Immutable"`
	EnvironmentDigest  string     `json:"EnvironmentDigest" gorm:"not null;default:''" odata:"auto,maxlength=71"`
	Prompt             string     `json:"Prompt" odata:"required,maxlength=16000,annotation:Core.Immutable"`
	Model              string     `json:"Model" odata:"auto"`
	Status             string     `json:"Status" gorm:"index;index:idx_session_queue,priority:2" odata:"auto"`
	ExecutionBinding   string     `json:"ExecutionBinding" gorm:"not null;default:''" odata:"auto,maxlength=71"`
	ExecutionAdapter   string     `json:"ExecutionAdapter" gorm:"not null;default:'demo';index" odata:"auto"`
	RunnerMode         string     `json:"RunnerMode" gorm:"index:idx_session_queue,priority:1" odata:"auto"`
	RunnerSizeRevision string     `json:"RunnerSizeRevision" gorm:"not null;default:''" odata:"auto,maxlength=71"`
	RunnerWeightMilli  int64      `json:"RunnerWeightMilli" gorm:"not null;default:0" odata:"auto"`
	RunnerSize         string     `json:"RunnerSize" gorm:"not null;default:''" odata:"annotation:Core.Immutable"`
	CPUMilli           int64      `json:"CPUMilli" gorm:"column:cpu_milli;not null;default:0" odata:"auto"`
	MemoryMiB          int64      `json:"MemoryMiB" gorm:"column:memory_mib;not null;default:0" odata:"auto"`
	ScratchMiB         int64      `json:"ScratchMiB" gorm:"column:scratch_mib;not null;default:0" odata:"auto"`
	Processes          int64      `json:"Processes" gorm:"not null;default:0" odata:"auto"`
	QueueReason        string     `json:"QueueReason" gorm:"not null;default:''" odata:"auto"`
	CreatedAt          time.Time  `json:"CreatedAt" gorm:"index:idx_session_queue,priority:3;index:idx_session_owner_submit,priority:2;index:idx_session_team_submit,priority:2" odata:"auto"`
	UpdatedAt          time.Time  `json:"UpdatedAt" odata:"auto"`

	environmentSnapshot *SessionEnvironment `gorm:"-" json:"-"`

	Profile    *Profile       `json:"Profile,omitempty" gorm:"foreignKey:ProfileID;references:ID"`
	Executions []Execution    `json:"Executions,omitempty" gorm:"foreignKey:SessionID;references:ID"`
	Events     []SessionEvent `json:"Events,omitempty" gorm:"foreignKey:SessionID;references:ID"`
}

type Execution struct {
	ID         uuid.UUID      `json:"ID" gorm:"type:uuid;primaryKey" odata:"key"`
	OwnerID    *uuid.UUID     `json:"OwnerID" gorm:"type:uuid;index:idx_execution_owner_team" odata:"auto"`
	TeamID     *uuid.UUID     `json:"TeamID" gorm:"type:uuid;index:idx_execution_owner_team" odata:"auto"`
	SessionID  uuid.UUID      `json:"SessionID" gorm:"type:uuid;index"`
	Status     string         `json:"Status" gorm:"index"`
	StartedAt  *time.Time     `json:"StartedAt"`
	FinishedAt *time.Time     `json:"FinishedAt"`
	CreatedAt  time.Time      `json:"CreatedAt"`
	UpdatedAt  time.Time      `json:"UpdatedAt"`
	Events     []SessionEvent `json:"Events,omitempty" gorm:"foreignKey:ExecutionID;references:ID"`
}

type SessionEvent struct {
	ID          uuid.UUID  `json:"ID" gorm:"type:uuid;primaryKey" odata:"key"`
	OwnerID     *uuid.UUID `json:"OwnerID" gorm:"type:uuid;index:idx_event_owner_team" odata:"auto"`
	TeamID      *uuid.UUID `json:"TeamID" gorm:"type:uuid;index:idx_event_owner_team" odata:"auto"`
	SessionID   uuid.UUID  `json:"SessionID" gorm:"type:uuid;index"`
	ExecutionID uuid.UUID  `json:"ExecutionID" gorm:"type:uuid;index"`
	Kind        string     `json:"Kind"`
	Message     string     `json:"Message"`
	CreatedAt   time.Time  `json:"CreatedAt"`
}

// Credential is deliberately not registered with OData. No raw secrets in the DB.
type Credential struct {
	ID           uuid.UUID `gorm:"type:uuid;primaryKey"`
	Provider     string
	OwnerSubject string
	SecretRef    string
	CreatedAt    time.Time
}

func Migrate(db *gorm.DB) error {
	if err := RequireNotQuarantined(db); err != nil {
		return err
	}
	return migrate(db)
}

func migrate(db *gorm.DB) error {
	if err := db.AutoMigrate(&Profile{}, &Session{}, &Execution{}, &SessionEvent{}, &Credential{}, &User{},
		&BrowserSession{}, &LoginAttempt{}, &Team{}, &Membership{}, &AccessPolicy{}, &AccessEpoch{}, &AccessEvent{}, &WorkerLease{}, &ExternalWorkload{}, &ExecutionWorkspace{}, &WorkspaceResumePlanPin{}, &WorkspaceResumeAdmission{}, &WorkspacePhase{}, &WorkspaceCapabilityGrant{}, &PlatformQuota{}, &TeamQuota{}, &UserQuota{}, &MemberQuota{}, &SchedulingCursor{}, &EnvironmentRevision{}, &SessionEnvironment{}, &ExecutionUsage{}, &ExecutionArtifact{}, &PublicationApproval{}, &PublicationOperation{}, &PublicationPlanPin{}, &PublicationStepIntent{}, &PublicationStepReceipt{}, &LegacyInteractiveCursor{}, &InteractiveCursor{}, &InteractiveEvent{}, &InteractiveCommand{}, &InteractivePermission{}, &InteractiveRuntimeGrant{}, &InteractiveNativeSession{}, &InteractiveFinish{}, &InteractiveFinishProof{}, &InteractiveNativeCheckpoint{}, &InteractiveSuspendIntent{}, &InteractiveResumeIntent{}, &InteractiveResumeDelivery{}, &InteractiveResumeDeliverySent{}, &InteractiveResumeImportProof{}, &InteractiveResumeActivationProof{}, &InteractiveWorkspaceCheckpoint{}, &InteractiveSuspendStopProof{}, &InteractiveWorkspaceCheckpointProof{}, &SourceStageReceipt{}, &Connection{}, &VaultGeneration{}, &ConnectionGrant{}, &InferenceTicket{}, &InferenceAttempt{}, &InferenceUsage{}, &MCPBudget{}, &MCPInvocation{}); err != nil {
		return err
	}
	return initAccessEpoch(db)
}

func Seed(db *gorm.DB, name, model string) error {
	var count int64
	if err := db.Model(&Profile{}).Where("owner_id IS NULL AND team_id IS NULL AND shared_default = ?", false).Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	return db.Create(&Profile{ID: ID(), Name: name, Model: model, Version: 1}).Error
}

func Event(db *gorm.DB, s, e uuid.UUID, kind, message string) error {
	var execution Execution
	if err := db.Take(&execution, "id = ? AND session_id = ?", e, s).Error; err != nil {
		return err
	}
	return db.Create(&SessionEvent{ID: ID(), SessionID: s, ExecutionID: e, OwnerID: execution.OwnerID, TeamID: execution.TeamID, Kind: kind, Message: message}).Error
}
