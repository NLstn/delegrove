package model

import (
	"github.com/google/uuid"
	"time"
)

// Private coordinator receipt, one current stage per execution. It contains
// only identity, exact source integrity proof and bounded lease metadata,
// never source bytes, credentials, local paths or provider response bodies.
// A newer fence can replace a stale receipt; an old holder cannot.
type SourceStageReceipt struct {
	ExecutionID          uuid.UUID `gorm:"type:uuid;primaryKey"`
	SessionID            uuid.UUID `gorm:"type:uuid;not null"`
	OwnerID              uuid.UUID `gorm:"type:uuid;not null"`
	TeamID               uuid.UUID `gorm:"type:uuid;not null"`
	HolderID             uuid.UUID `gorm:"type:uuid;not null"`
	Fence                int64     `gorm:"not null"`
	Binding              string    `gorm:"not null"`
	StageID              uuid.UUID `gorm:"type:uuid;not null"`
	ConnectionID         uuid.UUID `gorm:"type:uuid;not null"`
	GenerationID         uuid.UUID `gorm:"type:uuid;not null"`
	ConnectionRevision   int64     `gorm:"not null"`
	PolicyDigest         string    `gorm:"not null;size:64"`
	AccessRevision       uint64    `gorm:"not null"`
	RepositoryID         int64     `gorm:"not null"`
	GitHubUserID         int64     `gorm:"not null"`
	GitHubAppID          int64     `gorm:"not null"`
	GitHubInstallationID int64     `gorm:"not null"`
	GitHubOwnerID        int64     `gorm:"not null"`
	BaseCommit           string    `gorm:"not null;size:40"`
	ManifestDigest       string    `gorm:"not null;size:71"`
	ResolutionDigest     string    `gorm:"not null;size:71"`
	State                string    `gorm:"not null;index:idx_source_stage_state,priority:1"`
	Attempts             int64     `gorm:"not null"`
	ReservedUntil        time.Time `gorm:"not null;index:idx_source_stage_state,priority:2"`
	GitTree              string    `gorm:"not null;default:'';size:40"`
	WireSHA256           string    `gorm:"not null;default:'';size:64"`
	Files                int       `gorm:"not null;default:0"`
	ContentBytes         int64     `gorm:"not null;default:0"`
	HandedOffAt          *time.Time
	CreatedAt            time.Time
	UpdatedAt            time.Time
}
