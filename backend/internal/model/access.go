package model

import (
	"time"

	"github.com/google/uuid"
)

type TeamRole string

const (
	TeamMember TeamRole = "member"
	TeamAdmin  TeamRole = "team_admin"
)

type Team struct {
	ID        uuid.UUID `gorm:"type:uuid;primaryKey" json:"id"`
	Slug      string    `gorm:"not null;uniqueIndex" json:"slug"`
	Name      string    `gorm:"not null" json:"name"`
	CreatedAt time.Time `json:"-"`
}

// Manual and IdP grants can coexist. Each account has one membership per team.
type Membership struct {
	UserID       uuid.UUID `gorm:"type:uuid;primaryKey"`
	TeamID       uuid.UUID `gorm:"type:uuid;primaryKey;index"`
	ManualRole   TeamRole  `gorm:"not null;default:''"`
	ManagedRole  TeamRole  `gorm:"not null;default:''"`
	ManagedUntil *time.Time
}

// AccessPolicy is a single row that serializes changes to effective access.
// Revision is the shared monotonic sequence for stamping private scope
// epochs, not itself an execution authorization epoch.
type AccessPolicy struct {
	ID          uint   `gorm:"primaryKey;autoIncrement:false"`
	Revision    uint64 `gorm:"not null"`
	GroupPolicy string `gorm:"not null"`
}

// AccessEvent is also the durable notification stream for future scheduler and broker consumers.
// Events contain identities and role changes only.
type AccessEvent struct {
	Sequence   uint64     `gorm:"primaryKey;autoIncrement"`
	Actor      string     `gorm:"not null"`
	UserID     *uuid.UUID `gorm:"type:uuid;index"`
	TeamID     *uuid.UUID `gorm:"type:uuid;index"`
	Kind       string     `gorm:"not null"`
	Before     string     `gorm:"not null"`
	After      string     `gorm:"not null"`
	Revocation bool       `gorm:"not null;index"`
	CreatedAt  time.Time  `gorm:"not null"`
}
