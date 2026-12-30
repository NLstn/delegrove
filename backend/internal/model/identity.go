package model

import (
	"time"

	"github.com/google/uuid"
)

// User identifies an account by the trusted provider's issuer and immutable subject.
type User struct {
	ID               uuid.UUID `gorm:"type:uuid;primaryKey"`
	Issuer           string    `gorm:"not null;uniqueIndex:idx_user_identity"`
	Subject          string    `gorm:"not null;uniqueIndex:idx_user_identity"`
	Email            string    `gorm:"not null"`
	Suspended        bool      `gorm:"not null;default:false"`
	PlatformAdmin    bool      `gorm:"not null;default:false"`
	SessionVersion   uint64    `gorm:"not null;default:0"`
	GroupsObservedAt *time.Time
	AccessResetAt    *time.Time
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// BrowserSession stores a digest of the opaque cookie and binds it to the
// account's current session version so suspension invalidates existing cookies.
type BrowserSession struct {
	TokenDigest string `gorm:"primaryKey"`
	// Independent random login identifier for the private management attestation.
	// Legacy sessions remain NULL; this is never a credential or browser-visible ID.
	ManagementID   *uuid.UUID `gorm:"type:uuid;uniqueIndex" json:"-"`
	UserID         uuid.UUID  `gorm:"type:uuid;not null;index"`
	SessionVersion uint64     `gorm:"not null"`
	ExpiresAt      time.Time  `gorm:"not null;index"`
}

// LoginAttempt contains the one-use values for the authorization code exchange.
type LoginAttempt struct {
	TokenDigest string `gorm:"primaryKey"`
	State       string `gorm:"not null"`
	Nonce       string `gorm:"not null"`
	Verifier    string `gorm:"not null"`
	CreatedAt   time.Time
	ExpiresAt   time.Time `gorm:"not null;index"`
}
