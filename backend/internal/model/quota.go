package model

import (
	"github.com/google/uuid"
	"time"
)

// A nil number or size list inherits. Zero is an explicit prohibition; an
// empty, non-nil size list allows no sizes. Units are deliberately explicit.
type QuotaLimits struct {
	AllowedSizes   []string `json:"allowedSizes"`
	Active         *int64   `json:"active"`
	Queued         *int64   `json:"queued"`
	RatePerMinute  *int64   `json:"ratePerMinute"`
	RuntimeSeconds *int64   `json:"runtimeSeconds"`
	CPUMilli       *int64   `json:"cpuMilli"`
	MemoryMiB      *int64   `json:"memoryMiB"`
}
type RunnerSize struct {
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	CPUMilli   int64  `json:"cpuMilli"`
	MemoryMiB  int64  `json:"memoryMiB"`
	ScratchMiB int64  `json:"scratchMiB"`
	Processes  int64  `json:"processes"`
}
type PlatformQuotaConfig struct {
	Sizes         []RunnerSize `json:"sizes"`
	UserCeiling   QuotaLimits  `json:"userCeiling"`
	TeamCeiling   QuotaLimits  `json:"teamCeiling"`
	MemberDefault QuotaLimits  `json:"memberDefault"`
}
type TeamQuotaConfig struct {
	Ceiling       QuotaLimits `json:"ceiling"`
	MemberDefault QuotaLimits `json:"memberDefault"`
}
type MemberQuotaConfig struct {
	Limits    QuotaLimits `json:"limits"`
	ExpiresAt *time.Time  `json:"expiresAt"`
}

// All quota records are internal policy data, not OData entities.
type PlatformQuota struct {
	ID     uint                `gorm:"primaryKey;autoIncrement:false"`
	Config PlatformQuotaConfig `gorm:"serializer:json;type:text;not null"`
}
type TeamQuota struct {
	TeamID uuid.UUID       `gorm:"type:uuid;primaryKey"`
	Config TeamQuotaConfig `gorm:"serializer:json;type:text;not null"`
}
type UserQuota struct {
	UserID uuid.UUID   `gorm:"type:uuid;primaryKey"`
	Limits QuotaLimits `gorm:"serializer:json;type:text;not null"`
}
type MemberQuota struct {
	UserID uuid.UUID         `gorm:"type:uuid;primaryKey"`
	TeamID uuid.UUID         `gorm:"type:uuid;primaryKey;index"`
	Config MemberQuotaConfig `gorm:"serializer:json;type:text;not null"`
}
