package model

import (
	"github.com/google/uuid"
	"time"
)

// Private bounded tool-call reservation, one per execution. It records no
// tool arguments, issue data or credentials and survives ticket renewal.
type MCPBudget struct {
	ExecutionID uuid.UUID  `gorm:"type:uuid;primaryKey"`
	Calls       int64      `gorm:"not null"`
	ActiveID    *uuid.UUID `gorm:"type:uuid"`
	ActiveUntil *time.Time
}
