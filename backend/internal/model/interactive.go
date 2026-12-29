package model

import "github.com/google/uuid"

// These private tables are not registered with OData. Lifecycle and user
// authorization precede access to them. Never grant them to workloads, the
// management API or the queue worker. Only the trusted control owns the
// journal; an independent read service may be designed later.
type InteractiveCursor struct {
	SessionID    uuid.UUID `gorm:"type:uuid;primaryKey"`
	OwnerID      uuid.UUID `gorm:"type:uuid;not null"`
	TeamID       uuid.UUID `gorm:"type:uuid;not null"`
	LastSequence int64     `gorm:"not null;check:interactive_cursor_sequence,last_sequence >= replay_floor"`
	ReplayFloor  int64     `gorm:"not null;check:interactive_cursor_floor,replay_floor >= 0"`
}

type InteractiveEvent struct {
	SessionID     uuid.UUID `gorm:"type:uuid;primaryKey"`
	Sequence      int64     `gorm:"primaryKey;autoIncrement:false;check:interactive_event_sequence,sequence > 0"`
	ExecutionID   uuid.UUID `gorm:"type:uuid;not null;index:idx_interactive_source_scope,priority:1"`
	OwnerID       uuid.UUID `gorm:"type:uuid;not null;index:idx_interactive_owner"`
	TeamID        uuid.UUID `gorm:"type:uuid;not null"`
	Fence         int64     `gorm:"not null;index:idx_interactive_source_scope,priority:2;check:interactive_event_fence,fence > 0"`
	KeyID         string    `gorm:"size:64;not null;uniqueIndex:idx_interactive_source,priority:1"`
	SourceTag     string    `gorm:"size:64;not null;uniqueIndex:idx_interactive_source,priority:2;index:idx_interactive_source_scope,priority:3"`
	ContentTag    string    `gorm:"size:64;not null"`
	CreatedMillis int64     `gorm:"not null;check:interactive_event_created,created_millis > 0"`
	ExpiresMillis int64     `gorm:"not null;index;check:interactive_event_expiry,expires_millis > created_millis"`
	CipherBytes   int64     `gorm:"not null;check:interactive_event_size,cipher_bytes > 0 AND cipher_bytes <= 524288"`
	Ciphertext    []byte    `gorm:"not null"`
}
