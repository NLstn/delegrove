package model

import "github.com/google/uuid"

// InteractiveResumeDelivery is a private immutable spent reservation.
// Once committed for a successor, no retry may issue another delivery,
// even after a timeout or ambiguous body write. Contains no native
// identifiers, plaintext history, credentials or ciphertext.
type InteractiveResumeDelivery struct {
	ExecutionID            uuid.UUID `gorm:"type:uuid;primaryKey" json:"-"`
	SessionID              uuid.UUID `gorm:"type:uuid;not null;index" json:"-"`
	OwnerID                uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	TeamID                 uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	Fence                  int64     `gorm:"not null;check:resume_delivery_fence,fence > 0" json:"-"`
	PredecessorExecutionID uuid.UUID `gorm:"type:uuid;not null;uniqueIndex;check:resume_delivery_predecessor,predecessor_execution_id <> execution_id" json:"-"`
	CheckpointID           uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	GrantGeneration        uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	DeliveryID             uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	IntentTag              string    `gorm:"size:64;not null;check:resume_delivery_intent,length(intent_tag) = 64" json:"-"`
	NativeContentTag       string    `gorm:"size:64;not null;check:resume_delivery_native,length(native_content_tag) = 64" json:"-"`
	InputDigest            string    `gorm:"size:64;not null;check:resume_delivery_input,length(input_digest) = 64" json:"-"`
	StageDigest            string    `gorm:"size:64;not null;check:resume_delivery_stage,length(stage_digest) = 64" json:"-"`
	WireSHA256             string    `gorm:"size:64;not null;check:resume_delivery_wire,length(wire_sha256) = 64" json:"-"`
	WireBytes              int64     `gorm:"not null;check:resume_delivery_size,wire_bytes > 0 AND wire_bytes <= 524288" json:"-"`
	KeyID                  string    `gorm:"size:64;not null" json:"-"`
	ReservedMillis         int64     `gorm:"not null;check:resume_delivery_reserved,reserved_millis > 0" json:"-"`
	ExpiresMillis          int64     `gorm:"not null;check:resume_delivery_expiry,expires_millis > reserved_millis AND expires_millis-reserved_millis <= 30000" json:"-"`
	DeliveryTag            string    `gorm:"size:64;not null;check:resume_delivery_tag,length(delivery_tag) = 64" json:"-"`
}

func (InteractiveResumeDelivery) String() string   { return "[private resume delivery reservation]" }
func (InteractiveResumeDelivery) GoString() string { return "[private resume delivery reservation]" }
