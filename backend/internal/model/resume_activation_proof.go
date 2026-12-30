package model

import "github.com/google/uuid"

// InteractiveResumeActivationProof is an immutable control witness that
// exact initialized lineage was qualified within the import ACK window.
// It is not a bearer, runtime admission, or a new transfer reservation.
// It contains no native runtime identifier, prompt, or plaintext.
type InteractiveResumeActivationProof struct {
	ExecutionID             uuid.UUID `gorm:"type:uuid;primaryKey" json:"-"`
	SessionID               uuid.UUID `gorm:"type:uuid;not null;index" json:"-"`
	OwnerID                 uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	TeamID                  uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	Fence                   int64     `gorm:"not null;check:resume_activation_fence,fence > 0" json:"-"`
	GrantGeneration         uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	PredecessorExecutionID  uuid.UUID `gorm:"type:uuid;not null;uniqueIndex;check:resume_activation_predecessor,predecessor_execution_id <> execution_id" json:"-"`
	CheckpointID            uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	DeliveryID              uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	IntentTag               string    `gorm:"size:64;not null;check:resume_activation_intent,length(intent_tag) = 64" json:"-"`
	ImportTag               string    `gorm:"size:64;not null;check:resume_activation_import,length(import_tag) = 64" json:"-"`
	Ordinal                 int64     `gorm:"not null;check:resume_activation_ordinal,ordinal = 2" json:"-"`
	OriginSequence          int64     `gorm:"not null;check:resume_activation_event,origin_sequence >= 0" json:"-"`
	OriginCommandSequence   int64     `gorm:"not null;check:resume_activation_command,origin_command_sequence > 0" json:"-"`
	InitialNativeTag        string    `gorm:"size:64;not null;check:resume_activation_native,length(initial_native_tag) = 64" json:"-"`
	NativeCreatedMillis     int64     `gorm:"not null;check:resume_activation_native_created,native_created_millis > 0" json:"-"`
	NativeRetainUntilMillis int64     `gorm:"not null;check:resume_activation_native_retention,native_retain_until_millis > native_created_millis" json:"-"`
	ActivatedMillis         int64     `gorm:"not null;check:resume_activation_time,activated_millis >= native_created_millis" json:"-"`
	KeyID                   string    `gorm:"size:64;not null" json:"-"`
	ActivationTag           string    `gorm:"size:64;not null;check:resume_activation_tag,length(activation_tag) = 64" json:"-"`
}

func (InteractiveResumeActivationProof) String() string   { return "[private resume activation proof]" }
func (InteractiveResumeActivationProof) GoString() string { return "[private resume activation proof]" }
