package model

import "github.com/google/uuid"

// InteractiveResumeDeliverySent is the immutable positive transfer-body
// witness. The trusted sender records it only after writing the complete
// bounded canonical body and rechecking current authorization; the
// authenticated final footer is withheld until this insert commits.
// No native identifiers, export bytes or reusable credentials are stored.
type InteractiveResumeDeliverySent struct {
	ExecutionID     uuid.UUID `gorm:"type:uuid;primaryKey" json:"-"`
	SessionID       uuid.UUID `gorm:"type:uuid;not null;index" json:"-"`
	OwnerID         uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	TeamID          uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	Fence           int64     `gorm:"not null;check:resume_sent_fence,fence > 0" json:"-"`
	GrantGeneration uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	CheckpointID    uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	DeliveryID      uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	DeliveryTag     string    `gorm:"size:64;not null;check:resume_sent_delivery,length(delivery_tag) = 64" json:"-"`
	HeaderSHA256    string    `gorm:"size:64;not null;check:resume_sent_header,length(header_sha256) = 64" json:"-"`
	KeyID           string    `gorm:"size:64;not null" json:"-"`
	SentMillis      int64     `gorm:"not null;check:resume_sent_time,sent_millis > 0" json:"-"`
	ConfirmByMillis int64     `gorm:"not null;check:resume_sent_confirm,confirm_by_millis > sent_millis AND confirm_by_millis-sent_millis <= 60000" json:"-"`
	SentTag         string    `gorm:"size:64;not null;check:resume_sent_tag,length(sent_tag) = 64" json:"-"`
}

func (InteractiveResumeDeliverySent) String() string   { return "[private resume delivery sent proof]" }
func (InteractiveResumeDeliverySent) GoString() string { return "[private resume delivery sent proof]" }
