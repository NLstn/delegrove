package model

import "github.com/google/uuid"

// InteractiveResumeImportProof is immutable evidence of an exact
// authenticated independently re-exported prior native checkpoint.
// It is not a native-session binding, segment cursor or permission grant.
// No runtime identifier, anchor, plaintext, ciphertext or bearer.
type InteractiveResumeImportProof struct {
	ExecutionID      uuid.UUID `gorm:"type:uuid;primaryKey" json:"-"`
	SessionID        uuid.UUID `gorm:"type:uuid;not null;index" json:"-"`
	OwnerID          uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	TeamID           uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	Fence            int64     `gorm:"not null;check:resume_import_fence,fence > 0" json:"-"`
	GrantGeneration  uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	CheckpointID     uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	DeliveryID       uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	DeliveryTag      string    `gorm:"size:64;not null;check:resume_import_delivery,length(delivery_tag) = 64" json:"-"`
	SentTag          string    `gorm:"size:64;not null;check:resume_import_sent,length(sent_tag) = 64" json:"-"`
	HeaderSHA256     string    `gorm:"size:64;not null;check:resume_import_header,length(header_sha256) = 64" json:"-"`
	NativeContentTag string    `gorm:"size:64;not null;check:resume_import_native,length(native_content_tag) = 64" json:"-"`
	ReExportSHA256   string    `gorm:"size:64;not null;check:resume_import_export,length(re_export_sha256) = 64" json:"-"`
	ReExportBytes    int64     `gorm:"not null;check:resume_import_size,re_export_bytes > 0 AND re_export_bytes <= 524288" json:"-"`
	ImportedMillis   int64     `gorm:"not null;check:resume_import_time,imported_millis > 0" json:"-"`
	KeyID            string    `gorm:"size:64;not null" json:"-"`
	ImportTag        string    `gorm:"size:64;not null;check:resume_import_tag,length(import_tag) = 64" json:"-"`
}

func (InteractiveResumeImportProof) String() string   { return "[private native import proof]" }
func (InteractiveResumeImportProof) GoString() string { return "[private native import proof]" }
