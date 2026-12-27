package model

import (
	"github.com/google/uuid"
	"gorm.io/gorm"
	"time"
)

const (
	Queued          = "queued"
	Running         = "running"
	Succeeded       = "succeeded"
	Failed          = "failed"
	CancelRequested = "cancel_requested"
	Cancelled       = "cancelled"
)

func ID() uuid.UUID { return uuid.Must(uuid.NewV7()) }

type Profile struct {
	ID        uuid.UUID `json:"ID" gorm:"type:uuid;primaryKey" odata:"key"`
	Name      string    `json:"Name"`
	Model     string    `json:"Model"`
	Version   int       `json:"Version"`
	CreatedAt time.Time `json:"CreatedAt"`
}

type Session struct {
	ID             uuid.UUID `json:"ID" gorm:"type:uuid;primaryKey" odata:"key"`
	ProfileID      uuid.UUID `json:"ProfileID" gorm:"type:uuid;index"`
	ProfileVersion int       `json:"ProfileVersion"`
	Title          string    `json:"Title"`
	Repository     string    `json:"Repository"`
	Prompt         string    `json:"Prompt"`
	Model          string    `json:"Model"`
	Status         string    `json:"Status" gorm:"index"`
	RunnerMode     string    `json:"RunnerMode"`
	CreatedAt      time.Time `json:"CreatedAt"`
	UpdatedAt      time.Time `json:"UpdatedAt"`
}

type Execution struct {
	ID         uuid.UUID  `json:"ID" gorm:"type:uuid;primaryKey" odata:"key"`
	SessionID  uuid.UUID  `json:"SessionID" gorm:"type:uuid;index"`
	Status     string     `json:"Status" gorm:"index"`
	StartedAt  *time.Time `json:"StartedAt"`
	FinishedAt *time.Time `json:"FinishedAt"`
	CreatedAt  time.Time  `json:"CreatedAt"`
	UpdatedAt  time.Time  `json:"UpdatedAt"`
}

type SessionEvent struct {
	ID          uuid.UUID `json:"ID" gorm:"type:uuid;primaryKey" odata:"key"`
	SessionID   uuid.UUID `json:"SessionID" gorm:"type:uuid;index"`
	ExecutionID uuid.UUID `json:"ExecutionID" gorm:"type:uuid;index"`
	Kind        string    `json:"Kind"`
	Message     string    `json:"Message"`
	CreatedAt   time.Time `json:"CreatedAt"`
}

// Credential is deliberately not registered with OData. No raw secrets in the DB.
type Credential struct {
	ID           uuid.UUID `gorm:"type:uuid;primaryKey"`
	Provider     string
	OwnerSubject string
	SecretRef    string
	CreatedAt    time.Time
}

func Migrate(db *gorm.DB) error {
	return db.AutoMigrate(&Profile{}, &Session{}, &Execution{}, &SessionEvent{}, &Credential{})
}

func Seed(db *gorm.DB, name, model string) error {
	var count int64
	if err := db.Model(&Profile{}).Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	return db.Create(&Profile{ID: ID(), Name: name, Model: model, Version: 1}).Error
}

func Event(db *gorm.DB, s, e uuid.UUID, kind, message string) error {
	return db.Create(&SessionEvent{ID: ID(), SessionID: s, ExecutionID: e, Kind: kind, Message: message}).Error
}
