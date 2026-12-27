package model

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Scope identifies an authenticated user and the team selected for this request.
// A zero scope is reserved for the explicitly enabled loopback demo.
type Scope struct{ Owner, Team uuid.UUID }
type scopeKey struct{}

func WithScope(ctx context.Context, scope Scope) context.Context {
	return context.WithValue(ctx, scopeKey{}, scope)
}
func RequestScope(ctx context.Context) (Scope, bool) {
	scope, ok := ctx.Value(scopeKey{}).(Scope)
	return scope, ok
}
func (s Scope) Local() bool { return s.Owner == uuid.Nil && s.Team == uuid.Nil }
func (s Scope) Valid() bool { return s.Local() || (s.Owner != uuid.Nil && s.Team != uuid.Nil) }

var ErrTeamAccessDenied = errors.New("team access denied")

// Membership is checked again inside each creation/cancellation transaction.
// Serialize with access policy changes, including suspension and role removal.
func (s Scope) CheckMembership(tx *gorm.DB, lock bool) error {
	if s.Local() {
		return nil
	}
	if !s.Valid() {
		return errors.New("invalid scope")
	}
	if lock {
		if err := LockAccessPolicy(tx); err != nil {
			return err
		}
	}
	var count int64
	err := tx.Model(&Membership{}).Joins("JOIN users ON users.id = memberships.user_id").Where("memberships.user_id = ? AND memberships.team_id = ? AND users.suspended = ? AND (memberships.manual_role IN ? OR (memberships.managed_role IN ? AND memberships.managed_until > ?))", s.Owner, s.Team, false, []TeamRole{TeamMember, TeamAdmin}, []TeamRole{TeamMember, TeamAdmin}, time.Now()).Count(&count).Error
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrTeamAccessDenied
	}
	return nil
}

// LockAccessPolicy serializes admission, claims, and authorization/policy edits.
// The caller must own the database transaction.
func LockAccessPolicy(tx *gorm.DB) error {
	result := tx.Model(&AccessPolicy{}).Where("id = ?", 1).UpdateColumn("revision", gorm.Expr("revision"))
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return errors.New("access unavailable")
	}
	return nil
}
func (s Scope) Rows(db *gorm.DB) *gorm.DB {
	if !s.Valid() {
		return db.Where("1 = 0")
	}
	if s.Local() {
		return db.Where("owner_id IS NULL AND team_id IS NULL")
	}
	return db.Where("owner_id = ? AND team_id = ?", s.Owner, s.Team)
}
func (s Scope) Profiles(db *gorm.DB) *gorm.DB {
	if !s.Valid() {
		return db.Where("1 = 0")
	}
	if s.Local() {
		return db.Where("owner_id IS NULL AND team_id IS NULL AND shared_default = ?", false)
	}
	return db.Where("((owner_id IS NULL AND (team_id = ? OR (team_id IS NULL AND shared_default = ?))) OR (owner_id = ? AND team_id IS NULL AND shared_default = ?))", s.Team, true, s.Owner, false)
}

// SeedShared creates an explicitly approved non-secret default profile; pre-M1
// local profiles and legacy sessions are never silently assigned to an account.
func SeedShared(db *gorm.DB, name, model string) error {
	var count int64
	if err := db.Model(&Profile{}).Where("owner_id IS NULL AND team_id IS NULL AND shared_default = ?", true).Count(&count).Error; err != nil {
		return err
	}
	if count != 0 {
		return nil
	}
	return db.Create(&Profile{ID: ID(), Name: name, Model: model, Version: 1, SharedDefault: true}).Error
}

// MarkTitlePatch enables the in-transaction membership recheck only for a
// trusted API title update. Internal runner state transitions are not title edits.
type titlePatchKey struct{}

func WithTitlePatch(ctx context.Context) context.Context {
	return context.WithValue(ctx, titlePatchKey{}, true)
}
func (s *Session) BeforeUpdate(tx *gorm.DB) error {
	marked, _ := tx.Statement.Context.Value(titlePatchKey{}).(bool)
	if !marked {
		return nil
	}
	scope, ok := RequestScope(tx.Statement.Context)
	if !ok || !scope.Owns(s) {
		return errors.New("session access denied")
	}
	return scope.CheckMembership(tx.Session(&gorm.Session{NewDB: true}), true)
}
func (scope Scope) Owns(s *Session) bool {
	if s == nil || !scope.Valid() {
		return false
	}
	if scope.Local() {
		return s.OwnerID == nil && s.TeamID == nil
	}
	return s.OwnerID != nil && s.TeamID != nil && *s.OwnerID == scope.Owner && *s.TeamID == scope.Team
}
