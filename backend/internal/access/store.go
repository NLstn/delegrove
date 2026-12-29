package access

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

var (
	ErrDenied      = errors.New("you do not have permission for this access change")
	ErrInvalid     = errors.New("invalid team or membership information")
	ErrNotFound    = errors.New("team or user was not found")
	ErrConflict    = errors.New("this change conflicts with the current access policy")
	ErrLastAdmin   = errors.New("keep at least one active platform administrator")
	ErrStalePolicy = errors.New("the identity provider group mappings changed; restart this instance")
)

var teamSlug = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

type Store struct {
	db       *gorm.DB
	policy   string
	mappings map[string][]mapping
}

func New(db *gorm.DB) *Store {
	return &Store{db: db.Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)})}
}

type TeamAccess struct {
	model.Team
	Role         model.TeamRole `json:"role"`
	ManualRole   model.TeamRole `json:"manualRole,omitempty"`
	ManagedRole  model.TeamRole `json:"managedRole,omitempty"`
	ManagedUntil *time.Time     `json:"managedUntil,omitempty"`
}

type AccountAccess struct {
	PlatformAdmin bool         `json:"platformAdmin"`
	Teams         []TeamAccess `json:"teams"`
	GroupSync     bool         `json:"groupSync"`
	RefreshGroups bool         `json:"refreshGroups"`
}

func (s *Store) ForUser(ctx context.Context, userID uuid.UUID) (AccountAccess, error) {
	db := s.db.WithContext(ctx)
	user, err := activeUser(db, userID)
	if err != nil {
		return AccountAccess{}, err
	}
	var rows []TeamAccess
	err = db.Table("memberships").Select("teams.id, teams.slug, teams.name, memberships.manual_role, memberships.managed_role, memberships.managed_until").
		Joins("JOIN teams ON teams.id = memberships.team_id").
		Where("memberships.user_id = ?", user.ID).Order("teams.name, teams.slug").Scan(&rows).Error
	if err != nil {
		return AccountAccess{}, err
	}
	result := AccountAccess{PlatformAdmin: user.PlatformAdmin, Teams: make([]TeamAccess, 0, len(rows)), GroupSync: len(s.mappings) != 0}
	now := time.Now()
	for _, row := range rows {
		if row.ManagedRole != "" && (row.ManagedUntil == nil || !row.ManagedUntil.After(now)) {
			result.RefreshGroups = true
			row.ManagedRole = ""
			row.ManagedUntil = nil
		}
		row.Role = stronger(row.ManualRole, row.ManagedRole)
		if row.Role != "" {
			result.Teams = append(result.Teams, row)
		}
	}
	return result, nil
}

func (s *Store) CreateTeam(ctx context.Context, actor uuid.UUID, slug, name string) (model.Team, error) {
	team := model.Team{ID: model.ID(), Slug: slug, Name: strings.TrimSpace(name)}
	if len(slug) > 60 || !teamSlug.MatchString(slug) || team.Name == "" || len(team.Name) > 120 {
		return model.Team{}, ErrInvalid
	}
	err := s.change(ctx, func(tx *gorm.DB, _ model.AccessPolicy) error {
		user, err := activeUser(tx, actor)
		if err != nil {
			return err
		}
		if !user.PlatformAdmin {
			return ErrDenied
		}
		result := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "slug"}}, DoNothing: true}).Create(&team)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return ErrConflict
		}
		return record(tx, actor.String(), nil, &team.ID, "team_created", "", team.Slug, false)
	})
	return team, err
}

func (s *Store) SetManualRole(ctx context.Context, actor, teamID, userID uuid.UUID, role model.TeamRole) error {
	if role != "" && role != model.TeamMember && role != model.TeamAdmin {
		return ErrInvalid
	}
	return s.change(ctx, func(tx *gorm.DB, _ model.AccessPolicy) error {
		user, err := activeUser(tx, actor)
		if err != nil {
			return err
		}
		if !user.PlatformAdmin {
			grant, err := membership(tx, actor, teamID)
			if err != nil {
				return err
			}
			if effectiveRole(grant, time.Now()) != model.TeamAdmin || role == model.TeamAdmin {
				return ErrDenied
			}
		}

		var team model.Team
		if err := tx.Take(&team, "id = ?", teamID).Error; err != nil {
			return notFound(err)
		}
		var target model.User
		if err := tx.Take(&target, "id = ?", userID).Error; err != nil {
			return notFound(err)
		}
		if target.Suspended && role != "" {
			return ErrDenied
		}
		grant, err := membership(tx, userID, teamID)
		if err != nil {
			return err
		}
		if !user.PlatformAdmin && (grant.ManagedRole != "" || grant.ManualRole == model.TeamAdmin) {
			return ErrDenied
		}
		if grant.ManualRole == role {
			return nil
		}

		old := grant.ManualRole
		grant.ManualRole = role
		if err := saveMembership(tx, &grant); err != nil {
			return err
		}
		return record(tx, actor.String(), &userID, &teamID, "manual_role", string(old), string(role), rank(role) < rank(old))
	})
}

func (s *Store) SetPlatformAdmin(ctx context.Context, actor, userID uuid.UUID, enabled bool) error {
	return s.change(ctx, func(tx *gorm.DB, _ model.AccessPolicy) error {
		user, err := activeUser(tx, actor)
		if err != nil {
			return err
		}
		if !user.PlatformAdmin {
			return ErrDenied
		}
		var target model.User
		if err := tx.Take(&target, "id = ?", userID).Error; err != nil {
			return notFound(err)
		}
		if target.Suspended && enabled {
			return ErrDenied
		}
		if target.PlatformAdmin == enabled {
			return nil
		}
		if !enabled && !target.Suspended {
			if err := requireOtherAdmin(tx, target.ID); err != nil {
				return err
			}
		}
		return writePlatformRole(tx, actor.String(), target.ID, enabled)
	})
}

func (s *Store) Bootstrap(ctx context.Context, operator, issuer, subject string) error {
	return s.change(ctx, func(tx *gorm.DB, _ model.AccessPolicy) error {
		var activeAdmins int64
		if err := tx.Model(&model.User{}).Where("platform_admin = ? AND suspended = ?", true, false).Count(&activeAdmins).Error; err != nil {
			return err
		}
		if activeAdmins != 0 {
			return ErrConflict
		}
		var user model.User
		if err := tx.Take(&user, "issuer = ? AND subject = ? AND suspended = ?", issuer, subject, false).Error; err != nil {
			return notFound(err)
		}
		return writePlatformRole(tx, "operator:"+operator, user.ID, true)
	})
}

func (s *Store) SetSuspended(ctx context.Context, operator, issuer, subject string, suspend bool) error {
	return s.change(ctx, func(tx *gorm.DB, _ model.AccessPolicy) error {
		var user model.User
		if err := tx.Take(&user, "issuer = ? AND subject = ?", issuer, subject).Error; err != nil {
			return notFound(err)
		}
		return setSuspended(tx, "operator:"+operator, user, suspend)
	})
}

func setSuspended(tx *gorm.DB, actor string, user model.User, suspend bool) error {
	if user.Suspended == suspend {
		return nil
	}
	updates := map[string]any{"suspended": suspend, "access_reset_at": time.Now()}
	before, after := "suspended", "active"
	if suspend {
		before, after = after, before
		updates["session_version"] = gorm.Expr("session_version + 1")
		if err := clearManaged(tx, actor, &user.ID); err != nil {
			return err
		}
	}
	if err := tx.Model(&user).Updates(updates).Error; err != nil {
		return err
	}
	return record(tx, actor, &user.ID, nil, "account_status", before, after, suspend)
}

func (s *Store) change(ctx context.Context, apply func(*gorm.DB, model.AccessPolicy) error) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		policy := model.AccessPolicy{ID: 1}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&policy).Error; err != nil {
			return err
		}
		// Taking the write lock first also works on SQLite, where SELECT FOR UPDATE is unavailable.
		// Revision allocates a strictly increasing sequence while serializing
		// mutations. Only actual authorization changes stamp affected epochs.
		if err := tx.Model(&policy).UpdateColumn("revision", gorm.Expr("revision + 1")).Error; err != nil {
			return err
		}
		if err := tx.Take(&policy).Error; err != nil {
			return err
		}
		return apply(tx, policy)
	})
}

func activeUser(db *gorm.DB, id uuid.UUID) (model.User, error) {
	var user model.User
	err := db.Take(&user, "id = ? AND suspended = ?", id, false).Error
	return user, notFound(err)
}

func requireOtherAdmin(db *gorm.DB, excluded uuid.UUID) error {
	var count int64
	if err := db.Model(&model.User{}).Where("platform_admin = ? AND suspended = ? AND id <> ?", true, false, excluded).Count(&count).Error; err != nil {
		return err
	}
	if count == 0 {
		return ErrLastAdmin
	}
	return nil
}

func writePlatformRole(db *gorm.DB, actor string, userID uuid.UUID, enabled bool) error {
	if err := db.Model(&model.User{ID: userID}).Update("platform_admin", enabled).Error; err != nil {
		return err
	}
	before, after := "platform_admin", ""
	if enabled {
		before, after = after, before
	}
	return record(db, actor, &userID, nil, "platform_role", before, after, !enabled)
}

func membership(db *gorm.DB, userID, teamID uuid.UUID) (model.Membership, error) {
	var grant model.Membership
	err := db.Take(&grant, "user_id = ? AND team_id = ?", userID, teamID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return model.Membership{UserID: userID, TeamID: teamID}, nil
	}
	return grant, err
}

func saveMembership(db *gorm.DB, grant *model.Membership) error {
	key := db.Where("user_id = ? AND team_id = ?", grant.UserID, grant.TeamID)
	if grant.ManualRole == "" && grant.ManagedRole == "" {
		// A removed membership must not silently recover its old exception
		// if the person later rejoins the team.
		if err := db.Where("user_id = ? AND team_id = ?", grant.UserID, grant.TeamID).Delete(&model.MemberQuota{}).Error; err != nil {
			return err
		}
		return key.Delete(&model.Membership{}).Error
	}
	return db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "user_id"}, {Name: "team_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"manual_role", "managed_role", "managed_until"}),
	}).Create(grant).Error
}

func effectiveRole(grant model.Membership, now time.Time) model.TeamRole {
	if grant.ManagedUntil == nil || !grant.ManagedUntil.After(now) {
		return grant.ManualRole
	}
	return stronger(grant.ManualRole, grant.ManagedRole)
}

func stronger(first, second model.TeamRole) model.TeamRole {
	if rank(second) > rank(first) {
		return second
	}
	return first
}

func rank(role model.TeamRole) int {
	switch role {
	case model.TeamAdmin:
		return 2
	case model.TeamMember:
		return 1
	default:
		return 0
	}
}

func notFound(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrNotFound
	}
	return err
}

func record(db *gorm.DB, actor string, user, team *uuid.UUID, kind, before, after string, revocation bool) error {
	switch kind {
	case "manual_role", "idp_role":
		if user == nil || team == nil {
			return ErrInvalid
		}
		if err := model.StampAccessEpoch(db, *user, *team); err != nil {
			return err
		}
	case "account_status", "platform_role":
		if user == nil {
			return ErrInvalid
		}
		if err := model.StampAccessEpoch(db, *user, uuid.Nil); err != nil {
			return err
		}
	}
	return db.Create(&model.AccessEvent{
		Actor: actor, UserID: user, TeamID: team, Kind: kind, Before: before, After: after, Revocation: revocation,
	}).Error
}
