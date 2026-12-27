package access

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

const DirectoryPageSize = 50

type Page[T any] struct {
	Items      []T  `json:"items"`
	NextOffset *int `json:"nextOffset,omitempty"`
}
type UserSummary struct {
	ID            uuid.UUID `json:"id"`
	Email         string    `json:"email"`
	Suspended     bool      `json:"suspended"`
	PlatformAdmin bool      `json:"platformAdmin"`
}
type MemberSummary struct {
	UserSummary
	ManualRole    model.TeamRole `json:"manualRole,omitempty"`
	ManagedRole   model.TeamRole `json:"managedRole,omitempty"`
	ManagedUntil  *time.Time     `json:"managedUntil,omitempty"`
	EffectiveRole model.TeamRole `gorm:"-" json:"effectiveRole,omitempty"`
}

func directoryQuery(query string, offset int) (string, error) {
	query = strings.TrimSpace(query)
	if len(query) > 128 || offset < 0 || offset > 100000 {
		return "", ErrInvalid
	}
	return "%" + strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(strings.ToLower(query)) + "%", nil
}
func page[T any](items []T, offset int) Page[T] {
	if items == nil {
		items = []T{}
	}
	result := Page[T]{Items: items}
	if len(items) > DirectoryPageSize {
		result.Items = items[:DirectoryPageSize]
		next := offset + DirectoryPageSize
		result.NextOffset = &next
	}
	return result
}

// AdminTeams lists only teams the actor can administer. A platform administrator
// may administer every team, but this grants no access to task contents.
func (s *Store) AdminTeams(ctx context.Context, actor uuid.UUID, query string, offset int) (Page[model.Team], error) {
	pattern, err := directoryQuery(query, offset)
	if err != nil {
		return Page[model.Team]{}, err
	}
	db := s.db.WithContext(ctx)
	user, err := activeUser(db, actor)
	if err != nil {
		return Page[model.Team]{}, err
	}
	q := db.Model(&model.Team{}).Where("(LOWER(teams.name) LIKE ? ESCAPE '!' OR LOWER(teams.slug) LIKE ? ESCAPE '!')", pattern, pattern)
	if !user.PlatformAdmin {
		q = q.Joins("JOIN memberships ON memberships.team_id=teams.id").Where("memberships.user_id = ? AND (memberships.manual_role = ? OR (memberships.managed_role = ? AND memberships.managed_until > ?))", actor, model.TeamAdmin, model.TeamAdmin, time.Now())
	}
	var items []model.Team
	err = q.Order("teams.name, teams.id").Offset(offset).Limit(DirectoryPageSize + 1).Find(&items).Error
	return page(items, offset), err
}

func (s *Store) AdminUsers(ctx context.Context, actor uuid.UUID, query string, offset int) (Page[UserSummary], error) {
	pattern, err := directoryQuery(query, offset)
	if err != nil {
		return Page[UserSummary]{}, err
	}
	db := s.db.WithContext(ctx)
	user, err := activeUser(db, actor)
	if err != nil {
		return Page[UserSummary]{}, err
	}
	if !user.PlatformAdmin {
		return Page[UserSummary]{}, ErrDenied
	}
	var items []UserSummary
	err = db.Model(&model.User{}).Select("id,email,suspended,platform_admin").Where("LOWER(email) LIKE ? ESCAPE '!'", pattern).Order("email,id").Offset(offset).Limit(DirectoryPageSize + 1).Scan(&items).Error
	return page(items, offset), err
}
func (s *Store) TeamMembers(ctx context.Context, actor, team uuid.UUID, query string, offset int) (Page[MemberSummary], error) {
	pattern, err := directoryQuery(query, offset)
	if err != nil {
		return Page[MemberSummary]{}, err
	}
	db := s.db.WithContext(ctx)
	user, err := activeUser(db, actor)
	if err != nil {
		return Page[MemberSummary]{}, err
	}
	if !user.PlatformAdmin {
		grant, err := membership(db, actor, team)
		if err != nil {
			return Page[MemberSummary]{}, err
		}
		if effectiveRole(grant, time.Now()) != model.TeamAdmin {
			return Page[MemberSummary]{}, ErrDenied
		}
	}
	var target model.Team
	if err = db.Take(&target, "id = ?", team).Error; err != nil {
		return Page[MemberSummary]{}, notFound(err)
	}
	var items []MemberSummary
	err = db.Table("memberships").Select("users.id,users.email,users.suspended,users.platform_admin,memberships.manual_role,memberships.managed_role,memberships.managed_until").Joins("JOIN users ON users.id=memberships.user_id").Where("memberships.team_id = ? AND LOWER(users.email) LIKE ? ESCAPE '!'", team, pattern).Order("users.email,users.id").Offset(offset).Limit(DirectoryPageSize + 1).Scan(&items).Error
	now := time.Now()
	for i := range items {
		if !items[i].Suspended {
			items[i].EffectiveRole = effectiveRole(model.Membership{ManualRole: items[i].ManualRole, ManagedRole: items[i].ManagedRole, ManagedUntil: items[i].ManagedUntil}, now)
		}
	}
	return page(items, offset), err
}

// Only platform administrators can disable or restore accounts through the API.
// Keep an active administrator for recovery; the local operator command remains
// available for exceptional recovery even when the last account is suspended.
func (s *Store) SetAccountSuspended(ctx context.Context, actor, target uuid.UUID, suspend bool) error {
	return s.change(ctx, func(tx *gorm.DB, _ model.AccessPolicy) error {
		admin, err := activeUser(tx, actor)
		if err != nil {
			return err
		}
		if !admin.PlatformAdmin {
			return ErrDenied
		}
		var user model.User
		if err = tx.Take(&user, "id = ?", target).Error; err != nil {
			return notFound(err)
		}
		if suspend && !user.Suspended && user.PlatformAdmin {
			if err = requireOtherAdmin(tx, user.ID); err != nil {
				return err
			}
		}
		return setSuspended(tx, actor.String(), user, suspend)
	})
}
