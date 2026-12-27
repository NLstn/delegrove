package access

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func platformQuota(db *gorm.DB) (model.PlatformQuotaConfig, error) {
	var row model.PlatformQuota
	err := db.Take(&row, "id = ?", 1).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return DefaultPlatformQuota(), nil
	}
	return row.Config, err
}
func teamQuota(db *gorm.DB, team uuid.UUID) (model.TeamQuotaConfig, error) {
	var row model.TeamQuota
	err := db.Take(&row, "team_id = ?", team).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		err = nil
	}
	return row.Config, err
}
func userQuota(db *gorm.DB, user uuid.UUID) (model.QuotaLimits, error) {
	var row model.UserQuota
	err := db.Take(&row, "user_id = ?", user).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		err = nil
	}
	return row.Limits, err
}
func memberQuota(db *gorm.DB, team, user uuid.UUID) (model.MemberQuotaConfig, error) {
	var row model.MemberQuota
	err := db.Take(&row, "team_id = ? AND user_id = ?", team, user).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		err = nil
	}
	return row.Config, err
}
func requirePlatform(db *gorm.DB, actor uuid.UUID) error {
	u, err := activeUser(db, actor)
	if err != nil {
		return err
	}
	if !u.PlatformAdmin {
		return ErrDenied
	}
	return nil
}
func requireTeamAdmin(db *gorm.DB, actor, team uuid.UUID) error {
	u, err := activeUser(db, actor)
	if err != nil {
		return err
	}
	if !u.PlatformAdmin {
		grant, err := membership(db, actor, team)
		if err != nil {
			return err
		}
		if effectiveRole(grant, time.Now()) != model.TeamAdmin {
			return ErrDenied
		}
	}
	var row model.Team
	return notFound(db.Take(&row, "id = ?", team).Error)
}
func existsUser(db *gorm.DB, user uuid.UUID) error {
	var row model.User
	return notFound(db.Take(&row, "id = ?", user).Error)
}
func existsMember(db *gorm.DB, team, user uuid.UUID) error {
	var row model.Membership
	return notFound(db.Take(&row, "team_id = ? AND user_id = ?", team, user).Error)
}
func quotaAudit(db *gorm.DB, actor uuid.UUID, team, user *uuid.UUID, kind string, before, after any) error {
	b, err := json.Marshal(before)
	if err != nil {
		return err
	}
	a, err := json.Marshal(after)
	if err != nil {
		return err
	}
	if string(a) == string(b) {
		return nil
	}
	return record(db, actor.String(), user, team, kind, string(b), string(a), false)
}
func (s *Store) GetPlatformQuota(ctx context.Context, actor uuid.UUID) (model.PlatformQuotaConfig, error) {
	db := s.db.WithContext(ctx)
	if err := requirePlatform(db, actor); err != nil {
		return model.PlatformQuotaConfig{}, err
	}
	return platformQuota(db)
}
func (s *Store) GetTeamQuota(ctx context.Context, actor, team uuid.UUID) (model.TeamQuotaConfig, error) {
	db := s.db.WithContext(ctx)
	if err := requireTeamAdmin(db, actor, team); err != nil {
		return model.TeamQuotaConfig{}, err
	}
	return teamQuota(db, team)
}
func (s *Store) GetUserQuota(ctx context.Context, actor, user uuid.UUID) (model.QuotaLimits, error) {
	db := s.db.WithContext(ctx)
	if err := requirePlatform(db, actor); err != nil {
		return model.QuotaLimits{}, err
	}
	if err := existsUser(db, user); err != nil {
		return model.QuotaLimits{}, err
	}
	return userQuota(db, user)
}
func (s *Store) GetMemberQuota(ctx context.Context, actor, team, user uuid.UUID) (model.MemberQuotaConfig, error) {
	db := s.db.WithContext(ctx)
	if err := requireTeamAdmin(db, actor, team); err != nil {
		return model.MemberQuotaConfig{}, err
	}
	if err := existsMember(db, team, user); err != nil {
		return model.MemberQuotaConfig{}, err
	}
	return memberQuota(db, team, user)
}
func (s *Store) SetPlatformQuota(ctx context.Context, actor uuid.UUID, p model.PlatformQuotaConfig) error {
	return s.change(ctx, func(tx *gorm.DB, _ model.AccessPolicy) error {
		if err := requirePlatform(tx, actor); err != nil {
			return err
		}
		if err := validatePlatform(p); err != nil {
			return err
		}
		old, err := platformQuota(tx)
		if err != nil {
			return err
		}
		if err = tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&model.PlatformQuota{ID: 1, Config: p}).Error; err != nil {
			return err
		}
		return quotaAudit(tx, actor, nil, nil, "platform_quota", old, p)
	})
}
func (s *Store) SetTeamQuota(ctx context.Context, actor, team uuid.UUID, p model.TeamQuotaConfig) error {
	return s.change(ctx, func(tx *gorm.DB, _ model.AccessPolicy) error {
		if err := requireTeamAdmin(tx, actor, team); err != nil {
			return err
		}
		platform, err := platformQuota(tx)
		if err != nil {
			return err
		}
		known := knownSizes(platform.Sizes)
		if err = validateLimits(p.Ceiling, known, false); err != nil {
			return err
		}
		if err = withinPlatform(p.Ceiling, platform.TeamCeiling); err != nil {
			return err
		}
		if err = validateLimits(p.MemberDefault, known, false); err != nil {
			return err
		}
		if err = withinPlatform(p.MemberDefault, platform.UserCeiling, platform.TeamCeiling); err != nil {
			return err
		}
		old, err := teamQuota(tx, team)
		if err != nil {
			return err
		}
		if err = tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&model.TeamQuota{TeamID: team, Config: p}).Error; err != nil {
			return err
		}
		return quotaAudit(tx, actor, &team, nil, "team_quota", old, p)
	})
}
func (s *Store) SetUserQuota(ctx context.Context, actor, user uuid.UUID, p model.QuotaLimits) error {
	return s.change(ctx, func(tx *gorm.DB, _ model.AccessPolicy) error {
		if err := requirePlatform(tx, actor); err != nil {
			return err
		}
		if err := existsUser(tx, user); err != nil {
			return err
		}
		platform, err := platformQuota(tx)
		if err != nil {
			return err
		}
		if err = validateLimits(p, knownSizes(platform.Sizes), false); err != nil {
			return err
		}
		if err = withinPlatform(p, platform.UserCeiling); err != nil {
			return err
		}
		old, err := userQuota(tx, user)
		if err != nil {
			return err
		}
		if err = tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&model.UserQuota{UserID: user, Limits: p}).Error; err != nil {
			return err
		}
		return quotaAudit(tx, actor, nil, &user, "user_quota", old, p)
	})
}
func (s *Store) SetMemberQuota(ctx context.Context, actor, team, user uuid.UUID, p model.MemberQuotaConfig) error {
	return s.change(ctx, func(tx *gorm.DB, _ model.AccessPolicy) error {
		if err := requireTeamAdmin(tx, actor, team); err != nil {
			return err
		}
		if err := existsMember(tx, team, user); err != nil {
			return err
		}
		old, err := memberQuota(tx, team, user)
		if err != nil {
			return err
		}
		if p.ExpiresAt == nil { // Explicit clear; never allow permanent exceptions.
			for _, v := range fields(p.Limits) {
				if v != nil {
					return ErrInvalid
				}
			}
			if p.Limits.AllowedSizes != nil {
				return ErrInvalid
			}
			if err = tx.Where("team_id = ? AND user_id = ?", team, user).Delete(&model.MemberQuota{}).Error; err != nil {
				return err
			}
			return quotaAudit(tx, actor, &team, &user, "member_quota", old, p)
		}
		if !p.ExpiresAt.After(time.Now()) {
			return ErrInvalid
		}
		platform, err := platformQuota(tx)
		if err != nil {
			return err
		}
		if err = validateLimits(p.Limits, knownSizes(platform.Sizes), false); err != nil {
			return err
		}
		if err = withinPlatform(p.Limits, platform.UserCeiling, platform.TeamCeiling); err != nil {
			return err
		}
		if err = tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&model.MemberQuota{UserID: user, TeamID: team, Config: p}).Error; err != nil {
			return err
		}
		return quotaAudit(tx, actor, &team, &user, "member_quota", old, p)
	})
}

// ResolveQuota loads the same policy the capacity reservation transaction will
// use. Call under the AccessPolicy lock for admission; separate counters must
// be charged against User, Team and Member, not merely Binding.
func ResolveQuota(db *gorm.DB, scope model.Scope, now time.Time) (EffectiveQuota, error) {
	if scope.Local() || !scope.Valid() {
		return EffectiveQuota{}, ErrDenied
	}
	if err := scope.CheckMembership(db, false); err != nil {
		if errors.Is(err, model.ErrTeamAccessDenied) {
			return EffectiveQuota{}, ErrDenied
		}
		return EffectiveQuota{}, err
	}
	p, err := platformQuota(db)
	if err != nil {
		return EffectiveQuota{}, err
	}
	t, err := teamQuota(db, scope.Team)
	if err != nil {
		return EffectiveQuota{}, err
	}
	u, err := userQuota(db, scope.Owner)
	if err != nil {
		return EffectiveQuota{}, err
	}
	e, err := memberQuota(db, scope.Team, scope.Owner)
	if err != nil {
		return EffectiveQuota{}, err
	}
	return ResolveQuotaPolicy(p, t, u, e, now)
}
func (s *Store) EffectiveQuota(ctx context.Context, actor, team uuid.UUID) (EffectiveQuota, error) {
	return ResolveQuota(s.db.WithContext(ctx), model.Scope{Owner: actor, Team: team}, time.Now())
}
