package access

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

type mapping struct {
	Group string         `json:"group"`
	Team  string         `json:"team"`
	Role  model.TeamRole `json:"role"`
	ID    uuid.UUID      `json:"-"`
}

// ConfigureGroups loads deployment-approved mappings. Changing policy clears
// previous managed grants so they must be reconciled with a fresh ID token.
func (s *Store) ConfigureGroups(ctx context.Context, raw string) error {
	config := []mapping{}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &config); err != nil || config == nil {
			return fmt.Errorf("OIDC_TEAM_GROUP_MAPPINGS must be a JSON array")
		}
	}
	slices.SortFunc(config, func(a, b mapping) int {
		if group := strings.Compare(a.Group, b.Group); group != 0 {
			return group
		}
		return strings.Compare(a.Team, b.Team)
	})
	for i, entry := range config {
		if entry.Group == "" || !teamSlug.MatchString(entry.Team) || rank(entry.Role) == 0 {
			return fmt.Errorf("each OIDC team mapping requires a group, team slug and member or team_admin role")
		}
		if i > 0 && config[i-1].Group == entry.Group && config[i-1].Team == entry.Team {
			return fmt.Errorf("duplicate OIDC team group mapping for %q and %q", entry.Group, entry.Team)
		}
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		return err
	}
	policy := string(encoded)
	mappings := make(map[string][]mapping)
	err = s.change(ctx, func(tx *gorm.DB, current model.AccessPolicy) error {
		for _, entry := range config {
			var team model.Team
			if err := tx.Take(&team, "slug = ?", entry.Team).Error; err != nil {
				return fmt.Errorf("find mapped team %q: %w", entry.Team, notFound(err))
			}
			entry.ID = team.ID
			mappings[entry.Group] = append(mappings[entry.Group], entry)
		}
		if current.GroupPolicy == policy {
			return nil
		}
		if err := clearManaged(tx, "operator:oidc-configuration", nil); err != nil {
			return err
		}
		// A changed mapping is an installation-wide policy transition.
		// Reconfiguring identical mappings or routine sign-in is not.
		if err := model.StampAccessEpoch(tx, uuid.Nil, uuid.Nil); err != nil {
			return err
		}
		return tx.Model(&current).Update("group_policy", policy).Error
	})
	if err != nil {
		return err
	}
	s.policy = policy
	s.mappings = mappings
	return nil
}

// ReconcileGroups replaces the managed grants with those from the latest
// verified sign-in. Existing sessions always read the persisted permissions.
func (s *Store) ReconcileGroups(ctx context.Context, user model.User, groups []string, started, expires time.Time) error {
	if len(s.mappings) == 0 {
		return nil
	}
	return s.change(ctx, func(tx *gorm.DB, policy model.AccessPolicy) error {
		if s.policy != policy.GroupPolicy {
			return ErrStalePolicy
		}
		current, err := activeUser(tx, user.ID)
		if err != nil {
			return err
		}
		if current.SessionVersion != user.SessionVersion || started.IsZero() {
			return ErrDenied
		}
		if current.GroupsObservedAt != nil && !started.After(*current.GroupsObservedAt) {
			return nil
		}
		if err := tx.Model(&current).UpdateColumn("groups_observed_at", started).Error; err != nil {
			return err
		}
		wanted := make(map[uuid.UUID]model.TeamRole)
		for _, group := range groups {
			for _, entry := range s.mappings[group] {
				wanted[entry.ID] = stronger(wanted[entry.ID], entry.Role)
			}
		}

		var grants []model.Membership
		if err := tx.Find(&grants, "user_id = ?", user.ID).Error; err != nil {
			return err
		}
		actor := "oidc:" + current.Issuer
		for _, grant := range grants {
			role := wanted[grant.TeamID]
			delete(wanted, grant.TeamID)
			if grant.ManagedRole == "" && role == "" {
				continue
			}
			if err := writeManaged(tx, actor, grant, role, expires); err != nil {
				return err
			}
		}
		for teamID, role := range wanted {
			grant := model.Membership{UserID: user.ID, TeamID: teamID}
			if err := writeManaged(tx, actor, grant, role, expires); err != nil {
				return err
			}
		}
		return nil
	})
}

func clearManaged(tx *gorm.DB, actor string, userID *uuid.UUID) error {
	var grants []model.Membership
	query := tx.Where("managed_role <> ?", "")
	if userID != nil {
		query = query.Where("user_id = ?", *userID)
	}
	if err := query.Find(&grants).Error; err != nil {
		return err
	}
	for _, grant := range grants {
		if err := writeManaged(tx, actor, grant, "", time.Time{}); err != nil {
			return err
		}
	}
	return nil
}

func writeManaged(tx *gorm.DB, actor string, grant model.Membership, role model.TeamRole, expires time.Time) error {
	old := grant.ManagedRole
	oldUntil := grant.ManagedUntil
	grant.ManagedRole = role
	grant.ManagedUntil = nil
	if role != "" {
		grant.ManagedUntil = &expires
	}
	if err := saveMembership(tx, &grant); err != nil {
		return err
	}
	if old != role {
		return record(tx, actor, &grant.UserID, &grant.TeamID, "idp_role", string(old), string(role), rank(role) < rank(old))
	}
	// Same-role renewal before expiry preserves continuous authorization.
	// An expired, missing or shortened validity interval is not continuous:
	// do not revive a pre-expiry credential when the member signs in again.
	if role != "" && (oldUntil == nil || !oldUntil.After(time.Now()) || expires.Before(*oldUntil)) {
		return model.StampAccessEpoch(tx, grant.UserID, grant.TeamID)
	}
	return nil
}
