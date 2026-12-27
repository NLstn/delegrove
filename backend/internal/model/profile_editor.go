package model

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"gorm.io/gorm"
)

var (
	ErrProfileNotFound = errors.New("personal profile not found")
	ErrProfileConflict = errors.New("personal profile revision changed")
	ErrProfileInvalid  = errors.New("invalid personal profile")
)

// ProfileEditorCatalog contains only currently eligible choices for the
// selected team's scope. No raw connection records, provider configuration,
// credentials, repository contents or executable commands are returned.
type ProfileEditorCatalog struct {
	Models           []string              `json:"models"`
	Assets           []env.Approval        `json:"assets"`
	Profiles         []PersonalProfileView `json:"profiles"`
	Template         *env.Resolution       `json:"template,omitempty"`
	TemplateConflict string                `json:"templateConflict,omitempty"`
}
type PersonalProfileView struct {
	ID          uuid.UUID       `json:"id"`
	Name        string          `json:"name"`
	Version     int             `json:"version"`
	Preferences env.Preferences `json:"preferences"`
}
type ProfileEditorPreview struct {
	Resolution   *env.Resolution   `json:"resolution,omitempty"`
	Conflict     string            `json:"conflict,omitempty"`
	FieldSources map[string]string `json:"fieldSources,omitempty"`
}
type ProfileDraft struct {
	Name            string          `json:"name"`
	Preferences     env.Preferences `json:"preferences"`
	ExpectedVersion int             `json:"expectedVersion"`
}
type ProfilePreviewInput struct {
	Preferences env.Preferences `json:"preferences"`
	Repository  string          `json:"repository,omitempty"`
	Commit      string          `json:"commit,omitempty"`
}

func editorPolicy(tx *gorm.DB, scope Scope) (env.PlatformPolicy, env.TeamPolicy, error) {
	p, err := currentPlatform(tx)
	if err != nil {
		return p, env.TeamPolicy{}, ErrEnvironmentUnavailable
	}
	t, err := currentTeam(tx, scope.Team)
	if err != nil {
		return p, t, ErrEnvironmentUnavailable
	}
	return p, t, nil
}

func editorTransaction(db *gorm.DB, scope Scope, apply func(*gorm.DB) error) error {
	if scope.Local() || !scope.Valid() {
		return ErrTeamAccessDenied
	}
	return quietEnvironmentDB(db).Transaction(func(tx *gorm.DB) error {
		// Serialize through the same access-policy lock used by submissions,
		// admin bundle import and membership/permission changes.
		if err := scope.CheckMembership(tx, true); err != nil {
			return err
		}
		return apply(tx)
	})
}
func ownerProfile(tx *gorm.DB, scope Scope, id uuid.UUID) (Profile, error) {
	var p Profile
	err := quietEnvironmentDB(tx).Take(&p, "id = ? AND owner_id = ? AND team_id IS NULL AND shared_default = ?", id, scope.Owner, false).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return p, ErrProfileNotFound
	}
	return p, err
}
func profileView(tx *gorm.DB, p Profile) (PersonalProfileView, error) {
	if p.OwnerID == nil || p.Version <= 0 {
		return PersonalProfileView{}, ErrEnvironmentUnavailable
	}
	v, err := readRevision[env.Revision](tx, "user", p.ID.String(), int64(p.Version))
	if err != nil {
		return PersonalProfileView{}, ErrEnvironmentUnavailable
	}
	return PersonalProfileView{ID: p.ID, Name: p.Name, Version: p.Version, Preferences: v.Preferences}, nil
}

func EditorCatalog(db *gorm.DB, scope Scope) (ProfileEditorCatalog, error) {
	out := ProfileEditorCatalog{Models: []string{}, Assets: []env.Approval{}, Profiles: []PersonalProfileView{}}
	err := editorTransaction(db, scope, func(tx *gorm.DB) error {
		p, t, err := editorPolicy(tx, scope)
		if err != nil {
			return err
		}
		template, err := env.Resolve(p, t, nil, nil)
		if err != nil {
			out.TemplateConflict = err.Error()
		} else {
			out.Template = &template
		}
		for _, m := range p.AllowedModels {
			if t.AllowedModels == nil || containsModel(t.AllowedModels, m) {
				out.Models = append(out.Models, m)
			}
		}
		for _, a := range p.Assets {
			if a.Revoked {
				continue
			}
			if t.AllowedAssets == nil || containsAsset(t.AllowedAssets, a.Ref) {
				out.Assets = append(out.Assets, a)
			}
		}
		var profiles []Profile
		if err = tx.Where("owner_id = ? AND team_id IS NULL AND shared_default = ?", scope.Owner, false).Order("name,id").Limit(101).Find(&profiles).Error; err != nil {
			return err
		}
		if len(profiles) > 100 {
			return fmt.Errorf("personal profile catalog limit exceeded")
		}
		for _, p := range profiles {
			v, err := profileView(tx, p)
			if err != nil {
				return err
			}
			out.Profiles = append(out.Profiles, v)
		}
		return nil
	})
	return out, err
}
func containsModel(list []string, model string) bool {
	for _, m := range list {
		if m == model {
			return true
		}
	}
	return false
}
func containsAsset(list []env.AssetRef, asset env.AssetRef) bool {
	for _, a := range list {
		if a == asset {
			return true
		}
	}
	return false
}

// The source labels reflect the same explicit pointer/slice overlay used by
// Resolve. Empty asset arrays are explicit replacements, nil inherits.
func ExplainProfileSources(p env.PlatformPolicy, t env.TeamPolicy, user env.Preferences, repo *env.Revision) map[string]string {
	s := map[string]string{"model": "builtin", "defaultAgent": "builtin", "snapshots": "builtin", "maxOutputLines": "builtin", "maxOutputBytes": "builtin", "instructions": "builtin", "skills": "builtin", "plugins": "builtin", "mcp": "builtin"}
	apply := func(v env.Preferences, scope string) {
		for key, set := range map[string]bool{"model": v.Model != nil, "defaultAgent": v.DefaultAgent != nil, "snapshots": v.Snapshots != nil, "maxOutputLines": v.MaxOutputLines != nil, "maxOutputBytes": v.MaxOutputBytes != nil, "instructions": v.Instructions != nil, "skills": v.Skills != nil, "plugins": v.Plugins != nil, "mcp": v.MCP != nil} {
			if set {
				s[key] = scope
			}
		}
	}
	apply(p.Defaults, "platform")
	apply(t.Defaults, "team")
	apply(user, "user")
	if repo != nil {
		apply(repo.Preferences, "repository")
	}
	return s
}

func PreviewPersonalProfile(db *gorm.DB, scope Scope, input ProfilePreviewInput) (ProfileEditorPreview, error) {
	var out ProfileEditorPreview
	if input.Commit != "" && (!ValidateRepository(input.Repository) || !env.ValidateCommit(input.Commit)) || input.Repository != "" && !ValidateRepository(input.Repository) {
		return out, ErrProfileInvalid
	}
	err := editorTransaction(db, scope, func(tx *gorm.DB) error {
		p, t, err := editorPolicy(tx, scope)
		if err != nil {
			return err
		}
		var repository *env.Revision
		if input.Commit != "" {
			id := repositoryEnvironmentKey(scope.Team, input.Repository, input.Commit)
			v, e := readRevision[env.Revision](tx, "repository", id, 0)
			if e == nil {
				if v.Commit != input.Commit {
					return ErrEnvironmentUnavailable
				}
				repository = &v
			} else if !errors.Is(e, gorm.ErrRecordNotFound) {
				return ErrEnvironmentUnavailable
			}
		}
		user := env.Revision{Scope: "user", ID: "draft-preview", Version: 1, Preferences: input.Preferences}
		r, err := env.Resolve(p, t, &user, repository)
		if err != nil {
			out.Conflict = err.Error()
			return nil
		}
		out.Resolution = &r
		out.FieldSources = ExplainProfileSources(p, t, input.Preferences, repository)
		return nil
	})
	return out, err
}

// PublishPersonalProfile creates a new immutable revision. The authenticated
// owner never supplies an ID for new profiles or chooses another owner.
// Updating an existing profile requires the exact current revision. Policy
// validation is repeated inside the same transaction, not trusted from a
// previously displayed preview.
func PublishPersonalProfile(db *gorm.DB, scope Scope, id uuid.UUID, draft ProfileDraft, rollbackTarget int) (PersonalProfileView, error) {
	var out PersonalProfileView
	draft.Name = strings.TrimSpace(draft.Name)
	if draft.ExpectedVersion < 0 || rollbackTarget < 0 || (id == uuid.Nil && (draft.ExpectedVersion != 0 || rollbackTarget != 0)) || (rollbackTarget == 0 && (draft.Name == "" || len(draft.Name) > 120)) {
		return out, ErrProfileInvalid
	}
	err := editorTransaction(db, scope, func(tx *gorm.DB) error {
		p, t, err := editorPolicy(tx, scope)
		if err != nil {
			return err
		}
		var profile Profile
		var version int
		creating := id == uuid.Nil
		if creating {
			var count int64
			if err = tx.Model(&Profile{}).Where("owner_id = ?", scope.Owner).Count(&count).Error; err != nil {
				return err
			}
			if count >= 100 {
				return ErrProfileInvalid
			}
			profile = Profile{ID: ID(), OwnerID: &scope.Owner, Name: draft.Name}
			version = 1
		} else {
			profile, err = ownerProfile(tx, scope, id)
			if err != nil {
				return err
			}
			if profile.Version != draft.ExpectedVersion || profile.Version <= 0 || profile.Version == math.MaxInt32 {
				return ErrProfileConflict
			}
			version = profile.Version + 1
			if rollbackTarget != 0 {
				if rollbackTarget >= profile.Version {
					return ErrProfileInvalid
				}
				old, err := readRevision[env.Revision](tx, "user", profile.ID.String(), int64(rollbackTarget))
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return ErrProfileNotFound
				}
				if err != nil {
					return ErrEnvironmentUnavailable
				}
				draft.Name = profile.Name
				draft.Preferences = old.Preferences
			}
		}
		r := env.Revision{Scope: "user", ID: profile.ID.String(), Version: int64(version), Preferences: draft.Preferences}
		resolved, err := env.Resolve(p, t, &r, nil)
		if err != nil {
			return ErrEnvironmentUnavailable
		}
		display := resolved.Manifest.ModelAlias
		if draft.Preferences.Model == nil {
			display = "policy-default"
		}
		if creating {
			profile.Name, profile.Model, profile.Version = draft.Name, display, version
			if err = tx.Create(&profile).Error; err != nil {
				return err
			}
		} else {
			result := tx.Model(&profile).Where("owner_id = ? AND version = ?", scope.Owner, draft.ExpectedVersion).Updates(map[string]any{"name": draft.Name, "model": display, "version": version})
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				return ErrProfileConflict
			}
		}
		if err = storeRevision(tx, "user", r.ID, r.Version, r); err != nil {
			return err
		}
		out = PersonalProfileView{ID: profile.ID, Name: draft.Name, Version: version, Preferences: draft.Preferences}
		return nil
	})
	return out, err
}

type PersonalProfileHistory struct {
	Revisions  []env.Revision `json:"revisions"`
	NextBefore int64          `json:"nextBefore,omitempty"`
}

func EditorHistory(db *gorm.DB, scope Scope, id uuid.UUID, before int64) (PersonalProfileHistory, error) {
	out := PersonalProfileHistory{Revisions: []env.Revision{}}
	if before < 0 {
		return out, ErrProfileInvalid
	}
	err := editorTransaction(db, scope, func(tx *gorm.DB) error {
		p, err := ownerProfile(tx, scope, id)
		if err != nil {
			return err
		}
		q := tx.Where("scope = ? AND source_id = ?", "user", p.ID.String())
		if before > 0 {
			q = q.Where("version < ?", before)
		}
		var rows []EnvironmentRevision
		if err = q.Order("version DESC").Limit(51).Find(&rows).Error; err != nil {
			return err
		}
		if len(rows) > 50 {
			out.NextBefore = rows[49].Version
			rows = rows[:50]
		}
		for _, row := range rows {
			if row.Digest != payloadDigest(row.Payload) {
				return ErrEnvironmentUnavailable
			}
			r, err := env.DecodeStrict[env.Revision](bytes.NewReader(row.Payload))
			if err != nil || r.Scope != "user" || r.ID != id.String() || r.Version != row.Version {
				return ErrEnvironmentUnavailable
			}
			out.Revisions = append(out.Revisions, r)
		}
		return nil
	})
	return out, err
}
